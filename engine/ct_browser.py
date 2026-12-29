#!/usr/bin/env python3
"""A persistent Chromium instance per profile, with a group of tabs per conversation.

The engine controls Chromium over the Chrome DevTools Protocol (CDP). Playwright
attaches to the same browser for page actions. Sessions in one profile share
cookies and site storage. Tabs, active targets and control belong to the session.
Idle sessions suspend and restore their URLs on demand.

Confinement, which is the point rather than a nicety. The service this browser lives beside binds
to 127.0.0.1 and holds a bearer secret, so a browser that could reach localhost could reach the
service. Therefore:

  * only http and https survive `safe_url`; file:, chrome:, devtools:, data:, blob:, javascript:
    and view-source: are refused by name, and everything else by not being http(s)
  * a host is resolved before navigation and every resolved address must be public: loopback,
    private, link-local, reserved, multicast and unspecified ranges are all refused, which covers
    127.0.0.0/8, 10/8, 172.16/12, 192.168/16, 169.254/16, ::1 and fc00::/7
  * the same check runs again on every subresource through Fetch.requestPaused, so a redirect, a
    script-initiated fetch or an iframe cannot reach what a navigation could not
  * EVERY tab is configured the same way, including one a page opened itself: Target.setAutoAttach
    holds a popup at its first instruction until Fetch interception is enabled on it, so a new
    window cannot be the one tab that reaches what the others cannot
  * downloads go only into a private temporary folder under random names, are kept only when
    they are an allowed kind and size, and belong to the conversation whose tab started them
    (ct_browser_files); no route ever returns a cookie, a storage value, a profile path, or
    anything else read out of the profile

"""
from __future__ import annotations

import asyncio
import base64
import contextvars
import contextlib
import glob
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import socket
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import ct_browser_devices as devices
import ct_browser_order as order
import ct_browser_files as files
from ct_browser_egress import PublicNetworkProxy, tunnel_host_ok

log = logging.getLogger("ct_browser")

HOME = Path.home()
PROFILE_DIR = Path(os.environ.get("CT_BROWSER_PROFILE") or (Path(os.environ["CT_BROWSER_STATE_DIR"]) / "legacy-profile"))
CHROME_CANDIDATES = ("google-chrome-stable", "google-chrome", "chromium", "chromium-browser")
# Chrome runs headed on a private Xvfb display: bot walls (Akamai on Home Depot, for one) refuse
# --headless=new outright but serve the same Chrome with a real window. CT_BROWSER_HEADLESS=1
# forces headless; a machine without Xvfb falls back to headless on its own.
HEADLESS_ENV = "CT_BROWSER_HEADLESS"
GPU_ENV = "CT_BROWSER_GPU"
RENDER_NODE_GLOB = "/dev/dri/renderD*"
# A real monitor size (2560x1600, 16:10) at least as large as the biggest viewport, so a window is
# never clipped. 1920x1700 matched no real screen, which bot walls read from window.screen.
DISPLAY_SCREEN = (2560, 1600)
# Chrome runs as on a high-density monitor. Its screencast draws at the monitor's own density, whatever an
# emulated deviceScaleFactor says, so on a 1x display every moving picture was one pixel per CSS pixel.
DISPLAY_SCALE = 2
DISPLAY_START_S = 10

VIEWPORT = (1280, 800)
# The panel reports its own content width so pages lay out for the strip Owner actually looks at
# instead of being a 1280px desktop shrunk into 330px of unreadable grey. The bounds are the panel's
# realistic range, not a preference: narrower than 320 is not a viewport any site designs for, and
# 2560 is the display Chrome runs on (DISPLAY_SCREEN), which covers 1080p and 1440p desktops.
VIEWPORT_WIDTH_RANGE = (320, 2560)
VIEWPORT_HEIGHT_RANGE = (320, 1600)  # phone landscape retains its actual short edge
# This is a desktop pointer viewer at every panel width. Mobile emulation lets pages without a
# viewport meta tag lay out at 980 CSS pixels while our input coordinates still cover 320 pixels.
# Responsive CSS follows the requested width without that extra visual-viewport scaling.
FRAME_SCALE = 2
# Page zoom, as Chrome's Ctrl+minus and Ctrl+plus: the panel stays the same size and the page is
# laid out at its size divided by the zoom, so 50% shows a page twice as wide. Zooming out lowers
# the device scale factor by the same amount, so a frame stays the panel's size at 2x instead of
# growing to 5120px. Zooming in keeps FRAME_SCALE (the frame is the smaller page, drawn larger).
ZOOM_RANGE = (0.5, 2.0)
# The widest frame the screencast sends: a 1920px page is drawn at 2560 (scale 1.33), not 3840.
MAX_FRAME_WIDTH = 2560
# The panel's own moving picture stays at one pixel per CSS pixel. A viewer that wants more asks Chrome
# for its own screencast.
CAST_SCALE = 1
# How long one agent tool call counts as "Chat is using the browser" in the panel's state. Long
# enough that a sequence of calls reads as one continuous session, short enough that it clears
# itself when Chat moves on to something else.
AGENT_ACTIVE_S = 20
FRAME_QUALITY = 85
MAX_FPS = 30
MIN_FRAME_GAP_S = 1.0 / MAX_FPS
IDLE_REPEAT_S = 2.0  # a still page repeats its last frame, so the panel is never blank
DISCONNECT_POLL_S = 0.25  # how often a live view checks that anyone is still on the other end
CONTROL_IDLE_S = 120
START_TIMEOUT_S = 25
CDP_TIMEOUT_S = 20
MAX_TEXT_LEN = 8
MAX_INSERT_TEXT_LEN = 10_000  # one paste while the owner holds control
BLANK = "about:blank"

# -- how many conversations may hold real Chrome targets at once ---------------------------------
#
# Chrome pays for a target in memory whether or not anyone is looking at it, and Owner has an
# unbounded number of conversations over time, so "one browser per conversation" has to mean "one
# browser per conversation that is in use". Six is the number of chats anyone actually juggles, and
# a suspended conversation loses nothing a person would notice: its tab URLs are remembered and
# reopened the moment it is touched again.
MAX_LIVE_CONTEXTS = int(os.environ.get("CT_BROWSER_MAX_LIVE_CONTEXTS") or 6)
IDLE_SUSPEND_S = float(os.environ.get("CT_BROWSER_IDLE_SUSPEND_S") or 20 * 60)
MAX_TABS = 8
# Room for a saved agent's key: u:<user>:a:<workspace>:<agent>:ct:<conversation>:b<branch>.
CONVERSATION_KEY_MAX = 128
CONVERSATION_KEY_RE = re.compile(r"^[A-Za-z0-9:_.\-]+$")

REFUSED_SCHEMES = ("file", "chrome", "chrome-extension", "chrome-untrusted", "devtools", "data",
                   "blob", "javascript", "view-source", "ftp", "about", "ws", "wss")
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")

MOUSE_TYPES = {"mouseMoved": "mouseMoved", "mousePressed": "mousePressed", "mouseReleased": "mouseReleased", "mouseWheel": "mouseWheel"}
KEY_TYPES = {"keyDown": "keyDown", "keyUp": "keyUp", "char": "char"}
MOUSE_BUTTONS = {"none", "left", "middle", "right"}

TAB_ACTIONS = ("new", "close", "activate")

# One tab's navigation state, ported from T3 Code's PreviewNavStatus
# states: Idle | Loading | Success |
# LoadFailed. It is the whole state machine there and it is the right one here too, because it is
# what lets the panel tell "nothing has been opened in this tab yet" apart from "this page would
# not load", which a single boolean cannot. T3 carries a Chromium ERR_* code and description with
# the failure and renders a real error page from it; so does this.
NAV_IDLE, NAV_LOADING, NAV_SUCCESS, NAV_FAILED = "idle", "loading", "success", "failed"
BROWSER_DISCONNECTED = ("The browser connection was lost. Inspect the page again to restore it; "
                        "the last action may not have completed. Do not repeat a submission without checking.")
NAV_STATUSES = (NAV_IDLE, NAV_LOADING, NAV_SUCCESS, NAV_FAILED)

# How many addresses a conversation remembers for its empty state. T3's PREVIEW_RECENT_URL_LIMIT
# is 10 (apps/web/src/previewStateStore.ts) and its empty state shows at most eight of them.
RECENT_URL_LIMIT = 10

# The action guard (ct_browser_actions) reports each input event it lets through or stops by calling
# this binding. It exists only in the guard's own isolated world, so a page cannot call it, and the
# reports reach this client even when the click navigates the page away from the guard.
ACTION_GUARD_BINDING = "__ctActionGuardReport"
ACTION_GUARD_WORLD = "__ct_action_guard"


# -- pure helpers -------------------------------------------------------------------------------

def chrome_binary() -> str | None:
    named = os.environ.get("CHROME_BIN")
    if named and Path(named).exists():
        return named
    for candidate in CHROME_CANDIDATES:
        found = shutil.which(candidate)
        if found:
            return found
    return None


def render_node() -> str | None:
    """The first GPU render node this process may open, or None."""
    for path in sorted(glob.glob(RENDER_NODE_GLOB)):
        if os.access(path, os.R_OK | os.W_OK):
            return path
    return None


DEFAULT_TIME_ZONE = "UTC"


def browser_locale_env() -> dict[str, str]:
    zone = (os.environ.get("CT_BROWSER_TZ") or DEFAULT_TIME_ZONE).strip()
    if not re.fullmatch(r"[A-Za-z]+(?:/[A-Za-z0-9_+-]+){0,2}", zone):
        zone = DEFAULT_TIME_ZONE
    return {"TZ": zone, "LANG": "en_US.UTF-8", "LANGUAGE": "en_US:en"}


def gpu_args(headed: bool) -> list[str]:
    """Chrome's graphics flags. With a readable render node and a headed window, Chrome renders and
    runs WebGL on the real GPU through ANGLE's Vulkan backend (Xvfb itself has no GL), so WebGL
    reports the real renderer instead of nothing: a browser without WebGL is a bot signal. Without
    one, today's --disable-gpu stays. CT_BROWSER_GPU=off forces that; =software asks for Chrome's
    CPU WebGL (SwiftShader), a measurement option only (tools/bot_check_probe.py)."""
    mode = os.environ.get(GPU_ENV, "auto").strip().lower()
    if mode == "software":
        return ["--use-angle=swiftshader", "--enable-unsafe-swiftshader"]
    if mode == "off" or not headed or render_node() is None:
        return ["--disable-gpu"]
    return ["--ignore-gpu-blocklist", "--enable-gpu-rasterization", "--use-angle=vulkan",
            "--enable-features=Vulkan,VulkanFromANGLE,DefaultANGLEVulkan"]


def headless_forced() -> bool:
    return os.environ.get(HEADLESS_ENV, "").strip().lower() in ("1", "true", "yes", "on")


class VirtualDisplay:
    """One private Xvfb server for one Chromium. Xvfb picks a free display number itself
    (-displayfd) and reports it only once it accepts connections, so there is no race for :N.
    Stopped by its own PID only."""

    def __init__(self) -> None:
        self.process: asyncio.subprocess.Process | None = None
        self.display = ""

    @staticmethod
    def available() -> bool:
        return shutil.which("Xvfb") is not None

    async def start(self, size: tuple[int, int] = DISPLAY_SCREEN) -> str:
        binary = shutil.which("Xvfb")
        if not binary:
            raise BrowserUnavailable("Xvfb is not installed.")
        read_fd, write_fd = os.pipe()
        try:
            self.process = await asyncio.create_subprocess_exec(
                binary, "-displayfd", str(write_fd), "-screen", "0",
                f"{size[0] * DISPLAY_SCALE}x{size[1] * DISPLAY_SCALE}x24",
                "-nolisten", "tcp", "-noreset",
                stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL, pass_fds=(write_fd,),
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
            )
        finally:
            os.close(write_fd)
        try:
            loop = asyncio.get_running_loop()
            number = await asyncio.wait_for(loop.run_in_executor(None, self._read_number, read_fd), DISPLAY_START_S)
        except BaseException:
            await self.stop()  # closes Xvfb's end, so the reader thread sees EOF
            os.close(read_fd)
            raise
        os.close(read_fd)
        if not number.isdigit():
            await self.stop()
            raise BrowserUnavailable("Xvfb did not report a display.")
        self.display = f":{number}"
        return self.display

    @staticmethod
    def _read_number(fd: int) -> str:
        chunks = b""
        while not chunks.endswith(b"\n"):
            chunk = os.read(fd, 16)
            if not chunk:
                break
            chunks += chunk
        return chunks.decode("ascii", "replace").strip()

    async def stop(self) -> None:
        process, self.process, self.display = self.process, None, ""
        if process is None or process.returncode is not None:
            return
        with contextlib.suppress(ProcessLookupError):
            process.terminate()
        try:
            await asyncio.wait_for(process.wait(), timeout=3)
        except asyncio.TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            with contextlib.suppress(Exception):
                await process.wait()


def valid_conversation(raw: object) -> str | None:
    """The conversation key this request is about, or None.

    Every browser route carries one and none of them has a default: a browser with no conversation
    attached is the bug this module exists to fix, so "which conversation" is never inferred.
    """
    text = raw.strip() if isinstance(raw, str) else ""
    if not text or len(text) > CONVERSATION_KEY_MAX or not CONVERSATION_KEY_RE.match(text):
        return None
    return text


def blocked_ip(address: str) -> bool:
    """True when this address is somewhere the browser must never be pointed.

    ipaddress already knows the ranges the brief names: is_private covers 10/8, 172.16/12,
    192.168/16, 127/8, 169.254/16, ::1 and fc00::/7. The rest are here because they are equally
    not the public internet; is_global is what refuses 100.64/10, where Tailscale machines live.
    """
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(not ip.is_global or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or ip.is_multicast or ip.is_unspecified)


# A page's own requests can be far longer than an address anyone types: PerimeterX's sensor beacon
# was refused at the old 2048 limit, which starves the bot check of the data it
# needs to let a person through. Chrome's own URL limit is 2 MB; the host rule is what confines.
MAX_REQUEST_URL_LEN = 2 * 1024 * 1024


def safe_url(raw: object, limit: int = 2048) -> str | None:
    """The URL as it may be opened, or None. Scheme and shape only; the host is resolved separately.
    `limit` is for addresses Chat or the owner open; a page's own subresources use MAX_REQUEST_URL_LEN."""
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text or len(text) > limit or any(ch in text for ch in ("\n", "\r", "\t", " ")):
        return None
    if not SCHEME_RE.match(text):
        text = f"https://{text}"  # a bare "example.com" is a plain https address, not a refusal
    try:
        parsed = urlparse(text)
    except ValueError:
        return None
    if parsed.scheme.lower() in REFUSED_SCHEMES or parsed.scheme.lower() not in ("http", "https"):
        return None
    host = (parsed.hostname or "").strip()
    if not host or host.lower() == "localhost" or host.lower().endswith(".localhost"):
        return None
    # A literal address can be judged now; a name needs DNS, which happens in allowed_url.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return text
    return None if blocked_ip(host) else text


# A trusted, noninteractive overlay is painted into the same page frames the owner watches.
# Only coordinates generated by the browser tools enter it, never model-authored JavaScript.
CURSOR_CLEAR = "document.getElementById('__ct_agent_cursor')?.remove()"

def agent_cursor_script(x: float, y: float, pressed: bool = False) -> str:
    payload = json.dumps({"x": x, "y": y, "pressed": pressed}, allow_nan=False)
    return """(() => {
      const p = PAYLOAD;
      let cursor = document.getElementById('__ct_agent_cursor');
      if (!cursor) {
        cursor = document.createElement('div');
        cursor.id = '__ct_agent_cursor';
        cursor.setAttribute('aria-hidden', 'true');
        cursor.style.cssText = 'position:fixed;left:0;top:0;width:26px;height:32px;pointer-events:none;z-index:2147483647;';
        const root = cursor.attachShadow({mode:'closed'});
        root.innerHTML = '<style>:host{pointer-events:none!important}svg{filter:drop-shadow(0 1px 2px black)}@media(prefers-reduced-motion:no-preference){:host{transition:transform 120ms ease-out}}</style><svg width="26" height="32" viewBox="0 0 26 32" aria-hidden="true"><path d="M2 2v23l6-6 5 10 5-3-5-10h9Z" fill="white" stroke="black" stroke-width="2"/></svg>';
        document.documentElement.appendChild(cursor);
      }
      cursor.style.transform = `translate(${p.x}px,${p.y}px)`;
      if (p.pressed && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
        cursor.animate([{opacity:1},{opacity:0.35},{opacity:1}], {duration:350});
      }
    })()""".replace('PAYLOAD', payload)


def clamp_zoom(value: object, default: float = 1.0) -> float:
    """A page zoom inside ZOOM_RANGE, to two decimals; anything unreadable keeps `default`."""
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default
    if number != number or number in (float("inf"), float("-inf")):
        return default
    return round(max(ZOOM_RANGE[0], min(ZOOM_RANGE[1], number)), 2)


def frame_scale(zoom: float, width: int = VIEWPORT[0]) -> float:
    """The device scale factor at this zoom and page width: lower when zoomed out, so frames keep
    their size, and never so high that a frame is wider than MAX_FRAME_WIDTH."""
    return round(min(FRAME_SCALE * min(1.0, zoom), MAX_FRAME_WIDTH / max(1, width)), 4)


def clamp_viewport(width: object, height: object,
                   default: tuple[int, int] = VIEWPORT, zoom: float = 1.0) -> tuple[int, int]:
    """A viewport the browser will actually be given, from whatever the panel reported.

    Anything unreadable as a number falls back to the current default rather than failing: a panel
    that measured itself mid-animation should not be able to stop the browser from sizing at all.
    Zoomed out, the page is laid out wider than the panel by 1/zoom, up to the display's own size
    (window.screen, which a page larger than its screen would contradict).
    """
    grow = 1.0 / min(1.0, zoom)
    width_range = (VIEWPORT_WIDTH_RANGE[0], min(DISPLAY_SCREEN[0], round(VIEWPORT_WIDTH_RANGE[1] * grow)))
    height_range = (VIEWPORT_HEIGHT_RANGE[0], min(DISPLAY_SCREEN[1], round(VIEWPORT_HEIGHT_RANGE[1] * grow)))

    def one(value: object, low: int, high: int, fallback: int) -> int:
        try:
            number = float(value)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return fallback
        if number != number or number in (float("inf"), float("-inf")):
            return fallback
        return int(max(low, min(high, round(number))))

    return (one(width, *width_range, default[0]),
            one(height, *height_range, default[1]))


def host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").strip()
    except ValueError:
        return ""


def clamp_point(x: object, y: object, viewport: tuple[int, int] = VIEWPORT) -> tuple[float, float]:
    """Coordinates inside the viewport, always. A missing or absurd number becomes an edge."""
    width, height = viewport

    def one(value: object, limit: int) -> float:
        try:
            number = float(value)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return 0.0
        if number != number or number in (float("inf"), float("-inf")):  # NaN and infinities
            return 0.0
        return float(max(0, min(limit, number)))

    return one(x, width), one(y, height)


def valid_input(event: object, viewport: tuple[int, int] = VIEWPORT) -> dict | None:
    """A strict schema for one take-control input event, or None.

    Nothing is passed through: every field that reaches CDP is rebuilt here from a known key, so an
    unexpected member of the request body cannot become a CDP argument.
    """
    if not isinstance(event, dict):
        return None
    kind = event.get("type")
    if kind in MOUSE_TYPES:
        x, y = clamp_point(event.get("x"), event.get("y"), viewport)
        button = event.get("button") if event.get("button") in MOUSE_BUTTONS else "none"
        out = {"method": "Input.dispatchMouseEvent",
               "params": {"type": MOUSE_TYPES[kind], "x": x, "y": y, "button": button,
                          "clickCount": 1 if kind in ("mousePressed", "mouseReleased") else 0,
                          "modifiers": _modifiers(event.get("modifiers"))}}
        if kind == "mouseWheel":
            dx, dy = _delta(event.get("deltaX")), _delta(event.get("deltaY"))
            out["params"].update({"deltaX": dx, "deltaY": dy})
        return out
    if kind == "insertText":
        # The owner's own clipboard, pasted while he holds control: one IME-style insertion into
        # whatever is focused, so emoji and long strings arrive exactly. Never synthesised by an agent.
        text = event.get("text")
        if not isinstance(text, str) or not text or len(text) > MAX_INSERT_TEXT_LEN:
            return None
        return {"method": "Input.insertText", "params": {"text": text}}
    if kind in KEY_TYPES:
        text = event.get("text")
        text = text if isinstance(text, str) and len(text) <= MAX_TEXT_LEN else ""
        key = event.get("key")
        key = key[:32] if isinstance(key, str) else ""
        code = event.get("code")
        code = code[:32] if isinstance(code, str) else ""
        if kind == "char" and not text:
            return None
        if kind != "char" and not key:
            return None
        params = {"type": KEY_TYPES[kind], "modifiers": _modifiers(event.get("modifiers"))}
        if text:
            params["text"] = text
        if key:
            params["key"] = key
        if code:
            params["code"] = code
        windows_code = event.get("windowsVirtualKeyCode")
        if isinstance(windows_code, int) and 0 <= windows_code <= 255:
            params["windowsVirtualKeyCode"] = windows_code
            params["nativeVirtualKeyCode"] = windows_code
        return {"method": "Input.dispatchKeyEvent", "params": params}
    return None


def _modifiers(value: object) -> int:
    return value if isinstance(value, int) and 0 <= value <= 15 else 0


def _delta(value: object) -> float:
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0.0
    if number != number:
        return 0.0
    return float(max(-2000, min(2000, number)))


# -- the browser --------------------------------------------------------------------------------

@dataclass
class Control:
    holder: str | None = None
    at: float = 0.0

    def held_by(self, now: float | None = None) -> str | None:
        if self.holder and (now or time.time()) - self.at <= CONTROL_IDLE_S:
            return self.holder
        self.holder = None
        return None


@dataclass
class Frame:
    data: bytes
    at: float


@dataclass
class Viewer:
    """One live view of one conversation's browser. `stop` ends its frame loop, from either side."""

    token: str
    stop: asyncio.Event
    since: float


@dataclass
class Tab:
    """One page, belonging to exactly one conversation.

    `target_id` is Chrome's; `session_id` is the flat CDP session attached to it, and is what every
    command and every event for this page carries. A tab whose session has gone is a tab that is
    gone: it is removed rather than retried, because a page that lost its debugger is not one the
    panel can honestly claim to be showing.
    """

    target_id: str
    session_id: str
    url: str = BLANK
    title: str = ""
    status: str = NAV_IDLE
    error_code: str = ""
    error_text: str = ""
    opened_at: float = field(default_factory=time.time)
    issues: list[str] = field(default_factory=list)
    requests: dict[str, str] = field(default_factory=dict)
    # An open alert/confirm/prompt/beforeunload: {type, message, at}. The page is paused under it,
    # so nothing may evaluate in it until browser_dialog answers it.
    dialog: dict | None = None

    def issue(self, text: str) -> None:
        text = text[:300]
        if text not in self.issues:
            self.issues.append(text)
            del self.issues[:-8]

    def describe(self) -> dict:
        return {"id": self.target_id, "url": self.url, "title": self.title, "status": self.status,
                "errorCode": self.error_code, "errorText": self.error_text,
                **({"dialog": {"type": self.dialog["type"], "message": self.dialog["message"]}} if self.dialog else {})}

    def loading(self, url: str) -> None:
        self.url, self.title = url, ""
        self.status, self.error_code, self.error_text = NAV_LOADING, "", ""
        self.issues.clear()
        self.requests.clear()

    def loaded(self) -> None:
        if self.status != NAV_FAILED:
            self.status = NAV_SUCCESS

    def failed(self, code: str, text: str) -> None:
        self.status = NAV_FAILED
        self.error_code = code[:60]
        self.error_text = text[:200]


_AGENT_EPOCH = contextvars.ContextVar("browser_agent_epoch", default=None)

def clear_stale_profile_lock(profile: Path) -> bool:
    """Remove Chromium's profile lock when the process it names is gone.

    Chromium writes SingletonLock -> "<hostname>-<pid>". It clears a dead lock only when the
    hostname matches its own, so a lock left by a killed Chromium before the host was renamed blocks later launches.
    Chromium decides another computer holds the profile and never opens its DevTools port.
    Each profile has exactly one Chromium, owned by this worker, so a lock naming another host or a
    pid that is no longer running is always stale. A live lock on this host is left alone.
    """
    lock = profile / "SingletonLock"
    try:
        target = os.readlink(lock)
    except OSError:
        return False
    host, _, pid = target.rpartition("-")
    alive = False
    if host == socket.gethostname() and pid.isdigit():
        try:
            os.kill(int(pid), 0)
            alive = True
        except ProcessLookupError:
            alive = False
        except PermissionError:
            alive = True
    if alive:
        return False
    for name in ("SingletonLock", "SingletonCookie", "SingletonSocket"):
        with contextlib.suppress(FileNotFoundError):
            (profile / name).unlink()
    log.warning("Removed a stale Chromium profile lock (%s) from %s", target[:80], profile.name)
    return True


class BrowserUnavailable(RuntimeError):
    """No Chromium, or it would not start. The panel shows this as an unreachable browser."""


EMPTY_STATE = {
    "running": False, "starting": False, "exists": False, "suspended": False,
    "url": "", "title": "", "status": NAV_IDLE, "errorCode": "", "errorText": "",
    "controlledBy": None, "agentActive": False, "viewer": False,
    "tabs": [], "activeTab": "", "recentUrls": [],
    "viewportWidth": VIEWPORT[0], "viewportHeight": VIEWPORT[1],
    "device": devices.DESKTOP,
}


def empty_state(conversation: str) -> dict:
    """What the panel is told about a conversation that has never opened a browser.

    Deliberately NOT an error. T3 shows an address bar and an invitation for a thread with no
    preview yet, and so does this: "there is nothing here" and "something went wrong" are different
    answers and the panel must be able to tell them apart.
    """
    return {**EMPTY_STATE, "conversation": conversation}


class ConversationBrowser:
    """One conversation's browser: its tabs, its history, its viewer, its wheel.

    It owns no process and no socket. Everything it does is a CDP command on one of ITS OWN tab
    sessions, sent through the single ChatBrowser that owns the Chromium, which is what makes a
    tool call in one conversation incapable of touching another conversation's page: there is no
    method here that takes a target or a session from outside this object.
    """

    def __init__(self, owner: "ChatBrowser", key: str, viewport: tuple[int, int] = VIEWPORT) -> None:
        self.owner = owner
        self.key = key
        self.viewport = viewport
        # Desktop, phone or TV (ct_browser_devices): what every tab of this conversation says it is.
        self.device = devices.DESKTOP
        # Page zoom the panel asked for (ZOOM_RANGE). Desktop only: a phone or a TV has its own screen.
        self.zoom = 1.0
        # How the agent's input is paced. None: as a person, with a fixed wait after each step. "careful": as a
        # person, and on as soon as the page is still. "quick": no person's pauses either, which a host only
        # sets for a site without a bot wall.
        self.pace: str | None = None
        self.unfinished: set[asyncio.Task] = set()  # What is left of an input that a dialog stopped (ct_browser_actions).
        self.tabs: list[Tab] = []
        self.active_id: str = ""
        self.control = Control()
        self.viewer: Viewer | None = None
        self.previews: dict[str, Viewer] = {}
        self.frame: Frame | None = None
        self._frame_ready = asyncio.Event()
        self._last_frame_at = 0.0
        self._held_frame: str | None = None
        # Take-control input is applied one batch at a time, numbered batches in order.
        self.input_order = order.InputOrder()
        self._held_timer: asyncio.TimerHandle | None = None
        self._agent_at = 0.0
        self.used_at = time.time()
        self.suspended = False
        # What a suspended conversation is: the addresses of the tabs it had, in order, and which
        # one was in front. Restored on next use, so a suspension is a pause and not a loss.
        self.remembered: list[str] = []
        self.remembered_active = 0
        # Where this conversation has been, newest first, for the empty state. T3's empty state
        # offers "Recently used" rather than a blank rectangle, and it is the difference between a
        # new tab that helps and one that only asks. Addresses only; no titles, no page content.
        self.recent: list[str] = []
        self._casting = False
        self.start_error = ""
        self._lock = asyncio.Lock()
        self._agent_operation_lock = getattr(owner, "operation_lock", None) or asyncio.Lock()
        self._active_operations = 0
        self._control_generation = 0
        self._handover_pending = False

    def remember_url(self, url: str) -> None:
        if not url or url == BLANK:
            return
        self.recent = [url] + [one for one in self.recent if one != url]
        del self.recent[RECENT_URL_LIMIT:]

    # -- bookkeeping --

    def touch(self) -> None:
        self.used_at = time.time()

    @property
    def running(self) -> bool:
        return self.owner.running and bool(self.tabs)

    def active_tab(self) -> Tab | None:
        for tab in self.tabs:
            if tab.target_id == self.active_id:
                return tab
        return self.tabs[0] if self.tabs else None

    def tab_of(self, target_id: object) -> Tab | None:
        wanted = target_id if isinstance(target_id, str) else ""
        return next((tab for tab in self.tabs if tab.target_id == wanted), None)

    @property
    def url(self) -> str:
        tab = self.active_tab()
        return tab.url if tab else BLANK

    @property
    def title(self) -> str:
        tab = self.active_tab()
        return tab.title if tab else ""

    def state(self) -> dict:
        """Everything a viewer of THIS conversation may know. Deliberately not the profile path,
        the CDP port, the target ids of any other conversation, or a cookie.

        `controlledBy` is the one answer to "whose hands are on this right now": "owner" while
        Owner holds Take control, "agent" while Chat is driving it, and None while it is idle.
        Owner's hold always wins, because he took it deliberately and Chat's is implied by use.
        """
        agent = self.agent_active()
        tab = self.active_tab()
        disconnected = bool(tab and self.owner.process is not None
                            and not self.owner.running and not self.owner.starting)
        return {
            "conversation": self.key,
            "signIn": self.owner.credentials.public(self),
            "running": self.running,
            "starting": self.owner.starting,
            "exists": True,
            "suspended": self.suspended,
            "url": tab.url if tab else "",
            "title": tab.title if tab else "",
            "status": NAV_FAILED if self.start_error or disconnected else (tab.status if tab else NAV_IDLE),
            "errorCode": ("BROWSER_START_FAILED" if self.start_error else
                          "BROWSER_DISCONNECTED" if disconnected else (tab.error_code if tab else "")),
            "errorText": self.start_error or (BROWSER_DISCONNECTED if disconnected else (tab.error_text if tab else "")),
            "controlledBy": self.control.held_by() or ("agent" if agent else None),
            "agentActive": agent,
            "viewer": self.viewer is not None,
            "tabs": [one.describe() for one in self.tabs],
            "activeTab": tab.target_id if tab else "",
            "recentUrls": list(self.recent),
            "viewportWidth": self.viewport[0],
            "viewportHeight": self.viewport[1],
            "device": self.device,
            "zoom": self.page_zoom(),
        }

    def page_zoom(self) -> float:
        return self.zoom if self.device == devices.DESKTOP else 1.0

    def frame_scale(self) -> float:
        return frame_scale(self.page_zoom(), self.viewport[0])

    def diagnostics(self) -> list[str]:
        tab = self.active_tab()
        return list(tab.issues) if tab else []

    # -- who is driving: Owner's explicit hold, or Chat's own use --

    def agent_active(self, now: float | None = None) -> bool:
        return self._active_operations > 0 or (now or time.time()) - self._agent_at <= AGENT_ACTIVE_S

    def mark_agent(self) -> None:
        """Chat just drove this conversation's browser. The panel reads this as "Chat is using
        the browser", and it is also what keeps the screencast on while a turn works."""
        self._agent_at = time.time()
        self.touch()
        self.owner.schedule(self._sync_cast())

    def owner_holds(self) -> bool:
        """True while Owner has Take control HERE. Agent input tools refuse rather than fight him."""
        return self.control.held_by() is not None

    def busy(self) -> bool:
        """True while this conversation is one nobody may suspend out from under."""
        return self.viewer is not None or bool(self.previews) or self.agent_active() or self.owner_holds()

    # -- who is watching --

    def watch_preview(self) -> Viewer | None:
        # Two visible cards (e.g. phone and desktop) can follow the same Chromium screencast.
        # The interactive sidebar always has its own slot.
        if len(self.previews) >= 2:
            return None
        viewer = Viewer(secrets.token_urlsafe(8), asyncio.Event(), time.time())
        self.previews[viewer.token] = viewer
        self.touch()
        if not self._casting:
            self.owner.schedule(self._sync_cast())
        return viewer

    def stop_previews(self) -> None:
        for viewer in self.previews.values():
            viewer.stop.set()
        self.previews.clear()

    def take_viewer(self) -> Viewer:
        """Hand this conversation's view to the newest arrival, displacing whoever held it.

        There is exactly one person behind this service's bearer secret, and the slot is PER
        CONVERSATION, so a second view of the same conversation is him looking at it twice: this app
        mounts the chat surface and the docked panel at once, React mounts an effect twice in
        development, and a reload leaves the old connection briefly alive. Refusing the new view in
        any of those cases strands the conversation on a connection nobody is watching. One viewer
        per conversation is still true; it is simply the most recent one. Two DIFFERENT
        conversations stream side by side and never collide at all.
        """
        if self.viewer is not None:
            self.viewer.stop.set()
        self.viewer = Viewer(secrets.token_urlsafe(8), asyncio.Event(), time.time())
        self.touch()
        self.owner.schedule(self._sync_cast())
        return self.viewer

    def release_viewer(self, viewer: Viewer) -> None:
        """Give the slot back, but only if this viewer still holds it: a displaced viewer finishing
        its own loop must not clear the slot its successor is already using."""
        viewer.stop.set()
        if self.previews.pop(viewer.token, None) is not None:
            if not self.previews and self.viewer is None:
                self.owner.schedule(self._sync_cast())
        elif self.viewer is viewer:
            self.viewer = None
            self.owner.schedule(self._sync_cast())

    # -- tabs --

    async def ensure_started(self) -> None:
        """Start Chromium if needed, restore this conversation if it was suspended, and make sure
        it has at least one tab. Called by everything, so first use of a chat's browser is simply
        the first time a tool or the panel asks for it."""
        self.owner._starting_contexts = getattr(self.owner, "_starting_contexts", 0) + 1
        try:
            await self.owner.ensure_process()
            async with self._lock:
                self.assert_agent_control()
                await self.owner.make_room(self)
                self.assert_agent_control()
                if self.suspended:
                    await self._restore()
                if not self.tabs:
                    await self._open_tab(BLANK, activate=True)
            self.start_error = ""
            self.touch()
        except (Exception, asyncio.CancelledError):
            self.start_error = "The browser could not start. Enter an address to try again."
            raise
        finally:
            self.owner._starting_contexts -= 1

    async def _restore(self) -> None:
        remembered, index = self.remembered or [BLANK], self.remembered_active
        self.remembered, self.remembered_active, self.suspended = [], 0, False
        for position, url in enumerate(remembered[:MAX_TABS]):
            with contextlib.suppress(Exception):
                await self._open_tab(url, activate=position == index)
        if not self.tabs:
            await self._open_tab(BLANK, activate=True)

    async def _open_tab(self, url: str, *, activate: bool) -> Tab:
        """One new page in the SHARED default browser context, adopted by this conversation.

        No browserContextId is passed, on purpose: the default context is the persistent profile,
        which is where Owner's logins live. See the module docstring for why that beats isolation.
        """
        wanted = safe_url(url) or BLANK
        if wanted != BLANK and not await self.owner.host_is_public(host_of(wanted)):
            wanted = BLANK
        # Headed, a background tab in a shared window is never painted; its own window keeps every
        # conversation's tab rendering for the screencast and screenshots, as headless did.
        created = await self.owner.send("Target.createTarget", {"url": BLANK, **({"newWindow": True} if getattr(self.owner, "headed", False) else {})})
        tab = await self.owner.adopt(self, str(created.get("targetId") or ""))
        if wanted != BLANK:
            with contextlib.suppress(Exception):
                await self.owner.send("Page.navigate", {"url": wanted}, session=tab.session_id)
                tab.url = wanted
        if activate or not self.active_id:
            self.active_id = tab.target_id
        await self._sync_cast()
        return tab

    async def new_tab(self, url: object = None) -> dict:
        await self.ensure_started()
        if len(self.tabs) >= MAX_TABS:
            raise ValueError(f"This conversation already has {MAX_TABS} tabs. Close one first.")
        wanted = BLANK if url in (None, "") else safe_url(url)
        if wanted is None:
            raise ValueError("Only public http and https addresses can be opened.")
        if wanted != BLANK and not await self.owner.host_is_public(host_of(wanted)):
            raise ValueError("That address is on this machine or a private network, so it is refused.")
        await self._open_tab(wanted, activate=True)
        return self.state()

    async def close_tab(self, target_id: object) -> dict:
        tab = self.tab_of(target_id)
        if tab is None:
            raise ValueError("That tab is not open in this conversation.")
        await self.forget(tab, close=True)
        return self.state()

    async def activate(self, target_id: object) -> dict:
        tab = self.tab_of(target_id)
        if tab is None:
            raise ValueError("That tab is not open in this conversation.")
        self.active_id = tab.target_id
        self.frame = None  # the old tab's last frame is not this tab's page
        self.touch()
        with contextlib.suppress(Exception):
            await self.owner.send("Target.activateTarget", {"targetId": tab.target_id})
        await self._sync_cast()
        return self.state()

    async def forget(self, tab: Tab, *, close: bool) -> None:
        """Drop a tab from this conversation, closing the target unless Chrome already did."""
        self.tabs = [one for one in self.tabs if one is not tab]
        self.owner.release_session(tab.session_id)
        if close:
            with contextlib.suppress(Exception):
                await self.owner.send("Target.closeTarget", {"targetId": tab.target_id})
        if self.active_id == tab.target_id:
            self.active_id = self.tabs[-1].target_id if self.tabs else ""
            self.frame = None
        await self._sync_cast()

    # -- the screencast, which only runs for a conversation somebody is following --

    async def _sync_cast(self) -> None:
        """Frames are produced only while this conversation has a viewer or a turn driving it.

        Six live conversations each repainting into nobody's screen is six times the work for one
        picture, so a conversation nobody is watching produces nothing. A viewer arriving turns it
        on before the first frame is asked for, which is why take_viewer schedules this.
        """
        tab = self.active_tab()
        wanted = bool(tab) and self.owner.running and (self.viewer is not None or self.previews or self.agent_active())
        if wanted and tab is not None:
            with contextlib.suppress(Exception):
                await self.owner.send("Page.startScreencast", {
                    "format": "jpeg", "quality": FRAME_QUALITY,
                    "maxWidth": round(self.viewport[0] * min(CAST_SCALE, self.frame_scale())),
                    "maxHeight": round(self.viewport[1] * min(CAST_SCALE, self.frame_scale())), "everyNthFrame": 1,
                }, session=tab.session_id)
            self._casting = True
            return
        if self._casting:
            self._casting = False
            for one in self.tabs:
                with contextlib.suppress(Exception):
                    await self.owner.send("Page.stopScreencast", session=one.session_id)

    async def _restart_cast(self) -> None:
        """Headless Chromium emits the first frame of a new document before it has painted, and then
        emits nothing more until something moves, so a settled page would show as a blank rectangle.
        Restarting the screencast once the load event fires forces one true frame of the finished
        page; interaction repaints keep it live from there."""
        if not self._casting:
            return
        tab = self.active_tab()
        if tab is None:
            return
        with contextlib.suppress(Exception):
            await self.owner.send("Page.stopScreencast", session=tab.session_id)
        self.frame = None
        await self._sync_cast()

    def on_frame(self, data: str) -> None:
        now = time.time()
        wait = MIN_FRAME_GAP_S - (now - self._last_frame_at)
        if wait <= 0:
            self._publish_frame(data, now)
            return
        # Too soon after the last one (MAX_FPS). The newest such frame is held, not thrown away,
        # and goes out when the gap ends: it is often the LAST frame of a change, and dropping it
        # left the viewer on a stale picture until the page painted again or the idle repeat.
        self._held_frame = data
        if self._held_timer is None:
            try:
                self._held_timer = asyncio.get_running_loop().call_later(wait, self._release_held_frame)
            except RuntimeError:
                self._held_frame = None  # no loop to wait on (a synchronous caller): as before

    def _release_held_frame(self) -> None:
        self._held_timer = None
        data, self._held_frame = self._held_frame, None
        if data is not None:
            self._publish_frame(data, time.time())

    def _publish_frame(self, data: str, now: float) -> None:
        self._last_frame_at = now
        try:
            self.frame = Frame(base64.b64decode(data), now)
        except (ValueError, TypeError):
            return
        self._frame_ready.set()
        self._frame_ready = asyncio.Event()

    # -- the things routes and tools call --

    async def navigate(self, raw: object) -> dict:
        """Open a URL in THIS conversation's active tab, or say plainly why not.

        It does not start anything. Starting is the caller's decision, and the callers that mean
        "open this even if this conversation has no browser yet" (the address bar of an empty state,
        and browser_open) call ensure_started first, so this stays testable without a Chromium.
        """
        if not self.running:
            raise BrowserUnavailable("The browser is not running.")
        url = safe_url(raw)
        if url is None:
            raise ValueError("Only public http and https addresses can be opened.")
        if not await self.owner.host_is_public(host_of(url)):
            raise ValueError("That address is on this machine or a private network, so it is refused.")
        tab = self.active_tab()
        if tab is None:
            raise BrowserUnavailable("The browser is not running.")
        tab.loading(url)
        self.remember_url(url)
        self.assert_agent_control()
        result = await self.owner.send("Page.navigate", {"url": url}, session=tab.session_id)
        # Chromium answers a navigation it could not make with errorText rather than an error, and
        # T3 renders exactly that as its "This site can't be reached" page. Recording it here is
        # what lets the panel say which address failed and why instead of showing a white box.
        failure = str(result.get("errorText") or "")
        if failure:
            tab.failed(failure, f"{host_of(url)} could not be reached.")
        self.touch()
        return self.state()

    async def set_viewport(self, width: object, height: object, zoom: object = None) -> dict:
        """Emulate the size the panel is actually showing, so a page lays out to be read there.

        Per conversation, because two conversations can be open on two different screens. Every tab
        of this conversation gets the same size, so switching tabs does not re-lay-out the world.
        `zoom` is the page zoom the size was divided by (ZOOM_RANGE); left out, the zoom stays.
        """
        wanted_zoom = self.zoom if zoom is None else clamp_zoom(zoom, self.zoom)
        size = clamp_viewport(width, height, self.viewport, wanted_zoom)
        if size == self.viewport and wanted_zoom == self.zoom and self.running:
            return self.state()
        self.viewport, self.zoom = size, wanted_zoom
        if not self.running:
            return self.state()  # it will start at this size
        for tab in list(self.tabs):
            with contextlib.suppress(Exception):
                await self.owner.send("Emulation.setDeviceMetricsOverride",
                                      {"width": size[0], "height": size[1], "deviceScaleFactor": self.frame_scale(),
                                       "mobile": self.device == devices.PHONE}, session=tab.session_id)
        await self._restart_cast()
        return self.state()

    async def set_device(self, raw: object) -> dict:
        """See this conversation's pages as a desktop, a phone or a TV (ct_browser_devices).

        The identity, layout mode, touch input and screen size change together on every tab, and
        each page is loaded again because a site decides what to serve when it is asked. The device
        starts at its own screen size; Desktop goes back to the default the panel then resizes.
        Refused while Chat is mid-action, since it reloads the page under whatever is using it.
        """
        device = devices.device_of(raw)
        if device is None:
            raise ValueError("device must be desktop, phone or tv.")
        if device == self.device:
            return self.state()
        if self.agent_active():
            raise BrowserUnavailable("Wait for Chat to stop using the browser before changing the device.")
        self.device = device
        self.viewport = devices.SIZES.get(device, VIEWPORT)
        if not self.running:
            return self.state()  # it will start as this device
        active = self.active_tab()
        for tab in list(self.tabs):
            with contextlib.suppress(Exception):
                await self.owner.apply_device(self, tab.session_id)
            moved = devices.device_url(tab.url, device) if tab is active else None
            with contextlib.suppress(Exception):
                if moved and await self.owner.host_is_public(host_of(moved)):
                    tab.loading(moved)
                    self.remember_url(moved)
                    await self.owner.send("Page.navigate", {"url": moved}, session=tab.session_id)
                elif tab.url and tab.url != BLANK:
                    await self.owner.send("Page.reload", session=tab.session_id)
        self.frame = None  # the old device's last frame is the wrong shape for this one
        self.touch()
        await self._restart_cast()
        return self.state()

    def invalidate_agent(self) -> None:
        self._control_generation += 1

    def assert_agent_control(self) -> None:
        epoch = _AGENT_EPOCH.get()
        if epoch is not None and epoch[0] == self.key:
            if (epoch[1] != self._control_generation or self.owner_holds()
                    or any(c is not self and c.owner_holds() for c in self.owner.contexts.values())):
                raise BrowserUnavailable("Browser control changed; inspect again before continuing.")

    @contextlib.asynccontextmanager
    async def agent_operation(self):
        # A whole read/decide/action sequence owns one generation. A takeover invalidates
        # it immediately, then waits for its already-dispatched command to settle.
        async with self._agent_operation_lock:
            if self.owner_holds() or self._handover_pending or any(c is not self and c.owner_holds() for c in self.owner.contexts.values()):
                raise BrowserUnavailable("The owner controls this browser.")
            token = _AGENT_EPOCH.set((self.key, self._control_generation))
            self._active_operations += 1
            try: yield
            finally:
                self._active_operations -= 1
                _AGENT_EPOCH.reset(token)

    async def take_control_safely(self, who: str) -> dict:
        self._handover_pending = True
        self.take_control(who)
        async def settle():
            try:
                async with self._agent_operation_lock: pass
                return self.state()
            finally: self._handover_pending = False
        # A disconnected HTTP viewer must not release the input barrier early.
        return await asyncio.shield(asyncio.create_task(settle()))

    async def agent_send(self, method: str, params: dict | None = None) -> dict:
        """One CDP command on Chat's behalf, ALWAYS on this conversation's active tab. This is the
        whole of "a turn cannot drive another chat's browser": the session id is this object's."""
        self.assert_agent_control()
        tab = self.active_tab()
        if tab is None:
            raise BrowserUnavailable("The browser is not running.")
        if method == "Input.dispatchMouseEvent" and params and params.get("type") in ("mouseMoved", "mousePressed"):
            # Paint before input so the click and its visible position belong to the same tab.
            # A page without a usable DOM still receives the actual input.
            with contextlib.suppress(Exception):
                await self.owner.send("Runtime.evaluate", {
                    "expression": agent_cursor_script(params["x"], params["y"], params["type"] == "mousePressed"),
                }, session=tab.session_id)
        self.assert_agent_control()
        return await self.owner.send(method, params, session=tab.session_id)

    async def agent_eval(self, expression: str) -> object:
        """Evaluate an expression in this conversation's active page and return its value. Used for
        the snapshot and for resolving a ref to a box; never for anything the model wrote, which is
        why no tool takes JavaScript as an argument."""
        result = await self.agent_send("Runtime.evaluate",
                                       {"expression": expression, "returnByValue": True, "awaitPromise": True})
        if (result.get("exceptionDetails") or {}):
            raise BrowserUnavailable("The page could not be read.")
        return (result.get("result") or {}).get("value")

    async def isolated_eval(self, expression: str, world: str) -> object:
        """Evaluate a fixed, read-only expression in a fresh isolated world of the active page's main
        frame. The world shares the page's DOM but none of its JavaScript, so page script cannot
        replace the functions the expression calls (querySelector, innerText, JSON.stringify) to
        fake or hide what it reads. A new world each time: a world id kept across navigations could
        name some other context later. Never for anything the model wrote."""
        tab = self.active_tab()
        if tab is None:
            raise BrowserUnavailable("The browser is not running.")
        made = await self.agent_send("Page.createIsolatedWorld", {"frameId": tab.target_id, "worldName": world})
        context_id = made.get("executionContextId")
        if not isinstance(context_id, int):
            raise BrowserUnavailable("The page could not be read.")
        result = await self.agent_send("Runtime.evaluate", {"expression": expression, "contextId": context_id,
                                                            "returnByValue": True, "awaitPromise": True})
        if (result.get("exceptionDetails") or {}):
            raise BrowserUnavailable("The page could not be read.")
        return (result.get("result") or {}).get("value")

    async def go_back(self) -> bool:
        """One step back in this tab's history, or False when there is nowhere to go."""
        return await self._step_history(-1)

    async def go_forward(self) -> bool:
        return await self._step_history(1)

    async def _step_history(self, step: int) -> bool:
        history = await self.agent_send("Page.getNavigationHistory")
        index = history.get("currentIndex")
        entries = history.get("entries") or []
        wanted = (index + step) if isinstance(index, int) else -1
        if wanted < 0 or wanted >= len(entries):
            return False
        if wanted == 0 and entries[0].get("url") == BLANK:
            return False  # the empty page every tab starts on before it goes to its address
        await self.agent_send("Page.navigateToHistoryEntry", {"entryId": entries[wanted].get("id")})
        return True

    async def reload(self) -> bool:
        if not self.running:
            raise BrowserUnavailable("The browser is not running.")
        await self.agent_send("Page.reload")
        return True

    async def history(self, action: str) -> dict:
        """back, forward or reload, for the panel's three buttons. ValueError names the refusal."""
        if not self.running:
            raise BrowserUnavailable("The browser is not running.")
        moved = {"back": self.go_back, "forward": self.go_forward, "reload": self.reload}.get(action)
        if moved is None:
            raise ValueError("action must be back, forward or reload")
        if not await moved():
            raise ValueError(f"There is nothing to go {action} to.")
        self.touch()
        return self.state()

    def take_control(self, who: str) -> dict:
        self.stop_previews()
        for context in self.owner.contexts.values():
            context.invalidate_agent()
        self.control = Control(holder=who, at=time.time())
        self._note_owner_control()
        for tab in self.tabs:
            self.owner.fire("Runtime.evaluate", {"expression": CURSOR_CLEAR}, session=tab.session_id)
        self._agent_at = 0.0  # his hold is the answer to "who is driving", with nothing behind it
        self.touch()
        return self.state()

    def release_control(self) -> dict:
        self.invalidate_agent()
        if self.control.held_by() is not None:
            self._note_owner_control()
        self.control = Control()
        return self.state()

    def _note_owner_control(self) -> None:
        """The owner had his hands on this profile now. A recorded bot block of a site clears only
        when a page of it reads normally after this (ct_browser_blocks.owner_passed)."""
        try:
            self.owner.owner_control_at = time.time()
        except AttributeError:
            pass

    async def send_input(self, who: str, event: object) -> bool:
        """Only while control of THIS conversation is explicitly held by this caller."""
        if self._handover_pending or not self.running or self.control.held_by() != who:
            return False
        dispatch = valid_input(event, self.viewport)
        if dispatch is None:
            return False
        self.control.at = time.time()  # any real input keeps the hold alive
        self._note_owner_control()
        self.touch()
        tab = self.active_tab()
        if tab is None:
            return False
        self.owner.fire(dispatch["method"], dispatch["params"], session=tab.session_id)
        return True

    async def frames(self, stop: asyncio.Event | None = None):
        """Yield JPEG frames of this conversation as they arrive, no faster than MAX_FPS.

        A settled page repaints nothing, and an MJPEG reader only shows a part once the next
        boundary arrives, so a still page would otherwise stay blank in the panel. The current frame
        is therefore repeated every IDLE_REPEAT_S, which also keeps the connection honest and lets
        the writer notice a viewer who has gone away.
        """
        last_at = 0.0
        if stop is not None and stop.is_set():
            return
        if self.frame is not None:
            last_at = self.frame.at
            yield self.frame.data
        while self.running and (stop is None or not stop.is_set()):
            # Waiting on the next frame AND on the stop signal together. Waiting on the frame alone
            # meant a displaced or disconnected viewer held the slot until the next repeat, which is
            # what made a second view fail: React's double mount reopens the stream in milliseconds.
            if not await self._await_frame(stop):
                return
            frame = self.frame
            if frame is not None and frame.at > last_at:
                last_at = frame.at
                yield frame.data
            elif self.frame is not None:
                yield self.frame.data  # a still page repeats, so the reader is never left blank

    async def _await_frame(self, stop: asyncio.Event | None) -> bool:
        """Wait for the next frame, the idle repeat, or the stop signal. False means stop now."""
        waiters: set[asyncio.Task] = {asyncio.ensure_future(self._frame_ready.wait())}
        if stop is not None:
            waiters.add(asyncio.ensure_future(stop.wait()))
        try:
            await asyncio.wait(waiters, timeout=IDLE_REPEAT_S, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for waiter in waiters:
                waiter.cancel()
        return stop is None or not stop.is_set()

    # -- going quiet, and going away --

    async def suspend(self) -> None:
        """Remember where this conversation's tabs were and close them.

        Not a stop and not a loss: the addresses come back on next use, in the same order, with the
        same tab in front. Owner's logins are in the shared profile and are untouched by this.
        """
        if self.suspended and not self.tabs:
            return
        self.remembered = [tab.url for tab in self.tabs] or [BLANK]
        active = self.active_tab()
        self.remembered_active = next((i for i, tab in enumerate(self.tabs) if tab is active), 0)
        self.suspended = True
        self._casting = False
        self.frame = None
        self.stop_previews()
        if self.viewer is not None:
            self.viewer.stop.set()
            self.viewer = None
        for tab in list(self.tabs):
            await self.forget(tab, close=True)
        self.active_id = ""

    async def destroy(self) -> None:
        """The conversation was deleted. Its tabs go with it, and it remembers nothing."""
        self.control = Control()
        self._agent_at = 0.0
        self.stop_previews()
        if self.viewer is not None:
            self.viewer.stop.set()
            self.viewer = None
        for tab in list(self.tabs):
            await self.forget(tab, close=True)
        self.owner.downloads.forget(self.key)
        self.remembered = []
        self.suspended = False
        self.frame = None
        self._casting = False


class ConversationHandle:
    """A stable reference to one conversation's browser, for the agent's tools.

    A turn is given one of these for the conversation it is running, and nothing else. It resolves
    through the registry on every access rather than holding the object, so a conversation that was
    suspended, destroyed and touched again is still the same conversation to the turn, and a
    destroyed one cannot be kept alive by a tool server that outlived it.
    """

    __slots__ = ("_owner", "_key")

    def __init__(self, owner: "ChatBrowser", key: str) -> None:
        self._owner = owner
        self._key = key

    @property
    def conversation(self) -> str:
        return self._key

    def __getattr__(self, name: str):
        return getattr(self._owner.context(self._key), name)

    def __repr__(self) -> str:
        return f"ConversationHandle({self._key!r})"


class ChatBrowser:
    """One Chromium, many conversations. All methods are safe to call when it is not running."""

    def __init__(self, profile: Path = PROFILE_DIR, viewport: tuple[int, int] = VIEWPORT,
                 headless: bool | None = None) -> None:
        from ct_credentials import SignInBroker
        # None: headed when Xvfb exists and CT_BROWSER_HEADLESS is not set.
        self.headless_setting = headless
        self.headed = False
        self._display: VirtualDisplay | None = None
        self.credentials = SignInBroker()
        self.activity = None
        # When the owner last held Take control of any conversation of this profile (ct_browser_blocks).
        self.owner_control_at = 0.0
        self.profile = profile
        self.viewport = viewport
        self.process: asyncio.subprocess.Process | None = None
        self._http = None
        self._fired: set[asyncio.Task] = set()
        self._ws = None
        self._next_id = 0
        self._pending: dict[int, asyncio.Future] = {}
        self._pump: asyncio.Task | None = None
        self._resolved: dict[str, tuple[bool, float]] = {}
        self.contexts: dict[str, ConversationBrowser] = {}
        self._sessions: dict[str, tuple[ConversationBrowser, Tab]] = {}
        # Embedded frames and dedicated workers belong to a page, not the tab strip.
        # Keep their transport sessions separate so detaching a child cannot forget its page.
        self._children: dict[str, tuple[ConversationBrowser, Tab, str]] = {}
        self._attaching_targets: set[str] = set()
        self.starting = False
        self._start_lock = asyncio.Lock()
        self._egress = PublicNetworkProxy(blocked_ip)
        self._user_agent = ""
        self._reported_user_agent = ""
        self._stopping = False
        self.devtools_endpoint = ""
        self.launch_args: list[str] = []
        # Guard reports by action token, filled from Runtime.bindingCalled. See ct_browser_actions.
        self.action_reports: dict[str, list[dict]] = {}
        self.playwright_link = None  # ct_browser_actions.PlaywrightLink, made on first action
        # Where Chat last left each conversation's pointer, so the next press travels from there.
        self.agent_pointers: dict[str, tuple[float, float]] = {}
        # What pages downloaded, and private copies of files Chat put into pages (ct_browser_files).
        self.downloads = files.Downloads()
        self.uploads = files.Uploads()

    # -- lifecycle --

    @property
    def running(self) -> bool:
        return (self.process is not None and self.process.returncode is None
                and self._ws is not None and not getattr(self._ws, "closed", False)
                and self._pump is not None and not self._pump.done())

    # -- the registry: one browser per conversation, created lazily --

    def context(self, key: str) -> ConversationBrowser:
        """This conversation's browser, made on first mention. Synchronous on purpose: making the
        object costs nothing, and the Chrome targets are opened by ensure_started()."""
        found = self.contexts.get(key)
        if found is None:
            found = ConversationBrowser(self, key, self.viewport)
            self.contexts[key] = found
        found.touch()
        return found

    def handle(self, key: str) -> ConversationHandle:
        """The reference a turn is given. See ConversationHandle."""
        return ConversationHandle(self, key)

    def known(self, key: str) -> ConversationBrowser | None:
        return self.contexts.get(key)

    def state(self, key: str) -> dict:
        """State without creating anything: opening the Browser tab of a conversation that has never
        used one must not open a Chrome target just to be looked at."""
        found = self.contexts.get(key)
        return found.state() if found is not None else empty_state(key)

    def live(self) -> list[ConversationBrowser]:
        return [one for one in self.contexts.values() if one.tabs and not one.suspended]

    async def make_room(self, wanted: ConversationBrowser) -> None:
        """Keep at most MAX_LIVE_CONTEXTS conversations holding real targets.

        Also the idle sweep, because every path into a browser comes through here: a conversation
        untouched for IDLE_SUSPEND_S is suspended whether or not anyone needs its slot, so a panel
        left open overnight does not keep six Chrome targets warm for nothing.
        """
        now = time.time()
        for one in list(self.live()):
            if one is not wanted and not one.busy() and now - one.used_at > IDLE_SUSPEND_S:
                log.info("suspending an idle conversation browser")
                await one.suspend()
        live = [one for one in self.live() if one is not wanted]
        while len(live) + 1 > MAX_LIVE_CONTEXTS:
            spare = [one for one in live if not one.busy()]
            if not spare:
                raise BrowserUnavailable("All browser conversations are busy. No active page was suspended.")
            victim = min(spare, key=lambda one: one.used_at)
            log.info("suspending the least recently used conversation browser to stay within the cap")
            await victim.suspend()
            live = [one for one in live if one is not victim]

    async def close_conversation(self, key: str) -> None:
        """A conversation was deleted in Host Chat. Its browser goes with it."""
        found = self.contexts.pop(key, None)
        if found is not None:
            await found.destroy()

    async def ensure_process(self) -> None:
        """Start Chromium on first use. The lock is what makes two tool calls in flight at once open
        one Chromium rather than two fighting over the same profile directory."""
        async with self._start_lock:
            if not self.running:
                if self.process is not None or self._ws is not None:
                    await self.stop(preserve_tabs=True)
                await self.start()

    async def start(self) -> dict:
        if self.running:
            return {"running": True, "starting": False}
        binary = chrome_binary()
        if not binary:
            raise BrowserUnavailable("No Chromium on this machine (set CHROME_BIN).")
        self.starting = True
        try:
            self.profile.mkdir(parents=True, exist_ok=True, mode=0o700)
            width, height = self.viewport
            proxy_port = await self._egress.start()
            display_env = os.environ.get("DISPLAY", "")
            want_headed = (not headless_forced() and VirtualDisplay.available()) if self.headless_setting is None \
                else not self.headless_setting
            self.headed = False
            if want_headed:
                display = VirtualDisplay()
                try:
                    display_env = await display.start()
                    self._display, self.headed = display, True
                except Exception as err:  # a broken Xvfb must not take the browser down with it
                    log.warning("Xvfb unavailable, running headless: %s", err)
                    await display.stop()
            args = [
                binary, *([] if self.headed else ["--headless=new"]),
                "--remote-debugging-port=0", "--remote-allow-origins=*",
                f"--user-data-dir={self.profile}", f"--window-size={width},{height}",
                *([f"--force-device-scale-factor={DISPLAY_SCALE}"] if self.headed else []),
                "--no-first-run", "--no-default-browser-check", *gpu_args(self.headed),
                "--disable-dev-shm-usage", "--disable-background-networking",
                "--disable-breakpad", "--disable-sync", "--no-service-autorun",
                "--disable-blink-features=AutomationControlled",
                "--disable-background-timer-throttling", "--disable-renderer-backgrounding",
                "--disable-backgrounding-occluded-windows",
                f"--proxy-server=http://127.0.0.1:{proxy_port}", "--proxy-bypass-list=<-loopback>",
                "--disable-quic", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                # Belt and braces: even before interception is enabled, Chromium itself refuses to
                # resolve the loopback names an attacker would reach for first.
                "--host-resolver-rules=MAP localhost ~NOTFOUND, MAP *.localhost ~NOTFOUND",
                BLANK,
            ]
            self.launch_args = args
            # Remove a stale endpoint before launch; Chromium may write the new one immediately.
            with contextlib.suppress(FileNotFoundError):
                (self.profile / "DevToolsActivePort").unlink()
            clear_stale_profile_lock(self.profile)
            self.process = await asyncio.create_subprocess_exec(
                *args, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
                env={"HOME": str(HOME), "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                     "DISPLAY": display_env, **browser_locale_env()},
            )
            endpoint = await self._devtools_endpoint()
            await self._connect(endpoint)
            # Loopback only (Chromium binds the port to 127.0.0.1). The Playwright link in
            # ct_browser_actions attaches here to perform page actions; nothing else reads it.
            self.devtools_endpoint = endpoint
        except (Exception, asyncio.CancelledError):
            self.starting = False
            await self.stop()
            raise
        self.starting = False
        return {"running": True, "starting": False}

    async def _devtools_endpoint(self) -> str:
        """Chromium writes DevToolsActivePort into the profile once it is listening."""
        marker = self.profile / "DevToolsActivePort"
        deadline = time.monotonic() + START_TIMEOUT_S
        while time.monotonic() < deadline:
            if self.process is not None and self.process.returncode is not None:
                raise BrowserUnavailable("Chromium exited before it was ready.")
            if marker.exists():
                lines = marker.read_text().splitlines()
                if len(lines) >= 2 and lines[0].strip().isdigit():
                    return f"ws://127.0.0.1:{lines[0].strip()}{lines[1].strip()}"
            await asyncio.sleep(0.1)
        raise BrowserUnavailable("Chromium did not open a DevTools port in time.")

    async def _connect(self, endpoint: str) -> None:
        import aiohttp

        self._http = aiohttp.ClientSession()
        self._ws = await self._http.ws_connect(endpoint, max_msg_size=48 * 1024 * 1024, heartbeat=30)  # a 25 MB PDF read back as base64
        self._pump = asyncio.create_task(self._read_loop())
        self._pump.add_done_callback(self._connection_lost)
        version = await self.send("Browser.getVersion")
        # Use the installed Chrome's own version/platform. Some sites omit their
        # feature client for HeadlessChrome, then wait forever for that client.
        # Headed Chrome already reports itself honestly; an override there would also drop its
        # Sec-CH-UA client hints, a mismatch bot walls look for, so only headless is rewritten.
        reported = str(version.get("userAgent") or "")
        self._user_agent = reported.replace("HeadlessChrome/", "Chrome/") if "HeadlessChrome/" in reported else ""
        self._reported_user_agent = reported.replace("HeadlessChrome/", "Chrome/")
        # Nested worker script loads can bypass a page's Fetch domain. Install the
        # browser-wide guard before any targets are created; failure aborts startup.
        await self.send("Fetch.enable", {"patterns": [{"urlPattern": "*"}]})
        # Browser-wide, so it covers a target this module never attached to at all: downloads go
        # into the private folder under random names (ct_browser_files); if that cannot be set, none.
        await self.set_download_behavior()
        # A link with target=_blank opens a window that the opener's auto-attach does not report in
        # current Chrome; it was left running unseen (a click that "did nothing"). Watching target
        # creation is how it is found, by its opener, and adopted like any other tab.
        await self.send("Target.setDiscoverTargets", {"discover": True})

    async def adopt(self, context: ConversationBrowser, target_id: str) -> Tab:
        """Attach to a page and configure it before it can fetch anything.

        Every tab of every conversation goes through here, including one a page opened itself: the
        confinement is not a property of how a tab was created.
        """
        if not target_id:
            raise BrowserUnavailable("Chromium would not open a tab.")
        # Explicit attachment emits the same event as auto-attached popups. Register ownership
        # before sending it so the event handler cannot mistake our new tab for an orphan.
        self._attaching_targets.add(target_id)
        try:
            attached = await self.send("Target.attachToTarget", {"targetId": target_id, "flatten": True})
            session_id = str(attached.get("sessionId") or "")
            if not session_id:
                raise BrowserUnavailable("Chromium would not attach to the tab.")
            tab = Tab(target_id=target_id, session_id=session_id)
            try:
                return await self._configure(context, tab)
            except (Exception, asyncio.CancelledError):
                self.release_session(session_id)
                context.tabs = [one for one in context.tabs if one is not tab]
                self.fire("Target.closeTarget", {"targetId": target_id})
                raise
        finally:
            self._attaching_targets.discard(target_id)

    async def apply_device(self, context: ConversationBrowser, session: str) -> None:
        """Make one tab the device its conversation is set to (ct_browser_devices.emulation)."""
        for method, params in devices.emulation(context.device, context.viewport, context.frame_scale(),
                                                getattr(self, "_reported_user_agent", ""), self._user_agent):
            await self.send(method, params, session=session)

    async def _configure(self, context: ConversationBrowser, tab: Tab) -> Tab:
        self._sessions[tab.session_id] = (context, tab)
        context.tabs.append(tab)
        session = tab.session_id
        await self.send("Page.enable", session=session)
        await self.send("Runtime.enable", session=session)
        await self.send("Network.enable", session=session)
        if context.device != devices.DESKTOP:
            await self.apply_device(context, session)
        else:
            if self._user_agent:
                await self.send("Emulation.setUserAgentOverride", {"userAgent": self._user_agent}, session=session)
            await self.send("Emulation.setDeviceMetricsOverride",
                            {"width": context.viewport[0], "height": context.viewport[1],
                             "deviceScaleFactor": context.frame_scale(), "mobile": False},
                            session=session)
        # Request interception is the confinement that a redirect or a script-initiated fetch
        # cannot argue with. It is enabled on every tab, before anything is loaded into it.
        await self.send("Fetch.enable", {"patterns": [{"urlPattern": "*"}]}, session=session)
        # A page that opens a window or a target="_blank" link becomes a tab OF THIS CONVERSATION,
        # held at its first instruction until the same interception is enabled on it. Without this a
        # popup would be the one page in the process with no confinement and no owner.
        with contextlib.suppress(Exception):
            await self.send("Target.setAutoAttach",
                            {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True},
                            session=session)
        return tab

    async def set_download_behavior(self) -> None:
        """Downloads into the private folder with events on, or denied when that fails. Also called
        after Playwright attaches, because it sets its own behaviour for the context it adopts."""
        try:
            await self.send("Browser.setDownloadBehavior", self.downloads.behavior())
        except Exception as err:  # noqa: BLE001
            log.warning("downloads could not be routed (%s); denying them", type(err).__name__)
            with contextlib.suppress(Exception):
                await self.send("Browser.setDownloadBehavior", {"behavior": "deny"})

    def _download_owner(self, frame_id: str) -> ConversationBrowser | None:
        """The conversation whose tab's main frame this is (a page's main frame id is its target id)."""
        return next((context for context, tab in self._sessions.values() if tab.target_id == frame_id), None)

    def _on_download(self, method: str, params: dict) -> None:
        guid = str(params.get("guid") or "")
        if method == "Browser.downloadWillBegin":
            owner = self._download_owner(str(params.get("frameId") or ""))
            self.downloads.begin(guid, owner.key if owner else None, params.get("suggestedFilename"), str(params.get("frameId") or ""))
            return
        state = params.get("state")
        if state == "inProgress":
            if self.downloads.over_cap(guid, params.get("receivedBytes"), params.get("totalBytes")):
                self.fire("Browser.cancelDownload", {"guid": guid})
                entry = self.downloads.pending.get(guid) or {}
                self.downloads.refuse(guid, f"{entry.get('name', 'The file')} is larger than "
                                            f"{files.size_text(files.DOWNLOAD_MAX_BYTES)} (or a ZIP over "
                                            f"{files.size_text(files.ZIP_MAX_BYTES)}), so the download was stopped.")
        elif state == "completed":
            entry = self.downloads.pending.get(guid)
            owner = self._download_owner(entry.get("frame") or "") if entry and not entry["key"] else None
            if owner is not None:
                self.downloads.claim(guid, owner.key)
            self.downloads.finish(guid)
        elif state == "canceled":
            entry = self.downloads.pending.get(guid)
            if entry is not None:
                self.downloads.refuse(guid, f"The download of {entry['name']} was cancelled.")
        self.downloads.sweep()

    def release_session(self, session_id: str) -> None:
        self._sessions.pop(session_id, None)
        self._children.pop(session_id, None)
        for child, (_, _, parent) in list(self._children.items()):
            if parent == session_id:
                self.release_session(child)

    async def stop(self, *, preserve_tabs: bool = False) -> dict:
        self._stopping = True
        self.devtools_endpoint = ""
        if self.playwright_link is not None:
            with contextlib.suppress(Exception):
                await self.playwright_link.close()
        # Read before Chromium closes: it reports every tab as gone on its way out.
        kept = {context: ([tab.url for tab in context.tabs],
                          next((i for i, tab in enumerate(context.tabs) if tab.target_id == context.active_id), 0))
                for context in self.contexts.values() if preserve_tabs and context.tabs}
        # Let Chromium close its profile and child processes before tearing down CDP.
        # Terminating only the parent can leave children writing a profile after stop returns.
        if self.running:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self.send("Browser.close"), timeout=2)
            if self.process is not None:
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(self.process.wait(), timeout=3)
        self.starting = False
        if not preserve_tabs:
            self.downloads.close()
            self.uploads.close()
        for context in list(self.contexts.values()):
            if context in kept:
                context.remembered, context.remembered_active = kept[context]
                context.suspended = True
            context.stop_previews()
            if context.viewer is not None:
                context.viewer.stop.set()  # a stopped browser ends its views now
                context.viewer = None
            if not preserve_tabs:
                context.control = Control()
                context._agent_at = 0.0
            context.tabs = []
            context.active_id = ""
            context.frame = None
            context._casting = False
        self._sessions.clear()
        self._children.clear()
        if self._pump:
            self._pump.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._pump
            self._pump = None
        for task in list(self._fired):
            task.cancel()
        self._fired.clear()
        for future in self._pending.values():
            if not future.done():
                future.cancel()
        self._pending.clear()
        if self._ws is not None:
            with contextlib.suppress(Exception):
                await self._ws.close()
            self._ws = None
        if self._http is not None:
            with contextlib.suppress(Exception):
                await self._http.close()
            self._http = None
        if self.process is not None and self.process.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                self.process.terminate()
            try:
                await asyncio.wait_for(self.process.wait(), timeout=8)
            except asyncio.TimeoutError:
                with contextlib.suppress(ProcessLookupError):
                    self.process.kill()
                with contextlib.suppress(Exception):
                    await self.process.wait()
        self.process = None
        if self._display is not None:
            await self._display.stop()
            self._display = None
        self.headed = False
        await self._egress.close()
        self._stopping = False
        return {"running": False, "starting": False}

    # -- CDP plumbing --

    async def send(self, method: str, params: dict | None = None, *, session: str | None = None) -> dict:
        if self._ws is None:
            raise BrowserUnavailable("The browser is not running.")
        self._next_id += 1
        message_id = self._next_id
        payload: dict = {"id": message_id, "method": method, "params": params or {}}
        if session:
            payload["sessionId"] = session
        future: asyncio.Future = asyncio.get_running_loop().create_future()
        self._pending[message_id] = future
        try:
            await self._ws.send_str(json.dumps(payload))
            return await asyncio.wait_for(future, timeout=CDP_TIMEOUT_S)
        finally:
            self._pending.pop(message_id, None)
            if not future.done():
                future.cancel()
            elif not future.cancelled():
                future.exception()

    def fire(self, method: str, params: dict, *, session: str | None = None) -> None:
        """Send without waiting: screencast acks and Fetch verdicts must not block the read loop."""
        if self._ws is None:
            return
        self._next_id += 1
        payload: dict = {"id": self._next_id, "method": method, "params": params}
        if session:
            payload["sessionId"] = session
        self.schedule(self._ws.send_str(json.dumps(payload)))

    def schedule(self, coroutine) -> None:
        """Run something that must not block whoever asked for it, and keep a reference so the
        event loop cannot collect a task nobody awaits."""
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            coroutine.close()
            return
        task = asyncio.ensure_future(coroutine)
        self._fired.add(task)
        task.add_done_callback(self._fired.discard)

    def _connection_lost(self, task: asyncio.Task) -> None:
        # Observe failure even with no viewer and no next tool call. Never replay
        # a click/submission: only the next explicit inspection restores URLs.
        if not task.cancelled():
            task.exception()  # retrieve transport errors without logging page data
        if self._stopping or task is not self._pump:
            return
        log.warning("browser connection lost (process exit code %s)",
                    self.process.returncode if self.process is not None else None)
        for context in self.contexts.values():
            if not context.tabs:
                continue
            context._control_generation += 1
            context.frame = None
            context._frame_ready.set()
            context.stop_previews()
            if context.viewer is not None:
                context.viewer.stop.set()
            for tab in context.tabs:
                tab.failed("BROWSER_DISCONNECTED", BROWSER_DISCONNECTED)
            if self.activity is not None:
                self.activity.add(context.key, "Browser connection lost. Inspect again before continuing.")
        for future in self._pending.values():
            if not future.done():
                future.set_exception(BrowserUnavailable(BROWSER_DISCONNECTED))

    async def _read_loop(self) -> None:
        import aiohttp

        assert self._ws is not None
        async for message in self._ws:
            if message.type is not aiohttp.WSMsgType.TEXT:
                break
            try:
                event = json.loads(message.data)
            except ValueError:
                continue
            if "id" in event:
                future = self._pending.get(event["id"])
                if future and not future.done():
                    if "error" in event:
                        future.set_exception(BrowserUnavailable(str(event["error"].get("message", "CDP error"))))
                    else:
                        future.set_result(event.get("result") or {})
                continue
            await self._on_event(str(event.get("method") or ""), event.get("params") or {},
                                 str(event.get("sessionId") or ""))

    async def _on_event(self, method: str, params: dict, session: str) -> None:
        if method == "Fetch.requestPaused" and not session:
            self.schedule(self._judge_request(params, session))
            return
        if method in ("Browser.downloadWillBegin", "Browser.downloadProgress") and not session:
            self._on_download(method, params)
            if method == "Browser.downloadWillBegin" and not self.downloads.pending.get(str(params.get("guid") or ""), {}).get("key"):
                # Nobody's yet: a tab's own Page event may still name it; cancelled if it never does.
                self.schedule(self._cancel_orphan_download(str(params.get("guid") or "")))
            return
        if method == "Runtime.bindingCalled":
            # Handled in order on the read loop, so a report is recorded before the reply to any
            # command sent after the event that produced it.
            if params.get("name") == ACTION_GUARD_BINDING and (session in self._sessions or session in self._children):
                self._action_report(params.get("payload"))
            return
        if method == "Target.attachedToTarget":
            self.schedule(self._on_popup(params, session))
            return
        if method == "Target.targetCreated":
            if not session:
                self.schedule(self._on_opened(params))
            return
        if method == "Target.targetInfoChanged":
            # An adopted new-tab page may have committed its address before its Page domain was
            # on, so its frameNavigated never came; its target info still says where it is.
            info = params.get("targetInfo") or {}
            for context, tab in list(self._sessions.values()):
                url = str(info.get("url") or "")[:2048]
                if tab.target_id == info.get("targetId") and url and url != tab.url and tab.url == BLANK:
                    tab.loading(url)
                    context.remember_url(url)
                    self.schedule(self._settle_adopted(context, tab))
            return
        if method == "Target.targetDestroyed":
            return
        if method == "Target.detachedFromTarget":
            # The event arrives on the parent session, but names the detached CHILD.
            # Forgetting the transport session here destroys the parent tab whenever
            # an iframe or worker goes away (including ordinary site navigation).
            detached_id = str(params.get("sessionId") or "")
            if detached_id in self._children:
                self.release_session(detached_id)
                return
            detached = self._sessions.get(detached_id)
            if detached is not None:
                context, tab = detached
                self.schedule(context.forget(tab, close=False))
            return
        child = self._children.get(session)
        if child is not None:
            if method == "Fetch.requestPaused":
                self.schedule(self._judge_request(params, session))
            elif method == "Inspector.detached":
                self.release_session(session)
            return
        found = self._sessions.get(session)
        if found is None:
            return  # an event for a page no conversation owns is an event about nothing
        context, tab = found
        if method == "Network.requestWillBeSent":
            ident = str(params.get("requestId") or "")
            tab.requests[ident] = host_of(str((params.get("request") or {}).get("url") or ""))[:253]
            while len(tab.requests) > 256:
                tab.requests.pop(next(iter(tab.requests)))
        elif method == "Network.responseReceived":
            response = params.get("response") or {}
            status = response.get("status")
            if isinstance(status, (int, float)) and 400 <= status <= 599:
                tab.issue(f"HTTP {int(status)} from {host_of(str(response.get('url') or ''))}")
        elif method in {"Network.loadingFailed", "Network.loadingFinished"}:
            host = tab.requests.pop(str(params.get("requestId") or ""), "")
            if method == "Network.loadingFailed" and not params.get("canceled"):
                error = str(params.get("errorText") or "")
                code = error if re.fullmatch(r"net::ERR_[A-Z_]+", error) else "request failed"
                tab.issue(f"{code} from {host or 'page resource'}")
        elif method == "Runtime.exceptionThrown":
            # Do not retain error messages, stack traces, URLs, headers or bodies:
            # merchant scripts can include secrets in any of them.
            error = (params.get("exceptionDetails") or {}).get("exception") or {}
            kind = error.get("className")
            if kind not in {"TypeError", "ReferenceError", "SyntaxError", "RangeError", "Error"}:
                kind = "JavaScript error"
            tab.issue(f"Uncaught {kind}")
        elif method == "Page.screencastFrame":
            self.fire("Page.screencastFrameAck", {"sessionId": params.get("sessionId")}, session=session)
            if tab.target_id == context.active_id:
                context.on_frame(str(params.get("data") or ""))
        elif method == "Fetch.requestPaused":
            # Judged off the read loop: the verdict may need DNS, and the loop must stay free to
            # deliver the replies that other in-flight commands are waiting on.
            self.schedule(self._judge_request(params, session, tab))
        elif method == "Page.frameNavigated" and not params.get("frame", {}).get("parentId"):
            frame = params.get("frame", {})
            moved = str(frame.get("url") or tab.url)[:2048]
            if moved.startswith("chrome-error:"):
                # Chrome's own error page. The tab keeps the address that failed, so trying again works.
                failed = str(frame.get("unreachableUrl") or tab.url)[:2048]
                if tab.status != NAV_FAILED:
                    tab.loading(failed)
                    tab.failed("error page", f"{host_of(failed) or 'That page'} could not be opened.")
            elif moved != tab.url or tab.status == NAV_FAILED:
                tab.loading(moved)
                context.remember_url(moved)
        elif method == "Page.loadEventFired":
            tab.loaded()
            self.schedule(self._after_load(context, tab))
            if self.activity is not None:
                self.activity.add(context.key, "Browser page loaded")
                self.schedule(self.activity.capture(context))
        elif method == "Page.downloadWillBegin":
            # The tab that started it (its frame may be an embedded one the Browser event cannot name).
            self.downloads.claim(str(params.get("guid") or ""), context.key)
        elif method == "Page.javascriptDialogOpening":
            tab.dialog = {"type": str(params.get("type") or "alert")[:20],
                          "message": " ".join(str(params.get("message") or "").split())[:300], "at": time.time()}
            if self.activity is not None:
                self.activity.add(context.key, "The page opened a dialog")
        elif method == "Page.javascriptDialogClosed":
            tab.dialog = None
        elif method == "Inspector.detached":
            self.schedule(context.forget(tab, close=False))

    async def _cancel_orphan_download(self, guid: str) -> None:
        # A page a link just opened may still be being adopted (_on_opened): look for its owner again.
        for _ in range(8):
            await asyncio.sleep(0.25)
            entry = self.downloads.pending.get(guid)
            if entry is None or entry["key"]:
                return
            owner = self._download_owner(entry.get("frame") or "")
            if owner is not None:
                self.downloads.claim(guid, owner.key)
                return
        entry = self.downloads.pending.get(guid)
        if entry is not None and not entry["key"]:
            log.info("cancelled a download no conversation started")
            with contextlib.suppress(Exception):
                await self.send("Browser.cancelDownload", {"guid": guid})
            self.downloads.refuse(guid, "")

    def _action_report(self, payload: object) -> None:
        if not isinstance(payload, str) or len(payload) > 2000:
            return
        try:
            report = json.loads(payload)
        except ValueError:
            return
        sink = self.action_reports.get(str(report.get("token") or "")) if isinstance(report, dict) else None
        if sink is not None and len(sink) < 64:
            sink.append(report)

    async def _on_opened(self, params: dict) -> None:
        """A page target appeared. One opened by a conversation's tab (a target=_blank link, or a
        window.open the opener's own auto-attach did not report) becomes that conversation's active
        tab; one opened by a page no conversation owns is closed. Its requests were already judged
        by the browser-wide interception before this runs."""
        info = params.get("targetInfo") or {}
        target_id = str(info.get("targetId") or "")
        opener = str(info.get("openerId") or "")
        if info.get("type") != "page" or not target_id or not opener:
            return  # our own Target.createTarget has no opener
        if target_id in self._attaching_targets or any(tab.target_id == target_id for _, tab in self._sessions.values()):
            return  # already adopted (the opener's auto-attach reported it)
        owner = next(((context, tab) for context, tab in self._sessions.values() if tab.target_id == opener), None)
        if owner is None:
            with contextlib.suppress(Exception):
                await self.send("Target.closeTarget", {"targetId": target_id})
            return
        context, _ = owner
        if len(context.tabs) >= MAX_TABS:
            with contextlib.suppress(Exception):
                await self.send("Target.closeTarget", {"targetId": target_id})
            return
        try:
            tab = await self.adopt(context, target_id)
        except Exception:  # noqa: BLE001  (adopt closes a target it could not configure)
            log.warning("could not adopt a page opened by a conversation's tab")
            return
        context.active_id = tab.target_id
        context.frame = None
        with contextlib.suppress(Exception):
            found = await self.send("Target.getTargetInfo", {"targetId": target_id})
            url = str((found.get("targetInfo") or {}).get("url") or "")[:2048]
            if url and url != BLANK and tab.url == BLANK:
                tab.loading(url)
                context.remember_url(url)
        await self._settle_adopted(context, tab)
        await context._sync_cast()

    async def _settle_adopted(self, context: ConversationBrowser, tab: Tab) -> None:
        """A page adopted mid-load may already have fired its load event; mark it loaded if so."""
        with contextlib.suppress(Exception):
            result = await self.send("Runtime.evaluate", {"expression": "document.readyState", "returnByValue": True},
                                     session=tab.session_id)
            if (result.get("result") or {}).get("value") == "complete" and tab.url != BLANK:
                tab.loaded()
                await self._after_load(context, tab)

    async def _on_popup(self, params: dict, parent_session: str) -> None:
        """A page opened a window. It belongs to the conversation whose page opened it.

        The new target is waiting at its first instruction because of waitForDebuggerOnStart, so it
        is configured (interception, viewport, downloads denied) BEFORE it is allowed to run. A
        popup from a conversation that has since gone, or one that would push it over MAX_TABS, is
        closed rather than left as an unowned page in the process.
        """
        info = params.get("targetInfo") or {}
        session = str(params.get("sessionId") or "")
        target_id = str(info.get("targetId") or "")
        parent = self._sessions.get(parent_session)
        if parent is None and parent_session in self._children:
            parent = self._children[parent_session][:2]
        if not session or not target_id:
            return
        if not parent_session and (target_id in self._attaching_targets
                                   or any(tab.target_id == target_id for _, tab in self._sessions.values())):
            return  # acknowledgment of adopt(), not a new popup
        kind = str(info.get("type") or "")
        if parent is not None and kind in {"iframe", "worker"}:
            await self._configure_child(parent, parent_session, session, target_id, kind)
            return
        if parent is None or kind != "page":
            with contextlib.suppress(Exception):
                await self.send("Target.closeTarget", {"targetId": target_id})
            return
        context, _ = parent
        if len(context.tabs) >= MAX_TABS:
            with contextlib.suppress(Exception):
                await self.send("Target.closeTarget", {"targetId": target_id})
            return
        tab = Tab(target_id=target_id, session_id=session)
        try:
            await self._configure(context, tab)
        except Exception:  # noqa: BLE001
            log.exception("could not configure a popup; closing it")
            await context.forget(tab, close=True)
            return
        context.active_id = tab.target_id
        context.frame = None
        with contextlib.suppress(Exception):
            await self.send("Runtime.runIfWaitingForDebugger", session=session)
        await context._sync_cast()

    async def _configure_child(self, parent: tuple[ConversationBrowser, Tab], parent_session: str,
                               session: str, target_id: str, kind: str) -> None:
        """Resume page dependencies only after their requests are confined.

        Cross-process frames have their own Fetch domain. Dedicated workers do not:
        Chromium delivers their fetches to the owning page/frame's interceptor,
        but nested worker script loads use the browser-wide interceptor. Real
        Chromium tests prove both paths, including blocked private requests.
        Shared/service workers are not
        enabled here because they do not have that page-bound ownership contract.
        """
        context, tab = parent
        self._children[session] = (context, tab, parent_session)
        try:
            if kind == "iframe":
                await self.send("Fetch.enable", {"patterns": [{"urlPattern": "*"}]}, session=session)
            await self.send("Target.setAutoAttach",
                            {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True},
                            session=session)
            if tab not in context.tabs or session not in self._children:
                raise BrowserUnavailable("The owning page closed while its content was starting.")
            await self.send("Runtime.runIfWaitingForDebugger", session=session)
        except Exception:
            log.exception("could not confine embedded browser content; closing it")
            self.release_session(session)
            with contextlib.suppress(Exception):
                await self.send("Target.closeTarget", {"targetId": target_id})

    async def _judge_request(self, params: dict, session: str, tab: Tab | None = None) -> None:
        request_id = params.get("requestId")
        url = str((params.get("request") or {}).get("url") or "")
        if url.startswith(BLANK) or url.startswith("about:"):
            self.fire("Fetch.continueRequest", {"requestId": request_id}, session=session)
            return
        allowed = safe_url(url, MAX_REQUEST_URL_LEN) is not None and await self.host_is_public(host_of(url))
        if allowed:
            self.fire("Fetch.continueRequest", {"requestId": request_id}, session=session)
            return
        log.info("blocked a request to a refused address")
        self.fire("Fetch.failRequest", {"requestId": request_id, "errorReason": "AccessDenied"},
                  session=session)
        # A blocked DOCUMENT is the page itself being refused, which is a load failure the panel
        # must be able to explain. A blocked subresource is not: the page still rendered.
        if tab is not None and str(params.get("resourceType") or "") == "Document":
            tab.failed("ERR_BLOCKED_BY_CLIENT",
                       "Chat's browser only reaches the public internet, so that address is refused.")

    async def host_is_public(self, host: str) -> bool:
        """Every address this name resolves to must be public. Cached briefly: a subresource check
        runs on the hot path, and a name that was public a second ago has not moved."""
        if not host:
            return False
        if self._egress.via is not None:
            # A View-from profile: no lookup through home DNS (ct_browser_egress.tunnel_host_ok).
            return tunnel_host_ok(host, blocked_ip)
        cached = self._resolved.get(host)
        if cached and time.time() - cached[1] < 60:
            return cached[0]
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except (socket.gaierror, OSError, UnicodeError):
            ok = False
        else:
            addresses = [info[4][0] for info in infos]
            ok = bool(addresses) and not any(blocked_ip(address) for address in addresses)
        self._resolved[host] = (ok, time.time())
        return ok

    async def _after_load(self, context: ConversationBrowser, tab: Tab) -> None:
        with contextlib.suppress(Exception):
            result = await self.send("Runtime.evaluate",
                                     {"expression": "document.title", "returnByValue": True},
                                     session=tab.session_id)
            value = (result.get("result") or {}).get("value")
            tab.title = str(value)[:300] if isinstance(value, str) else ""
        if tab.target_id != context.active_id:
            return
        await asyncio.sleep(0.3)  # let the compositor finish the first real paint
        await context._restart_cast()
