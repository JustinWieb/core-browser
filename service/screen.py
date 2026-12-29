"""Owner's screen: watch a browser, take control, answer requests, manage profiles and logins.

/app/                      the page, behind Cloudflare Access
/app/ws                    its one connection: what waits, pictures out, taps and typing in
/app/picture/<request>     the picture that belongs to a request
/app/file                  a file from his device for the page's file box
/app/download/<view>/<id>  a file the page saved, for his device
/card                      one request or one session in an agent's chat: outside Access, behind a ticket or its own key. What
                           an agent has to ask him for takes his PIN there

A view is `s=<session>` for an agent's browser or `t=<number>` for one of his own tabs. Messages are never
logged: they can hold passwords.
"""
from __future__ import annotations

import asyncio
import base64
import collections
import contextlib
import hashlib
import hmac
import io
import itertools
import json
import logging
import re
import secrets
import sqlite3
import statistics
import time
import urllib.parse
import urllib.request
from pathlib import Path

import aiohttp
from aiohttp import web
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from PIL import Image

from hands import FIELDS, HOLD, boxes, strokes
from shared import MINE, front_page, open_pages
from video import Video

LONGEST = 3600         # Seconds before a connection has to prove the sign-in again. The page does that by itself.
TICKET = 60             # Seconds in which a card has to use its ticket.
AGAIN = 12 * 3600       # Seconds in which a card that lost its connection comes back without the PIN.
PIN, TRIES = re.compile(r"[0-9]{6}"), 5  # A card in a chat takes Owner's PIN. After five wrong ones he sets a new one.
ME = "Owner"
UNTIL = web.RequestKey("until", float)  # When this request's sign-in runs out.
HOLDER = "owner"       # What the engine calls the person holding control.
WORLD = "core-screen"
GLANCE = 760           # How wide a browser's picture in the list is.
STILL = 5              # Seconds between looks at a page that no agent is using.
WEB = Path(__file__).with_name("web")
FILL = (WEB / "fill.js").read_text()
HEADERS = {
    "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin", "Cross-Origin-Opener-Policy": "same-origin", "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
}
REQUEST = ("id", "kind", "client", "session", "profile", "title", "detail", "site", "choices", "form", "at", "hasPicture")
SESSION = ("id", "client", "purpose", "profile", "profileName", "blank", "url", "title", "running", "controlled", "at")
LOGIN = ("id", "kind", "profile", "site", "name", "hasPassword", "hasCode", "allow", "protected", "sites", "updated", "used")
PRIVATE = "private"    # What the page calls a tab without sign-ins, where a profile's id goes.
ICONS = ("person", "home", "work", "bag", "camera", "film", "music", "game", "book", "heart", "star", "leaf", "bolt", "globe", "lock", "test")
FAVORITES = (("Google", "https://www.google.com/"), ("YouTube", "https://www.youtube.com/"), ("Gmail", "https://mail.google.com/"), ("Drive", "https://drive.google.com/"),
             ("Calendar", "https://calendar.google.com/"), ("TikTok", "https://www.tiktok.com/"), ("GitHub", "https://github.com/"), ("ChatGPT", "https://chatgpt.com/"), ("Claude", "https://claude.ai/"))
PICTURES = {b"\xff\xd8\xff": "image/jpeg", b"\x89PNG": "image/png", b"RIFF": "image/webp"}


def pick(entry: dict, names: tuple[str, ...]) -> dict:
    return {name: entry.get(name) for name in names}


def small(picture: bytes) -> bytes:
    with Image.open(io.BytesIO(picture)) as image:
        image.draft("RGB", (GLANCE, GLANCE))
        image.thumbnail((GLANCE, GLANCE * 3))
        out = io.BytesIO()
        image.save(out, "JPEG", quality=74)
        return out.getvalue()


def site_icon(host: str, folders: list[Path]) -> bytes | None:
    if (own := WEB / "icons" / f"{host}.png").parent == WEB / "icons" and own.is_file():
        return own.read_bytes()
    best = None
    for folder in folders:
        with contextlib.suppress(sqlite3.Error):  # Chrome keeps this file locked, and may be writing it right now.
            db = sqlite3.connect(f"file:{urllib.parse.quote(str(folder / 'Default' / 'Favicons'))}?mode=ro&immutable=1", uri=True)
            with contextlib.closing(db):
                row = db.execute("select b.width, b.image_data from icon_mapping m join favicon_bitmaps b on b.icon_id = m.icon_id "
                                 "where m.page_url >= ? and m.page_url < ? and b.image_data is not null order by b.width desc limit 1", (f"https://{host}/", f"https://{host}0")).fetchone()
            if row and row[1].startswith(b"\x89PNG") and (not best or row[0] > best[0]):
                best = row
    return best and best[1]


def web_address(text: str) -> str:
    text = text.strip()
    if text.startswith(("http://", "https://")):
        return text
    if " " not in text and "." in text.strip("."):
        return "https://" + text
    return "https://www.google.com/search?q=" + urllib.parse.quote_plus(text)


def site_of(text: str) -> str:
    """`example.com/login` becomes `https://example.com`."""
    from ct_credentials import https_origin
    text = text.strip()
    try:
        return https_origin("https://" + text.split("://", 1)[-1])
    except ValueError:
        raise ValueError(f"{text[:60] or 'That'} is not a site.") from None


# Cloudflare Access: the edge signs every request it lets through. Checking the signature here means
# a wrong Access setting cannot put signed-in browsers on the open internet.
def _unpad(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def access_ok(token: str, keys: dict, now: float, config) -> float:
    """When this sign-in runs out, or 0 if it is not a valid one."""
    try:
        head, body, signature = token.split(".")
        header, claims = json.loads(_unpad(head)), json.loads(_unpad(body))
        if header["alg"] != "RS256" or header["kid"] not in keys:
            return 0
        keys[header["kid"]].verify(_unpad(signature), f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256())
        audience = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
        ok = (bool(config.access_aud) and config.access_aud in audience and claims["iss"] == f"https://{config.access_team}"
              and claims["exp"] > now and claims["email"] in config.emails)
        return float(claims["exp"]) if ok else 0
    except Exception:
        return 0


class Access:
    def __init__(self, config):
        self.config, self.keys, self.at = config, {}, 0.0

    def _keys(self, refresh: bool) -> dict:
        if (refresh or not self.keys) and time.time() - self.at > 60:
            self.at = time.time()
            with urllib.request.urlopen(f"https://{self.config.access_team}/cdn-cgi/access/certs", timeout=8) as reply:
                self.keys = {k["kid"]: rsa.RSAPublicNumbers(int.from_bytes(_unpad(k["e"]), "big"), int.from_bytes(_unpad(k["n"]), "big")).public_key()
                             for k in json.load(reply)["keys"]}
        return self.keys

    async def until(self, request) -> float:
        if self.config.local:
            return time.time() + LONGEST
        token = request.headers.get("Cf-Access-Jwt-Assertion", "")
        for refresh in (False, True):  # Cloudflare replaces its keys from time to time.
            with contextlib.suppress(OSError):
                if token and (until := access_ok(token, await asyncio.to_thread(self._keys, refresh), time.time(), self.config)):
                    return until
        return 0


class Chrome:
    """A second DevTools connection to one tab, beside the engine's own.

    An open question (alert, confirm) stops the page, and Chrome's answers about it. `stopped` says whether one is open.
    """

    def __init__(self, socket, on_event, stopped):
        self.socket, self.on_event, self.stopped, self.waiting, self.ids, self.world = socket, on_event, stopped, {}, itertools.count(1), None
        self.reader = asyncio.create_task(self.read())

    async def read(self):
        try:
            async for raw in self.socket:
                message = json.loads(raw.data)
                if "id" in message:
                    waiting = self.waiting.pop(message["id"], None)
                    if waiting and not waiting.done():
                        waiting.set_result(message.get("result") or {"error": True} if "error" in message else message["result"])
                elif message["method"] == "Runtime.executionContextCreated":
                    context = message["params"]["context"]
                    if context["name"] == WORLD and (context.get("auxData") or {}).get("type") == "isolated":
                        self.world = context["uniqueId"]
                else:
                    self.on_event(message["method"], message.get("params") or {})
        finally:
            self.give_up()

    def give_up(self):
        for waiting in self.waiting.values():
            if not waiting.done():
                waiting.set_result({})

    async def send(self, method: str, **params):
        """Sends without waiting, for taps and typing. Chrome keeps the order."""
        with contextlib.suppress(ConnectionError):
            await self.socket.send_str(json.dumps({"id": next(self.ids), "method": method, "params": params}))

    async def ask(self, method: str, seconds: float = 8, **params) -> dict:
        if self.reader.done() or (self.stopped() and not method.startswith("Target.")):
            return {}
        waiting = asyncio.get_running_loop().create_future()
        number = next(self.ids)
        self.waiting[number] = waiting
        try:
            await self.socket.send_str(json.dumps({"id": number, "method": method, "params": params}))
            return await asyncio.wait_for(waiting, seconds)
        except (ConnectionError, TimeoutError):
            return {}
        finally:
            self.waiting.pop(number, None)

    async def value(self, script: str):
        """Runs a script apart from the page's own, so the page cannot change what it returns."""
        for _ in range(2):
            if self.world is None:
                frame = ((await self.ask("Page.getFrameTree")).get("frameTree") or {}).get("frame") or {}
                await self.ask("Page.createIsolatedWorld", frameId=frame.get("id", ""), worldName=WORLD)
                # Chrome names the world's lasting id only here. The short id it gives above can come to mean
                # the next page's own world once the tab moves on.
                await self.ask("Runtime.enable")
                await self.ask("Runtime.disable")
            if self.world is not None:
                found = await self.ask("Runtime.evaluate", expression=script, returnByValue=True, uniqueContextId=self.world)
                if "result" in found:
                    return found["result"].get("value")
            self.world = None  # The page has moved on, and its world went with it.
        return None

    async def close(self):
        await self.socket.close()
        self.reader.cancel()


# Selects the word at a point on a phone's page, where a mouse's double click means two taps.
WORD = "((x,y)=>{const e=document.elementFromPoint(x,y);if(e&&typeof e.select==='function')return e.focus(),e.select();const at=document.caretRangeFromPoint(x,y);if(!at)return;at.expand('word');const s=getSelection();s.removeAllRanges();s.addRange(at)})(%d,%d)"
SELECTED = "(()=>{const a=document.activeElement;if(a&&a.type!=='password'&&typeof a.selectionStart==='number'&&a.selectionEnd>a.selectionStart)return a.value.slice(a.selectionStart,a.selectionEnd);return String(getSelection())})()"
LATE = 0.12            # Seconds that a picture may take longer than the quickest one before the next waits for it.
LOST = 3               # Seconds after which an answer is not coming: it is lost, or his screen shows a picture only when the next one comes.
CALM = 0.2             # Seconds without a change after which the page is drawn as sharp as his screen can show it.
FAST = 2560 * 1440     # The most points a picture has while the page scrolls. With more, each one takes clearly longer.
MOST = (4096, 2304)    # The largest video that devices play.
TOUCHES = {"take", "tap", "hold", "mouse", "scroll", "text", "key", "choose", "back", "forward"}
FIND = """((text, back, more) => { const at = getSelection(); if (!text) return at.removeAllRanges(), { count: 0 };
  if (!more && at.rangeCount) at.collapseToStart();
  const found = find(text, false, back, true), all = document.body ? document.body.innerText.toLowerCase().split(text.toLowerCase()).length - 1 : 0;
  return { count: found ? Math.max(1, all) : 0 }; })(%s, %s, %s)"""


class Viewer:
    """One phone or computer. It looks at one browser at a time, and always at that browser's front tab.

    The tab takes this screen's size, except while an agent is using it and Owner has not touched it: the
    page must not change under an agent that somebody is only watching.
    """
    sure, name = True, ME  # It is him: Cloudflare Access let him in. What History calls whoever answers here.

    def __init__(self, screen: "Screen", socket: web.WebSocketResponse):
        self.screen, self.core, self.socket = screen, screen.core, socket
        self.id, self.inbox, self.tasks = secrets.token_urlsafe(16), asyncio.Queue(), set()
        self.size, self.touch = (390, 700, 2.0), False
        self.view = self.context = self.ticket = self.tab = self.chrome = None
        self.lit = None  # The browser that he uses in a chat without his PIN. See Card.
        self.fitted, self.jobs, self.since = False, [], 0.0
        self.changed, self.free, self.wake = asyncio.Event(), asyncio.Event(), asyncio.Event()
        self.video, self.films = Video(), False
        self.due = False
        self.sent, self.trips, self.best = collections.deque(), collections.deque(maxlen=2000), 0.3
        self.quick, self.last, self.hand, self.phone = None, None, asyncio.Lock(), False
        self.sharp, self.moved, self.recent = True, 0.0, collections.deque(maxlen=6)
        self.told = self.asked = self.dialog = self.box = self.watching = None

    async def tell(self, **message):
        with contextlib.suppress(ConnectionError):
            await self.socket.send_str(json.dumps(message))

    def later(self, work):
        task = asyncio.create_task(work)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    # -- what the lists show --

    async def news(self):
        event, slow, shown = self.core.listen(), {}, {}
        event.set()
        try:
            while True:
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(event.wait(), 1)  # A tab's address changes without telling anyone.
                if event.is_set():
                    event.clear()
                    slow = self.screen.slow_state()
                state = {"me": self.id, **slow, **self.screen.quick_state()}
                if new := {name: value for name, value in state.items() if name not in shown or shown[name] != value}:
                    shown = state
                    await self.tell(t="state", **new)  # Only what changed: a long list of logins would hold up the pictures.
                await asyncio.sleep(0.1)
        finally:
            self.core.listeners.discard(event)

    async def watch(self, on: bool):
        """The list is on his screen, so it gets a picture of every open browser, and a new one when a page changes."""
        if self.watching:
            self.watching.cancel()
            await asyncio.gather(self.watching, return_exceptions=True)
        self.watching = asyncio.create_task(self.glances()) if on else None

    async def glances(self):
        shown = {}

        async def glance(view, context):
            picture = await self.screen.glance(context)
            if picture and picture != shown.get(view):
                await self.tell(t="glance", view=view, picture="data:image/jpeg;base64," + base64.b64encode(await asyncio.to_thread(small, picture)).decode())
                shown[view] = picture

        while True:
            views = self.screen.views()
            shown = {view: picture for view, picture in shown.items() if view in views}
            await asyncio.gather(*(glance(*one) for one in views.items()), return_exceptions=True)  # One that is closing must not stop the others.
            await asyncio.sleep(1)

    # -- looking at a browser --

    async def open(self, view: str, front=None):
        await self.leave()
        try:
            key = self.screen.conversation(view)
            if not key:
                return await self.tell(t="gone", why="This browser was closed")
            context = self.core.pool.context(key)
            if key.startswith(MINE):
                await self.suit(context)
            await context.ensure_started()
            if front and context.tab_of(front):
                await context.activate(front)
        except (ValueError, RuntimeError, OSError) as problem:
            return await self.tell(t="gone", why=str(problem)[:200])
        async with self.screen.opening:
            for other in list(self.screen.viewers):
                if context in (other.context, other.lit):  # Two viewers would keep changing the tab's size on each other, so the newest one gets it.
                    await other.leave()
                    await other.tell(t="taken")
            self.view, self.context, self.since = view, context, time.time()
            self.hand = self.core.viewport_lock(key)
            self.fitted = self.wanted(not context.agent_active())
            self.ticket = context.take_viewer()  # The engine keeps a browser open while somebody looks at it.
            self.jobs = [asyncio.create_task(job()) for job in (self.follow, self.pictures)]

    async def suit(self, context):
        """His own tabs show a phone the site for phones and a computer the one for computers, unless he chose."""
        want = self.screen.chosen.get(context.key) or ("phone" if self.phone else "desktop")
        if context.device != want:
            await context.set_device(want)

    async def leave(self):
        async with self.hand:  # Leaving in the middle of a picture would keep the tab at the phone's size for good.
            for job in self.jobs:
                job.cancel()
            await asyncio.gather(*self.jobs, return_exceptions=True)
            self.jobs = []
            await self.detach()
            if self.ticket:
                self.context.release_viewer(self.ticket)
            self.view = self.context = self.ticket = None
        if len(self.trips) > 20:
            slow = statistics.quantiles(self.trips, n=10)
            logging.info("Pictures took %d ms to his screen and back, the slowest tenth %d ms or more", slow[4] * 1000, slow[8] * 1000)
            self.trips.clear()

    async def attach(self, tab):
        base = self.context.owner.devtools_endpoint.split("/devtools/")[0]
        socket = await self.screen.http.ws_connect(f"{base}/devtools/page/{urllib.parse.quote(tab.target_id)}", max_msg_size=0, compress=0)
        self.tab, self.told, self.asked, self.box, self.quick, self.last = tab, None, None, None, None, None
        self.chrome = chrome = Chrome(socket, lambda name, about: self.event(chrome, name, about), lambda: self.asked or tab.dialog)
        await chrome.send("Page.enable")
        await chrome.send("Emulation.setFocusEmulationEnabled", enabled=True)  # Draws the tab even when another one is in front.
        await chrome.send("Page.setInterceptFileChooserDialog", enabled=True)
        await (self.fit() if self.fitted else self.cast())
        await self.tell(t="view", view=self.view)

    async def detach(self):
        if self.chrome:
            if self.fitted:
                await self.unfit()
            await self.chrome.close()  # Ends its moving picture too.
            if passkeys := getattr(self.context.owner, "passkeys", None):
                passkeys.refresh()  # Chrome just dropped the tab's passkeys, with the connection that closed.
        self.chrome = self.tab = self.quick = self.last = None

    def holds(self) -> bool:
        """Whether what he types and clicks goes to the page. No agent works in his own tabs, so those are always
        his, and agents in the same profile go on in theirs."""
        return self.context.key.startswith(MINE) or self.context.owner_holds()

    def wanted(self, fitted: bool) -> bool:
        """Whether the tab should have this screen's size."""
        if self.holds():
            return True
        waiting = any(ask["session"] == self.view[2:] for ask in self.core.desk.open())  # That agent waits for Owner, not for the page.
        return waiting or (fitted and not self.context.agent_active())

    async def resize(self, width, height, sharp, *, hide_bars):
        # Chrome remembers a separate size per DevTools connection. A screenshot uses and restores the
        # size on the engine's connection, so set the page size on that same connection.
        send, session = self.context.owner.send, self.tab.session_id
        size = {"width": width, "height": height, "deviceScaleFactor": sharp, "mobile": self.context.device == "phone"}
        async with asyncio.timeout(2):
            await send("Emulation.setScrollbarsHidden", {"hidden": hide_bars}, session=session)
            await send("Emulation.setDeviceMetricsOverride", size, session=session)

    async def fit(self):
        await self.resize(*self.size, hide_bars=self.touch)
        await self.cast()
        self.changed.set()

    async def unfit(self):
        """Give the tab the engine's size again, including when the viewer leaves."""
        with contextlib.suppress(RuntimeError, OSError, TimeoutError):
            await self.resize(*self.context.viewport, self.context.frame_scale(), hide_bars=False)
        if not self.fitted:
            await self.cast()
        self.changed.set()

    def event(self, chrome, name, about):
        if chrome is not self.chrome:
            return
        if name == "Page.screencastFrame":
            self.later(chrome.send("Page.screencastFrameAck", sessionId=about["sessionId"]))
            # A chat screenshot temporarily changes Chrome's capture size. Even after Chrome reports
            # the new viewport, a frame from the previous surface can arrive. Keep the last good picture.
            picture = base64.b64decode(about["data"])
            if not self.context.key.startswith(MINE):
                width, height = self.size[:2] if self.fitted else self.context.viewport
                meta = about["metadata"]
                if abs(meta["deviceWidth"] - width) > 1 or abs(meta["deviceHeight"] - height) > 1:
                    return
                with Image.open(io.BytesIO(picture)) as frame:
                    if abs(frame.width * height - frame.height * width) > width + height:
                        return
            self.quick = picture
            self.changed.set()
        elif name == "Page.javascriptDialogOpening":
            self.asked = {"kind": about["type"], "text": about["message"], "value": about.get("defaultPrompt", "")}
            chrome.give_up()
            self.wake.set()
        elif name == "Page.javascriptDialogClosed":
            self.asked = None
            self.wake.set()
        elif name == "Page.fileChooserOpened" and self.holds() and about.get("backendNodeId"):
            self.box = about["backendNodeId"]
            self.later(self.offer(chrome, self.box, about.get("mode") == "selectMultiple"))

    async def offer(self, chrome, box, many):
        flat = ((await chrome.ask("DOM.describeNode", backendNodeId=box)).get("node") or {}).get("attributes") or []
        await self.tell(t="files", many=many, accept=dict(zip(flat[::2], flat[1::2])).get("accept", "")[:300])

    def widths(self) -> tuple[int, int]:
        """How wide the picture is for a calm page and for one that scrolls."""
        width, height = self.size[:2] if self.fitted else self.context.viewport
        sharp = min(self.size[2], MOST[0] / width, MOST[1] / height)
        return round(width * sharp), round(width * (min(sharp, (FAST / width / height) ** 0.5) if self.films else 1))

    async def cast(self):
        """Asks Chrome for its moving picture of the tab. It sends one at once and then one for every change."""
        width, height = self.size[:2] if self.fitted else self.context.viewport
        wide = self.widths()[0 if self.sharp else 1]
        await self.chrome.send("Page.stopScreencast")  # Or it keeps the size it has.
        await self.chrome.ask("Page.startScreencast", seconds=2, format="jpeg", quality=85, everyNthFrame=1, maxWidth=wide, maxHeight=round(wide * height / width) + 1)

    async def pace(self, sharp: bool):
        """A page that scrolls gets smaller pictures, so that each one is quick."""
        if sharp != self.sharp and self.chrome:
            self.sharp = sharp
            if len(set(self.widths())) > 1:
                await self.cast()

    async def pictures(self):
        """Sends the newest picture whenever the page changes, and once more when it is calm: what had to be small
        or rough while everything moved is then drawn again as sharp as his screen can show it."""
        timer, rough = None, False
        while True:
            await self.changed.wait()
            self.changed.clear()
            if not self.chrome or self.dialog:
                continue
            if self.quick:
                await self.room()
                picture, self.quick = self.quick, None  # The newest one, not the one it waited with.
                if not picture or picture == self.last:
                    self.changed.set()  # Nothing new, but what is there may still have to be sent once more.
                    continue
                self.last, rough, self.moved = picture, True, time.monotonic()
                self.recent.append(self.moved)
                if self.recent[-1] - self.recent[0] < 0.4 and len(self.recent) == self.recent.maxlen:
                    await self.pace(sharp=False)  # A film, or a page that moves by itself.
            elif (wait := self.moved + CALM - time.monotonic()) > 0:
                if timer:
                    timer.cancel()
                timer = asyncio.get_running_loop().call_later(wait, self.changed.set)
                continue
            elif not self.sharp:
                self.recent.clear()
                await self.pace(sharp=True)
                self.moved = time.monotonic()  # Chrome may draw it anew. If not, the last one is sent once more.
                self.changed.set()
                continue
            elif rough and self.films and self.last:
                if self.sent and (wait := self.sent[0] + 1 - time.monotonic()) > 0:
                    self.due = True  # When what is on its way has arrived, look again. A player may also show it only when the next one comes.
                    timer = asyncio.get_running_loop().call_later(wait, self.changed.set)
                    continue
                picture, rough = self.last, False
            else:
                continue
            self.changed.set()  # To look again once it is calm.
            if self.films:
                picture = await asyncio.to_thread(self.video.add, picture)
            self.sent.append(time.monotonic())
            try:
                await self.socket.send_bytes(picture)
            except ConnectionError:
                return

    async def room(self):
        """Waits while his screen is behind. The next picture is then the newest one, so a slow connection shows
        fewer pictures and never old ones."""
        while self.sent and time.monotonic() - self.sent[0] > self.best + LATE:
            self.free.clear()
            if (left := self.sent[0] + LOST - time.monotonic()) <= 0:
                self.sent.popleft()
                continue
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self.free.wait(), left)

    def arrived(self):
        if self.sent:
            self.trips.append(time.monotonic() - self.sent.popleft())
            self.best = min(self.trips[-1], self.best * 1.01)
        self.free.set()
        if self.due and not self.sent:
            self.due = False
            self.changed.set()

    async def follow(self):
        """Keeps up with the browser: its front tab, who is using it, and where the page's text boxes are."""
        context = self.context
        while True:
            self.wake.clear()
            tab = context.active_tab()
            if tab is None or context.viewer is not self.ticket:
                return await self.tell(t="gone", why="This browser was closed")
            try:
                if tab is not self.tab or self.chrome.reader.done():
                    async with self.hand:
                        await self.detach()
                        await self.attach(tab)
                await self.look(tab)
            except (aiohttp.ClientError, OSError, ValueError, RuntimeError):
                pass  # The tab is closing or moving on. Look again.
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self.wake.wait(), 0.4)

    async def look(self, tab):
        context, chrome, seen = self.context, self.chrome, {}
        dialog = self.asked or (tab.dialog and {"kind": tab.dialog["type"], "text": tab.dialog["message"], "value": ""})
        if dialog != self.dialog:
            self.dialog = dialog
            self.changed.set()
            await self.tell(t="dialog", **(dialog or {}))
        # The address comes from Chrome, so a page cannot show a false one.
        about = (await chrome.ask("Target.getTargetInfo")).get("targetInfo") or {}
        past = await chrome.ask("Page.getNavigationHistory")
        visits, now = past.get("entries") or [], past.get("currentIndex", 0)
        if not dialog:
            seen = boxes(await chrome.value(FIELDS) or "{}")
            async with self.hand:  # A chat picture briefly counts as an agent operation. Check after it finishes.
                if self.fitted != (want := self.wanted(self.fitted)):
                    self.fitted = want
                    await (self.fit() if want else self.unfit())
                elif want and seen and seen["size"] != list(self.size[:2]):
                    await self.fit()
        page = {"back": now > 1 or now == 1 and visits[0]["url"] != "about:blank", "forward": now < len(visits) - 1, "title": str(about.get("title", ""))[:90], "url": str(about.get("url", ""))[:500], "fields": seen.get("fields", []),
                "held": self.holds(), "mine": context.key.startswith(MINE), "phone": context.device == "phone", "fitted": self.fitted, "size": list(self.size[:2] if self.fitted else context.viewport),
                "tabs": [{"id": one.target_id, "title": one.title[:90], "url": one.url[:300], "on": one is tab} for one in context.tabs],
                "files": [pick(one, ("id", "name", "size", "error")) for one in context.owner.downloads.since(context.key, self.since)]}
        page["logins"] = self.fits(page["url"]) if (page["mine"] or page["held"]) and any(one.get("secret") or one.get("fill") for one in page["fields"]) else []
        if (title := page["title"]) and title != tab.title[:90] and title not in page["url"]:
            tab.title = title  # The engine reads it only when a page loads, and Back often shows one without loading it.
            self.core.changed()
        if about and page != self.told:
            self.told = page
            await self.tell(t="page", **page)

    # -- signing in --

    def saves(self) -> str:
        """The profile whose logins belong to this browser. A private one has none."""
        profile = self.core.pool.selected(self.context.key)
        return profile if profile in self.screen.profiles() else ""

    def fits(self, url: str) -> list[dict]:
        from ct_credentials import https_origin
        with contextlib.suppress(ValueError):
            return self.core.logins.for_him(self.saves(), https_origin(url))
        return []

    async def fill(self, m: dict):
        """Puts a saved login, or what he just typed into our own form, into the page's sign-in form. `url` is the
        page he saw when he chose or began to type. A page of another site gets nothing: it is compared here, and
        the script checks the site again in the step that fills."""
        from ct_credentials import https_origin
        logins, username, password, code = self.core.logins, str(m.get("username") or "").strip(), str(m.get("password") or ""), ""
        if not self.chrome:
            raise ValueError("The page is still loading. Try again.")
        about = (await self.chrome.ask("Target.getTargetInfo")).get("targetInfo") or {}
        origin = https_origin(about.get("url", ""))
        if https_origin(m.get("url")) != origin:
            raise ValueError("The page changed. Close this and try again.")
        await self.take()
        if ident := m.get("login"):
            one = next((one for one in self.fits(origin) if one["id"] == ident), None)
            if not one or one["site"] != m.get("from", ""):  # He was shown which other site it is for.
                raise ValueError("That login is not for this page.")
        elif not (username or password):
            raise ValueError("Enter a user name or a password.")
        elif m.get("save") and not username:
            raise ValueError("Enter the user name to save this login.")
        want = "code" if m.get("code") else "login"
        if not await self.chrome.value(FILL % (json.dumps(origin), json.dumps(want), "null")):
            raise ValueError("Click the box on the page first.")
        session = "" if self.context.key.startswith(MINE) else self.context.key.split(":", 2)[-1]
        if want == "code":
            code = await logins.fresh_code(ident, by=ME, session=session)
        elif ident:
            login = logins.reveal(ident, by=ME, session=session)
            username, password = login.username, login.password
        self.core.agents.hide(self.context, password)  # No agent's answer may show it from here on.
        self.core.agents.hide(self.context, code, 900)
        done = await self.chrome.value(FILL % (json.dumps(origin), json.dumps(want), json.dumps({"username": username, "password": password, "code": code})))
        self.wake.set()
        if not done:
            raise ValueError("The page changed. Close this and try again.")
        if not ident and m.get("save") and (profile := self.saves()):
            logins.save_login(profile, origin, username, password or None, by=ME)

    # -- control --

    async def take(self, fit=True) -> bool:
        """His hand is on the page, so agents in this profile pause. False when the page had to change
        size for him: what he touched has moved, so that touch must not land."""
        context = self.context
        if not self.holds():
            self.wake.set()
            await context.take_control_safely(HOLDER)
            self.screen.note("Took control", context)
        context.control.at = context.owner.owner_control_at = time.time()  # Keeps the engine's two minutes running.
        context.touch()
        self.core.agents.hand(context)
        if self.fitted or not fit:
            return True
        async with self.hand:
            self.fitted = True
            await self.fit()
        self.wake.set()
        return False

    async def mouse(self, kind: str, x: float, y: float, button="none", held=0, count=0, keys=0):
        # Waiting for the release means Chrome has finished the click before the next picture.
        about = dict(type=kind, x=x, y=y, button=button, buttons=held, clickCount=count, modifiers=keys)
        if kind == "mouseReleased":
            await self.chrome.ask("Input.dispatchMouseEvent", seconds=1, **about)  # A click that opens a question never answers.
        else:
            await self.chrome.send("Input.dispatchMouseEvent", **about)

    async def key(self, name: str, keys: int = 0):
        for one in strokes(name, keys):
            await self.chrome.send("Input.dispatchKeyEvent", **one)

    async def handle(self, m: dict):
        """Sizes, touches and typing, in the order they were sent."""
        kind = m["t"]
        if kind == "size":
            self.phone = bool(m.get("phone"))
            size = (*(max(240, min(2600, int(m[side]))) for side in "wh"), max(1.0, min(2.0, float(m["sharp"]))))
            self.touch, self.films = bool(m.get("touch")), bool(m.get("films"))
            if size != self.size:  # Setting the same size again can swallow a tap.
                self.size = size
                if self.chrome and self.fitted:
                    async with self.hand:  # A picture puts back the size it started with, so the size must not change during one.
                        await self.fit()
            return
        if kind == "watch":
            return await self.watch(bool(m["on"]))
        if kind == "open":
            return await self.open(str(m["view"]), m.get("tab"))
        if kind == "leave":
            if self.context:
                await self.screen.let_go(self.context)
            return await self.leave()
        chrome = self.chrome
        if not chrome:
            return
        if kind == "mouse" and m["do"] == "move" and not self.holds():
            return  # Moving over a page is only watching it.
        if kind in TOUCHES or m.get("cut"):
            self.moved = time.monotonic()  # What this changes comes first, and the sharp picture after it.
            if not await self.take():
                return
        if kind == "give":
            await self.screen.let_go(self.context)
        elif kind == "tap":
            async with self.hand:
                await self.mouse("mouseMoved", m["x"], m["y"])
                await self.mouse("mousePressed", m["x"], m["y"], "left", 1, 1)
                await self.mouse("mouseReleased", m["x"], m["y"], "left", 0, 1)
        elif kind == "hold":  # Selects the word, ready to copy.
            if self.context.device == "phone":
                await chrome.value(WORD % (int(m["x"]), int(m["y"])))
            async with self.hand:
                for count in (1, 2) if self.context.device != "phone" else ():
                    await self.mouse("mousePressed", m["x"], m["y"], "left", 1, count)
                    await self.mouse("mouseReleased", m["x"], m["y"], "left", 0, count)
            await self.tell(t="copied", text=await chrome.value(SELECTED) or "", held=True)
        elif kind == "mouse":
            name = {"down": "mousePressed", "up": "mouseReleased", "move": "mouseMoved"}[m["do"]]
            async with self.hand:
                await self.mouse(name, m["x"], m["y"], {0: "left", 1: "middle", 2: "right"}.get(m.get("button"), "none"), m.get("held", 0), m.get("count", 0), m.get("keys", 0))
        elif kind == "scroll":
            await self.pace(sharp=False)
            await chrome.send("Input.dispatchMouseEvent", type="mouseWheel", x=m["x"], y=m["y"], deltaX=m["dx"], deltaY=m["dy"])
        elif kind == "text":
            for _ in range(min(int(m.get("back", 0)), 5000)):
                await self.key("Backspace")
            if m.get("add"):
                await chrome.send("Input.insertText", text=m["add"])
        elif kind == "key":
            await self.key(str(m["key"]), int(m.get("keys", 0)))
        elif kind == "copy":
            await self.tell(t="copied", text=await chrome.value(SELECTED) or "", held=bool(m.get("held")))
            if m.get("cut"):
                await self.key("x", 2)
        elif kind == "choose":
            await chrome.value(f"window.__choose&&window.__choose({int(m['field'])},{int(m['option'])})")
        elif kind == "back":
            await self.context.go_back()
            self.wake.set()
        elif kind == "forward":
            await self.context.go_forward()
            self.wake.set()
        elif kind == "dialog":
            await self.take(fit=False)
            # On the engine's connection: this one cannot answer a question asked before it was made.
            await self.context.owner.send("Page.handleJavaScriptDialog", {"accept": bool(m["ok"]), "promptText": str(m.get("text", ""))}, session=self.tab.session_id)
            self.wake.set()

    # -- buttons: each one gets an answer --

    async def act(self, m: dict):
        try:
            result = await self.do(m) or {}
        except (ValueError, RuntimeError) as problem:
            result = {"error": str(problem)[:200] or "That did not work."}
        except Exception as problem:
            logging.warning("%s failed: %s", str(m.get("t"))[:20], type(problem).__name__)
            result = {"error": "That did not work."}
        await self.tell(t="did", n=m["n"], **result)

    async def do(self, m: dict) -> dict | None:
        core, screen, pool, logins = self.core, self.screen, self.core.pool, self.core.logins
        match m["t"]:
            case "answer":
                ask = next((ask for ask in core.desk.open() if ask["id"] == m["id"]), None)
                if not ask or m["choice"] not in ask["choices"]:
                    raise ValueError("This request is no longer waiting.")
                data = m.get("data")
                if not ask["session"]:  # For a login or a key. A mistake in it is told to him here, and the request stays open.
                    saved = core.agents.take_in(ask["id"], data, by=self.name, sure=self.sure) if m["choice"] == "save" else None
                    return core.desk.answer(ask["id"], m["choice"], saved, by=self.name)
                if key := screen.conversation(f"s={ask['session']}"):  # The agent goes on from here, so the page is its own again.
                    if context := pool.known(key):
                        if ask["kind"] == "approve":  # With the page in his hands, a yes is about how it is now.
                            data = {"live": context.owner_holds() and self.context is context}
                        await screen.let_go(context)
                core.desk.answer(ask["id"], m["choice"], data)
            case "stop":
                await core.agents.stop(m["session"], by=ME)
            case "stop_all":
                await core.agents.stop_all(by=ME)
            case "resume":
                core.agents.resume(by=ME)
            case "new":
                if m["profile"] == PRIVATE:  # The same as an agent's blank browser: no sign-ins, and nothing is kept.
                    number = "blank-" + secrets.token_hex(6)
                    key = f"{MINE}{number}"
                    pool.blanks.add(number)
                elif m["profile"] in screen.profiles():
                    number = str(next(screen.numbers))
                    key = f"{MINE}{number}"
                    await pool.select(key, m["profile"])
                else:
                    raise ValueError("Browser profile not found.")
                context = pool.context(key)
                self.phone = m.get("phone", self.phone)  # Nothing was open yet, so his screen has not said it.
                await self.suit(context)
                await context.ensure_started()
                if m.get("url"):
                    self.later(self.go(context, m["url"]))
                core.changed()
                return {"view": f"t={number}"}
            case "close":
                context, target = screen.mine().get(key := f"{MINE}{m['tab']}"), m.get("target")
                if context and target and len(context.tabs) > 1:
                    await context.close_tab(target)
                elif context:
                    await (pool.end(key) if m["tab"].startswith("blank-") else pool.close_conversation(key))
                    screen.forget(key)
                core.changed()
            case "go" | "reload" | "front" | "shut" | "find" | "device" | "fill" if not self.context:
                raise ValueError("Open a browser first.")
            case "go":
                await self.take()
                await self.context.navigate(web_address(m["url"]))
            case "reload":
                await self.take()
                await self.context.reload()
            case "front":
                await self.take()
                await self.context.activate(m["tab"])
                self.wake.set()
            case "shut":
                await self.take()
                await self.context.close_tab(m["tab"])
                self.wake.set()
            case "find":
                found = self.chrome and await self.chrome.value(FIND % (json.dumps(m["text"]), json.dumps(bool(m.get("back"))), json.dumps(bool(m.get("more")))))
                return {"count": (found or {}).get("count", 0)}
            case "device":
                await self.take()
                screen.chosen[self.context.key] = "phone" if m["phone"] else "desktop"
                try:
                    await self.suit(self.context)
                except RuntimeError:
                    raise ValueError("An agent just used this page. Try again in a few seconds.") from None
                async with self.hand:
                    await self.fit()
            case "fill":
                await self.fill(m)
            case "pin":
                await screen.set_pin(m["pin"])
            case "mark":
                screen.mark(m["url"], m["title"])
            case "unmark":
                screen.unmark(m["url"])
            case "profile_icon":
                if m["profile"] not in screen.profiles() or m["icon"] not in ICONS:
                    raise ValueError("That did not work.")
                screen.keep("icon " + m["profile"], m["icon"])
            case "add_profile":
                pool.create(f"{MINE}0", m["name"])
                screen.record(f"Added the profile {m['name'].strip()}")
            case "rename_profile":
                screen.rename(m["profile"], m["name"])
            case "delete_profile":
                await screen.delete_profile(m["profile"])
            case "save_login":
                if m["profile"] not in screen.profiles():
                    raise ValueError("Browser profile not found.")
                if not m["username"].strip():
                    raise ValueError("Enter the user name.")
                logins.save_login(m["profile"], site_of(m["site"]), m["username"].strip(), m.get("password") or None, m.get("code_secret") or None, by=ME)
            case "import":
                if m["profile"] not in screen.profiles():
                    raise ValueError("Browser profile not found.")
                return await logins.bring(m["profile"], m["logins"], by=ME, replace=m.get("replace") is True)
            case "save_key":
                if not m["name"].strip() or not m["value"].strip():
                    raise ValueError("Enter a name and the key.")
                logins.save_key(m["name"].strip(), screen.hosts(m["sites"]), m["value"].strip(), header=m["header"].strip() or "Authorization", prefix=m["prefix"], by=ME)
            case "change_login":
                changes = {name: m[name] for name in ("username", "password", "code_secret", "value", "name") if m.get(name)}
                if m.get("sites"):
                    changes["sites"] = screen.hosts(m["sites"])
                if changes and screen.own_login(m["id"]):
                    logins.update(m["id"], by=ME, **changes)
            case "allow":
                logins.allow(screen.own_login(m["id"]), m["how"], by=ME)
            case "forget":
                logins.forget(screen.own_login(m["id"]), by=ME)
            case "history":
                return {"entries": core.history.entries(m.get("before"), 100, profiles=tuple(screen.profiles()))}
            case _:
                raise ValueError("That did not work.")

    async def go(self, context, url: str):
        try:
            await context.navigate(web_address(url))
        except (ValueError, RuntimeError, TimeoutError) as problem:
            await self.tell(t="said", text=str(problem)[:200] or "That page did not open.")

    async def listen(self):
        async def touches():
            while True:
                m = await self.inbox.get()
                try:
                    await self.handle(m)
                except Exception as problem:
                    logging.warning("%s failed: %s", str(m.get("t"))[:20], type(problem).__name__)

        jobs = [asyncio.create_task(touches()), asyncio.create_task(self.news())]
        try:
            async for raw in self.socket:
                if raw.type is not aiohttp.WSMsgType.TEXT:
                    break
                m = json.loads(raw.data)
                if m["t"] == "ack":
                    self.arrived()
                elif m["t"] == "again":  # The owner’s screen could not show the video, so it starts over.
                    self.video.restart()
                    self.sent.clear()
                    self.free.set()
                    self.changed.set()
                elif "n" in m:
                    self.later(self.act(m))
                else:
                    self.inbox.put_nowait(m)
        except (ValueError, KeyError, TypeError):
            pass  # Not this page. Hang up.
        finally:
            for job in jobs:
                job.cancel()
            await asyncio.gather(*jobs, return_exceptions=True)
            await self.watch(False)


def origin(url: str) -> str:
    at = urllib.parse.urlsplit(url)
    return f"{at.scheme}://{at.hostname}{f':{at.port}' if at.port else ''}" if at.hostname else url if url == "about:blank" else ""


def slow_hash(pin: str, salt: bytes) -> bytes:
    return hashlib.scrypt(pin.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=2**26)


class Card(Viewer):
    """One request, or one session, shown in the chat of the agent it belongs to. It can answer that request, or that
    session's requests, and use that agent's page, and nothing else here. An agent can get a ticket too, with its
    program's key, so until Owner has typed his PIN this only shows what the agent can see itself, and only does on
    the page what the agent could do without asking him (hands.py)."""
    MAY = TOUCHES | {"size", "open", "leave", "give", "copy", "dialog"}

    def __init__(self, screen, socket, ask: str, session: str, again: str, own: str = ""):
        super().__init__(screen, socket)
        self.own = own  # The key of this card itself, which a card that came with a ticket has not.
        self.glimpse = None  # The picture that the card shows now.
        self.touched, self.down, self.wheel, self.rolling, self.troubled = 0.0, None, None, None, False
        self.ask, self.session, self.unlocked = ask, session, screen.unlocked(again) == (ask, session)

    @property
    def sure(self) -> bool:
        return self.unlocked

    @property
    def name(self) -> str:
        return ME if self.unlocked else "A chat"

    def asks(self) -> list[dict]:
        return [ask for ask in self.core.desk.open() if ask["session" if self.session else "id"] == (self.session or self.ask)]

    def sessions(self) -> list[dict]:
        wanted = {self.session} if self.session else {ask["session"] for ask in self.asks()}
        found = [one for one in self.core.agents.sessions() if one["id"] in wanted]
        if self.unlocked:
            return found
        # An address or a title can hold a code, and where Owner goes himself is not the agent's to know.
        return [{**one, "title": "", "url": "" if one["controlled"] else origin(one["url"])} for one in found]

    def aside(self) -> dict | None:
        """Why this card shows no page: a later card of the chat does, or it is over."""
        id = self.session or self.ask
        if not (self.sessions() if self.session else self.asks()):
            return self.core.agents.over(id)
        card = self.core.agents.card(self.own, id) if self.own else {"front": True}
        return None if card and card["front"] or self.lit or self.context and self.holds() else {"moved": True}

    async def glances(self):
        """What the agent is doing, about once a second, as the agent could see it itself."""
        misses = 0
        self.core.agents.wake(self.session)
        while True:
            if self.aside():
                await asyncio.sleep(1)
                continue
            picture = await self.core.agents.glimpse(self.session)
            if self.aside():
                continue
            misses = 0 if picture else misses + 1
            if picture and picture != self.glimpse or misses == 3:  # A page that loads has none for a moment either.
                self.glimpse = picture
                await self.tell(t="glimpse", picture=picture and "data:image/jpeg;base64," + base64.b64encode(picture).decode())
            context = self.core.pool.known(self.screen.conversation(f"s={self.session}") or "")
            await asyncio.sleep(0.9 if misses or context and context.agent_active() else 3)

    async def news(self):
        event, shown = self.core.listen(), None
        event.set()
        try:
            while True:
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(event.wait(), 5)  # A request also ends by itself.
                event.clear()
                if aside := self.aside():
                    if "over" in aside and not self.own:
                        return await self.socket.close()  # The card then asks how it ended.
                    if aside != shown:
                        shown, self.glimpse = aside, None  # The card keeps no picture then.
                        await self.tell(t="aside", **aside)
                    continue
                asks, sessions = self.asks(), self.sessions()
                state = {"live": self.session, "pin": "right" if self.unlocked else self.screen.pin(), "requests": [pick(ask, REQUEST) for ask in asks], "sessions": [pick(one, SESSION) for one in sessions]}
                if state != shown:
                    picture = self.core.desk.picture(self.ask) if self.ask and not shown else None
                    goes = self.own and not shown and self.core.agents.moved(self.session, self.own)
                    shown = state
                    await self.tell(t="state", me=self.id, logins=[], profiles=[], favorites=[], mine=[], paused=False, **state,
                                    **({"go": True} if goes else {}),
                                    **({"picture": f"data:image/jpeg;base64,{base64.b64encode(picture).decode()}"} if picture else {}))
        finally:
            self.core.listeners.discard(event)

    # -- the page without the PIN --

    async def light(self):
        """He uses the page with what its agent could do and see. The agent waits meanwhile."""
        view, agents = f"s={self.session}", self.core.agents
        await self.leave()
        key = self.screen.conversation(view)
        if not key or agents.paused:
            return await self.tell(t="locked", why="All agents are stopped.")
        context = self.core.pool.context(key)
        async with self.screen.opening:
            for other in list(self.screen.viewers):
                if other is not self and context in (other.context, other.lit):
                    if other.context:
                        return await self.tell(t="locked", why="This page is open on another screen.")
                    await other.leave()
                    await other.tell(t="taken")
            if context.owner_holds():
                return await self.tell(t="locked", why="You have control of this page on another screen.")
            self.view, self.lit, self.touched, self.told, self.dialog, self.glimpse = view, context, time.time(), None, None, None
            self.jobs = [asyncio.create_task(self.shine())]

    async def leave(self):
        lit, self.lit, self.wheel, self.down = self.lit, None, None, None
        if self.rolling:
            self.rolling.cancel()
        await super().leave()
        if lit:
            await self.core.agents.give_back(self.session)

    async def shine(self):
        """Pictures of the page, quickly after a touch, with where its boxes are."""
        agents, context, shown, misses = self.core.agents, self.lit, None, 0
        fitted = slow = False
        while True:
            self.wake.clear()
            if time.time() - self.touched > HOLD or context.owner_holds():
                self.later(self.leave())
                return await self.tell(t="gone", why="")
            try:
                if not fitted:
                    await agents.lend(self.session, *self.size)
                    fitted = True
                    await self.tell(t="view", view=self.view)
                tab = context.active_tab()
                asks = agents.question(self.session)
                if asks != self.dialog:
                    self.dialog = asks
                    await self.tell(t="dialog", **(asks or {}))
                if not asks:
                    seen = await agents.fields(self.session)
                    page = {"title": "", "url": origin(tab.url), "fields": seen["fields"], "held": True, "light": True, "fitted": True, "size": seen["size"], "logins": [], "files": []}
                    if page != self.told:
                        self.told = page
                        await self.tell(t="page", **page)
            except (RuntimeError, ValueError, KeyError, TypeError, OSError, TimeoutError) as problem:  # Between two pages. Look again.
                if not (fitted or slow):
                    slow = True
                    logging.warning("a page is not handed over yet: %s", type(problem).__name__)
            if not self.dialog:
                picture = await agents.glimpse(self.session, fresh=True)
                misses = 0 if picture else misses + 1
                if picture and picture != shown:
                    with contextlib.suppress(ConnectionError):
                        await self.socket.send_bytes(picture)
                elif misses == 4:
                    await self.tell(t="unseen", why="No page yet" if front_page(context) == "about:blank" else "This page takes your PIN.")
                shown = picture
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self.wake.wait(), 0.3 if misses else 0.03 if time.time() - self.touched < 3 else 0.9)

    async def pass_on(self, m: dict):
        self.touched = time.time()
        answer = await self.core.agents.touch(self.session, m) or {}
        self.touched = time.time()
        self.wake.set()
        if "why" in answer:
            await self.tell(t="locked", why=answer["why"])
        elif "said" in answer:
            await self.tell(t="said", text=answer["said"])
        elif "copied" in answer:
            await self.tell(t="copied", text="", held=True)

    async def roll(self):
        while self.wheel:
            m, self.wheel = self.wheel, None
            await self.pass_on(m)

    async def lightly(self, m: dict):
        """What a locked card sends about its session's page."""
        kind = m["t"]
        if kind == "size":
            await super().handle(m)
            if self.lit:
                with contextlib.suppress(RuntimeError, ValueError):
                    await self.core.agents.lend(self.session, *self.size)
                self.wake.set()
        elif kind == "open" and m["view"] == f"s={self.session}":
            await self.light()
        elif kind in ("leave", "give"):
            await self.leave()
        elif not self.lit:
            return
        elif kind == "scroll":  # One turn of the wheel is many small ones, so those that come while the page moves are put together.
            self.wheel = {**m, "dx": m["dx"] + self.wheel["dx"], "dy": m["dy"] + self.wheel["dy"]} if self.wheel else m
            if not self.rolling or self.rolling.done():
                self.rolling = asyncio.create_task(self.roll())
        elif kind == "mouse" and m["do"] != "up":
            self.down = m if m["do"] == "down" else self.down
        elif kind in {"tap", "hold", "mouse", "text", "key", "choose", "copy", "dialog"}:
            if kind == "mouse":
                down, self.down = self.down, None
                if not down or down.get("button"):
                    return
                if abs(down["x"] - m["x"]) + abs(down["y"] - m["y"]) > 6:
                    return await self.tell(t="said", text="Dragging takes your PIN.")
                m = {"t": "tap", "x": down["x"], "y": down["y"], "count": m.get("count")}
            if self.rolling:
                await asyncio.gather(self.rolling, return_exceptions=True)
            await self.pass_on(m)

    def trouble(self, m: dict):
        """The owner’s screen shows no picture. Said once, or it could fill the log."""
        if not self.troubled:
            self.troubled = True
            logging.warning("a card got %d pictures and drew %d: %s", int(m["got"]), int(m["drew"]), re.sub(r"[^\w .:-]", "", str(m["why"]))[:90])

    async def handle(self, m: dict):
        if m["t"] == "trouble":
            self.trouble(m)
        elif m["t"] != "watch" and self.session and not self.unlocked:
            if not self.aside():
                await self.lightly(m)
        elif m["t"] == "watch" and self.session or self.unlocked and not self.aside() and m["t"] in self.MAY and (
                m["t"] != "open" or m["view"] in {f"s={one['id']}" for one in self.sessions()}):
            await super().handle({**m, "tab": None})

    async def do(self, m: dict) -> dict | None:
        if m["t"] == "unlock":
            self.unlocked = await self.screen.unlock(m["pin"])
            self.core.changed()
            if not self.unlocked:
                raise ValueError("That PIN is wrong.")
            return {"again": self.screen.remember(self.ask, self.session)}
        if m["t"] == "moving":  # To a copy of this card on the whole screen, which goes on with the page.
            if self.lit and self.own:
                self.core.agents.moving[self.session] = self.own, time.time()
            return None
        if m["t"] in ("here", "reopen") and self.session and self.own and self.core.agents.card(self.own, self.session):  # Its agent could do as much itself.
            if m["t"] == "reopen":
                await self.core.agents.reopen(self.session)
            self.core.agents.fronts[self.session] = hashlib.sha256(self.own.encode()).hexdigest()
            self.core.agents.wake(self.session)
            self.core.changed()
            return None
        if m["t"] == "answer" and any(ask["id"] == m["id"] and not ask["session"] for ask in self.asks()):
            return await super().do(m)  # A login or a key, which an agent could add itself too (wants.py).
        if not self.unlocked or not (m["t"] == "answer" and any(ask["id"] == m["id"] for ask in self.asks()) or m["t"] == "fill" and self.context):
            raise ValueError("Open Core Browser for this.")
        return await super().do(m)


class Screen:
    def __init__(self, core):
        self.core, self.config, self.access = core, core.config, Access(core.config)
        self.viewers: set[Viewer] = set()
        self.opening, self.http, self.strangers = asyncio.Lock(), None, 0
        self.numbers = itertools.count(1 + max((int(key.removeprefix(MINE)) for key in self.mine()), default=0))
        self.chosen = {}  # The kind of site he asked for, by tab.
        self.last = {}    # The last picture of each browser, for when it sleeps.
        self.icons = {}   # Each site's own icon, and when it was looked for.
        self.unlocks = {}  # For cards that he unlocked: a secret -> request, session, and when.
        self.tickets = {}  # For cards in a chat: ticket -> request, session, and when it was made.
        with core.db as db:
            db.execute("create table if not exists settings (name text primary key, value text not null)")

    def app(self) -> web.Application:
        if not self.config.local and not (self.config.access_team and self.config.access_aud and self.config.emails):
            raise SystemExit("Set FB_ACCESS_TEAM, FB_ACCESS_AUD and FB_EMAILS, or use --local to test.")
        app = web.Application(middlewares=[self.door])
        app.on_response_prepare.append(self.dress)
        app.on_startup.append(self.start)
        app.router.add_get("/", self.slash)
        app.router.add_get("/app", self.slash)
        app.router.add_get("/app/", self.page)
        app.router.add_get("/app/ws", self.connect)
        app.router.add_get("/card", self.card)
        app.router.add_get("/app/picture/{id}", self.picture)
        app.router.add_post("/app/file", self.file)
        app.router.add_get("/app/download/{view}/{id}", self.download)
        app.router.add_get("/app/icon/{host}", self.icon)
        app.router.add_get("/app/pdf/{view}", self.pdf)
        return app

    async def start(self, app):
        self.http = aiohttp.ClientSession()

    async def close(self):
        for viewer in list(self.viewers):
            async with self.opening:
                await viewer.leave()
            await viewer.socket.close(code=1001)
        if self.http:
            await self.http.close()

    @web.middleware
    async def door(self, request, handler):
        """Decides on every request before anything answers it."""
        if request.path == "/card":
            return await handler(request)  # Its ticket decides. A card in a chat has no cookies.
        request[UNTIL] = await self.access.until(request)
        if not request[UNTIL]:
            raise web.HTTPForbidden(text="Not signed in")
        # Another site must not be able to change anything, or open the connection, with Owner's cookies.
        if (request.method not in ("GET", "HEAD") or request.path == "/app/ws") and request.headers.get("Origin") != self.config.origin:
            raise web.HTTPForbidden(text="Wrong origin")
        if request.host != urllib.parse.urlsplit(self.config.origin).netloc:  # An earlier address.
            raise web.HTTPFound(self.config.origin + request.path_qs)
        return await handler(request)

    async def dress(self, request, response):
        for name, value in HEADERS.items():
            response.headers.setdefault(name, value)

    async def slash(self, request):
        raise web.HTTPMovedPermanently("/app/")

    async def page(self, request):
        nonce = secrets.token_urlsafe(16)
        text = (WEB / "index.html").read_text().replace("<script>", f'<script nonce="{nonce}">').replace("<style>", f'<style nonce="{nonce}">')
        policy = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; img-src 'self' blob: data:; connect-src 'self'; "
                  "manifest-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
        return web.Response(text=text, content_type="text/html", headers={"Content-Security-Policy": policy})

    async def connect(self, request):
        socket = web.WebSocketResponse(heartbeat=20, max_msg_size=2**20, compress=False)
        await socket.prepare(request)
        return await self.serve(Viewer(self, socket), min(request[UNTIL] - time.time(), LONGEST))

    async def serve(self, viewer, seconds):
        self.viewers.add(viewer)
        try:
            async with asyncio.timeout(seconds):
                await viewer.listen()
        except TimeoutError:
            pass  # A sign-in to check again.
        finally:
            async with self.opening:  # A phone that reloads is back at once, and must find the tab already tidied.
                await viewer.leave()
                self.viewers.discard(viewer)
            await viewer.socket.close()
        return viewer.socket

    def open(self) -> bool:
        """Core Browser itself is open somewhere, not only a card in a chat."""
        return any(not isinstance(viewer, Card) for viewer in self.viewers)

    def ticket(self, *, ask: str = "", session: str = "") -> str:
        now = time.time()
        self.tickets = {name: one for name, one in self.tickets.items() if now - one[2] < TICKET}
        self.tickets[name := secrets.token_urlsafe(32)] = ask, session, now
        return name

    def pin(self) -> str:
        """Whether a card can be unlocked: set, none, or stopped after too many wrong ones."""
        return "none" if not self.kept("pin") else "stopped" if int(self.kept("pin tries") or 0) >= TRIES else "set"

    async def set_pin(self, pin: str):
        if not PIN.fullmatch(pin):
            raise ValueError("Use six digits.")
        salt = secrets.token_bytes(16)
        self.keep("pin", salt.hex() + (await asyncio.to_thread(slow_hash, pin, salt)).hex())
        self.keep("pin tries", "0")
        self.unlocks = {}
        self.record("Set the PIN for chats")
        cards = [viewer for viewer in self.viewers if isinstance(viewer, Card)]
        for card in cards:  # What the old PIN opened is locked at once, then closed. The card comes back and asks for the new one.
            card.unlocked = False
        await asyncio.gather(*(card.socket.close() for card in cards), return_exceptions=True)

    async def unlock(self, pin: str) -> bool:
        if self.pin() != "set":
            return False
        kept = bytes.fromhex(was := self.kept("pin"))
        self.keep("pin tries", str(int(self.kept("pin tries") or 0) + 1))  # Counted before it is known, so several at once are no way around it.
        if not (PIN.fullmatch(pin) and hmac.compare_digest(await asyncio.to_thread(slow_hash, pin, kept[:16]), kept[16:])):
            self.core.history.add("A chat", "had a wrong PIN typed in")
            return False
        if self.kept("pin") != was:  # He set a new one meanwhile.
            return False
        self.keep("pin tries", "0")
        return True

    # Only the page of the card itself gets this secret, over its own connection, and it keeps it in memory. The
    # address a card comes from is no proof: an agent can put a page of its own into a chat on his device.

    def remember(self, ask: str, session: str) -> str:
        self.unlocks[secret := secrets.token_urlsafe(32)] = ask, session, time.time()
        return secret

    def unlocked(self, secret: str) -> tuple | None:
        self.unlocks = {name: one for name, one in self.unlocks.items() if time.time() - one[2] < AGAIN}
        return self.unlocks.get(secret, (None,))[:2]

    async def card(self, request):
        """The connection of a card in a chat. Outside Cloudflare Access, because a page inside another program has
        no sign-in, so nothing is said or done before a ticket that this service made in the last minute, or the key that
        came with the card's own page (agents.py)."""
        if self.strangers >= 20:
            raise web.HTTPServiceUnavailable()
        socket, ask, session, at, again, key = web.WebSocketResponse(heartbeat=20, max_msg_size=2**18, compress=False), "", "", 0, "", ""
        self.strangers += 1
        try:
            await socket.prepare(request)
            first = await socket.receive(timeout=8)
            ticket, _, again = (first.data if first.type is aiohttp.WSMsgType.TEXT else "").partition(" ")
            if ticket.startswith("@"):
                key, (id, _, again) = ticket[1:], again.partition(" ")
                if found := self.core.agents.card(key, id):
                    ask, session, at = "" if found["session"] else id, id if found["session"] else "", time.time()
            else:
                ask, session, at = self.tickets.pop(ticket, ("", "", 0))
        except (TimeoutError, ConnectionError):
            pass
        finally:
            self.strangers -= 1
        if not (ask or session) or time.time() - at > TICKET:
            await socket.close(code=4403)
            return socket
        return await self.serve(Card(self, socket, ask, session, again, key), LONGEST)

    async def picture(self, request):
        data = self.core.desk.picture(request.match_info["id"])
        kind = next((kind for start, kind in PICTURES.items() if data and data.startswith(start)), None)
        if not kind:
            raise web.HTTPNotFound()
        return web.Response(body=data, content_type=kind)

    async def file(self, request):
        """Puts files from his device into the file box he opened. The engine keeps the private copy and deletes it."""
        viewer = next((one for one in self.viewers if one.id == request.headers.get("X-Screen")), None)
        if not viewer or not viewer.box or not viewer.holds():
            raise web.HTTPConflict(text="The file box is no longer open.")
        chrome, box, uploads, paths = viewer.chrome, viewer.box, viewer.context.owner.uploads, []
        from ct_browser_files import UPLOAD_MAX_BYTES
        async for part in await request.multipart():
            if len(paths) == 20:
                raise web.HTTPRequestEntityTooLarge(20, 21, text="Choose up to 20 files.")
            data = bytearray()
            while chunk := await part.read_chunk(2**18):
                data += chunk
                if len(data) > UPLOAD_MAX_BYTES:
                    raise web.HTTPRequestEntityTooLarge(UPLOAD_MAX_BYTES, len(data), text="Files can be up to 25 MB.")
            try:
                paths.append(str(uploads.stage(part.filename, bytes(data))))
            except ValueError as problem:
                raise web.HTTPBadRequest(text=str(problem)) from None
        viewer.box = None
        if not paths or "error" in await chrome.ask("DOM.setFileInputFiles", files=paths, backendNodeId=box) or chrome.reader.done():
            raise web.HTTPConflict(text="The page did not take the file.")
        self.note("Added a file to the page", viewer.context)
        return web.Response(status=204)

    async def download(self, request):
        key = self.conversation(request.match_info["view"])
        context = key and self.core.pool.known(key)
        found = context and next((one for one in context.owner.downloads.since(key, 0) if one["id"] == request.match_info["id"] and one.get("path")), None)
        if not found:
            raise web.HTTPNotFound(text="This file is no longer here.")
        name = urllib.parse.quote(found["name"])
        return web.FileResponse(found["path"], headers={"Content-Type": found["mime"], "Content-Disposition": f"attachment; filename*=UTF-8''{name}"})

    async def icon(self, request):
        """A site's own icon, as Chrome kept it when the site was open. Nothing is asked of the site or of anyone else."""
        host = request.match_info["host"]
        found, at = self.icons.get(host, (None, 0))
        if not found and time.time() - at > 30:
            found = await asyncio.to_thread(site_icon, host, [self.folder(ident) for ident in self.profiles()])
            self.icons[host] = found, time.time()
        if not found:
            return web.Response(status=204)  # The page draws a globe.
        return web.Response(body=found, content_type="image/png", headers={"Cache-Control": "private, max-age=86400"})

    def folder(self, profile: str) -> Path:
        return self.config.state / "legacy-profile" if profile == "legacy" else self.core.pool.root / profile / "chrome"

    async def pdf(self, request):
        """The page as a PDF, as Chrome prints it."""
        key = self.conversation(request.match_info["view"])
        context = key and self.core.pool.known(key)
        if not context or not (tab := context.active_tab()):
            raise web.HTTPNotFound(text="This page is no longer open.")
        try:
            made = await asyncio.wait_for(context.owner.send("Page.printToPDF", {"printBackground": True}, session=tab.session_id), 25)
        except (RuntimeError, OSError, TimeoutError):
            raise web.HTTPConflict(text="Chrome could not make a PDF of this page.") from None
        name = urllib.parse.quote((tab.title[:80].replace("/", " ").strip() or "Page") + ".pdf")
        return web.Response(body=base64.b64decode(made["data"]), content_type="application/pdf", headers={"Content-Disposition": f"attachment; filename*=UTF-8''{name}"})

    # -- what he keeps: favorites and the profiles' icons --

    def kept(self, name: str) -> str:
        row = self.core.db.execute("select value from settings where name=?", (name,)).fetchone()
        return row[0] if row else ""

    def keep(self, name: str, value: str):
        with self.core.db as db:
            db.execute("insert or replace into settings values(?,?)", (name, value))
        self.core.changed()

    def forget(self, key: str):
        self.chosen.pop(key, None)
        self.last.pop(key, None)

    def marks(self) -> list[dict]:
        return json.loads(self.kept("favorites") or json.dumps([{"title": title, "url": url} for title, url in FAVORITES]))

    def mark(self, url: str, title: str):
        if not url.startswith(("http://", "https://")) or not title.strip():
            raise ValueError("This page cannot be a favorite.")
        others = [one for one in self.marks() if one["url"] != url]
        if len(others) >= 60:
            raise ValueError("You already have 60 favorites. Remove one first.")
        self.keep("favorites", json.dumps([*others, {"title": title.strip()[:60], "url": url[:2000]}]))

    def unmark(self, url: str):
        self.keep("favorites", json.dumps([one for one in self.marks() if one["url"] != url]))

    # -- browsers, profiles and names --

    def conversation(self, view: str) -> str | None:
        """The engine's name for a view, if it is open."""
        kind, _, name = view.partition("=")
        if kind == "t":
            return key if (key := MINE + name) in self.mine() else None
        session = next((one for one in self.core.agents.sessions() if one["id"] == name), None) if kind == "s" else None
        return session and f"core:{session['client']}:{name}"

    def mine(self) -> dict:
        """His own tabs: the engine's name -> its browser."""
        return {key: context for instance in list(self.core.pool.instances.values()) for key, context in instance.contexts.items()
                if key.startswith(MINE) and (context.tabs or context.suspended)}

    def views(self) -> dict:
        """Every browser on his list that has a page open: its view -> its browser."""
        agents = {f"s={one['id']}": self.core.pool.known(self.conversation(f"s={one['id']}")) for one in self.core.agents.sessions()}
        mine = {f"t={key.removeprefix(MINE)}": context for key, context in self.mine().items()}
        return {view: context for view, context in {**agents, **mine}.items() if context}

    async def glance(self, context) -> bytes | None:
        """The page as it is now, or None. The engine only makes pictures while a page is used or followed, so
        a page that is neither is followed for a moment. That must not count as using it, or an open list
        would keep every browser awake."""
        if not context.running or context.suspended:
            return self.last.get(context.key)
        old, used = context.frame, context.used_at
        if not context.busy() and (not old or time.time() - old.at > STILL) and (ticket := context.watch_preview()):
            looked = context.used_at
            try:
                async with asyncio.timeout(2):
                    while context.frame in (None, old):
                        await asyncio.sleep(0.05)
            except TimeoutError:
                pass  # The page is loading, or a question is open on it.
            finally:
                context.release_viewer(ticket)
                if context.used_at == looked:
                    context.used_at = used
        if context.frame and front_page(context) != "about:blank":
            self.last[context.key] = context.frame.data
        return context.frame and context.frame.data

    def profiles(self) -> dict[str, str]:
        return {one["id"]: one["name"] for one in self.core.pool.profiles(f"{MINE}0")["profiles"]}

    # Other people on Host Chat have browsers and logins here too. The owner’s screen is about his own.

    def own_logins(self) -> list[dict]:
        mine = self.profiles()
        return [entry for entry in self.core.logins.entries(full=True) if entry["kind"] == "key" or entry["profile"] in mine]

    def own_login(self, ident: str) -> str:
        if not any(entry["id"] == ident for entry in self.own_logins()):
            raise ValueError("That login is no longer here.")
        return ident

    def slow_state(self) -> dict:
        first, usual = self.core.pool.default_profile(f"{MINE}0"), self.core.pool.usual()
        return {"requests": [pick(ask, REQUEST) for ask in self.core.desk.open()], "logins": [pick(entry, LOGIN) for entry in self.own_logins()],
                "profiles": [{"id": ident, "name": name, "icon": self.kept("icon " + ident), "first": ident == first, "usual": ident == usual} for ident, name in sorted(self.profiles().items(), key=lambda one: one[0] != usual)],
                "favorites": self.marks(), "pin": self.pin()}

    def quick_state(self) -> dict:
        mine, titles = [], getattr(self.core.pool, "titles", {})
        for key, context in self.mine().items():
            if context.title:
                titles[key] = context.title
            mine.append({"id": key.removeprefix(MINE), "url": front_page(context), "title": context.title or titles.get(key, ""), "profile": self.core.pool.selected(key),
                         "tabs": [{"id": tab.target_id, "url": tab.url, "title": tab.title[:90], "on": tab is context.active_tab()} for tab in context.tabs]})
        return {"sessions": [pick(one, SESSION) for one in self.core.agents.sessions()], "mine": mine, "paused": bool(self.core.agents.paused)}

    async def let_go(self, context):
        """Agents in this profile may go on, each page at the engine's size again."""
        held = [one for one in context.owner.contexts.values() if one.owner_holds()]
        for one in held:
            one.release_control()
        for viewer in list(self.viewers):
            if viewer.context and viewer.context.owner is context.owner and viewer.chrome and viewer.fitted and not viewer.context.key.startswith(MINE):
                async with viewer.hand:
                    viewer.fitted = False
                    await viewer.unfit()
            viewer.wake.set()
        if held:
            self.note("Gave control back", context)

    def note(self, what: str, context):
        """History for something he did to a page."""
        host = urllib.parse.urlsplit(context.url).hostname or ""
        session = "" if context.key.startswith(MINE) else context.key.split(":", 2)[-1]
        self.core.history.add(ME, what, site=host, profile=self.core.pool.selected(context.key), session=session)
        self.core.changed()

    def record(self, what: str, profile: str = ""):
        self.core.history.add(ME, what, profile=profile)
        self.core.changed()

    def rename(self, profile: str, name: str):
        name = name.strip()
        if not 0 < len(name) <= 60 or not name.isprintable():
            raise ValueError("Use a profile name between 1 and 60 characters.")
        others = {ident: other for ident, other in self.profiles().items() if ident != profile}
        if name in others.values():
            raise ValueError("A profile already has that name.")
        if profile not in self.profiles():
            raise ValueError("Browser profile not found.")
        with self.core.pool.db as db:  # The engine has no rename of its own.
            db.execute("update profiles set name=? where id=?", (name, profile))
        self.record(f"Renamed a profile to {name}", profile)

    async def delete_profile(self, profile: str):
        # The engine moves a deleted profile's browsers to the first profile. An agent must not end up in another one's logins.
        if any(one["profile"] == profile for one in self.core.agents.sessions()):
            raise ValueError("An agent is using this profile. Stop it first.")
        name = self.profiles().get(profile, "")
        for key, context in self.mine().items():
            if self.core.pool.selected(key) == profile:
                await self.core.pool.close_conversation(key)
        await self.core.pool.delete(f"{MINE}0", profile)
        for entry in self.core.logins.entries(profile):
            if entry["profile"] == profile:
                self.core.logins.forget(entry["id"], by=ME)
        self.core.history.release(profile)
        self.record(f"Deleted the profile {name}")

    def hosts(self, text: str) -> list[str]:
        """The sites a key may be sent to."""
        found = [site_of(part).removeprefix("https://") for part in text.replace(",", " ").split()]
        if not found:
            raise ValueError("Enter the sites this key is for.")
        return found
