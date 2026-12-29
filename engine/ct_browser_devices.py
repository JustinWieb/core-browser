"""Device modes: one conversation's browser seen as a desktop, a phone or a TV.

Research means looking at a site the way its audience does, and most of YouTube's audience is on a
phone or a TV, where the site is a different product (m.youtube.com, youtube.com/tv). A device is a
user agent, a layout mode, an input kind and a screen size, set together on every tab of ONE
conversation; the Chrome and the profile underneath are the same, so sign-ins are too.

Pure functions only: what to send, never the sending. ct_browser.ConversationBrowser applies them.
The settings were chosen against real YouTube on 2026-12-09 (Chrome 157): the phone identity is
redirected to m.youtube.com, and every TV identity tried was served the TV app at /tv.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qs, urlparse

DESKTOP, PHONE, TV = "desktop", "phone", "tv"
DEVICES = (DESKTOP, PHONE, TV)

# The screen a device mode starts at. Phone is a Pixel 8 in CSS pixels; TV is the 720p layout
# YouTube's TV app scales from, which the 2x screencast shows at 1440p.
SIZES = {PHONE: (412, 915), TV: (1280, 720)}

# Chrome's own reduced Android user agent: the same engine and version as the Chrome that is
# running, so the parts a site can compare still fit together.
PHONE_USER_AGENT = ("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/{major}.0.0.0 Mobile Safari/537.36")
PHONE_CLIENT_HINTS = {"platform": "Android", "platformVersion": "14.0.0", "architecture": "",
                      "model": "Pixel 8", "mobile": True}
# An LG smart TV (webOS). Not a Samsung one: YouTube's TV app gives a Samsung identity Samsung's
# legacy remote key codes, where 69-74 and 88 are rewind, stop, play, fast-forward, pause and
# Return, so a keyboard's E, F, G, H, J and X never type. LG's remote codes are all above 400.
# TV browsers send no client hints.
TV_USER_AGENT = ("Mozilla/5.0 (Web0S; Linux/SmartTV) AppleWebKit/537.36 (KHTML, like Gecko) "
                 "Chrome/108.0.5359.211 Safari/537.36 WebAppManager")

YOUTUBE_HOSTS = {"youtube.com", "www.youtube.com", "m.youtube.com"}
YOUTUBE_DESKTOP = "https://www.youtube.com/"
YOUTUBE_PHONE = "https://m.youtube.com/"
YOUTUBE_TV = "https://www.youtube.com/tv"
VIDEO_ID = re.compile(r"^[A-Za-z0-9_-]{11}$")


def device_of(value: object) -> str | None:
    """One of the three names, or None. Nothing else reaches the browser."""
    return value if isinstance(value, str) and value in DEVICES else None


def chrome_major(user_agent: str) -> str:
    found = re.search(r"Chrome/(\d{2,4})\.", user_agent or "")
    return found.group(1) if found else "140"


def emulation(device: str, viewport: tuple[int, int], scale: float,
              reported_user_agent: str, desktop_user_agent: str) -> list[tuple[str, dict]]:
    """The CDP commands that make one tab this device, in the order to send them.

    `desktop_user_agent` is what Desktop sends as its override: empty for headed Chrome, which
    removes the override so Chrome reports itself (and its client hints) honestly again.
    """
    phone = device == PHONE
    if phone:
        major = chrome_major(reported_user_agent)
        # Chrome sends only the brands it is given with an override, so name the real ones.
        brands = [{"brand": "Not-A.Brand", "version": "99"}, {"brand": "Chromium", "version": major},
                  {"brand": "Google Chrome", "version": major}]
        agent: dict = {"userAgent": PHONE_USER_AGENT.format(major=major),
                       "userAgentMetadata": {**PHONE_CLIENT_HINTS, "brands": brands}}
    elif device == TV:
        agent = {"userAgent": TV_USER_AGENT}
    else:
        agent = {"userAgent": desktop_user_agent}
    return [
        ("Emulation.setUserAgentOverride", agent),
        ("Emulation.setDeviceMetricsOverride",
         {"width": viewport[0], "height": viewport[1], "deviceScaleFactor": scale, "mobile": phone}),
        # A phone has fingers: pages get touch events, and a dragged mouse scrolls like a thumb.
        ("Emulation.setTouchEmulationEnabled", {"enabled": phone, **({"maxTouchPoints": 5} if phone else {})}),
        ("Emulation.setEmitTouchEventsForMouse",
         {"enabled": phone, **({"configuration": "mobile"} if phone else {})}),
    ]


def device_url(url: str, device: str) -> str | None:
    """Where the active tab should go when the device changes, or None to reload where it is.

    Only YouTube needs moving, because its three products live at three addresses and it does not
    always redirect between them: a desktop browser left on m.youtube.com keeps the phone site, and
    nothing leaves the TV app on its own. A video being watched stays the same video.
    """
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in YOUTUBE_HOSTS:
        return None
    on_tv = parsed.path == "/tv" or parsed.path.startswith("/tv/")
    # The TV app keeps its route in the fragment: /tv#/watch?v=<id>.
    query = parsed.fragment.partition("?")[2] if on_tv else parsed.query
    watching = parsed.fragment.startswith("/watch") if on_tv else parsed.path == "/watch"
    video = (parse_qs(query).get("v") or [""])[0] if watching else ""
    video = video if VIDEO_ID.match(video) else ""
    if device == TV:
        return f"{YOUTUBE_TV}#/watch?v={video}" if video else YOUTUBE_TV
    home = YOUTUBE_PHONE if device == PHONE else YOUTUBE_DESKTOP
    if video:
        return f"{home}watch?v={video}"
    if on_tv:
        return home
    if device == DESKTOP and (parsed.hostname or "").lower() == "m.youtube.com":
        return parsed._replace(netloc="www.youtube.com").geturl()
    return None
