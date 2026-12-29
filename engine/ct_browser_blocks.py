#!/usr/bin/env python3
"""Bot blocks: recognise them, and remember them per browser profile and site.

A profile remembers recently blocked sites. Core can pause and hand control
to the owner when a site requires human verification.

The probe reads the title, the visible text and the hosts of embedded frames and scripts. It never
reads a field value, a cookie or storage. It runs in an isolated world of its own (PROBE_WORLD), so
the page's own script cannot replace the DOM functions it calls to fake or hide a block.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import sqlite3
import stat
import time
from pathlib import Path
from urllib.parse import urlsplit

log = logging.getLogger("ct_browser_blocks")

# How long a recorded block stops a new browser_open of the same site in the same profile.
COOL_OFF_S = 6 * 3600
# A page with less readable text than this proves nothing about getting through (it may be loading).
READABLE_TEXT = 200
# Pages with more text than this are ordinary pages even if they mention a captcha somewhere.
SHORT_PAGE = 1500
# Cloudflare's "Just a moment" interstitial usually resolves itself in a few seconds.
SETTLE_CHALLENGE_S = 8.0
# A block page whose body has not been drawn yet gets this long to show what it asks for.
DRAW_BLOCK_S = 4.0

# The isolated world the probe runs in: the page shares the DOM with it, never its JavaScript.
PROBE_WORLD = "__ct_block_probe"

TAKE_CONTROL = "ask the user to select Open browser, then Take control, and get past the check themselves; wait for them to say they are through"

# Read-only. Never reads a field value, a cookie or storage: only the title, visible text (capped),
# the hosts of embedded frames/scripts, and whether a few vendor challenge elements exist.
PROBE_SCRIPT = r"""
(function () {
  var q = function (s) { try { return !!document.querySelector(s); } catch (e) { return false; } };
  var hosts = [];
  document.querySelectorAll('iframe[src],script[src]').forEach(function (e) {
    if (hosts.length >= 40) return;
    try {
      var u = new URL(e.getAttribute('src'), location.href);
      var h = u.hostname + (u.pathname.indexOf('_Incapsula_Resource') >= 0 ? '/_Incapsula_Resource' : '');
      if (hosts.indexOf(h) < 0) hosts.push(h);
    } catch (x) {}
  });
  return JSON.stringify({
    url: location.href, title: String(document.title || '').slice(0, 200),
    text: String((document.body && document.body.innerText) || '').slice(0, 3000), hosts: hosts,
    markers: {
      px: q('#px-captcha,#px-captcha-wrapper,#px-block-form-wrapper'),
      cf: q('#challenge-form,#challenge-stage,#challenge-running,#cf-challenge-running,#challenge-error-text'),
      akamai: q('#sec-if-cpt-container,#sec-cpt-if,#sec-text-container'),
      imperva: q('iframe[src*="_Incapsula_Resource"]')
    }
  });
})()
"""

# Which element is a bot check's own control, for the snapshot, the ref resolver and the action
# fingerprint (one definition, inserted into each). PerimeterX draws its Press & Hold button in a
# closed shadow root under #px-captcha, so that element is the control a person presses; the other
# vendors draw theirs in a frame from their own host. Such an element is given the role "button",
# and a name when it has none, so a snapshot can print a ref the one permitted browser_hold can aim
# at. A page faking one gains nothing: a button ref is still pressed only with the owner's approval.
CHALLENGE_CONTROL_JS = r"""
function ctChallengeOf(el) {
  try {
    if (!el || el.nodeType !== 1) return '';
    if (el.id === 'px-captcha') return 'px';
    if (el.tagName !== 'IFRAME') return '';
    if (el.parentElement && el.parentElement.closest('#px-captcha')) return '';
    if (el.id === 'sec-cpt-if') return 'akamai';
    var src = el.getAttribute('src') || '';
    if (src.indexOf('_Incapsula_Resource') >= 0) return 'imperva';
    var parsed = new URL(src, el.ownerDocument.baseURI);
    var host = parsed.hostname.toLowerCase();
    var on = function (s) { return host === s || host.slice(-(s.length + 1)) === '.' + s; };
    if (on('captcha.px-cdn.net') || on('captcha.px-cloud.net') || on('captcha.perimeterx.net')) return 'px';
    if (on('challenges.cloudflare.com')) return 'cf';
    if (on('captcha-delivery.com')) return 'datadome';
    // reCAPTCHA and hCaptcha frames, by their own host (and reCAPTCHA's path on google.com). The
    // invisible reCAPTCHA badge asks nothing of a person, so it is not a check.
    if (src.indexOf('size=invisible') >= 0) return '';
    if ((host === 'www.google.com' || host === 'google.com' || on('recaptcha.net')) && parsed.pathname.indexOf('/recaptcha/') === 0) return 'recaptcha';
    if (on('hcaptcha.com')) return 'hcaptcha';
  } catch (err) {}
  return '';
}
function ctChallengeName(kind) { return kind === 'px' ? 'Press & Hold human check' : kind ? 'Human check' : ''; }
// The vendor signed into an approval's fingerprint: only a challenge that goes nowhere by itself.
// One inside a link, button, form or label, or carrying its own handler or target, would press or
// follow that too, so it signs '' and a Full access chat cards it like a click (floor.ts heldCheck).
function ctLoneChallenge(el, kind) {
  if (!kind) return '';
  try {
    if (el.hasAttribute('href') || el.hasAttribute('onclick') || el.hasAttribute('form')) return '';
    var up = el.parentElement;
    if (up && up.closest('a[href],area[href],button,form,label,summary,[onclick],[role=button],[role=link],[role=menuitem],[role=option],[role=tab],[contenteditable]')) return '';
  } catch (err) { return ''; }
  return kind;
}
"""

# The bot-check box browser_check_look shows the model and browser_check_click/drag act inside
# The one exception to "frames never enter model context". It is found by
# structure only (ctChallengeOf): #px-captcha on its own, or a vendor's challenge frame. A frame may
# sit inside a form or a link: input inside a frame is that frame's document's and never reaches the
# page's own controls. A div must stand alone (ctLoneChallenge), and a point in it must not land on
# a link, button, field or handler the page put inside it. The largest visible box wins (reCAPTCHA's
# picture grid over its checkbox). Runs in an isolated world, so page script cannot fake what it reads.
# CHECK_ARGS is {"scroll": bool, "points": [[x, y], ...]} with points relative to the box.
CHECK_BOX_SCRIPT = r"""
(function (args) {
CHALLENGE
  var best = null;
  var found = document.querySelectorAll('#px-captcha, iframe');
  for (var i = 0; i < found.length && i < 200; i++) {
    var el = found[i], kind = ctChallengeOf(el);
    if (!kind || (el.tagName !== 'IFRAME' && !ctLoneChallenge(el, kind))) continue;
    var style = getComputedStyle(el), box = el.getBoundingClientRect();
    if (style.visibility === 'hidden' || style.display === 'none' || Number(style.opacity) < 0.1) continue;
    if (el.closest('[hidden], [aria-hidden="true"]') && el.tagName !== 'IFRAME') continue;
    // Too small to show anything, or parked off the page (a hidden picture grid waiting its turn).
    if (box.width < 20 || box.height < 12 || box.right + scrollX <= 0 || box.bottom + scrollY <= 0) continue;
    if (!best || box.width * box.height > best.area) best = {el: el, kind: kind, area: box.width * box.height};
  }
  if (!best) return JSON.stringify({none: true, url: location.href});
  var el = best.el, box = el.getBoundingClientRect();
  var inView = function (b) { return b.left >= 0 && b.top >= 0 && b.right <= innerWidth && b.bottom <= innerHeight; };
  if (args.scroll && !inView(box)) { try { el.scrollIntoView({block: 'center', inline: 'center'}); } catch (err) {} box = el.getBoundingClientRect(); }
  var risky = 'a[href],area[href],button,input,select,textarea,label,summary,form,[onclick],[role=button],[role=link],[role=menuitem],[role=checkbox],[contenteditable]';
  var hits = (args.points || []).slice(0, 2).map(function (p) {
    var x = box.left + p[0], y = box.top + p[1];
    if (!(p[0] >= 0 && p[1] >= 0 && p[0] < box.width && p[1] < box.height)) return 'outside';
    if (x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) return 'offscreen';
    var hit = document.elementFromPoint(x, y);
    if (hit === el) return 'ok';
    if (!hit || el.tagName === 'IFRAME' || !el.contains(hit)) return 'covered';
    for (var n = hit; n && n !== el; n = n.parentElement) { if (n.matches(risky)) return 'control'; }
    return 'ok';
  });
  return JSON.stringify({kind: best.kind, url: location.href, x: box.left, y: box.top, width: box.width, height: box.height,
    inView: inView(box), pageX: (visualViewport && visualViewport.pageLeft) || scrollX, pageY: (visualViewport && visualViewport.pageTop) || scrollY,
    dpr: devicePixelRatio || 1, hits: hits});
})(CHECK_ARGS)
""".replace("CHALLENGE", CHALLENGE_CONTROL_JS.strip())
CHECK_BOX_WORLD = "__ct_check_box"
# Tries one conversation gets at one site's check with the look-and-act tools, and the clicks or
# drags one try may make (a picture grid and its Verify button).
CHECK_TRIES = 2
CHECK_ACTIONS = 10


def check_box_script(*, scroll: bool = False, points: list | None = None) -> str:
    return CHECK_BOX_SCRIPT.replace("CHECK_ARGS", json.dumps({"scroll": bool(scroll), "points": points or []}))


VENDORS = {
    "perimeterx": "PerimeterX (HUMAN)",
    "cloudflare": "Cloudflare",
    "datadome": "DataDome",
    "akamai": "Akamai",
    "imperva": "Imperva",
    "unknown": "an unidentified bot check",
    "recaptcha": "Google reCAPTCHA",
    "hcaptcha": "hCaptcha",
}

# The vendor each structural check kind (ctChallengeOf) belongs to.
CHECK_KINDS = {"px": "perimeterx", "cf": "cloudflare", "datadome": "datadome", "akamai": "akamai",
               "imperva": "imperva", "recaptcha": "recaptcha", "hcaptcha": "hcaptcha"}

_TWO_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp",
    "com.br", "com.mx", "co.in", "co.za", "com.sg", "com.tr", "com.cn", "com.hk", "co.kr", "com.ar",
}

_HOLD = re.compile(r"press\s*(?:&|and|&amp;)\s*hold", re.I)
_GENERIC_CHALLENGE = re.compile(
    r"verify (?:that )?you are (?:a )?human|are you a (?:robot|human)|unusual traffic from your computer"
    r"|please complete the security check|confirm you are (?:a )?human|human verification", re.I)


def _clean(value: object, limit: int) -> str:
    return " ".join(str(value or "").split())[:limit]


def site_of(url: object) -> str | None:
    """The site a block belongs to: the registrable part of the host, so www.example.com and
    example.com are one site. An approximation without the public suffix list, good enough to key
    a cool-off; an IP literal is its own site."""
    if not isinstance(url, str) or not url:
        return None
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    if not host or not re.fullmatch(r"[a-z0-9.\-]{1,253}", host):
        return None
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = [one for one in host.split(".") if one]
    if len(labels) < 2:
        return None
    keep = 3 if len(labels) >= 3 and ".".join(labels[-2:]) in _TWO_PART_SUFFIXES else 2
    return ".".join(labels[-keep:])


def on_site(host: str, site: str) -> bool:
    host = host.lower().lstrip(".")
    return host == site or host.endswith("." + site)


def classify(probe: object) -> dict | None:
    """{"kind": "denied" | "hold" | "challenge", "vendor": ...} for a bot block, else None.

    `denied` is a refusal with nothing to press; `hold` is a press-and-hold human check; `challenge`
    is any other human check. Ordinary pages that merely mention a captcha are not blocks: generic
    wording counts only on a short page or in the title.
    """
    if not isinstance(probe, dict):
        return None
    title = _clean(probe.get("title"), 200).lower()
    text = _clean(probe.get("text"), 3000)
    lower = text.lower()
    markers = probe.get("markers") if isinstance(probe.get("markers"), dict) else {}
    hosts = [str(h).lower() for h in probe.get("hosts") or [] if isinstance(h, str)][:40]
    short = len(text) < SHORT_PAGE

    def host_has(*suffixes: str) -> bool:
        return any(h.split("/")[0] == s or h.split("/")[0].endswith("." + s) for h in hosts for s in suffixes)

    # PerimeterX / HUMAN. Its block page is titled "Access to this page has been denied" and usually
    # carries a "Press & Hold" button in #px-captcha. Its sensor script loads on normal pages too, so
    # only its captcha host or element counts, never the sensor alone.
    px_denied = "access to this page has been denied" in title or (short and "access to this page has been denied" in lower)
    px_element = markers.get("px") is True or host_has("captcha.px-cdn.net", "captcha.px-cloud.net", "captcha.perimeterx.net")
    if px_denied or px_element:
        hold = px_element or bool(_HOLD.search(text))
        return {"kind": "hold" if hold else "denied", "vendor": "perimeterx"}

    # Cloudflare: the "Just a moment" interstitial, Turnstile/managed challenge, or a firewall block.
    if ("cloudflare to restrict access" in title or (short and ("sorry, you have been blocked" in lower or "error 1020" in lower)
            and ("cloudflare" in lower or title.startswith("attention required")))):
        return {"kind": "denied", "vendor": "cloudflare"}
    if (title.startswith("just a moment") or title.startswith("attention required") or markers.get("cf") is True
            or (short and ("checking your browser before accessing" in lower
                           or "needs to review the security of your connection" in lower
                           or "verify you are human by completing the action below" in lower))):
        return {"kind": "challenge", "vendor": "cloudflare"}

    # DataDome draws its captcha or block in a frame from captcha-delivery.com.
    if host_has("captcha-delivery.com"):
        return {"kind": "challenge", "vendor": "datadome"}

    # Akamai Bot Manager: an "Access Denied ... Reference #" page, or its sec-cpt challenge.
    if (title == "access denied" and "you don't have permission to access" in lower) or (short and "reference #" in lower and "access denied" in lower):
        return {"kind": "denied", "vendor": "akamai"}
    if markers.get("akamai") is True:
        return {"kind": "challenge", "vendor": "akamai"}

    # Imperva / Incapsula.
    if "incapsula incident id" in lower or (short and "request unsuccessful" in lower and "incapsula" in lower):
        return {"kind": "denied", "vendor": "imperva"}
    if markers.get("imperva") is True or any(h.endswith("/_incapsula_resource") for h in hosts):
        return {"kind": "challenge", "vendor": "imperva"}

    # Anything else that plainly asks for a human, on a page with little else on it.
    if _GENERIC_CHALLENGE.search(title) or (short and _GENERIC_CHALLENGE.search(text)):
        return {"kind": "hold" if _HOLD.search(text) else "challenge", "vendor": "unknown"}
    if short and title in {"access denied", "403 forbidden", "forbidden"}:
        return {"kind": "denied", "vendor": "unknown"}
    return None


def readable(probe: object) -> bool:
    """True when the page shows enough ordinary text to count as having got through."""
    return isinstance(probe, dict) and len(_clean(probe.get("text"), 3000)) >= READABLE_TEXT


def settles_by_itself(verdict: dict | None, probe: object) -> bool:
    """Cloudflare's "Just a moment" interstitial often passes on its own after a few seconds."""
    if not verdict or verdict.get("vendor") != "cloudflare" or verdict.get("kind") != "challenge" or not isinstance(probe, dict):
        return False
    return _clean(probe.get("title"), 200).lower().startswith("just a moment")


def still_drawing(verdict: dict | None, probe: object) -> bool:
    """A block page that has not drawn its body yet. PerimeterX's denial page paints its title first
    and its Press & Hold button a moment later, so an early read says "denied"."""
    return (bool(verdict) and verdict.get("kind") == "denied" and isinstance(probe, dict)
            and len(_clean(probe.get("text"), 3000)) < 20)


# Holds one conversation may try on one site's press-and-hold check before asking the person.
# Keep trying, change approach, and only hand over once that is used up.
HOLD_BUDGET = 4


def next_step(kind: str, ref: str | None = None, vendor: str | None = None, holds_left: int | None = None,
              checks_left: int | None = None) -> str:
    left = HOLD_BUDGET if holds_left is None else max(0, holds_left)
    if kind == "denied" and vendor == "perimeterx":
        # PerimeterX titles its page "Access to this page has been denied" before it draws the Press &
        # Hold button, sometimes after the settle window: keep looking.
        return ("Its Press & Hold button may still be drawing: call browser_wait for about 5 seconds and browser_snapshot "
                "again, up to 3 times. If a hold control appears, follow the Bot check line. If it never does, browser_open "
                f"the site's home page once and look for the check there. If none of that works, {TAKE_CONTROL}.")
    if kind == "hold":
        if left <= 0:
            return f"The press-and-hold has been tried {HOLD_BUDGET} times in this chat. Stop now and {TAKE_CONTROL}."
        target = f"call browser_hold with ref {ref}" if ref else "take a fresh browser_snapshot and call browser_hold on the hold control"
        return (f"Get through it yourself: {target} for about 10 seconds, with a reason; the tool waits for the check's answer. "
                "If it is still there, keep going: browser_wait about 10 seconds, then hold again for longer (12, then 15 seconds). "
                "If the button stops appearing, browser_open the site's home page and try its check there. "
                f"{left} hold{'s' if left != 1 else ''} left on this site in this chat; ask the user only when they are used up, "
                f"then {TAKE_CONTROL}.")
    if kind == "denied":
        return ("Stop. Do not reload, re-open or retry this site, and do not try it in another chat or with another tool: "
                f"every retry makes the block last longer. Tell the user the site blocked the automated browser, and {TAKE_CONTROL}.")
    tries = CHECK_TRIES if checks_left is None else max(0, checks_left)
    if tries <= 0:
        return (f"The check has been tried {CHECK_TRIES} times in this chat. Do not reload or retry; stop now and {TAKE_CONTROL}.")
    return ("Try it yourself: call browser_check_look to see the check, then browser_check_click (a checkbox, pictures, "
            "a Verify button) or browser_check_drag (a slider) at points in that image, with a reason. If the look finds no "
            "box, browser_wait about 5 seconds and browser_snapshot: it may pass by itself. Do not reload. "
            f"{tries} tr{'ies' if tries != 1 else 'y'} left on this site in this chat; when they are used up, {TAKE_CONTROL}.")


def block_result(verdict: dict, site: str | None, url: str, ref: str | None = None, holds_left: int | None = None,
                 checks_left: int | None = None) -> dict:
    """The structured answer the model gets when the page it is on is a bot block. `ref` is the
    snapshot ref of the check's own control, when the page draws one (#px-captcha)."""
    kind = verdict.get("kind") or "challenge"
    vendor = verdict.get("vendor") or "unknown"
    label = {"denied": "refused this browser", "hold": "is showing a press-and-hold human check",
             "challenge": "is showing a human-verification check"}.get(kind, "is showing a bot check")
    return {"blocked": True, "kind": kind, "vendor": VENDORS.get(vendor, VENDORS["unknown"]), "site": site or "",
            "url": _clean(url, 300), "message": f"{site or 'This site'} {label} ({VENDORS.get(vendor, VENDORS['unknown'])}).",
            "next": next_step(kind, ref, vendor, holds_left, checks_left)}


def recent_result(site: str, entry: dict, now: float | None = None) -> dict:
    """The answer to browser_open of a site this profile was blocked on recently. Nothing was loaded."""
    now = time.time() if now is None else now
    minutes = max(1, int((float(entry.get("at") or now) + COOL_OFF_S - now) // 60))
    return {"blocked": True, "recently": True, "opened": False, "site": site, "kind": entry.get("kind") or "denied",
            "vendor": VENDORS.get(str(entry.get("vendor")), VENDORS["unknown"]),
            "message": (f"{site} blocked this browser profile recently, so it was not opened again "
                        f"(the hold lifts in about {minutes} minutes, or once the user gets through with Take control or an approved hold)."),
            "next": ("Do not retry, and do not try in another chat. Tell the user the site blocked the automated browser, "
                     f"and {TAKE_CONTROL}. Once a page of the site shows normally after that, browser_open works again.")}


def snapshot_note(verdict: dict, site: str | None, refs: list[str] | None = None, holds_left: int | None = None,
                  checks_left: int | None = None) -> str:
    """The line a snapshot ends with when its page is a bot block. Kept off the first lines,
    which callers parse as the page address. It names the check's control by its ref, so the one
    permitted press-and-hold can be aimed at it."""
    ref = refs[0] if refs else None
    result = block_result(verdict, site, "", ref, holds_left, checks_left)
    # A challenge is worked with browser_check_look, not a ref; a denial names its control, if any.
    control = f" The check's control is {ref}." if ref and verdict.get("kind") == "denied" else ""
    return f"\nBot check: {result['message']}{control} {result['next']}"


def owner_passed(owner, entry: dict | None) -> bool:
    """Whether the owner took control of this profile, or approved a browser_hold in it, after the
    block was recorded. Only then does a page that reads normally count as having got through. In
    memory only: after a worker restart a block waits for the next Take control, approved hold or
    cool-off, which errs on the safe side."""
    if not entry:
        return False
    try:
        vouched = max(float(getattr(owner, "owner_control_at", 0.0) or 0.0),
                      float(getattr(owner, "approved_hold_at", 0.0) or 0.0))
        return vouched > float(entry.get("at") or 0.0)
    except (TypeError, ValueError):
        return False


class BlockMemory:
    """Recent blocks for one browser profile, by site. A small private SQLite file beside the profile."""

    def __init__(self, path: Path, clock=time.time) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.is_symlink():
            raise ValueError("Browser block storage cannot be a symlink.")
        self.db = sqlite3.connect(path)
        path.chmod(0o600)
        self.clock = clock
        self.db.execute("create table if not exists blocks (site text primary key, kind text not null, vendor text not null,"
                        " at real not null, count integer not null default 1)")

    def record(self, site: str, kind: str, vendor: str) -> None:
        with self.db:
            self.db.execute("insert into blocks(site,kind,vendor,at,count) values(?,?,?,?,1) on conflict(site) do update set"
                            " kind=excluded.kind, vendor=excluded.vendor, at=excluded.at, count=blocks.count+1",
                            (site, kind, vendor, self.clock()))

    def active(self, site: str) -> dict | None:
        row = self.db.execute("select kind,vendor,at,count from blocks where site=?", (site,)).fetchone()
        if not row:
            return None
        if self.clock() - row[2] >= COOL_OFF_S:
            self.clear(site)
            return None
        return {"kind": row[0], "vendor": row[1], "at": row[2], "count": row[3]}

    def clear(self, site: str) -> bool:
        with self.db:
            return self.db.execute("delete from blocks where site=?", (site,)).rowcount > 0

    def entries(self) -> list[dict]:
        cutoff = self.clock() - COOL_OFF_S
        rows = self.db.execute("select site,kind,vendor,at,count from blocks where at>? order by at desc limit 200", (cutoff,)).fetchall()
        return [{"site": s, "kind": k, "vendor": VENDORS.get(v, VENDORS["unknown"]), "at": a, "until": a + COOL_OFF_S, "count": c}
                for s, k, v, a, c in rows]


def memory_for(owner) -> BlockMemory | None:
    """The block memory of the profile a conversation's browser belongs to, made on first use.

    A per-profile browser keeps it beside its Chrome profile (`browser-profiles/<id>/blocks.sqlite`);
    the legacy profile keeps `legacy-blocks.sqlite` beside `legacy-profile/`. Without storage there is
    no memory and detection still works; a broken store never stops the browser.
    """
    if owner is None or isinstance(owner, bool):
        return None
    found = getattr(owner, "_ct_block_memory", None)
    if isinstance(found, BlockMemory):
        return found
    profile = getattr(owner, "profile", None)
    if not isinstance(profile, Path):
        return None
    managed = getattr(owner, "ident", None) not in (None, "legacy")
    path = profile.parent / ("blocks.sqlite" if managed else "legacy-blocks.sqlite")
    try:
        info = profile.parent.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != os.getuid():
            return None
        memory = BlockMemory(path)
    except (OSError, ValueError, sqlite3.Error) as err:
        log.warning("Browser block memory is unavailable: %s", type(err).__name__)
        return None
    try:
        owner._ct_block_memory = memory
    except AttributeError:
        pass
    return memory


def cookies_for_site(cookies: object, site: str) -> list[dict]:
    """The cookies of exactly one site (its own host and subdomains), as Network.deleteCookies
    arguments. Never another site's: example.com does not match notexample.com."""
    found = []
    for cookie in cookies if isinstance(cookies, list) else []:
        if not isinstance(cookie, dict):
            continue
        domain = str(cookie.get("domain") or "")
        name = cookie.get("name")
        if isinstance(name, str) and domain and on_site(domain, site):
            found.append({"name": name, "domain": domain, "path": str(cookie.get("path") or "/")})
    return found


# What "Clear data for <site>" removes besides cookies, per origin (CDP Storage.clearDataForOrigin).
SITE_STORAGE_TYPES = "local_storage,indexeddb,cache_storage,service_workers,file_systems,shared_storage,storage_buckets"
SITE_ORIGINS_MAX = 64
_IDB_DIR = re.compile(r"^(https?)_([a-z0-9.\-]{1,253})_(\d{1,5})\.indexeddb\.(?:leveldb|blob)$")


def site_origins(site: str, urls: object = (), cookies: object = (), storage_dirs: object = ()) -> list[str]:
    """Every web origin of exactly one site this profile is known to hold data for: its open and
    recent pages and workers, its cookies' hosts, its IndexedDB folders on disk, and the site itself
    (with www.), each over https and http. Never another site's (on_site), at most SITE_ORIGINS_MAX."""
    found: list[str] = []

    def add(scheme: str, host: str, port: int | None = None) -> None:
        host = host.lower().lstrip(".").rstrip(".")
        if scheme not in {"https", "http"} or not host or not on_site(host, site):
            return
        default = 443 if scheme == "https" else 80
        origin = f"{scheme}://{host}" + (f":{port}" if port and port != default else "")
        if origin not in found and len(found) < SITE_ORIGINS_MAX:
            found.append(origin)

    for host in (site, f"www.{site}"):
        add("https", host)
        add("http", host)
    for url in urls if isinstance(urls, (list, tuple, set)) else []:
        try:
            parts = urlsplit(url) if isinstance(url, str) else None
            if parts and parts.hostname:
                add(parts.scheme, parts.hostname, parts.port)
        except ValueError:
            continue
    for cookie in cookies if isinstance(cookies, list) else []:
        domain = str(cookie.get("domain") or "") if isinstance(cookie, dict) else ""
        add("https", domain)
        add("http", domain)
    for name in storage_dirs if isinstance(storage_dirs, (list, tuple, set)) else []:
        match = _IDB_DIR.match(str(name))
        if match:
            add(match.group(1), match.group(2), int(match.group(3)) or None)
    return found


async def clear_site(owner, tab, site: str, *, storage: bool) -> dict:
    """Delete one site's cookies in this browser profile and, with `storage`, its stored data
    (SITE_STORAGE_TYPES) for every origin of the site the profile shows it holds (site_origins).
    The caller has checked that the owner asked and that Chat is not mid-action. Never another
    site's data, and never the HTTP cache, which Chrome keeps for every site together."""
    cookies = (await owner.send("Storage.getCookies")).get("cookies") or []
    doomed = cookies_for_site(cookies, site)
    for cookie in doomed:
        await owner.send("Network.deleteCookies", cookie, session=tab.session_id)
    answer = {"cleared": len(doomed)}
    if not storage:
        return answer
    urls = [url for one in getattr(owner, "contexts", {}).values()
            for url in [*(page.url for page in getattr(one, "tabs", [])), *getattr(one, "recent", [])]]
    try:
        targets = (await owner.send("Target.getTargets")).get("targetInfos") or []
        urls += [str(one.get("url") or "") for one in targets if isinstance(one, dict)]
    except Exception:
        pass
    try:
        stored = [one.name for one in (Path(owner.profile) / "Default" / "IndexedDB").iterdir()]
    except (OSError, TypeError):
        stored = []
    origins = site_origins(site, urls, cookies, stored)
    for origin in origins:
        # Sent on a page session: Chrome answers this on the browser session with "Internal error".
        # Clearing an origin still applies profile-wide, whatever page the tab is on.
        await owner.send("Storage.clearDataForOrigin", {"origin": origin, "storageTypes": SITE_STORAGE_TYPES}, session=tab.session_id)
    answer["origins"] = len(origins)
    return answer


def dumps(value: dict) -> str:
    return json.dumps(value, ensure_ascii=False)
