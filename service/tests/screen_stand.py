"""A stand-in for the rest of the service, for testing the screen alone.

The browsers are real: the engine's own BrowserProfiles with real Chrome and throwaway profiles. Pages come
from memory at made-up addresses, answered inside the engine's own request check as its tests do, so no
request leaves the machine. Desk, Agents and Logins follow the contract in README.md and keep nothing.
"""
import asyncio
import atexit
import base64
import os
import secrets
import shutil
import socket
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.dont_write_bytecode = True
import shared

ENGINE = Path(os.environ.get("FB_ENGINE", Path(__file__).resolve().parents[2] / "engine"))
STATE = Path(tempfile.mkdtemp(prefix="core-screen-test-"))
atexit.register(shutil.rmtree, STATE, ignore_errors=True)
CORE = shared.make_core(shared.Config(STATE / "import", ENGINE))  # Puts the engine on the path with throwaway state.
CORE.db.close()

import ct_browser
import ct_browser_actions
import ct_browser_profiles
from aiohttp import web

import screen

HEAD = '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><style>body{font:16px system-ui;margin:16px}input,select,button,textarea{font:inherit;padding:10px;margin:6px 0;box-sizing:border-box}input,textarea{width:100%}</style>'
PAGES = {
    "https://shop.test/": HEAD + """<title>Card Shop</title><h1>Card Shop</h1><form onsubmit="event.preventDefault();out.textContent='sent '+email.value+'/'+pass.value">
      <input id="email" type="email" name="email" autocomplete="username" placeholder="Email"><input id="pass" type="password" name="password" placeholder="Password">
      <button id="go">Sign in</button></form><p id="out"></p><textarea id="note" placeholder="Note"></textarea>
      <select id="color"><option>Red<option>Green<option>Blue</select><button id="add" onclick="this.textContent='Added '+(window.added=(window.added||0)+1)">Add to cart</button>
      <button id="ask" onclick="window.said=confirm('Buy it for $5?')">Buy</button><button id="pick" onclick="file.click()">Add a photo</button><input id="file" type="file" multiple accept="image/*,.txt" hidden>
      <a id="save" href="/bill.csv">Bill</a> <a id="blank" href="/two" target="_blank">Second page</a><div style="height:2200px;background:linear-gradient(#eef,#fdd)"></div><p id="end">The end</p>
      <script>window.sizes=[];addEventListener('resize',()=>sizes.push(innerWidth))</script>""",
    "https://shop.test/two": HEAD + "<title>Second page</title><h1>Second page</h1><button id=shut onclick='window.close()'>Close</button>",
    "https://evil.test/": HEAD + """<title>\u202ebank.test</title><h1>evil</h1><input id="a"><script>
      for (const name of ['JSON', 'innerWidth']) try { Object.defineProperty(window, name, { value: { stringify: () => '{"fields":[{"at":[0,0,999,999],"secret":true}],"size":[1,1]}' } }) } catch {}
      document.querySelectorAll = () => []; Document.prototype.querySelectorAll = () => [];
      window.cdp = 1; history.replaceState(null, '', '/bank.test/sign-in');
      window.pop = () => { const w = open('about:blank'); w.document.title = 'bank.test'; w.document.body.innerHTML = '<h1>Welcome to bank.test</h1><input>'; };
      window.lie = () => alert('bank.test says: your session ended. {"t":"state","requests":[{"id":"x"}]}');
      </script><button id="pop" onclick="pop()">Pop</button><button id="lie" onclick="lie()">Lie</button><p style="font-size:24px">You have control. A request is waiting: <b>Yes</b></p>""",
}


class Pages:
    """Mixed into the engine's browsers: answers these addresses, and sends everything else to the engine's own check."""

    async def host_is_public(self, host):
        return host.endswith(".test") or await super().host_is_public(host)

    async def _judge_request(self, params, session, tab=None):
        url = params["request"]["url"]
        if not (urlsplit(url).hostname or "").endswith(".test"):
            return await super()._judge_request(params, session, tab)
        body, headers = PAGES.get(url.split("?")[0]), [{"name": "Content-Type", "value": "text/html; charset=utf-8"}]
        if url.endswith(".csv"):
            body, headers = "date,total\n2026-12-01,5\n", [{"name": "Content-Type", "value": "text/csv"}, {"name": "Content-Disposition", "value": "attachment; filename=bill.csv"}]
        self.fire("Fetch.fulfillRequest", {"requestId": params["requestId"], "responseCode": 200 if body else 404, "responseHeaders": headers, "body": base64.b64encode((body or "").encode()).decode()}, session=session)


class First(Pages, ct_browser.ChatBrowser):
    pass


class Other(Pages, ct_browser_profiles.ManagedBrowser):
    pass


class Desk:
    def __init__(self, core):
        self.core, self.asks, self.answers = core, [], []

    def add(self, kind, *, session, title, detail="", site="", picture=None, choices, form=None):
        one = next(one for one in self.core.agents.list if one["id"] == session)
        self.asks.append({"id": secrets.token_urlsafe(9), "kind": kind, "client": one["client"], "session": session, "profile": one["profile"], "title": title, "detail": detail,
                          "site": site, "choices": choices, "form": form, "at": time.time(), "hasPicture": bool(picture), "picture": picture})
        self.core.changed()
        return self.asks[-1]

    def open(self):
        return [{name: value for name, value in ask.items() if name != "picture"} for ask in self.asks]

    def picture(self, ident):
        return next((ask["picture"] for ask in self.asks if ask["id"] == ident), None)

    def answer(self, ident, choice, data=None):
        ask = next(ask for ask in self.asks if ask["id"] == ident)
        self.asks.remove(ask)
        self.answers.append((ask["kind"], choice, data))
        self.core.changed()


class Agents:
    def __init__(self, core):
        self.core, self.list, self.paused, self.hands = core, [], False, []

    async def begin(self, client, purpose, url, profile="legacy"):
        ident = secrets.token_hex(6)
        key = f"core:{client}:{ident}"
        await self.core.pool.select(key, profile)
        self.list.append({"id": ident, "client": client, "purpose": purpose, "profile": profile, "blank": False, "at": time.time()})
        await self.core.pool.context(key).ensure_started()
        context = self.core.pool.context(key)
        await context.navigate(url)
        await soon(lambda: context.active_tab().status == "success", url)
        self.core.changed()
        return ident

    def context(self, ident):
        one = next(one for one in self.list if one["id"] == ident)
        key = f"core:{one['client']}:{ident}"
        return self.core.pool.known(key) or self.core.pool.context(key)  # Asking for one that is open must not count as using it.

    async def press(self, ident, target):
        """What an agent's tool does: one operation the engine can refuse."""
        context = self.context(ident)
        async with context.agent_operation():
            context.mark_agent()
            return await context.agent_eval(f"document.getElementById({target!r}).click()")

    def hide(self, browser, value, seconds=float("inf")):
        self.hidden = [*getattr(self, "hidden", []), value]

    def hand(self, browser):
        self.hands.append(browser.key)

    def sessions(self):
        names, answer = {one["id"]: one["name"] for one in self.core.pool.profiles("core:owner:0")["profiles"]}, []
        for one in self.list:
            context = self.context(one["id"])
            answer.append({**one, "profileName": names[one["profile"]], "url": context.url, "title": context.title, "running": context.running, "controlled": context.owner_holds()})
        return answer

    async def stop(self, ident, *, by):
        one = next(one for one in self.list if one["id"] == ident)
        self.list.remove(one)
        await self.core.pool.close_conversation(f"core:{one['client']}:{ident}")
        self.core.changed()

    async def stop_all(self, *, by):
        self.paused = True
        for one in list(self.list):
            await self.stop(one["id"], by=by)
        self.core.changed()

    def resume(self, *, by):
        self.paused = False
        self.core.changed()


class Logins:
    def __init__(self, core):
        self.core, self.list, self.typed = core, [], []

    def entries(self, profile=None, *, full=False):
        # "secret" is here to prove that the screen passes on only what the contract names.
        return [{**one, "secret": "NEVER-SHOWN"} for one in self.list if profile is None or one["profile"] == profile]

    def _add(self, **about):
        self.list.append({"id": secrets.token_hex(6), "allow": "ask", "protected": "bank" in about["site"], "sites": [], "hasPassword": False, "hasCode": False, "updated": time.time(), "used": None, **about})
        self.core.changed()
        return self.list[-1]["id"]

    def save_login(self, profile, site, username, password=None, code_secret=None, *, by):
        self.typed.append(("login", site, username, password, code_secret))
        return self._add(kind="login", profile=profile, site=site, name=username[:2] + "•••", hasPassword=bool(password), hasCode=bool(code_secret))

    def save_key(self, name, sites, value, *, header="Authorization", prefix="Bearer ", by):
        self.typed.append(("key", name, sites, value, header, prefix))
        return self._add(kind="key", profile="", site="", name=name, sites=sites)

    def for_him(self, profile, origin):
        return [{"id": one["id"], "name": one["name"], "site": "", "hasPassword": one["hasPassword"], "hasCode": one["hasCode"]} for one in self.list if (one["profile"], one["site"]) == (profile, origin)]

    def reveal(self, ident, *, by, session=""):
        return SimpleNamespace(username="owner@shop.test", password="saved-pw")

    async def bring(self, profile, many, *, by, replace=False):
        self.brought = [*getattr(self, "brought", []), (profile, many, replace)]
        return {"added": len(many) - (not replace), "same": 0, "other": 0 if replace else 1, "bad": 0}

    def one(self, ident):
        return next(one for one in self.list if one["id"] == ident)

    def update(self, ident, *, by, **changes):
        self.typed.append(("update", changes))
        self.one(ident)["hasCode"] |= "code_secret" in changes
        self.core.changed()

    def allow(self, ident, how, *, by):
        if how == "always" and self.one(ident)["protected"]:
            raise ValueError("This site always asks.")
        self.one(ident)["allow"] = how
        self.core.changed()

    def forget(self, ident, *, by):
        self.list.remove(self.one(ident))
        self.core.changed()


def free_port() -> int:
    with socket.socket() as one:
        one.bind(("127.0.0.1", 0))
        return one.getsockname()[1]


class Stand:
    """The screen, running, with real browsers behind it."""

    async def start(self, **config):
        port = free_port()
        self.origin = f"http://127.0.0.1:{port}"
        self.folder = Path(tempfile.mkdtemp(prefix="stand-", dir=STATE))
        self.core = core = shared.make_core(shared.Config(self.folder, ENGINE, screen_port=port, **{"origin": self.origin, "local": True, **config}))
        core.pool = ct_browser_profiles.BrowserProfiles(self.folder / "profiles", First(profile=self.folder / "first"), factory=Other)
        core.pool.usual = lambda: "legacy"
        core.agents, core.logins, core.desk = Agents(core), Logins(core), Desk(core)
        core.screen = screen.Screen(core)
        self.runner = web.AppRunner(core.screen.app(), access_log=None)
        await self.runner.setup()
        await web.TCPSite(self.runner, "127.0.0.1", port).start()
        return self

    async def stop(self):
        await self.core.screen.close()
        await self.core.pool.stop()
        await self.runner.cleanup()
        await ct_browser_actions.stop_driver()
        self.core.db.close()
        shutil.rmtree(self.folder, ignore_errors=True)


async def soon(check, what="", seconds=8):
    """Waits until a check holds, and returns what it answered."""
    end = time.monotonic() + seconds
    while True:
        answer = check()
        if asyncio.iscoroutine(answer):
            answer = await answer
        if answer:
            return answer
        if time.monotonic() > end:
            raise AssertionError(f"never happened: {what}")
        await asyncio.sleep(0.05)


async def on_page(context, script):
    """What the page itself says, read past the engine's control rules."""
    found = await context.owner.send("Runtime.evaluate", {"expression": script, "returnByValue": True}, session=context.active_tab().session_id)
    return found["result"].get("value")
