"""Agents' browsers: the profiles, what waits for Owner, and the sessions with their tools.

README.md has the rules. connect.py is how agents reach this, tools.py is what they can do, and the engine
does everything that touches a page. Engine modules are imported inside
functions, because they can only be found once shared.make_core() has run.
"""
from __future__ import annotations

import asyncio
import contextlib
import functools
import hashlib
import ipaddress
import json
import logging
import re
import secrets
import socket
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import connect
import hands
import logins
import tools
import wants
from shared import MINE, front_page, open_pages
from tools import CHATS, Refusal, failed, plain, said

log = logging.getLogger("agents")

ASK_SECONDS = 15 * 60       # How long a request waits for Owner.
WANT_SECONDS = 3 * 86400    # One for a login or a key, which is about no page (wants.py).
KEEP_SECONDS = 30 * 60      # How long its result can still be fetched.
IDLE_SECONDS = 60 * 60      # An unused session ends.
MOST_SESSIONS = 20          # For one program.
PAUSE = 75                  # Seconds without a step after which an agent is probably in a new turn of its chat.
SHOWN_WITHIN = 120          # Seconds between a chat reading a card's page and the show that it is for.
KEPT = 7 * 86400            # Seconds that a card's key, and what a session that ended leaves behind, are good for.
# What a page is made of. Any other kind of request may open a page.
PARTS = {"CSPViolationReport", "EventSource", "Fetch", "Font", "Image", "Manifest", "Media", "Ping", "Preflight", "Script", "Stylesheet",
         "TextTrack", "XHR"}
SERVICE = "core:service:0"       # The engine wants a conversation for questions about profiles.


# -- browsers --

class DevHosts:
    """Private addresses that blank browsers may open: host:port or host:from-to."""

    def __init__(self, names: tuple[str, ...]):
        self.ports: dict[str, list[range]] = {}
        for name in names:
            found = re.fullmatch(r"([A-Za-z0-9.-]+):(\d+)(?:-(\d+))?", name)
            if not found:
                raise SystemExit(f"FB_DEV_HOSTS: {name} is not host:port or host:from-to.")
            self.ports.setdefault(found[1].lower(), []).append(range(int(found[2]), int(found[3] or found[2]) + 1))

    def allows(self, host: str, port: int) -> bool:
        return any(port in ports for ports in self.ports.get(host.lower(), ()))

    def url(self, raw: object) -> str | None:
        """The address if it is one of these, else None."""
        text = raw.strip() if isinstance(raw, str) else ""
        text = text if "://" in text else "http://" + text
        try:
            parts = urlsplit(text)
            port = parts.port or {"http": 80, "https": 443}.get(parts.scheme, 0)
        except ValueError:
            return None
        if parts.scheme not in ("http", "https") or parts.username is not None or re.search(r"\s", text):
            return None
        return text if self.allows(parts.hostname or "", port) else None


def _shared_address(text: str) -> bool:
    """Tailscale's addresses. They are not private to the engine, and not the public internet either."""
    try:
        return not ipaddress.ip_address(text).is_global
    except ValueError:
        return False


class NoVault:
    """A blank browser's saved logins: none."""

    def has(self, origin): return False
    def available(self, origin, username, password): return False
    def sites(self): return []
    def masked_accounts(self): return {}
    def revoke(self, origin): pass
    def forget(self, origin): pass

    def load(self, origin):
        from ct_credentials import CredentialError
        raise CredentialError("A blank browser has no saved logins.")

    def save(self, origin, username, password, allow_cancellation=False):
        self.load(origin)


def make_pool(core):
    """The engine's profiles, with logins and passkeys from core.logins, and blank browsers."""
    from ct_browser import BLANK, BrowserUnavailable, ChatBrowser, ConversationBrowser, blocked_ip
    from ct_browser_activity import Activity
    from ct_browser_egress import PublicNetworkProxy
    from ct_browser_profiles import BrowserProfiles, ManagedBrowser, agent_profile_id, remove_tree
    from ct_credentials import SignInBroker

    config, dev = core.config, DevHosts(core.config.dev_hosts)

    class Pages(ConversationBrowser):
        def agent_active(self, now=None):
            """The engine keeps a profile to one conversation for 20 seconds after each step. Agents here take
            turns instead: a tool call holds the profile's lock, so nobody else's is halfway through."""
            if self.key.startswith("core:") and tools.TURN.get() not in (None, self.key):
                return self._active_operations > 0
            return super().agent_active(now)

        @property
        def used_at(self):
            """When it was last used, for choosing which browser to pause. One that waits for Owner is in use."""
            waits = core.desk and self.key.startswith("core:") and core.desk.waits(self.key.rpartition(":")[2])
            return time.time() if waits else self._used_at

        @used_at.setter
        def used_at(self, at):
            self._used_at = at

    class Ours:
        """Added to every browser."""
        passkeys, pages = None, Pages

        def context(self, key):
            if key not in self.contexts:
                self.contexts[key] = self.pages(self, key, self.viewport)
            return super().context(key)

        def __init__(self, *args, **more):
            super().__init__(*args, **more)
            self._egress.blocked_ip = lambda address: blocked_ip(address) or _shared_address(address)

        async def host_is_public(self, host):
            return not _shared_address(host) and await super().host_is_public(host)

        async def send(self, method, params=None, *, session=None):
            """A page paused by a question of its own answers no script and gives no picture. The engine would wait out
            its full timeout, twice, on every click that opens a question."""
            if not method.startswith(("Runtime.", "DOM.", "Page.captureScreenshot", "Page.createIsolatedWorld")):
                return await super().send(method, params, session=session)
            work = asyncio.ensure_future(super().send(method, params, session=session))
            try:
                while not work.done():
                    await asyncio.wait({work}, timeout=0.5)
                    if not work.done() and self._paused(session):
                        raise TimeoutError("The page is paused by a question.")
                return work.result()
            finally:
                work.cancel()

        def _paused(self, session):
            return any(tab.dialog for context in self.contexts.values() for tab in context.tabs if tab.session_id == session)

        async def _configure(self, context, tab):
            tab = await super()._configure(context, tab)
            if self.passkeys:
                await self.passkeys.attach(self, tab)
            return tab

        async def stop(self, *, preserve_tabs=False):
            if self.passkeys:
                await self.passkeys.detach(self)
            for ask in list(core.desk.asks.values()) if core.desk and preserve_tabs else ():
                if core.agents.live.get(ask.session) and core.agents.live[ask.session].key in self.contexts:
                    core.desk.withdraw(ask, "This browser was paused to make room, so its page closed.")
            return await super().stop(preserve_tabs=preserve_tabs)

    class Legacy(Ours, ChatBrowser):
        pass

    class Managed(Ours, ManagedBrowser):
        pass

    # A blank browser repeats each of the engine's address checks with one more yes, for previews. That is for the
    # preview's own pages only: a public page in the same browser must not reach private hosts through it.
    # Chrome writes who asks into Referer and Origin. A page can leave them out, but not put another's name there.
    # Asking without a name is fine until the browser opens its first public page, in a tab, a window or a frame.

    class DevProxy(PublicNetworkProxy):
        public = False  # Whether this browser ever opened a public page.

        def ours(self, headers) -> bool:
            named = {str(name).lower(): value for name, value in (headers or {}).items()}
            return not self.public or bool(dev.url(named.get("referer") or named.get("origin")))

        async def _connect(self, host, port):
            reader, writer = await super()._connect(host, port)
            return reader, FirstHead(writer, self) if dev.allows(host, port) else writer

        async def _addresses(self, host, port):
            if not dev.allows(host, port):
                return await super()._addresses(host, port)
            found = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
            return [info[4][0] for info in found]

    class FirstHead:
        """The way to a preview, open once the first request on it is one of ours. A web socket's is inside its
        tunnel, where the page checks never see it."""

        def __init__(self, writer, proxy):
            self.writer, self.proxy, self.held = writer, proxy, b""

        def __getattr__(self, name):
            return getattr(self.writer, name)

        def write(self, data):
            if self.held is not None:
                data = self.held + data
                if self.proxy.public:
                    head, end, _ = data.partition(b"\r\n\r\n")
                    if not end and head[:1].isalpha() and len(head) < 65536:
                        self.held = data
                        return
                    lines = (line.partition(":") for line in head.decode("latin-1").split("\r\n")[1:])
                    if not end or not self.proxy.ours({name: value.strip() for name, _, value in lines}):
                        raise PermissionError("Previews only")
                self.held = None
            self.writer.write(data)

    class BlankPages(Pages):
        async def _go(self, tab, url):
            """The preview names itself as who asks, also for a later reload or going back."""
            parts = urlsplit(url)
            tab.loading(url)
            return await self.owner.send("Page.navigate", {"url": url, "referrer": f"{parts.scheme}://{parts.netloc}/"}, session=tab.session_id)

        async def navigate(self, raw):
            url, tab = dev.url(raw), self.active_tab()
            if not url or not self.running:
                return await super().navigate(raw)
            self.assert_agent_control()
            self.remember_url(url)
            result = await self._go(tab, url)
            if result.get("errorText"):
                tab.failed(str(result["errorText"]), f"{urlsplit(url).netloc} could not be reached.")
            self.touch()
            return self.state()

        async def new_tab(self, url=None):
            if not dev.url(url):
                return await super().new_tab(url)
            await super().new_tab()
            return await self.navigate(url)

        async def _open_tab(self, url, *, activate):
            here = dev.url(url)
            tab = await super()._open_tab(BLANK if here else url, activate=activate)
            if here:
                await self._go(tab, here)
            return tab

    class Blank(Managed):
        pages = BlankPages

        def __init__(self, *args, **more):
            super().__init__(*args, **more)
            self._egress = DevProxy(self._egress.blocked_ip)
            self._led = {}  # Requests that went to a preview, by id: only these may be redirected to another.

        async def _judge_request(self, params, session, tab=None):
            asked, kind, ident = params.get("request") or {}, params.get("resourceType"), params.get("requestId")
            url, before = str(asked.get("url") or ""), params.get("redirectedRequestId")
            if not dev.url(url):
                if url.startswith("http") and kind not in PARTS:
                    self._egress.public = True
                await super()._judge_request(params, session, tab)
            elif self._egress.ours(asked.get("headers")) and (not before or before in self._led):
                self._led[ident] = True
                if len(self._led) > 5000:
                    del self._led[next(iter(self._led))]
                self.fire("Fetch.continueRequest", {"requestId": ident}, session=session)
            else:
                self.fire("Fetch.failRequest", {"requestId": ident, "errorReason": "AccessDenied"}, session=session)
                if tab and kind == "Document" and params.get("frameId") == tab.target_id:
                    tab.failed("ERR_BLOCKED_BY_CLIENT", "A public page may not lead to a local preview. Open it by its address.")
                elif tab and dev.url(tab.url):
                    tab.issue("A request to a preview was refused, because this browser has opened a public page and the request does not say "
                              "which page made it. If the preview needs it, open it in a new blank browser.")

    class Pool(BrowserProfiles):
        def __init__(self):
            root = config.state / "browser-profiles"
            super().__init__(root, Legacy(profile=config.state / "legacy-profile"), max_live=config.max_live, factory=self._make)
            self.dev, self.blanks = dev, set()
            self.titles, self.kept = {}, None  # What pages that are put away were called, and what is in the database.
            self.activity = Activity(config.state / "browser-milestones.sqlite")
            self._equip("legacy", self.legacy)
            for left in root.glob("blank-*"):
                remove_tree(left)

        @staticmethod
        def _make(manager, ident, path):
            return (Blank if ident.startswith("blank-") else Managed)(manager, ident, path)

        def _equip(self, ident, instance):
            if ident in self.blanks:
                instance.credentials = SignInBroker(NoVault())
            else:
                instance.credentials = SignInBroker(core.logins.vault(ident))
                instance.passkeys = logins.Passkeys(core.logins, ident)

        def instance(self, ident):
            new = ident not in self.instances
            instance = super().instance(ident)
            if new:
                self._equip(ident, instance)
            return instance

        # A blank session has one browser, named after it, and never another profile's.

        @staticmethod
        def _blank(key):
            name = key.rpartition(":")[2] if key.startswith("core:") else ""
            return name if name.startswith("blank-") else None

        def selected(self, key):
            ident = self._blank(key)
            if ident is None:
                return super().selected(key)
            if ident not in self.blanks:
                raise BrowserUnavailable("That blank browser has ended.")
            return ident

        def profiles(self, key):
            if ident := self._blank(key):
                return {"selected": ident, "default": ident, "profiles": [{"id": ident, "name": "Blank"}]}
            return super().profiles(key)

        def usual(self):
            """The profile for work that names none."""
            known = any(one["id"] == config.profile for one in self.profiles(SERVICE)["profiles"])
            return config.profile if known else self.default_profile(SERVICE)

        async def select(self, key, ident):
            if self._blank(key):
                raise ValueError("A blank browser cannot switch to a profile.")
            return await super().select(key, ident)

        async def end(self, key):
            """A session is over: its tabs, its place in the engine's list and, if blank, everything it kept."""
            ident = self._blank(key)
            if ident is None:
                await self.close_conversation(key)
                with self.db:
                    self.db.execute("delete from bindings where conversation=?", (key,))
                return
            self.blanks.discard(ident)
            if instance := self.instances.pop(ident, None):
                async with instance.operation_lock:
                    await instance.stop()
            await asyncio.to_thread(remove_tree, self.root / ident)

        # A restart closes every page. Those that were open load again when they are next looked at, except in blank browsers.

        def keep(self):
            rows = []
            for instance in list(self.instances.values()):
                for key, context in instance.contexts.items():
                    urls, front = open_pages(context)
                    if key.startswith("core:") and not self._blank(key) and any(url not in ("", BLANK) for url in urls):
                        rows.append((key, json.dumps(urls), front, context.title or self.titles.get(key, "")))
            if rows != self.kept:
                with core.db as db:
                    db.execute("delete from pages")
                    db.executemany("insert into pages values(?,?,?,?)", rows)
                self.kept = rows

        def bring_back(self, sessions):
            """The pages of these sessions and of Owner's own tabs."""
            core.db.execute("create table if not exists pages (key text primary key, urls text not null, front integer not null, title text not null)")
            for key, urls, front, title in core.db.execute("select key, urls, front, title from pages").fetchall():
                if key in sessions or key.startswith(MINE):
                    context = self.context(key)
                    context.remembered, context.remembered_active, context.suspended = json.loads(urls), front, True
                    self.titles[key] = title

        # The engine empties its own vault for a deleted or cleared profile. Its logins are in core.logins.

        def _forget_logins(self, ident):
            for entry in core.logins.entries(ident):
                if entry["profile"] == ident:
                    core.logins.forget(entry["id"], by="service")

        async def delete(self, key, ident):
            answer = await super().delete(key, ident)
            self._forget_logins(ident)
            return answer

        async def clear_agent(self, scope):
            answer, ident = await super().clear_agent(scope), agent_profile_id(scope)
            self._forget_logins(ident)
            if ident in self.instances:
                self._equip(ident, self.instances[ident])
            return answer

    return Pool()


# -- what waits for Owner --

@dataclass(repr=False)
class Ask:
    id: str
    kind: str
    client: str
    session: str
    profile: str
    title: str
    detail: str
    site: str
    choices: tuple
    form: dict | None
    picture: bytes | None
    at: float = field(default_factory=time.time)
    state: str = "open"             # Then doing, then done.
    choice: str | None = None
    result: dict | None = None      # What the agent gets.
    act: object = None              # async (choice, data) -> the answer for the agent. Runs once.
    about: object = None            # What the agent asked for, so asking again does not add a second request.
    task: asyncio.Task | None = None
    ready: asyncio.Event = field(default_factory=asyncio.Event)
    on_page: bool = False       # It is about the page as it was then.

    @property
    def lasts(self) -> float:
        return ASK_SECONDS if self.session else WANT_SECONDS


# How History words his answers. Never the request's own text: a page or an agent wrote part of it.
SAID = {"yes": "said yes to {}", "no": "said no to {}", "once": "let {} use a login once", "always": "let {} always use a login",
        "new": "typed a login for {}", "save": "gave {} what it asked for", "done": "did what {} asked", "cant": "could not do what {} asked"}


OVER = {"yes": "You said yes.", "no": "You said no.", "once": "You let it use a login once.", "always": "You let it always use this login.",
        "new": "You entered a login.", "save": "Saved in Core Browser.", "done": "You did this.", "cant": "You could not do this."}


class Desk:
    """What waits for Owner. Each request is answered once, done at most once, and never repeated."""

    def __init__(self, core):
        self.core, self.asks = core, {}
        with core.db as db:
            db.execute("create table if not exists asks (id text primary key, client text not null, state text not null, at real not null)")
            db.execute("create table if not exists wants (id text primary key, ask text not null, at real not null)")
            db.execute("delete from asks where at < ?", (time.time() - WANT_SECONDS - 86400,))
            db.execute("delete from wants where at < ?", (time.time() - WANT_SECONDS,))
            db.execute("update asks set state = case state when 'open' then 'unanswered' when 'doing' then 'lost' else state end where id not in (select id from wants)")
        for id, kept, at in core.db.execute("select id, ask, at from wants").fetchall():
            self.asks[id] = Ask(id=id, at=at, session="", picture=None, **json.loads(kept))

    def add(self, kind, *, session="", client="", profile="", title, detail="", site="", picture=None, choices, form=None) -> Ask:
        """One without a session is for a login or a key. It is kept, because it can be answered after a restart too."""
        if session:
            owner = self.core.agents.live[session]
            client, profile = owner.client, self.core.pool.selected(owner.key)
        ask = Ask(secrets.token_hex(6), kind, client, session, profile, title, detail, site, tuple(choices), form, picture)
        self.asks[ask.id] = ask
        with self.core.db as db:
            db.execute("insert into asks values(?,?,?,?)", (ask.id, ask.client, ask.state, ask.at))
            if not session:
                names = ("kind", "client", "profile", "title", "detail", "site", "choices", "form")
                db.execute("insert into wants values(?,?,?)", (ask.id, json.dumps({name: getattr(ask, name) for name in names}), ask.at))
        self.core.changed()
        return ask

    def open(self) -> list[dict]:
        self.sweep()
        names = ("id", "kind", "client", "session", "profile", "title", "detail", "site", "choices", "form", "at")
        return [{**{name: getattr(ask, name) for name in names}, "choices": list(ask.choices), "hasPicture": ask.picture is not None}
                for ask in self.asks.values() if ask.state == "open"]

    def picture(self, id: str) -> bytes | None:
        ask = self.asks.get(id)
        return ask.picture if ask and ask.state == "open" else None

    async def wait(self, id: str, seconds: float) -> dict | None:
        """{choice, result} once it is over, or None if it still waits."""
        self.sweep()
        ask = self.asks[id]
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(ask.ready.wait(), max(0.01, seconds))
        self.sweep()
        return {"choice": ask.choice, "result": ask.result} if ask.state == "done" else None

    def answer(self, id: str, choice: str, data: object = None, *, by: str = "Owner") -> None:
        self.sweep()
        ask = self.asks.get(id)
        if ask is None or ask.state != "open" or self.core.agents.ended(ask.session):
            raise ValueError("This request is no longer waiting.")
        if choice not in ask.choices:
            raise ValueError(f"Choose one of: {', '.join(ask.choices)}.")
        ask.choice = choice
        self._state(ask, "doing")
        self.core.history.add(by, SAID[choice].format(ask.client[:1].upper() + ask.client[1:]), site=ask.site, profile=ask.profile, session=ask.session)
        ask.task = asyncio.get_running_loop().create_task(self._do(ask, choice, data))

    async def _do(self, ask: Ask, choice: str, data: dict | None) -> None:
        act, ask.act = ask.act if ask.session else functools.partial(wants.told, ask), None
        self._close(ask, await self.core.agents.attempt(act(choice, data)) if act else said(f"Owner answered {choice}."))

    def _state(self, ask: Ask, state: str) -> None:
        ask.state = state
        with self.core.db as db:
            db.execute("update asks set state=? where id=?", (state, ask.id))
            db.execute("delete from wants where id=?", (ask.id,))
        self.core.changed()

    def _close(self, ask: Ask, result: dict) -> None:
        if ask.state != "done":
            ask.result, ask.act, ask.picture = result, None, None
            self._state(ask, "done")
            ask.ready.set()

    def end(self, session: str, why: str) -> None:
        """Nobody can answer this session's requests any more."""
        for ask in list(self.asks.values()):
            if ask.session == session and ask.state == "open":
                self._close(ask, failed(f"{why} Nothing was done."))
            elif ask.session == session and ask.state == "doing":
                self._close(ask, failed(f"{why} The action had started, so it may have happened. Look before doing it again."))
                ask.task.cancel()

    def withdraw(self, ask: Ask, why: str) -> None:
        if ask.state == "open":
            self._close(ask, failed(f"{why} Nothing was done."))

    def waits(self, session: str) -> bool:
        return any(ask.session == session and ask.state != "done" for ask in self.asks.values())

    def sweep(self) -> None:
        now = time.time()
        for ask in list(self.asks.values()):
            if ask.state == "open" and now - ask.at > ask.lasts:
                self._close(ask, failed(f"Owner did not answer within {'15 minutes' if ask.session else '3 days'}. Nothing was done. Ask again if it is still needed."))
            elif ask.state == "done" and now - ask.at > ask.lasts + KEEP_SECONDS:
                del self.asks[ask.id]


# -- sessions and tools --

@dataclass(repr=False)
class Session:
    id: str
    client: str
    purpose: str
    blank: bool
    at: float = field(default_factory=time.time)
    restarted: bool = False     # The service restarted, and it has not looked at its page since.
    reloaded: bool = False      # Its browser was paused, and snapshot has not said so yet.
    site: str = ""              # The last site in history.
    gave: str = ""              # The site it last put a file into.
    grant: dict | None = None   # The sign-in Owner just allowed: {login, until, left: what it may still fill}.
    acted: bool = False         # The tool now running may have changed something.
    hands: float = 0.0          # When somebody last clicked or typed in it.
    cleared: float = 0.0        # When a look for its chat last closed pop-ups.
    his: float = 0.0            # Until when he uses it himself in the chat, without the PIN.
    size: tuple | None = None   # What its page goes back to after that.
    sharp: float = 1.0          # Points for each pixel of his screen in the pictures he gets meanwhile.
    seen: tuple = (0.0, None)   # The last picture for the card in its chat, and when it was made.
    looking: asyncio.Task | None = None  # Makes the next one.

    @property
    def key(self) -> str:
        return f"core:{self.client}:{self.id}"


class Agents(tools.Tools, hands.Hands, wants.Wants):
    def __init__(self, core):
        self.core, self.files, self.keys = core, connect.Files(core.config.state / "files"), connect.Keys(core.db, core.history)
        self.live: dict[str, Session] = {}
        self.filled: dict[str, dict[str, float]] = {}               # By profile: what was filled in, and until when to hide it.
        self.touched: dict[tuple[str, str], dict[str, float]] = {}  # By profile and site: when each session last acted there.
        self.tasks: dict[asyncio.Task, str] = {}    # Tool calls now running, and their session.
        self.watcher = None
        self.fronts: dict[str, str] = {}            # By session: the card that Owner made the live one, by its key's hash.
        self.moving: dict[str, tuple[str, float]] = {}  # By session: the card he has it in while that opens on the whole screen, and when.
        with core.db as db:
            db.execute("create table if not exists settings (name text primary key, value text not null)")
            db.execute("create table if not exists cards (key text primary key, client text not null, at real not null)")
            db.execute("create table if not exists careful (site text primary key)")
            db.execute("create table if not exists shown (id text not null, client text not null, at real not null)")
            db.execute("create table if not exists closed (id text primary key, profile text not null, urls text not null, front integer not null, title text not null)")
            db.execute("update sessions set ended='The service restarted, and a blank browser does not outlive that.' where blank and ended=''")
        for row in core.db.execute("select id, client, purpose, blank, at from sessions where ended=''"):
            self.live[row[0]] = Session(*row, restarted=True)
        core.pool.bring_back({session.key for session in self.live.values()})
        self.paused = bool(core.db.execute("select 1 from settings where name='paused'").fetchone())

    def app(self):
        return connect.app(self)

    # -- running a tool --

    async def call(self, client: str, tool: str, args: dict) -> dict:
        if self.paused:
            return failed("Owner paused all agents. Nothing was done. Stop here, and go on when Owner says so.")
        if tool not in tools.TOOLS:
            return failed(f"There is no such tool. The tools are: {', '.join(tools.TOOLS)}.")
        if wrong := tools.problem(tool, args):
            return failed(wrong)
        owner = client
        if "session" in args:
            owner = self.live.get(args["session"])
            if owner is None or owner.client != client or self.ended(owner.id):
                row = self.core.db.execute("select ended from sessions where id=? and client=?", (args["session"], client)).fetchone()
                return failed(f"That session has ended. {row[0]} Call start for a new one." if row else "You have no such session. Call start for one.")
            before, owner.at = owner.at, time.time()
            with self.core.db as db:
                db.execute("update sessions set at=? where id=?", (owner.at, owner.id))
        task = asyncio.ensure_future(self.attempt(getattr(self, "do_" + tool)(owner, args)))
        self.tasks[task] = args.get("session", "")
        try:
            await asyncio.wait({task})
        except asyncio.CancelledError:
            task.cancel()
            raise
        finally:
            del self.tasks[task]
        if task.cancelled():
            return failed("This was stopped. If it was an action it may have happened, so look before doing it again.")
        profiles = {self.core.pool.selected(one.key) for one in self.live.values() if one.client == client}
        answer = tools.cover(task.result(), set().union(*map(self._filled, profiles)))
        if client in CHATS and "session" in args and tool != "stop" and time.time() - before > PAUSE \
                and self.core.db.execute("select 1 from shown where id=? and at > ?", (args["session"], before - KEPT)).fetchone():
            answer["content"].append({"type": "text", "text": "If this is a new turn, call show with this session's id again: the live page then moves down to here."})
        return answer

    def ticket(self, client: str, id: str) -> dict:
        """Lets the card in a chat open its own connection to the screen, for one request or one session. The ticket
        is where only the card reads it, works once and for a minute."""
        if (session := self.live.get(id)) and session.client == client:
            return said("Ready.", _meta={"core-browser/ticket": self.core.screen.ticket(session=id)})
        if self.core.db.execute("select 1 from sessions where id=? and client=?", (id, client)).fetchone():
            return failed("This browser was closed.")
        ask = self.core.desk.asks.get(id)
        if ask is None or ask.client != client or ask.state != "open":
            return failed(OVER.get(ask.choice, "This request is over.") if ask and ask.client == client else "This request is over.")
        return said("Ready.", _meta={"core-browser/ticket": self.core.screen.ticket(ask=id)})

    # A chat keeps a card's page as it was when show was called, but its program's agent may have gone by the time Owner
    # looks. So each of these pages comes with a key of its own, for what was shown at that moment, that outlasts the agent.

    def card_key(self, client: str) -> str:
        with self.core.db as db:
            db.execute("insert into cards values(?,?,?)", (hashlib.sha256((key := secrets.token_urlsafe(32)).encode()).hexdigest(), client, time.time()))
        return key

    def card(self, key: str, id: str) -> dict | None:
        """What a card with this key may show: this request or this session, and whether it is the last card of it."""
        name = hashlib.sha256(key.encode()).hexdigest()
        row = self.core.db.execute("select client, at from cards where key=?", (name,)).fetchone()
        if row and time.time() - row[1] > KEPT:
            return None
        times = [at for at, in self.core.db.execute("select at from shown where id=? and client=? order by at", (id, row[0]))] if row else []
        mine = min(times, key=lambda at: abs(at - row[1]), default=None)
        if mine is None or abs(mine - row[1]) > SHOWN_WITHIN:
            return None
        return {"client": row[0], "name": name, "session": bool(self.core.db.execute("select 1 from sessions where id=? and client=?", (id, row[0])).fetchone()),
                "front": self.fronts.get(id, name if mine == times[-1] else "") == name}

    def moved(self, session: str, own: str) -> bool:
        """Whether he had the page in a card with this key a moment ago, and that card opens anew on the whole screen."""
        was, at = self.moving.get(session, ("", 0.0))
        if was != own or time.time() - at > 10:
            return False
        del self.moving[session]
        return True

    def over(self, id: str) -> dict:
        """What to say of a session or a request that is over, and whether the browser can be opened again."""
        if self.core.db.execute("select 1 from sessions where id=?", (id,)).fetchone():
            return {"over": "This browser was closed.", "again": bool(self.core.db.execute("select 1 from closed where id=?", (id,)).fetchone())}
        ask = self.core.desk.asks.get(id)
        return {"over": OVER.get(ask.choice, "This request is over.") if ask else "This request is over.", "again": False}

    async def reopen(self, id: str) -> None:
        """A closed browser opens again as the same session, with its pages, so its agent can go on with it too."""
        db, pool = self.core.db, self.core.pool
        row = db.execute("select client, purpose, profile, urls, front, title from sessions join closed using (id) where id=? and ended != ''", (id,)).fetchone()
        if not row or id in self.live:
            return
        client, purpose, profile, urls, front, title = row
        if self.paused:
            raise ValueError("All agents are stopped.")
        if client not in self.keys.names() or profile not in self._profiles():
            raise ValueError("This browser cannot be opened again.")
        if sum(one.client == client for one in self.live.values()) >= MOST_SESSIONS:
            raise ValueError("Too many browsers are open. Close one first.")
        self.live[id] = session = Session(id, client, purpose, False, restarted=True)
        try:
            await pool.select(session.key, profile)
        except Exception:
            del self.live[id]
            raise
        context = pool.context(session.key)
        context.remembered, context.remembered_active, context.suspended = json.loads(urls), front, True
        pool.titles[session.key] = title
        with db:
            db.execute("update sessions set ended='', at=? where id=?", (session.at, id))
            db.execute("delete from closed where id=?", (id,))
        self._note(session, "session opened again from its card in a chat")
        self.core.changed()

    def wake(self, id: str) -> None:
        """Owner opened the card of a page that was put away, so it loads again."""
        session = self.live.get(id)
        context = session and self._context(session)
        async def load():
            session.reloaded = True  # Its agent is told with the next snapshot.
            async with self._page(session, opening=True) as page:
                await page.snapshot()
        if context and context.suspended and not self.paused and id not in self.tasks.values():
            work = asyncio.get_running_loop().create_task(self.attempt(load()))
            self.tasks[work] = id
            work.add_done_callback(lambda done: self.tasks.pop(done, None))

    def hand(self, browser) -> None:
        """Owner touched this browser's page, so what lies over it from here on may be his."""
        if session := self.live.get(browser.key.split(":", 2)[-1]):
            session.hands = time.time()

    async def glimpse(self, id: str, fresh=False) -> bytes | None:
        """The page as this session's agent could see it itself, for the card in its chat, which needs no PIN for
        that. None when even the agent gets no picture. While the agent is in the middle of something, the last one."""
        session = self.live.get(id)
        if not session or self.paused:
            return None
        if not session.looking and (fresh or time.time() - session.seen[0] > 0.8):  # The same chat can be open on two devices.
            session.looking = asyncio.create_task(self._glimpse(session))
        if session.looking:  # A look covers secret fields and uncovers them after, so it always runs to its end.
            await asyncio.wait({session.looking}, timeout=5)
        return None if self.paused else session.seen[1]

    async def _glimpse(self, session) -> None:
        from ct_browser import BrowserUnavailable
        from ct_browser_tools import BrowserTools
        context, picture = self._context(session), session.seen[1]
        tools.TURN.set(session.key)
        try:
            if context and context.running and not context.suspended:
                async with context.agent_operation():
                    used = context.used_at, context._agent_at
                    try:
                        if context.running and not context.suspended and not self.paused:
                            page = BrowserTools(self.core.pool.handle(session.key))
                            if time.time() - session.cleared > 3:  # Many come some seconds after the page.
                                session.cleared = time.time()
                                await self._clear(session, page)
                            picture = None if front_page(context) == "about:blank" else await self._picture(session, page, session.sharp)
                    finally:  # Looking on is not using: the browser can still be put away.
                        context.used_at, context._agent_at = used
        except BrowserUnavailable:
            picture = None  # Owner has control.
        except Exception:
            log.exception("No picture for a chat")
            picture = None
        finally:
            session.seen, session.looking = (time.time(), picture), None

    async def attempt(self, work) -> dict:
        """Does the work and turns whatever happens into an answer that is safe to show: an unexpected error's
        message could hold a saved value, so only its kind is logged."""
        from ct_browser import BrowserUnavailable
        from ct_browser_tools import ToolError
        from ct_credentials import CredentialError
        try:
            answer = await work
        except (Refusal, logins.LoginError) as error:
            return failed(str(error))
        except (ToolError, CredentialError, BrowserUnavailable) as error:
            return failed(plain(str(error)))
        except Exception as error:  # noqa: BLE001
            log.error("a tool failed: %s", type(error).__name__)
            return failed("That failed here and may be partly done. Look at the page before trying again.")
        return answer if isinstance(answer, dict) else said(answer)

    def _later(self, work) -> None:
        task = asyncio.get_running_loop().create_task(work)
        self.tasks[task] = ""
        task.add_done_callback(lambda done: self.tasks.pop(done, None))

    def _note(self, session: Session, what: str, site: str = "") -> None:
        self.core.history.add(session.client, what, site=site, profile=self.core.pool.selected(session.key), session=session.id)

    # -- beginning and ending --

    def _profiles(self) -> dict[str, str]:
        return {one["id"]: one["name"] for one in self.core.pool.profiles(SERVICE)["profiles"]}

    def _profile(self, name: str | None) -> str:
        if not name:
            return self.core.pool.usual()
        names = self._profiles()
        for ident, one in names.items():
            if one.casefold() == name.strip().casefold():
                return ident
        raise Refusal(f"There is no profile with that name. The profiles are: {', '.join(names.values())}.")

    async def do_start(self, client: str, args: dict):
        blank, pool = args.get("blank") is True, self.core.pool
        if blank and args.get("profile"):
            raise Refusal("Choose a profile or a blank browser, not both.")
        if sum(one.client == client for one in self.live.values()) >= MOST_SESSIONS:
            raise Refusal(f"You already have {MOST_SESSIONS} sessions. Stop one first.")
        profile = None if blank else self._profile(args.get("profile"))
        session = Session(("blank-" if blank else "") + secrets.token_hex(6), client, " ".join(args["purpose"].split()), blank)
        if blank:
            pool.blanks.add(session.id)
        else:
            await pool.select(session.key, profile)
        self.live[session.id] = session
        with self.core.db as db:
            db.execute("insert into sessions(id, client, purpose, blank, at) values(?,?,?,?,?)", (session.id, client, session.purpose, blank, session.at))
        self._note(session, "started a session")
        self.core.changed()
        words = (f"Session {session.id} uses {'a blank browser' if blank else 'the profile ' + self._profiles()[profile]}. "
                 f"Owner sees it at {self.core.config.origin}/app/#s={session.id}.")
        opened = await self.attempt(self.do_open(session, args)) if args.get("url") else {}
        if opened:
            words += " " + opened["content"][0]["text"]
        if client in CHATS:
            words += " Call the MCP tool show with this session's id now, so he can watch it live in this chat, and once in each later turn that uses it."
        return said(words, structuredContent={"session": session.id}, **({"isError": True} if opened.get("isError") else {}))

    async def do_stop(self, session: Session, args: dict):
        await self.stop(session.id, by=session.client)
        return "The session has ended."

    def _end(self, session: Session, why: str) -> None:
        """Everything about ending a session that needs no browser."""
        self.live.pop(session.id, None)
        with self.core.db as db:
            db.execute("update sessions set ended=? where id=?", (why, session.id))
        self._halt(session, why)

    def _halt(self, session: Session, why: str) -> None:
        self.core.desk.end(session.id, why)
        if context := self._context(session):
            context.invalidate_agent()
        current = asyncio.current_task()
        for task, id in list(self.tasks.items()):
            if id == session.id and task is not current:
                task.cancel()

    def _context(self, session: Session):
        """The engine's side of a session if it has one, without making it."""
        pool = self.core.pool
        instance = pool.instances.get(session.id if session.blank else pool.selected(session.key))
        return instance and instance.known(session.key)

    async def stop(self, session: str, *, by: str) -> None:
        found = self.live.get(session)
        if found is None:
            return
        self._note(found, "ended a session" if by == found.client else f"session ended by {by}")
        # What Owner ended himself, or by removing a program's key, no card opens again.
        if not found.blank and by in (found.client, "service") and not self.ended(session) and (context := self._context(found)):
            urls, front = open_pages(context)
            if any(url not in ("", "about:blank") for url in urls):
                with self.core.db as db:
                    db.execute("insert or replace into closed values(?,?,?,?,?)", (found.id, self.core.pool.selected(found.key), json.dumps(urls), front, context.title or self.core.pool.titles.get(found.key, "")))
        self._end(found, "You ended it." if by == found.client else "It was unused for an hour." if by == "service" else f"{by} ended it.")
        await self.core.pool.end(found.key)
        if found.blank:
            self.filled.pop(found.id, None)
        self.core.changed()

    async def stop_all(self, *, by: str) -> None:
        """Every action ends now, and nothing new starts until resume(), not even after a restart."""
        self.paused = True
        with self.core.db as db:
            db.execute("insert or replace into settings values('paused', '1')")
        self.core.history.add(by, "stopped all agents")
        for session in list(self.live.values()):
            self._halt(session, f"{by} stopped all agents.")
        for task in list(self.tasks):
            if task is not asyncio.current_task():
                task.cancel()
        await asyncio.sleep(0)
        self.core.changed()

    def resume(self, *, by: str) -> None:
        self.paused = False
        with self.core.db as db:
            db.execute("delete from settings where name='paused'")
        self.core.history.add(by, "let agents go on")
        self.core.changed()

    def sessions(self) -> list[dict]:
        names, found = self._profiles(), []
        for one in self.live.values():
            context, profile = self._context(one), self.core.pool.selected(one.key)
            found.append({"id": one.id, "client": one.client, "purpose": one.purpose, "profile": profile,
                          "profileName": "Blank" if one.blank else names.get(profile, ""), "blank": one.blank,
                          "url": front_page(context) if context else "", "title": context and (context.title or self.core.pool.titles.get(one.key)) or "",
                          "running": bool(context and context.running), "controlled": bool(context and context.owner_holds()), "at": one.at})
        return found

    def ended(self, session: str) -> str:
        """Why a session is over, or nothing. The database knows first when a program's key is removed."""
        row = self.core.db.execute("select ended from sessions where id=?", (session,)).fetchone()
        return row[0] if row else ""

    def busy(self) -> bool:
        """Whether a restart now would interrupt somebody."""
        return bool(self.tasks) or any(context.busy() for one in list(self.core.pool.instances.values()) for context in list(one.contexts.values()))

    def watch(self) -> None:
        self.watcher = self.watcher or asyncio.get_running_loop().create_task(self._watch())

    async def _watch(self) -> None:
        while True:
            await asyncio.sleep(20)
            try:
                await self.sweep()
            except Exception as error:  # noqa: BLE001
                log.error("the sweep failed: %s", type(error).__name__)

    def _forget(self) -> None:
        with self.core.db as db:
            for old in ("sessions where ended != '' and at < ?", "cards where at < ?", "shown where at < ?"):
                db.execute("delete from " + old, (time.time() - KEPT,))
            db.execute("delete from closed where id not in (select id from sessions)")

    async def sweep(self) -> None:
        self._forget()
        self.core.pool.keep()
        self.core.desk.sweep()
        self.files.sweep()
        names = set(self.keys.names())
        for ask in list(self.core.desk.asks.values()):
            if not ask.session and ask.client not in names:
                self.core.desk.withdraw(ask, "Its key was removed.")
        for place, seen in list(self.touched.items()):  # No request about a page is older than this.
            if max(seen.values()) < time.time() - ASK_SECONDS:
                del self.touched[place]
        for session in list(self.live.values()):
            context = self._context(session)
            if self.ended(session.id):  # Its program's key was removed.
                await self.stop(session.id, by="service")
            elif time.time() - session.at > IDLE_SECONDS and session.id not in self.tasks.values() and not (context and context.busy()):
                await self.stop(session.id, by="service")

    async def close(self) -> None:
        self.core.pool.keep()
        tasks = [*self.tasks, *([self.watcher] if self.watcher else []), *(ask.task for ask in self.core.desk.asks.values() if ask.task)]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
