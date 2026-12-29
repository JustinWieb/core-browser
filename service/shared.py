"""What every part of the browser service shares: settings, the database, history and the browsers."""
from __future__ import annotations

import asyncio
import os
import sqlite3
import sys
import time
import weakref
from dataclasses import dataclass, field
from pathlib import Path


MINE = "core:owner:"  # Owner's own tabs, as the engine knows them.


def _names(text: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in text.split(",") if part.strip())


@dataclass
class Config:
    state: Path                     # Private folder: database, logins, Chrome profiles.
    engine: Path                    # the bundled browser engine.
    agents_host: str = "127.0.0.1"
    agents_port: int = 8792         # Agents: MCP, tools and files.
    screen_host: str = "127.0.0.1"
    screen_port: int = 8791         # Owner's screen, behind Cloudflare Access.
    origin: str = "https://browser.example.com"
    access_team: str = ""
    access_aud: str = ""
    emails: tuple[str, ...] = ()
    dev_hosts: tuple[str, ...] = ()  # host:port or host:from-to that blank browsers may also open.
    max_live: int = 6               # Chrome profiles open at once.
    max_pages: int = 16             # Browsers with their page open at once in one profile. Others sleep: their page loads again when it is needed.
    sleep_after: int = 2 * 3600     # Seconds without use after which a browser sleeps.
    profile: str = ""               # The id of the profile to use when none is named. Empty: the engine's first.
    local: bool = False             # --local: no sign-in on the screen. Tests only.

    @classmethod
    def from_env(cls, local: bool = False) -> "Config":
        env = os.environ
        return cls(
            state=Path(env["FB_STATE"]), engine=Path(env["FB_ENGINE"]),
            agents_host=env.get("FB_AGENTS_HOST", "127.0.0.1"), agents_port=int(env.get("FB_AGENTS_PORT", "8792")),
            screen_host=env.get("FB_SCREEN_HOST", "127.0.0.1"), screen_port=int(env.get("FB_SCREEN_PORT", "8791")),
            origin=env.get("FB_ORIGIN", cls.origin), access_team=env.get("FB_ACCESS_TEAM", ""),
            access_aud=env.get("FB_ACCESS_AUD", ""), emails=_names(env.get("FB_EMAILS", "")),
            dev_hosts=_names(env.get("FB_DEV_HOSTS", "")), max_live=int(env.get("FB_MAX_LIVE", "6")),
            profile=env.get("FB_PROFILE", ""), local=local)


class History:
    """Who did what, where. Never a saved value, typed text or page content."""

    def __init__(self, db: sqlite3.Connection):
        self.db = db
        db.execute("create table if not exists history (id integer primary key, at real not null, who text not null, "
                   "what text not null, site text not null default '', profile text not null default '', session text not null default '')")

    def add(self, who: str, what: str, *, site: str = "", profile: str = "", session: str = "") -> None:
        with self.db:
            self.db.execute("insert into history(at,who,what,site,profile,session) values(?,?,?,?,?,?)",
                            (time.time(), who[:60], what[:200], site[:200], profile[:80], session[:40]))
            self.db.execute("delete from history where id <= (select max(id) from history) - 20000")

    def release(self, profile: str) -> None:
        """Keep what happened in a profile that is deleted."""
        with self.db:
            self.db.execute("update history set profile = '' where profile = ?", (profile,))

    def entries(self, before: int | None = None, limit: int = 100, *, profiles=None) -> list[dict]:
        """With profiles, only what happened in those, in blank browsers and in none."""
        ours = "" if profiles is None else f"and (profile = '' or profile like 'blank-%' or profile in ({','.join('?' * len(profiles))}))"
        rows = self.db.execute(f"select id,at,who,what,site,profile,session from history where id < ? {ours} order by id desc limit ?",
                               (before or 1 << 62, *(profiles or ()), max(1, min(limit, 200))))
        return [dict(zip(("id", "at", "who", "what", "site", "profile", "session"), row)) for row in rows]


@dataclass
class Core:
    config: Config
    db: sqlite3.Connection
    history: History
    pool: object = None             # The engine's BrowserProfiles (see make_pool in agents.py).
    logins: object = None           # logins.Logins
    desk: object = None             # agents.Desk: what waits for Owner
    agents: object = None           # agents.Agents: sessions and tools
    screen: object = None           # screen.Screen
    listeners: set = field(default_factory=set)
    viewports: weakref.WeakValueDictionary[str, asyncio.Lock] = field(default_factory=weakref.WeakValueDictionary)

    def viewport_lock(self, key: str) -> asyncio.Lock:
        """Chrome restores the size it started with after a screenshot. A resize must wait for that."""
        return self.viewports.setdefault(key, asyncio.Lock())

    def changed(self) -> None:
        """Something the screen shows is different: requests, sessions, logins or profiles."""
        for event in self.listeners:
            event.set()

    def listen(self) -> asyncio.Event:
        event = asyncio.Event()
        self.listeners.add(event)
        return event


def open_pages(context) -> tuple[list[str], int]:
    """The addresses a browser has open and which one is in front, also while its tabs are put away."""
    if context.tabs:
        front = context.active_tab()
        return [tab.url for tab in context.tabs], next((i for i, tab in enumerate(context.tabs) if tab is front), 0)
    return list(context.remembered), context.remembered_active


def front_page(context) -> str:
    urls, front = open_pages(context)
    return urls[min(front, len(urls) - 1)] if urls else ""


def private_folder(path: Path) -> Path:
    if path.is_symlink():
        raise SystemExit(f"{path} must not be a link.")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.chmod(0o700)
    return path


def make_core(config: Config) -> Core:
    state = private_folder(config.state)
    # The engine reads its settings when it is imported.
    os.environ["CT_BROWSER_STATE_DIR"] = str(state)
    os.environ.setdefault("CT_BROWSER_MAX_LIVE_CONTEXTS", str(config.max_pages))
    os.environ.setdefault("CT_BROWSER_IDLE_SUSPEND_S", str(config.sleep_after))
    if str(config.engine) not in sys.path:
        sys.path.insert(0, str(config.engine))
    db = sqlite3.connect(state / "service.sqlite")
    (state / "service.sqlite").chmod(0o600)
    db.execute("pragma journal_mode=wal")
    return Core(config, db, History(db))
