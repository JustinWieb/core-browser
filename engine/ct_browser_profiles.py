"""Persistent, actor-scoped browser profiles shared by private chats and agents.

Only the trusted application server constructs u:<user>:ct:<conversation> keys. Unscoped
keys belong to the explicitly configured legacy owner, never the first visitor.
Profiles are independent Chrome processes and encrypted credential vaults.

A saved Host Chat agent has its own fixed profile. Host Chat derives its scope from the
agent's id and workspace on the server (never from model input) and prefixes the conversation:
u:<user>:a:<workspace>:<agent hex>:ct:<conversation>[:b<branch>]. Every run of that agent, in any
of its conversations, lands in the same profile, so its logins survive runs and restarts. The
profile cannot be switched, is never the user's own or the legacy owner's, and can be cleared.
"""
from __future__ import annotations
import asyncio
import hashlib
import re
import secrets
import os
import shutil
import stat
import sqlite3
import time
from pathlib import Path
import ct_browser_actions
from ct_browser import ChatBrowser, ConversationHandle, BrowserUnavailable, valid_conversation
from ct_credentials import CredentialVault, SignInBroker
from ct_browser_activity import Activity


AGENT_SCOPE = r'u:([1-9][0-9]{0,15}):a:([1-9][0-9]{0,15}):([a-f0-9]{32})'
AGENT_KEY = AGENT_SCOPE + r':ct:[1-9][0-9]{0,15}(?::b[1-9][0-9]{0,15})?'
MAX_AGENT_SITES = 200
RESEARCH_TOOLS = frozenset({
    'browser_open', 'browser_snapshot', 'browser_read', 'browser_back', 'browser_scroll',
    'browser_wait', 'browser_look', 'browser_check_look',
})


def research_actor(key: str) -> str | None:
    match = re.fullmatch(r'u:([1-9][0-9]{0,15}):research:ct:([1-9][0-9]{0,15})(?::b[1-9][0-9]{0,15})?', key)
    return f'u:{match[1]}:research:ct:{match[2]}' if match else None


def agent_scope(raw: object) -> str | None:
    """The agent scope (u:<user>:a:<workspace>:<agent>) a key or a bare scope names, else None."""
    if not isinstance(raw, str):
        return None
    match = re.fullmatch(AGENT_SCOPE, raw) or re.fullmatch(AGENT_KEY, raw)
    return f'u:{match[1]}:a:{match[2]}:{match[3]}' if match else None


def agent_profile_id(scope: str) -> str:
    return hashlib.sha256(('agent-profile:' + scope).encode()).hexdigest()[:32]


def agent_browser_key(scope: object, conversation: object, user_id: int | None = None) -> str | None:
    """Join a relay-supplied agent scope with the turn's own CT conversation key. None when either
    is malformed or the scope names another user than the member running the turn."""
    found = agent_scope(scope)
    if found is None or found != scope or not isinstance(conversation, str):
        return None
    if user_id is not None and found.split(':')[1] != str(user_id):
        return None
    key = f'{found}:{conversation}'
    return key if valid_conversation(key) and re.fullmatch(AGENT_KEY, key) else None


def cookie_sites(domains) -> list[str]:
    """Host names only, most general first; a subdomain of a listed site is folded into it."""
    hosts = sorted({str(d).strip().lstrip('.').lower() for d in domains if isinstance(d, str) and d.strip('. ')},
                   key=lambda h: (h.count('.'), h))
    kept: list[str] = []
    for host in hosts:
        if not re.fullmatch(r'[a-z0-9.\-]{1,253}', host):
            continue
        if not any(host == k or host.endswith('.' + k) for k in kept):
            kept.append(host)
    return sorted(kept)[:MAX_AGENT_SITES]


def actor_of(key: str) -> str:
    if not valid_conversation(key):
        raise ValueError('Invalid browser conversation.')
    research = research_actor(key)
    if research:
        return research
    if key.startswith('u:') and ':a:' in key:
        if not re.fullmatch(AGENT_KEY, key):
            raise ValueError('Invalid agent browser conversation.')
        return agent_scope(key)
    if key.startswith('u:'):
        match = re.fullmatch(r'u:([1-9][0-9]{0,15}):ct:([1-9][0-9]{0,15})(?::b[1-9][0-9]{0,15})?', key)
        if not match:
            raise ValueError('Invalid private browser conversation.')
        return 'u:' + match[1]
    # Owner-only relay keys remain compatible. Never accept a member run key here.
    if key.startswith('creator-chat:'):
        raise ValueError('A member browser requires a private user scope.')
    return 'legacy-owner'


class ManagedBrowser(ChatBrowser):
    def __init__(self, manager, ident, path):
        super().__init__(profile=path)
        self.manager, self.ident = manager, ident
        self.operation_lock = asyncio.Lock()
        self.startup_ms = None

    async def ensure_process(self):
        started = time.monotonic()
        await self.manager.start_profile(self)
        if self.startup_ms is None:
            self.startup_ms = round((time.monotonic() - started) * 1000)


class BrowserProfiles:
    def __init__(self, root: Path, legacy: ChatBrowser, *, max_live=4, wait_seconds=60, factory=ManagedBrowser):
        if root.is_symlink() or (root / "profiles.sqlite").is_symlink():
            raise ValueError("Browser storage cannot be a symlink.")
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        root.chmod(0o700)
        self.root, self.legacy = root, legacy
        self.db = sqlite3.connect(root / 'profiles.sqlite')
        (root / 'profiles.sqlite').chmod(0o600)
        self.db.executescript('''
          create table if not exists profiles (id text primary key, actor text not null, name text not null,
            unique(actor,name));
          create table if not exists bindings (conversation text primary key, profile text not null);
        ''')
        self.instances = {'legacy': legacy}
        self.max_live, self.wait_seconds, self.factory = max_live, wait_seconds, factory
        self._capacity = asyncio.Lock()
        self._queue = []
        self.queued = set()
        self._activity = None
        self._switching = set()
        self._subscription_jobs = None
        with self.db:
            self.db.execute("insert or ignore into profiles values('legacy','legacy-owner','Personal')")
        # Coordinate input on the legacy profile too, while preserving all existing logins.
        legacy.operation_lock = asyncio.Lock()
        original = legacy.ensure_process
        async def ensure_legacy():
            await self.start_profile(legacy, start=original)
        legacy.ensure_process = ensure_legacy

    @property
    def subscription_jobs(self):
        return self._subscription_jobs

    @subscription_jobs.setter
    def subscription_jobs(self, jobs):
        self._subscription_jobs = jobs
        for instance in self.instances.values():
            instance.subscription_jobs = jobs

    @property
    def running(self):
        return any(instance.running for instance in self.instances.values())

    @property
    def credentials(self):
        # Compatibility for the owner-only legacy cancellation scheduler.
        return self.legacy.credentials

    @property
    def activity(self):
        return self._activity

    @activity.setter
    def activity(self, value):
        self._activity = value
        self.legacy.activity = value

    def selected(self, key):
        actor = actor_of(key)
        if agent_scope(actor):
            # Fixed: an agent's runs always use its own profile, whatever a binding says.
            ident = agent_profile_id(actor)
            with self.db:
                self.db.execute('insert or ignore into profiles values(?,?,?)', (ident, actor, 'Agent'))
            return ident
        row = self.db.execute('select p.id from profiles p join bindings b on b.profile=p.id where b.conversation=? and p.actor=?', (key, actor)).fetchone()
        if row:
            return row[0]
        default = 'legacy' if actor == 'legacy-owner' else hashlib.sha256(actor.encode()).hexdigest()[:32]
        with self.db:
            self.db.execute('insert or ignore into profiles values(?,?,?)', (default, actor, 'Personal'))
            self.db.execute('insert into bindings values(?,?) on conflict(conversation) do update set profile=excluded.profile', (key, default))
        return default

    def profiles(self, key):
        selected = self.selected(key)
        actor = actor_of(key)
        rows = self.db.execute('select p.id,p.name from profiles p '
                               'where p.actor=? order by p.name,p.id', (actor,)).fetchall()
        answer = {'selected': selected, 'default': self.default_profile(key), 'profiles': [{'id': r[0], 'name': r[1]} for r in rows]}
        return answer

    def default_profile(self, key):
        actor = actor_of(key)
        return 'legacy' if actor == 'legacy-owner' else hashlib.sha256(actor.encode()).hexdigest()[:32]

    async def fresh(self, key):
        """A brand-new, empty profile ("Fresh 3"), selected for this conversation: no cookies, no
        history, nothing a site has seen before."""
        names = {row[0] for row in self.db.execute('select name from profiles where actor=?', (actor_of(key),))}
        number = next(n for n in range(1, 1000) if f'Fresh {n}' not in names)
        before = {p['id'] for p in self.profiles(key)['profiles']}
        self.create(key, f'Fresh {number}')
        ident = next(p['id'] for p in self.profiles(key)['profiles'] if p['id'] not in before)
        await self.select(key, ident)
        return self.profiles(key)

    async def delete(self, key, ident):
        """Delete a profile and everything in it (cookies, history, saved sign-ins). Not the default
        one. Conversations on it go back to the default profile."""
        actor = actor_of(key)
        if agent_scope(actor):
            raise ValueError("An agent's browser profile cannot be changed.")
        if ident == self.default_profile(key):
            raise ValueError('The first profile cannot be deleted.')
        if not isinstance(ident, str) or not self.db.execute('select 1 from profiles where id=? and actor=?', (ident, actor)).fetchone():
            raise ValueError('Browser profile not found.')
        if self.selected(key) == ident:
            await self.select(key, self.default_profile(key))
        instance = self.instances.get(ident)
        if instance is not None:
            if self.protected(instance) or instance in self.queued:
                raise BrowserUnavailable('That profile is busy. Try again when it is idle.')
            async with instance.operation_lock:
                await instance.stop()
            self.instances.pop(ident, None)
        with self.db:
            self.db.execute('update bindings set profile=? where profile=?', (self.default_profile(key), ident))
            self.db.execute('delete from profiles where id=? and actor=?', (ident, actor))
        folder = self.root / ident
        remove_tree(folder)
        return self.profiles(key)

    def create(self, key, name):
        actor = actor_of(key)
        if agent_scope(actor):
            raise ValueError("An agent's browser profile cannot be changed.")
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 60 or any(ord(c) < 32 for c in name):
            raise ValueError('Use a profile name between 1 and 60 characters.')
        self.selected(key)
        if self.db.execute('select count(*) from profiles where actor=?', (actor,)).fetchone()[0] >= 32:
            raise ValueError('This account already has 32 browser profiles.')
        ident = secrets.token_hex(16)
        try:
            with self.db:
                self.db.execute('insert into profiles values(?,?,?)', (ident, actor, name.strip()))
        except sqlite3.IntegrityError:
            raise ValueError('A profile already has that name.') from None
        return self.profiles(key)

    async def select(self, key, ident):
        if agent_scope(actor_of(key)):
            raise ValueError("An agent's browser profile cannot be changed.")
        if not isinstance(ident, str) or not self.db.execute('select 1 from profiles where id=? and actor=?', (ident, actor_of(key))).fetchone():
            raise ValueError('Browser profile not found.')
        if self.subscription_jobs is not None and self.subscription_jobs.owns(key):
            raise BrowserUnavailable('Stop the running subscription task before switching profiles.')
        old = self.browser_for(key)
        context = old.known(key)
        if self.selected(key) == ident:
            return self.profiles(key)
        if context and (context.agent_active() or context.owner_holds() or old.credentials.public(context)):
            raise BrowserUnavailable('Stop the agent and release browser control before switching profiles.')
        self._switching.add(key)
        try:
            if context:
                context.invalidate_agent()
                await old.close_conversation(key)
            with self.db:
                self.db.execute('update bindings set profile=? where conversation=?', (ident, key))
            return self.profiles(key)
        finally:
            self._switching.discard(key)

    def browser_for(self, key):
        return self.instance(self.selected(key))

    def instance(self, ident):
        if ident not in self.instances:
            folder = self.root / ident
            folder.mkdir(mode=0o700, exist_ok=True)
            info = folder.lstat()
            if stat.S_ISLNK(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise BrowserUnavailable('Browser profile storage is unavailable.')
            if (folder / 'chrome').is_symlink() or (folder / 'activity.sqlite').is_symlink():
                raise BrowserUnavailable('Browser profile storage is unavailable.')
            instance = self.factory(self, ident, folder / 'chrome')
            instance.credentials = SignInBroker(CredentialVault(folder / 'credentials'))
            instance.activity = Activity(folder / 'activity.sqlite')
            instance.subscription_jobs = self.subscription_jobs
            self.instances[ident] = instance
        return self.instances[ident]

    def context(self, key):
        if key in self._switching:
            raise BrowserUnavailable("Browser profile is changing. Inspect again when it finishes.")
        return self.browser_for(key).context(key)

    def handle(self, key):
        return ConversationHandle(self, key)

    def known(self, key):
        return self.browser_for(key).known(key)

    def state(self, key):
        instance = self.browser_for(key)
        return {**instance.state(key), **self.profiles(key), 'queued': instance in self.queued,
                'startupMs': getattr(instance, 'startup_ms', None)}

    def activity_for(self, key, profile=None):
        if profile is None: return self.browser_for(key).activity
        if not self.db.execute('select 1 from profiles where id=? and actor=?',(profile,actor_of(key))).fetchone():
            raise ValueError('Browser evidence unavailable.')
        return self.instance(profile).activity

    async def close_conversation(self, key):
        await self.browser_for(key).close_conversation(key)

    def protected(self, instance):
        return instance.starting or getattr(instance, "_starting_contexts", 0) > 0 or any(c.busy() or instance.credentials.public(c) for c in instance.contexts.values())

    async def start_profile(self, instance, start=None):
        if instance.running:
            return
        ticket = object()
        self._queue.append(ticket)
        self.queued.add(instance)
        deadline = time.monotonic() + self.wait_seconds
        try:
            while True:
                async with self._capacity:
                    if instance.running:
                        return
                    if self._queue[0] is ticket:
                        live = [b for b in self.instances.values() if b.running and b is not instance]
                        if len(live) >= self.max_live:
                            idle = [b for b in live if not self.protected(b)]
                            if idle:
                                victim = min(idle, key=lambda b: max((c.used_at for c in b.contexts.values()), default=0))
                                await victim.stop(preserve_tabs=True)
                                live.remove(victim)
                        if len(live) < self.max_live:
                            if start:
                                await start()
                            else:
                                await ChatBrowser.ensure_process(instance)
                            return
                if time.monotonic() >= deadline:
                    raise BrowserUnavailable('All browser slots are busy. No action was sent. Wait for a running browser task to finish.')
                await asyncio.sleep(0.1)
        finally:
            self._queue.remove(ticket)
            self.queued.discard(instance)

    # -- a saved agent's profile, as Agent settings sees it --

    def _agent_profile(self, scope):
        """(profile id, existing instance or None) for a bare agent scope; None if never used."""
        if not isinstance(scope, str) or agent_scope(scope) != scope:
            raise ValueError('Invalid agent browser profile.')
        ident = agent_profile_id(scope)
        if not self.db.execute('select 1 from profiles where id=? and actor=?', (ident, scope)).fetchone():
            return None
        return ident, self.instances.get(ident)

    async def agent_sites(self, scope):
        """Sites holding cookies in this agent's profile. Domains only: never a name or a value."""
        found = self._agent_profile(scope)
        if found is None:
            return {'sites': []}
        ident, instance = found
        if instance is not None and instance.running:
            cookies = (await instance.send('Storage.getCookies')).get('cookies') or []
            return {'sites': cookie_sites(c.get('domain') for c in cookies if isinstance(c, dict))}
        return {'sites': cookie_sites(stored_cookie_domains(self.root / ident / 'chrome'))}

    async def clear_agent(self, scope):
        """Sign the agent out everywhere: its Chrome profile and saved sign-ins are deleted. Its
        browser evidence (screenshots already in chat replies) is kept."""
        found = self._agent_profile(scope)
        if found is None:
            return {'sites': []}
        ident, instance = found
        folder = self.root / ident
        if instance is not None:
            jobs = self.subscription_jobs
            if self.protected(instance) or instance in self.queued or (
                    jobs is not None and any(jobs.owns(key) for key in instance.contexts)):
                raise BrowserUnavailable('Stop the agent and release browser control before clearing its sessions.')
            async with instance.operation_lock:
                for context in instance.contexts.values():
                    context.invalidate_agent()
                await instance.stop()
                instance.contexts.clear()
                remove_tree(folder / 'chrome')
                remove_tree(folder / 'credentials')
                instance.credentials = SignInBroker(CredentialVault(folder / 'credentials'))
        else:
            remove_tree(folder / 'chrome')
            remove_tree(folder / 'credentials')
        return {'sites': []}

    async def stop(self):
        await asyncio.gather(*(b.stop() for b in self.instances.values()))
        await ct_browser_actions.stop_driver()


def remove_tree(path: Path) -> None:
    if path.is_symlink():
        raise BrowserUnavailable('Browser profile storage is unavailable.')
    if path.exists():
        shutil.rmtree(path)


def stored_cookie_domains(chrome: Path) -> list[str]:
    """Cookie host keys from a stopped profile's own database, read-only. Values are never read."""
    for relative in ('Default/Network/Cookies', 'Default/Cookies'):
        path = chrome / relative
        if not path.is_file() or path.is_symlink():
            continue
        try:
            db = sqlite3.connect(f'file:{path}?mode=ro&immutable=1', uri=True)
            try:
                return [row[0] for row in db.execute('select distinct host_key from cookies')]
            finally:
                db.close()
        except sqlite3.Error:
            return []
    return []
