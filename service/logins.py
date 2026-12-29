"""Saved passwords, sign-in codes, API keys and passkeys. README.md has the rules.

Each one is an encrypted file. What a list needs (site, name, when) stays in memory; a secret is decrypted
only to be used. Secrets leave this file through reveal(), code(), the engine's vault and Chrome's own
passkey store, all inside this service, and never through entries(), history, a log line or an error.
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import functools
import hmac
import html
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import ssl
import stat
import struct
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qs, quote, quote_plus, urlsplit

import aiohttp
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from publicsuffixlist import PublicSuffixList
from yarl import URL

log = logging.getLogger("logins")

MAX_SECRET = 4096
DOTS = "••••"
CHAT = "Host Chat"

# What update() may change.
FIELDS = {"login": {"username", "password", "code_secret", "site"}, "key": {"name", "value", "sites"}, "passkey": set()}


class LoginError(ValueError):
    """Safe to show anyone: the message never holds a value."""


# -- checks --

def _origin(value: object) -> str:
    from ct_credentials import https_origin
    try:
        return https_origin(value)
    except ValueError:
        raise LoginError("Use a public https site.") from None


def _host(origin: str) -> str:
    return origin.removeprefix("https://")


SUFFIXES = PublicSuffixList()  # Also the names where anyone can have a site, such as github.io.


@functools.lru_cache(8192)
def _owner(site: str) -> str:
    """The name one owner has: example.co.uk for shop.example.co.uk, me.github.io for me.github.io. "" for co.uk."""
    return SUFFIXES.privatesuffix(site.removeprefix("https://")) or ""


@functools.lru_cache(8192)
def _bare(site: str) -> str:
    """www.example.com and example.com are the same site. www.github.io is a stranger's."""
    host = site.removeprefix("https://")
    return rest if _owner(rest := host.removeprefix("www.")) else host


def _hosts(values: object) -> list[str]:
    if not isinstance(values, (list, tuple)) or not 1 <= len(values) <= 20:
        raise LoginError("A key needs 1 to 20 sites.")
    hosts = {_host(_origin(text if "://" in text else "https://" + text)) for text in map(str, values)}
    if not all(re.fullmatch(r"[a-z0-9._-]+", host) for host in hosts):
        raise LoginError("Name each site in full, without a wildcard.")
    return sorted(hosts)


def _text(value: object, what: str, *, needed: bool = False, limit: int = MAX_SECRET) -> str:
    if not isinstance(value, str) or len(value) > limit or (needed and not value.strip()):
        raise LoginError(f"That {what} cannot be saved.")
    return value


def _header_text(value: object, what: str, low: int, high: int) -> str:
    if not isinstance(value, str) or not low <= len(value) <= high or not re.fullmatch(r"[ -~]*", value):
        raise LoginError(f"That {what} cannot be sent in a header.")
    return value


def _key_value(value: object) -> str:
    # Shorter than 8 characters could not be hidden in an answer without hiding ordinary words too.
    return _header_text(value.strip() if isinstance(value, str) else value, "key", 8, MAX_SECRET)


def key_header(header: object = None, prefix: object = None) -> tuple[str, str]:
    """How a key is sent: as `Authorization: Bearer`, or in another header, where nothing goes before it unless named."""
    header = "Authorization" if header is None else header
    if not isinstance(header, str) or not TOKEN.fullmatch(header) or header.lower() in OURS:
        raise LoginError("That header cannot carry a key.")
    if prefix is None:
        prefix = "Bearer " if header.lower() == "authorization" else ""
    return header, _header_text(prefix, "prefix", 0, 100)


def _protected(record: dict) -> bool:
    import sites
    origins = {record["site"], *("https://" + host for host in record["sites"])} - {""}
    return any(sites.protected(origin) for origin in origins)


def masked(username: str) -> str:
    return username[:1] + DOTS if username else "Saved sign-in"


def _recent(record: dict) -> tuple:
    return record["used"] or 0, record["updated"]


# -- encrypted files --

def _private(path: Path, kind=stat.S_ISREG) -> None:
    try:
        info = path.lstat()
    except OSError:
        raise LoginError("Saved logins storage is unavailable.") from None
    if not kind(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise LoginError("Saved logins storage is unavailable.")


class Files:
    """One folder of encrypted records and the random key that opens them."""

    def __init__(self, folder: Path):
        self.folder, self.key = folder, folder / "key"
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        _private(folder, stat.S_ISDIR)
        if not os.path.lexists(self.key):
            if any(folder.glob("*.enc")):
                raise LoginError("The key for saved logins is missing. Restore it from the backup.")
            self._put(self.key, AESGCM.generate_key(256), os.link)  # link() never replaces a file.
        _private(self.key)
        key = self.key.read_bytes()
        if len(key) != 32:
            raise LoginError("The key for saved logins is damaged. Restore it from the backup.")
        self.cipher = AESGCM(key)

    def _check(self) -> None:
        _private(self.folder, stat.S_ISDIR)
        _private(self.key)

    def _put(self, path: Path, data: bytes, place=os.replace) -> None:
        fd, temporary = tempfile.mkstemp(dir=self.folder, prefix=".new-")
        try:
            with os.fdopen(fd, "wb") as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
            place(temporary, path)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temporary)
        folder = os.open(self.folder, os.O_RDONLY)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)

    def names(self) -> list[str]:
        return [path.stem for path in self.folder.glob("*.enc")]

    def read(self, name: str) -> dict:
        self._check()
        path = self.folder / f"{name}.enc"
        _private(path)
        data = path.read_bytes()
        try:
            # The name is authenticated too, so one record cannot stand in for another.
            return json.loads(self.cipher.decrypt(data[:12], data[12:], name.encode()))
        except (InvalidTag, ValueError):
            raise LoginError("A saved login could not be read. Enter it again.") from None

    def write(self, name: str, record: dict) -> None:
        self._check()
        nonce = os.urandom(12)
        data = self.cipher.encrypt(nonce, json.dumps(record).encode(), name.encode())
        self._put(self.folder / f"{name}.enc", nonce + data)

    def remove(self, name: str) -> None:
        self._check()
        path = self.folder / f"{name}.enc"
        _private(path)
        path.unlink()


# -- sign-in codes (RFC 6238) --

def parse_code_secret(text: object) -> dict:
    """An authenticator secret, as sites show it: base32 letters or the otpauth:// address in the QR code."""
    try:
        text = _text(text, "code").strip()
        given = {}
        if text.lower().startswith("otpauth:"):
            url = urlsplit(text)
            if url.netloc.lower() != "totp":
                raise ValueError
            given = {name.lower(): values[0] for name, values in parse_qs(url.query).items()}
            text = given["secret"]
        secret = re.sub(r"[\s-]", "", text).upper().rstrip("=")
        secret += "=" * (-len(secret) % 8)
        code = {"secret": secret, "algorithm": given.get("algorithm", "SHA1").lower(),
                "digits": int(given.get("digits", 6)), "period": int(given.get("period", 30))}
        # 8 bytes: a six-digit code pasted here by mistake is refused instead of saved.
        if (len(base64.b32decode(secret)) < 8 or code["algorithm"] not in ("sha1", "sha256", "sha512")
                or not 6 <= code["digits"] <= 8 or not 5 <= code["period"] <= 300):
            raise ValueError
        return code
    except (ValueError, KeyError):
        raise LoginError("That is not an authenticator secret or otpauth address.") from None


def totp(code: dict, at: float) -> str:
    counter = struct.pack(">Q", int(at // code["period"]))
    digest = hmac.new(base64.b32decode(code["secret"]), counter, code["algorithm"]).digest()
    start = digest[-1] & 15
    number = int.from_bytes(digest[start:start + 4], "big") & 0x7FFFFFFF
    return str(number % 10 ** code["digits"]).zfill(code["digits"])


# -- the store --

@dataclass(repr=False)
class Login:
    """One login or key with its secrets, for use inside this process only."""
    id: str
    kind: str
    profile: str
    site: str
    sites: list[str]
    username: str = ""
    password: str = ""
    name: str = ""
    value: str = ""
    header: str = ""
    prefix: str = ""

    def __repr__(self) -> str:
        return f"<Login {self.id}, values hidden>"


class Logins:
    def __init__(self, folder: Path, history, changed):
        self.files, self.history, self.changed = Files(folder), history, changed
        self.records: dict[str, dict] = {}  # Everything but the secrets.
        self.live: set[Passkeys] = set()
        self.spent: dict[str, set[str]] = {}  # used_passwords(), by profile.
        names, bad = self.files.names(), 0
        for name in names:
            try:
                self._index(self.files.read(name))
            except LoginError:
                bad += 1
        if bad == len(names) > 0:
            raise LoginError("Saved logins do not open with this key. Restore both from the backup.")
        if bad:
            history.add("service", f"could not read {bad} of {len(names)} saved logins")

    def _index(self, record: dict) -> None:
        self.records[record["id"]] = {**{name: value for name, value in record.items() if name != "secret"},
                                      "has": {name for name, value in record["secret"].items() if value}}

    def _find(self, id: str) -> dict:
        found = self.records.get(id) if isinstance(id, str) else None
        if found is None:
            raise LoginError("That login is not saved here.")
        return found

    def _keep(self, record: dict) -> None:
        if record["kind"] == "login" and record["used"] and record["secret"].get("password"):
            self.used_passwords(record["profile"]).add(record["secret"]["password"])
        self.files.write(record["id"], record)
        self._index(record)

    def _tell(self, by: str, what: str, record: dict, *, site: str = "", session: str = "") -> None:
        site = site or record["site"] or ", ".join(record["sites"])
        self.history.add(by, what, site=site, profile=record["profile"], session=session)
        if record["kind"] == "passkey":
            for passkeys in list(self.live):
                passkeys.refresh()
        self.changed()

    def _use(self, id: str, by: str, what: str, *, site: str = "", session: str = "", **changes) -> dict:
        record = self.files.read(self._find(id)["id"])
        record.update(changes, used=time.time())
        self._keep(record)
        self._tell(by, what, record, site=site, session=session)
        return record

    def _new(self, kind: str, *, profile="", site="", sites=(), name="", **more) -> dict:
        return {"id": secrets.token_hex(8), "kind": kind, "profile": profile, "site": site, "sites": list(sites),
                "name": name, "allow": "ask", "updated": time.time(), "used": None, "secret": {}, **more}

    def _entry(self, record: dict, full: bool = False) -> dict:
        protected, name = _protected(record), record["name"]
        if record["kind"] != "key" and not (full and name):
            name = masked(name) if name or record["kind"] == "login" else "Passkey"
        return {"id": record["id"], "kind": record["kind"], "profile": record["profile"], "site": record["site"],
                "name": name, "hasPassword": "password" in record["has"], "hasCode": "code" in record["has"],
                # A site can become protected after Owner chose "always".
                "allow": "ask" if protected else record["allow"], "protected": protected,
                "sites": list(record["sites"]), "updated": record["updated"], "used": record["used"]}

    def entries(self, profile: str | None = None, *, full: bool = False) -> list[dict]:
        """Everything saved, or one profile's logins and passkeys. A key belongs to no profile. `full` is for
        Owner's own screen: whole user names."""
        found = [self._entry(record, full) for record in self.records.values() if profile in (None, record["profile"])]
        return sorted(found, key=lambda one: (one["kind"], one["site"] or one["name"], one["name"], one["id"]))

    def for_site(self, profile: str, origin: str) -> list[dict]:
        """The logins and passkeys that fit this page, most recently used first."""
        try:
            host = _host(_origin(origin))
        except LoginError:
            return []
        # A passkey is for a name and everything under it, as in Chrome; a password is for one site.
        fits = [record for record in self.records.values() if record["profile"] == profile and (
            _bare(record["site"]) == _bare(host) if record["kind"] == "login" else
            record["kind"] == "passkey" and ("." + host).endswith("." + record["sites"][0]))]
        return [self._entry(record) for record in sorted(fits, key=_recent, reverse=True)]

    def for_him(self, profile: str, origin: str) -> list[dict]:
        """What Owner can fill in here himself: the logins that fit this page, then the others of the same owner,
        such as accounts.example.com for shop.example.com. Those say their site, and he has to confirm it."""
        host, owner = _host(origin), _owner(origin)
        found = [record for record in self.records.values() if record["kind"] == "login" and record["profile"] == profile
                 and (_bare(record["site"]) == _bare(host) or owner and _owner(record["site"]) == owner)]
        found.sort(key=lambda one: (_bare(one["site"]) == _bare(host), *_recent(one)), reverse=True)
        return [{"id": one["id"], "name": one["name"], "site": "" if _bare(one["site"]) == _bare(host) else _host(one["site"]),
                 "hasPassword": "password" in one["has"], "hasCode": "code" in one["has"]} for one in found[:30]]

    def _accounts(self, profile: str, site: str) -> list[dict]:
        return [record for record in self.records.values()
                if record["kind"] == "login" and record["profile"] == profile and record["site"] == site]

    def _named(self, profile: str, site: str, username: str) -> dict | None:
        """The login of this account. Capitals do not make another account, for any part of this service."""
        wanted = username.strip().casefold()
        return next((one for one in self._accounts(profile, site) if one["name"].strip().casefold() == wanted), None)

    # -- changes --

    def _change(self, record: dict, changes: dict) -> None:
        """None leaves a value as it is; an empty one removes it."""
        def approved_for():
            return record["sites"], record["name"] if record["kind"] == "login" else ""
        before = approved_for()
        for name, value in changes.items():
            if name not in FIELDS[record["kind"]]:
                raise LoginError(f"A {record['kind']} has no {name} to change.")
            if value is None:
                continue
            if name == "username":
                record["name"] = _text(value, "user name")
            elif name == "name":
                record["name"] = _text(value, "name", needed=True, limit=80).strip()
            elif name == "password":
                record["secret"]["password"] = _text(value, "password")
            elif name == "code_secret":
                record["secret"]["code"] = parse_code_secret(value) if value else None
            elif name == "value":
                record["secret"]["value"] = _key_value(value)
            elif name == "site":
                record["site"] = _origin(value)
                record["sites"] = [_host(record["site"])]
            elif name == "sites":
                record["sites"] = _hosts(value)
        if approved_for() != before:
            record["allow"] = "ask"
        record["updated"] = time.time()

    def _save_login(self, profile, site, username, password, code_secret, by, replace=True, **more) -> str:
        site, username = _origin(site), _text(username or "", "user name")
        profile = _text(profile, "profile", needed=True, limit=80)
        match = self._named(profile, site, username)
        if match and not replace and (password and "password" in match["has"] or code_secret and "code" in match["has"]):
            raise LoginError("That account is already saved, and only Owner can replace what is saved, on the screen.")
        record = (self.files.read(match["id"]) if match else
                  self._new("login", profile=profile, site=site, sites=[_host(site)], name=username))
        self._change(record, {"password": password, "code_secret": code_secret})
        record.update(more)
        self._keep(record)
        self._tell(by, "updated a login" if match else "saved a login", record)
        return record["id"]

    def save_login(self, profile, site, username, password=None, code_secret=None, *, by, replace=True) -> str:
        """`replace=False` is for agents: it can add what is missing, not change what is there."""
        return self._save_login(profile, site, username, password, code_secret, by, replace)

    async def bring(self, profile: str, many: list, *, by: str, replace: bool = False) -> dict:
        """Logins that another password manager exported. A login that is already here with another password stays
        as it is, and is counted, unless `replace`."""
        count = dict.fromkeys(("added", "same", "other", "bad"), 0)
        for one in many:
            await asyncio.sleep(0)  # Hundreds of them must not hold up everything else.
            try:
                site, username = "https://" + _hosts([one["site"]])[0], _text(one["username"], "user name").strip()
                given = {"password": _text(one["password"], "password")}
                with contextlib.suppress(LoginError):  # Without its codes a login is still a login.
                    given["code"] = one["code_secret"] and parse_code_secret(one["code_secret"])
                match = self._named(profile, site, username)
                record = self.files.read(match["id"]) if match else self._new("login", profile=profile, site=site, sites=[_host(site)], name=username)
            except (LoginError, KeyError, TypeError):
                count["bad"] += 1
                continue
            kept = record["secret"]
            changed = {name: value for name, value in given.items() if value and value != kept.get(name)}
            if any(kept.get(name) for name in changed) and not replace:
                count["other"] += 1
            elif changed:
                kept.update(changed)
                record["updated"] = time.time()
                self._keep(record)
                count["added"] += 1
            else:
                count["same"] += 1
        if count["added"]:
            self.history.add(by, f"imported {count['added']} logins", profile=profile)
            self.changed()
        return count

    def save_key(self, name, sites, value, *, header="Authorization", prefix="Bearer ", by) -> str:
        header, prefix = key_header(header, prefix)
        record = self._new("key", header=header, prefix=prefix)
        self._change(record, {"name": name or "", "sites": sites or (), "value": value or ""})
        self._check_twin(record)
        self._keep(record)
        self._tell(by, f"saved the key {record['name']}", record)
        return record["id"]

    def sent(self, id: str) -> tuple[str, str]:
        """How a key is sent: its header and what stands in front of it."""
        record = self._find(id)
        return record.get("header", ""), record.get("prefix", "")

    @staticmethod
    def check(*, password: str = "", code_secret: str = "", value: str = "") -> None:
        """Refuses what could not be saved, before anything is."""
        _text(password, "password")
        if code_secret:
            parse_code_secret(code_secret)
        if value:
            _key_value(value)

    def _check_twin(self, record: dict) -> None:
        def same(one):
            return [one[part] for part in ("kind", "profile", "site")] + [
                one["name"].strip().casefold()]
        if any(same(one) == same(record) for one in self.records.values() if one["id"] != record["id"]):
            raise LoginError("That name is already saved here.")

    def update(self, id: str, *, by: str, **changes) -> None:
        record = self.files.read(self._find(id)["id"])
        self._change(record, changes)
        self._check_twin(record)
        self._keep(record)
        self._tell(by, f"changed the key {record['name']}" if record["kind"] == "key" else "changed a login", record)

    def allow(self, id: str, how: str, *, by: str) -> None:
        if how not in ("ask", "always"):
            raise LoginError("Choose ask or always.")
        record = self.files.read(self._find(id)["id"])
        if how == "always" and _protected(record):
            raise LoginError("This site is protected, so it asks every time.")
        record["allow"] = how
        self._keep(record)
        self._tell(by, f"set a {record['kind']} to {'use without asking' if how == 'always' else 'ask first'}", record)

    def forget(self, id: str, *, by: str) -> None:
        record = self._find(id)
        self.files.remove(id)
        del self.records[id]
        self._tell(by, f"deleted a {record['kind']}", record)

    # -- use, inside this process only --

    def account(self, profile: str, origin: str, username: str) -> dict | None:
        """The saved login for this user name. Listed names are masked, so only the store can tell."""
        found = self._named(profile, _origin(origin), username)
        return found and self._entry(found)

    def reveal(self, id: str, *, by: str = "service", session: str = "") -> Login:
        kind = self._find(id)["kind"]
        if kind == "passkey":
            raise LoginError("A passkey is only used by Chrome.")
        record = self._use(id, by, f"used a saved {kind}", session=session)
        secret, name, login = record["secret"], record["name"], kind == "login"
        return Login(id, kind, record["profile"], record["site"], record["sites"],
                     username=name if login else "", name="" if login else name, password=secret.get("password") or "",
                     value=secret.get("value") or "", header=record.get("header", ""), prefix=record.get("prefix", ""))

    def _code(self, id: str) -> dict:
        if "code" not in self._find(id)["has"]:
            raise LoginError("No sign-in code is saved for this login.")
        return self.files.read(id)["secret"]["code"]

    def code(self, id: str, *, by: str = "service", session: str = "") -> str:
        text = totp(self._code(id), time.time())
        self._use(id, by, "used a sign-in code", session=session)
        return text

    async def fresh_code(self, id: str, *, by: str = "service", session: str = "") -> str:
        """code(), after waiting for the next one when under three seconds are left to type it."""
        period = self._code(id)["period"]
        left = period - time.time() % period
        if left < 3:
            await asyncio.sleep(left + 0.05)
        return self.code(id, by=by, session=session)

    def used_passwords(self, profile: str) -> set[str]:
        """What a page of this profile may still show, also after a restart of this service. It holds what any part
        of the service used, and a password that was replaced since."""
        if profile not in self.spent:
            used = [one["id"] for one in self.records.values()
                    if one["kind"] == "login" and one["profile"] == profile and one["used"] and "password" in one["has"]]
            self.spent[profile] = {self.files.read(id)["secret"]["password"] for id in used}
        return self.spent[profile]

    def vault(self, profile: str) -> EngineVault:
        return EngineVault(self, profile)

    # -- passkeys, called by Passkeys --

    def passkeys(self, profile: str) -> list[dict]:
        return [record for record in self.records.values()
                if record["kind"] == "passkey" and record["profile"] == profile]

    def _add_passkey(self, profile: str, url: str, credential: dict, by: str, session: str) -> str | None:
        name = str(credential.get("rpId") or "")
        try:
            site = _origin("https://" + name)
        except LoginError:
            return None  # localhost and private names: the passkey lasts as long as the tab.
        with contextlib.suppress(LoginError):
            page = _origin(url)
            if page.endswith("." + name):
                site = page  # Where it was made says more than "example.com", and may be protected.
        if sum(one["sites"] == [name] and time.time() - one.get("made", 0) < 3600 for one in self.passkeys(profile)) >= 5:
            log.warning("a site made more than 5 passkeys in an hour, so one was not saved")
            return None  # A page needs no click for this, and could fill the list.
        record = self._new("passkey", made=time.time(), profile=profile, site=site, sites=[name], name=credential.get("userName") or "",
                           credential=credential["credentialId"], account=credential.get("userHandle") or "",
                           count=credential["signCount"], secret={"credential": credential})
        self._keep(record)
        self._tell(by, "saved a passkey", record, session=session)
        return record["id"]

    # -- moving in --

    def import_engine_vault(self, folder: Path, profile: str) -> dict:
        """Copy the logins from one of the engine's own credential folders. The folder is only read, and a
        login already here is left as it is."""
        from cryptography.fernet import Fernet, InvalidToken
        folder, counts = Path(folder), {"imported": 0, "already": 0, "failed": 0}
        _private(folder, stat.S_ISDIR)
        _private(folder / "key")
        try:
            cipher = Fernet((folder / "key").read_bytes())
        except ValueError:
            raise LoginError("That folder's key cannot be used.") from None
        for path in sorted(folder.glob("*.enc")):
            try:
                _private(path)
                data = json.loads(cipher.decrypt(path.read_bytes()))
                site, username = _origin(data["origin"]), data.get("username") or ""
                if self._named(profile, site, username):
                    counts["already"] += 1
                    continue
                self._save_login(profile, site, username, data.get("password") or "", None, "service",
                                 cancel=data.get("allowCancellation") is True, updated=path.stat().st_mtime)
                counts["imported"] += 1
            except (InvalidToken, ValueError, KeyError, AttributeError):
                counts["failed"] += 1
        return counts


# -- the engine's own sign-in panel --

@contextlib.contextmanager
def _engine_errors():
    """The engine shows CredentialError to Owner and hides every other error."""
    from ct_credentials import CredentialError
    try:
        yield
    except LoginError as error:
        raise CredentialError(str(error)) from None


class EngineVault:
    """ct_credentials.CredentialVault over this store, so Host Chat's sign-in panel shows and uses the
    same logins. The panel knows one login per site: the most recently used."""

    def __init__(self, logins: Logins, profile: str):
        self.logins, self.profile = logins, profile

    def _found(self, origin: str) -> list[dict]:
        from ct_credentials import https_origin
        return sorted(self.logins._accounts(self.profile, https_origin(origin)), key=_recent, reverse=True)

    def has(self, origin: str) -> bool:
        return bool(self._found(origin))

    def available(self, origin: str, username: bool, password: bool) -> bool:
        found = self._found(origin)
        return (bool(found) and (not username or bool(found[0]["name"]))
                and (not password or "password" in found[0]["has"]))

    def load(self, origin: str) -> dict:
        with _engine_errors():
            found = self._found(origin)
            if not found:
                raise LoginError("Saved sign-in could not be read. Enter it again.")
            record = self.logins._use(found[0]["id"], CHAT, "used a saved login")
        return {"origin": record["site"], "username": record["name"],
                "password": record["secret"].get("password") or "", "allowCancellation": record.get("cancel") is True}

    def save(self, origin: str, username: str, password: str, allow_cancellation: bool = False) -> None:
        with _engine_errors():
            self.logins._save_login(self.profile, origin, username, password, None, CHAT,
                                    cancel=allow_cancellation is True, used=time.time())

    def revoke(self, origin: str) -> None:
        with _engine_errors():
            found = self._found(origin)
            if not found:
                raise LoginError("Saved sign-in could not be read. Enter it again.")
            for one in found:
                record = self.logins.files.read(one["id"])
                record["cancel"] = False
                self.logins._keep(record)
            self.logins._tell(CHAT, "stopped automatic use of a login", found[0])

    def forget(self, origin: str) -> None:
        """Deletes the login the panel shows. Another account on the same site then takes its place there."""
        with _engine_errors():
            for one in self._found(origin)[:1]:
                self.logins.forget(one["id"], by=CHAT)

    def sites(self) -> list[str]:
        return sorted({one["site"] for one in self.logins.records.values()
                       if one["kind"] == "login" and one["profile"] == self.profile})

    def masked_accounts(self) -> dict[str, str]:
        return {site: masked(self._found(site)[0]["name"]) for site in self.sites()}


# -- requests with a key --

TOKEN = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}")
METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
# Host could send the key to another site on the same servers; Range could return half of an echoed key.
OURS = {"host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer", "expect",
        "accept-encoding", "range", "proxy-authorization", "proxy-connection"}
ANSWER_LIMIT = 2_000_000
READABLE = {"", "identity", "gzip", "deflate", "br", "zstd"}  # What aiohttp unpacks, or refuses, itself.


def _forms(value: str, prefix: str = "") -> list[str]:
    """Every way a site is likely to repeat a key, longest first: plain, URL-encoded, escaped and base64."""
    plain, forms = {value}, set()
    if prefix.strip().lower() == "basic":
        with contextlib.suppress(ValueError):
            pair = base64.b64decode(value).decode()
            plain |= {text for text in (pair, *pair.split(":", 1)) if len(text) >= 8}
    for text in plain:
        raw, quoted = text.encode(), json.dumps(text)[1:-1]
        whole = base64.b64encode(raw).decode()
        encoded = {whole, whole.rstrip("=")}
        for before in range(3):  # Inside longer base64 the same bytes read three ways.
            shifted = base64.b64encode(bytes(before) + raw).decode()
            encoded.add(shifted[-(-before * 8 // 6):(before + len(raw)) * 8 // 6])
        encoded |= {one.replace("+", "-").replace("/", "_") for one in encoded}
        urls = {quote(one, safe=safe) for one in {text, *encoded} for safe in ("", "/")} | {quote_plus(text)}
        urls |= {re.sub("%..", lambda match: match[0].lower(), one) for one in urls}
        forms |= {text, quoted, quoted.replace("/", "\\/"), html.escape(text)} | encoded | urls
    return sorted(forms, key=len, reverse=True)


def _hide(text: str, forms: list[str]) -> str:
    for form in forms:
        text = text.replace(form, DOTS)
    return text


async def _lookup(host: str) -> list[tuple[str, int]]:
    """Where a site is, if every address is on the public internet."""
    from ct_browser import blocked_ip
    try:
        found = await asyncio.wait_for(
            asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM), 10)
    except (OSError, TimeoutError):
        raise LoginError(f"{host} could not be found.") from None
    addresses = list(dict.fromkeys(info[4][0] for info in found))
    # is_global also refuses Tailscale's addresses, which blocked_ip lets through.
    if not addresses or any(blocked_ip(one) or not ipaddress.ip_address(one).is_global for one in addresses):
        raise LoginError(f"{host} is not on the public internet.")
    return [(address, 443) for address in addresses]


def _tls() -> ssl.SSLContext:
    return ssl.create_default_context()


class _Pinned(aiohttp.abc.AbstractResolver):
    """Connects to the addresses that were checked, never to a second lookup's."""

    def __init__(self, host: str, addresses: list[tuple[str, int]]):
        self.host, self.addresses = host, addresses

    async def resolve(self, host, port=0, family=socket.AF_INET):
        if host != self.host:
            raise OSError("Unexpected host")
        return [{"hostname": host, "host": address, "port": port, "proto": 0, "flags": socket.AI_NUMERICHOST,
                 "family": socket.AF_INET6 if ":" in address else socket.AF_INET} for address, port in self.addresses]

    async def close(self) -> None:
        pass


def _request(record: dict, method, url, headers, body) -> tuple[str, URL, dict, bytes | None]:
    """The caller's part of a request, checked before a key is added to it."""
    method = str(method or "GET").upper()
    if method not in METHODS:
        raise LoginError("Use GET, HEAD, POST, PUT, PATCH, DELETE or OPTIONS.")
    try:
        target = URL(url).with_fragment(None)
    except (TypeError, ValueError):
        raise LoginError("Use a full https address.") from None
    host = _host(_origin(str(target)))
    if host not in record["sites"] or target.raw_host != host:
        raise LoginError(f"This key is only for {', '.join(record['sites'])}.")
    if headers is not None and not isinstance(headers, dict):
        raise LoginError("Headers must be names and values.")
    sent = {}
    for name, value in (headers or {}).items():
        if not isinstance(name, str) or not TOKEN.fullmatch(name):
            raise LoginError("That header name cannot be sent.")
        if name.lower() in OURS | {record["header"].lower()} or "method" in name.lower():  # X-HTTP-Method-Override
            raise LoginError(f"Leave out the {name} header.")
        sent[name] = _header_text(str(value), f"{name} value", 0, 8000)
    if isinstance(body, (dict, list)):
        body = json.dumps(body)
        if not any(name.lower() == "content-type" for name in sent):
            sent["Content-Type"] = "application/json"
    if isinstance(body, str):
        body = body.encode()
    if body is not None and (not isinstance(body, bytes) or len(body) > ANSWER_LIMIT):
        raise LoginError("That body cannot be sent.")
    return method, target, sent, body


async def send_request(core, id: str, method: str, url: str, headers: dict | None, body, *, by: str) -> dict:
    """Use a saved key without showing it. Redirects are returned, not followed."""
    record = core.logins._find(id)
    if record["kind"] != "key":
        raise LoginError("That is not a saved key.")
    method, target, sent, body = _request(record, method, url, headers, body)
    host = target.raw_host
    addresses = await _lookup(host)
    record = core.logins._use(id, by, f"sent a {method} with the key {record['name']}", site="https://" + host)
    value = record["secret"]["value"]
    sent[record["header"]] = record["prefix"] + value
    forms = _forms(value, record["prefix"])
    spare, raw, failed = len(forms[0]), bytearray(), ""
    try:
        async with aiohttp.ClientSession(
                connector=aiohttp.TCPConnector(resolver=_Pinned(host, addresses), ssl=_tls()),
                cookie_jar=aiohttp.DummyCookieJar(), timeout=aiohttp.ClientTimeout(total=60)) as session:
            async with session.request(method, target, headers=sent, data=body, allow_redirects=False) as answer:
                if answer.headers.get("Content-Encoding", "").lower() not in READABLE:
                    raise ValueError
                async for chunk in answer.content.iter_chunked(65536):
                    raw += chunk
                    if len(raw) > ANSWER_LIMIT + spare:
                        break
                status, charset = answer.status, answer.charset or "utf-8"
                fields = [(name, value) for name, value in answer.headers.items()]
    except (aiohttp.ClientError, OSError, TimeoutError, ValueError) as error:
        failed = type(error).__name__
    if failed:  # Raised out here because aiohttp's errors carry the request's headers.
        raise LoginError(f"{host} did not answer properly ({failed}).")
    truncated = len(raw) > ANSWER_LIMIT
    try:
        text = raw.decode(charset, "replace")
    except (LookupError, ValueError):
        text = raw.decode("utf-8", "replace")
    text = _hide(text, forms)
    if truncated:
        text = text[:-spare][:ANSWER_LIMIT]  # The last bytes read may be the start of a key.
    shown: dict[str, str] = {}
    for name, value in fields:
        name, value = _hide(name, forms), _hide(value, forms)
        shown[name] = f"{shown[name]}, {value}" if name in shown else value
    return {"status": status, "headers": shown, "body": text, "truncated": truncated}


# -- passkeys --

PERMIT_SECONDS = 180
AUTHENTICATOR = {"protocol": "ctap2", "ctap2Version": "ctap2_1", "transport": "internal", "hasResidentKey": True,
                 "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True,
                 # Kept and backed up outside this Chrome, which is what these two tell a site.
                 "defaultBackupEligibility": True, "defaultBackupState": True}


@dataclass(eq=False)
class Seat:
    """One tab's authenticator and what is in it."""
    tab: object
    authenticator: str = ""
    loaded: dict[str, tuple[str, int]] = field(default_factory=dict)  # Our id: Chrome's id and use count.
    permits: dict[str, float] = field(default_factory=dict)           # Our id: until when.
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class Passkeys:
    """One live Chrome profile's passkeys, kept in the store instead of in Chrome.

    Chrome's own passkey window cannot be reached from here, so each tab gets a virtual authenticator that
    answers a page at once. A page can therefore sign in with any passkey it holds, without a click. That is
    why a tab holds only passkeys set to "always" and ones just permitted with allow_once() or just made there.
    Call attach() at the end of the engine's _configure(): it covers every tab and popup before its first page.

    Chrome drops a tab's authenticators whenever any DevTools session on that tab closes, and the engine's
    Playwright link opens and closes one before its first action on a page. A page would then wait on a window
    nobody can see. So the link checks every tab again (_fill) before it hands a page over to be clicked.
    """

    def __init__(self, logins: Logins, profile: str):
        self.logins, self.profile = logins, profile
        self.browser = self._engine = None
        self.seats: dict[str, Seat] = {}  # By the tab's DevTools session.

    async def attach(self, browser, tab) -> None:
        """Give a tab its passkeys. A tab without them still works, so failing here is only logged."""
        self._join(browser)
        await self._fill(self.seats.setdefault(tab.session_id, Seat(tab)))

    async def detach(self, browser) -> None:
        """Before Chrome stops, or to leave passkeys to Chrome."""
        if browser is not self.browser:
            return
        browser._on_event, browser.playwright_link.page_for = self._engine
        self.browser = None
        self.logins.live.discard(self)
        seats, self.seats = self.seats, {}
        for session in seats:
            with contextlib.suppress(Exception):
                await browser.send("WebAuthn.disable", session=session)

    async def allow_once(self, browser, tab, id: str) -> None:
        """Let this tab sign in with one passkey, once, within three minutes. Call it after Owner says yes."""
        seat, record = self.seats.get(tab.session_id), self.logins._find(id)
        if seat is None or record["kind"] != "passkey" or record["profile"] != self.profile:
            raise LoginError("That passkey cannot be used in this tab.")
        for other in self.logins.passkeys(self.profile):
            if other["sites"] == record["sites"]:
                seat.permits.pop(other["id"], None)
        self._permit(seat, id)
        await self._fill(seat)
        if id not in seat.loaded:
            raise LoginError("Chrome did not take the passkey.")

    def refresh(self) -> None:
        """A passkey was saved, used, allowed or deleted: bring every open tab in line."""
        for session, seat in list(self.seats.items()):
            if session in self.browser._sessions:
                self.browser.schedule(self._fill(seat))
            else:
                del self.seats[session]  # The tab closed.

    def _permit(self, seat: Seat, id: str) -> None:
        seat.permits[id] = time.monotonic() + PERMIT_SECONDS
        asyncio.get_running_loop().call_later(PERMIT_SECONDS + 1, self.refresh)

    def _wanted(self, seat: Seat) -> dict[str, dict]:
        records = sorted(self.logins.passkeys(self.profile), key=lambda record: record["updated"])
        permitted = {id for id, until in seat.permits.items() if until > time.monotonic()}
        # A permitted passkey is alone for its site, or Chrome could pick another account.
        taken = {record["sites"][0] for record in records if record["id"] in permitted}
        wanted = {}
        for record in records:
            site = record["sites"][0]
            if record["id"] in permitted or (site not in taken and self.logins._entry(record)["allow"] == "always"):
                # The newest per account: a site that made a second one replaced the first.
                wanted[site, record["account"] or record["id"]] = record
        return {record["id"]: record for record in wanted.values()}

    async def _fill(self, seat: Seat) -> None:
        """Make sure a tab's authenticator is there and holds just what it may."""
        browser, session = self.browser, seat.tab.session_id

        async def send(method, **params):
            await browser.send("WebAuthn." + method, {"authenticatorId": seat.authenticator, **params}, session=session)

        async with seat.lock:
            try:
                await send("setUserVerified", isUserVerified=True)  # Changes nothing: is it still there?
            except Exception:  # noqa: BLE001
                try:
                    await browser.send("WebAuthn.enable", session=session)
                    made = await browser.send("WebAuthn.addVirtualAuthenticator", {"options": AUTHENTICATOR},
                                              session=session)
                except Exception as error:  # noqa: BLE001
                    log.warning("a tab has no passkeys (%s)", type(error).__name__)
                    return
                seat.authenticator, seat.loaded = made["authenticatorId"], {}
            wanted = self._wanted(seat)
            for id, (credential, count) in list(seat.loaded.items()):
                # A use in another tab moves the count on. A site may refuse a passkey whose count goes back.
                if id not in wanted or wanted[id]["count"] > count:
                    del seat.loaded[id]
                    with contextlib.suppress(Exception):
                        await send("removeCredential", credentialId=credential)
            for id, record in wanted.items():
                if id in seat.loaded or id not in self.logins.records:
                    continue
                try:
                    saved = self.logins.files.read(id)["secret"]["credential"]
                    await send("addCredential", credential={**saved, "signCount": record["count"]})
                    seat.loaded[id] = record["credential"], record["count"]
                except Exception as error:  # noqa: BLE001
                    log.warning("a passkey could not be loaded (%s)", type(error).__name__)

    def _join(self, browser) -> None:
        """Take passkey events from the engine's reader, which ignores them, and follow its Playwright link."""
        if self.browser is browser:
            return
        from ct_browser_actions import link_for
        link = link_for(browser)
        self.browser, self._engine = browser, (browser._on_event, link.page_for)
        self.logins.live.add(self)
        engine, find_page = self._engine

        async def page_for(target_id):
            page = await find_page(target_id)
            await asyncio.gather(*(self._fill(seat) for session, seat in list(self.seats.items())
                                   if session in browser._sessions))
            return page

        async def on_event(method, params, session):
            if not method.startswith("WebAuthn."):
                return await engine(method, params, session)
            try:
                self._on_event(method, params, session)
            except Exception as error:  # noqa: BLE001  An error here would end the engine's connection.
                log.error("a passkey change was not saved (%s)", type(error).__name__)
                self.logins.history.add("service", "could not save a passkey change", profile=self.profile)

        browser._on_event, link.page_for = on_event, page_for

    def _on_event(self, method: str, params: dict, session: str) -> None:
        seat, credential = self.seats.get(session), params.get("credential") or {}
        if seat is None or method not in ("WebAuthn.credentialAdded", "WebAuthn.credentialAsserted"):
            return
        by, conversation = self._who(session)
        if method == "WebAuthn.credentialAdded":
            id = self.logins._add_passkey(self.profile, seat.tab.url, credential, by, conversation)
            if id:
                seat.loaded[id] = credential["credentialId"], credential["signCount"]
                self._permit(seat, id)
            return
        known = next((one for one in self.logins.passkeys(self.profile)
                      if one["credential"] == credential["credentialId"]), None)
        if known:
            seat.loaded[known["id"]] = credential["credentialId"], credential["signCount"]
            seat.permits.pop(known["id"], None)
            self.logins._use(known["id"], by, "signed in with a passkey", session=conversation,
                             count=max(known["count"], credential["signCount"]))

    def _who(self, session: str) -> tuple[str, str]:
        context = self.browser._sessions[session][0]
        if context.owner_holds():
            return "Owner", ""
        kind, _, rest = context.key.partition(":")
        client, _, conversation = rest.partition(":")
        return (client, conversation) if kind == "core" and client else (CHAT, "")


# -- new passwords --

LETTERS = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ"  # No i, l, o, I or O...
DIGITS = "23456789"                                          # ...and no 0 or 1.


def new_password() -> str:
    """20 characters in three groups, about 95 bits: abcdef-ghjkmn-pqrst!"""
    while True:
        text = "".join(secrets.choice(LETTERS + DIGITS) for _ in range(17))
        # What sites ask for: a letter first, both cases, a digit, a symbol and no doubled character.
        if (text[0].isalpha() and re.search("[a-z]", text) and re.search("[A-Z]", text) and re.search("[0-9]", text)
                and not re.search(r"(.)\1", text)):
            return f"{text[:6]}-{text[6:12]}-{text[12:]}!"
