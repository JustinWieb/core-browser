#!/usr/bin/env python3
"""Owner-only browser sign-in. Secrets never enter an agent tool or its result.

The service stores encrypted records beneath its existing protected secrets directory.
Every fill needs a fresh user response tied to one HTTPS origin, tab and document.
It fills the login form only; submitting or cancelling remains a browser action.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import tempfile
import time
from urllib.parse import urlsplit

from cryptography.fernet import Fernet

MAX_SECRET = 4096
REQUEST_SECONDS = 180


class CredentialError(ValueError):
    pass


def https_origin(value: object) -> str:
    try:
        url = urlsplit(str(value))
        if url.scheme != "https" or not url.hostname or url.username or url.password or url.port not in (None, 443):
            raise ValueError()
        host = url.hostname.encode("idna").decode("ascii").lower()
        # The browser additionally resolves public hosts before every navigation/resource.
        import ipaddress
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError()
        if "." not in host or host.endswith((".localhost", ".local", ".internal")):
            raise ValueError()
        return f"https://{host}"
    except (ValueError, UnicodeError):
        raise CredentialError("Sign-in requires a public HTTPS site.") from None


class CredentialVault:
    def __init__(self, directory: Path | None = None):
        self.directory = directory or Path(os.environ.get("CT_BROWSER_CREDENTIAL_DIR") or Path(os.environ["CT_BROWSER_STATE_DIR"]) / "legacy-credentials")

    def _private(self, path: Path, *, directory=False):
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise CredentialError("Saved sign-ins storage is unavailable.")
        if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
            raise CredentialError("Saved sign-ins storage is unavailable.")

    def _cipher(self) -> Fernet:
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._private(self.directory, directory=True)
        key = self.directory / "key"
        if not key.exists() and any(self.directory.glob("*.enc")):
            raise CredentialError("Saved sign-ins key is missing. Restore the protected backup.")
        try:
            fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "wb") as out:
                out.write(Fernet.generate_key()); out.flush(); os.fsync(out.fileno())
        self._private(key)
        return Fernet(key.read_bytes())

    def _path(self, origin: str) -> Path:
        return self.directory / (hashlib.sha256(origin.encode()).hexdigest() + ".enc")

    def has(self, origin: str) -> bool:
        return self._path(https_origin(origin)).exists()

    def available(self, origin: str, username: bool, password: bool) -> bool:
        if not self.has(origin): return False
        try:
            data = self.load(origin)
            return (not username or bool(data.get("username"))) and (not password or bool(data.get("password")))
        except CredentialError: return False

    def load(self, origin: str) -> dict:
        origin = https_origin(origin)
        try:
            path = self._path(origin)
            self._private(self.directory, directory=True); self._private(path)
            data = json.loads(self._cipher().decrypt(path.read_bytes()))
            if data.get("origin") != origin:
                raise ValueError()
            return data
        except Exception:
            raise CredentialError("Saved sign-in could not be read. Enter it again.") from None

    def save(self, origin: str, username: str, password: str, allow_cancellation: bool = False):
        origin = https_origin(origin)
        cipher = self._cipher()
        data = cipher.encrypt(json.dumps({"origin": origin, "username": username, "password": password, "allowCancellation": allow_cancellation is True}).encode())
        fd, temporary = tempfile.mkstemp(dir=self.directory)
        try:
            with os.fdopen(fd, "wb") as out:
                out.write(data); out.flush(); os.fsync(out.fileno())
            os.replace(temporary, self._path(origin))
        finally:
            if os.path.exists(temporary): os.unlink(temporary)

    def revoke(self,origin:str):
        data=self.load(origin)
        self.save(origin,data.get('username',''),data.get('password',''),False)

    def forget(self, origin: str):
        # Explicit user removal of a saved credential. Does not touch the browser's cookies.
        path = self._path(https_origin(origin))
        if path.exists():
            self._private(self.directory, directory=True); self._private(path); path.unlink()

    def masked_accounts(self) -> dict[str, str]:
        result = {}
        for origin in self.sites():
            username = self.load(origin).get('username', '')
            # Always hide all but the first character, including the email domain.
            result[origin] = (username[:1] + '••••') if username else 'Saved sign-in'
        return result

    def sites(self) -> list[str]:
        if not self.directory.exists(): return []
        self._private(self.directory, directory=True)
        cipher = self._cipher()
        sites = []
        for path in self.directory.glob("*.enc"):
            self._private(path)
            data = json.loads(cipher.decrypt(path.read_bytes()))
            sites.append(https_origin(data["origin"]))
        return sorted(sites)


# Capture element identities in this document. Never read input values, form labels or passwords.
# A credential is not filled into iframes or a form that sends to a different origin.
# Search boxes are never sign-in fields. A login without a <form> (common in app shells) is scoped to
# the nearest ancestor of the password field that holds a plausible username, so a header search or
# newsletter box elsewhere on the page cannot make the form ambiguous. type=email and
# autocomplete=username win over a plain text field when a scope has several candidates.
PREPARE_SCRIPT = r"""(function(nonce){
  if(location.protocol !== 'https:') return null;
  const visible = e => e.isConnected && !e.disabled && !e.readOnly && e.getClientRects().length > 0;
  const attr = (e,name) => (e.getAttribute && e.getAttribute(name)) || '';
  const search = e => e.type === 'search' || attr(e,'role').toLowerCase() === 'searchbox' ||
    !!(e.closest && e.closest('[role=search],search')) ||
    /search/i.test([e.name,e.id,attr(e,'placeholder'),attr(e,'aria-label')].join(' '));
  const passwords = [...document.querySelectorAll('input[type=password]')].filter(visible);
  if(passwords.length > 1) return null;
  const password = passwords[0] || null;
  const strong = e => e.type === 'email' || e.autocomplete === 'username';
  const plausible = e => visible(e) && !search(e) &&
    (strong(e) || (password && (e.type === 'text' || e.type === 'tel')));
  const candidates = scope => [...scope.querySelectorAll('input')].filter(plausible);
  const pick = list => {
    if(list.length <= 1) return list;
    const preferred = list.filter(strong);
    return preferred.length === 1 ? preferred : null;
  };
  let usernames = [];
  if(password && !password.form){
    for(let node = password.parentElement; node; node = node.parentElement){
      const found = candidates(node);
      if(found.length){ usernames = pick(found); break; }
    }
  } else {
    usernames = pick(candidates(password?.form || document));
  }
  if(!usernames || (!password && usernames.length !== 1)) return null;
  const username = usernames[0] || null;
  const fields = [username,password].filter(Boolean);
  if(fields.some(e => e.form && new URL(e.form.action,location.href).origin !== location.origin)) return null;
  if (nonce !== null) window.__ctPrivateSignIn = {nonce,origin:location.origin,href:location.href,username,password};
  return {origin:location.origin,username:!!username,password:!!password};
})(%s)"""

FILL_FUNCTION = r"""function(nonce,origin,username,password){
  const r=window.__ctPrivateSignIn;
  if(!r || r.nonce!==nonce || r.origin!==origin || location.origin!==origin || location.href!==r.href) return false;
  const fields=[r.username,r.password].filter(Boolean);
  if(!fields.length || fields.some(e=>!e.isConnected || e.disabled || e.readOnly || !e.getClientRects().length ||
      (e.form && new URL(e.form.action,location.href).origin!==origin))) return false;
  if(r.password && r.password.type!=='password') return false;
  if(r.username && !['email','text','tel'].includes(r.username.type)) return false;
  delete window.__ctPrivateSignIn;
  const setter=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set;
  // Set all values before any event handler can navigate or rewrite the other field.
  if(r.username) setter.call(r.username,username);
  if(r.password) setter.call(r.password,password);
  for(const e of fields){e.dispatchEvent(new Event('input',{bubbles:true}));e.dispatchEvent(new Event('change',{bubbles:true}));}
  return true;
}"""


# A sign-in method chooser: a page with buttons such as "Continue with Email", "Sign in with Google"
# and no fields yet. Read-only: visible button and link names only, never a value.
CHOOSER_SCRIPT = r"""(function(){
  const visible = e => e.isConnected && e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden';
  const methods = [];
  const seen = new Set();
  const nodes = document.querySelectorAll('button,a[href],[role=button],[role=link],input[type=submit],input[type=button]');
  for (const e of nodes) {
    if (methods.length >= 12 || !visible(e) || e.disabled) continue;
    const name = String(e.getAttribute('aria-label') || e.innerText || e.value || '').replace(/\s+/g, ' ').trim().slice(0, 80);
    if (!name || seen.has(name.toLowerCase())) continue;
    seen.add(name.toLowerCase());
    methods.push(name);
  }
  return JSON.stringify({origin: location.origin, names: methods});
})()"""

_METHODS = (
    ("email", ("email", "e-mail", "password", "username")),
    ("phone", ("phone", "mobile number", "sms")),
    ("google", ("google",)),
    ("apple", ("apple",)),
    ("facebook", ("facebook",)),
    ("microsoft", ("microsoft", "outlook")),
    ("sso", ("single sign-on", "sso", "saml")),
)
_SIGN_IN_WORDS = ("sign in", "sign-in", "signin", "log in", "login", "log-in", "continue with", "sign up with", "use ")
FEDERATED = {"google": "Google", "apple": "Apple", "facebook": "Facebook", "microsoft": "Microsoft", "sso": "single sign-on"}


def chooser_methods(names: object) -> list[dict]:
    """[{"method": "email", "name": "Continue with Email"}, ...] from visible button names. Only
    names that read as a sign-in method count; the first button per method is kept."""
    found: dict[str, str] = {}
    for raw in names if isinstance(names, list) else []:
        if not isinstance(raw, str):
            continue
        name = " ".join(raw.split())[:80]
        lower = name.lower()
        if len(lower) > 60 or not any(word in lower for word in _SIGN_IN_WORDS):
            continue
        for method, words in _METHODS:
            if method not in found and any(word in lower for word in words):
                found[method] = name
                break
    return [{"method": method, "name": name} for method, name in found.items()]


def chooser_step(methods: list[dict]) -> str | None:
    """What to do on a sign-in chooser, or None when the page is not one."""
    if not methods:
        return None
    federated = [FEDERATED[m["method"]] for m in methods if m["method"] in FEDERATED]
    others = (" For " + ", ".join(federated) + " sign-in, ask the user to select Open browser, then Take control, "
              "and sign in themselves.") if federated else ""
    first = next((m for m in methods if m["method"] in ("email", "phone")), None)
    if first:
        return (f'This page is a sign-in method chooser with no fields yet. First click the "{first["name"]}" button '
                "(take a browser_snapshot for its ref, then browser_click with a reason), take a fresh browser_snapshot, "
                "then call browser_sign_in on the form that opens." + others)
    return ("This page offers only " + " or ".join(federated) + " sign-in, which private sign-in cannot fill. "
            "Ask the user to select Open browser, then Take control, and sign in themselves; then continue.")


class SignInBroker:
    def __init__(self, vault: CredentialVault | None = None, clock=time.monotonic):
        self.vault = vault or CredentialVault()
        self.clock = clock
        self.pending: dict[str, dict] = {}
        self.lock = asyncio.Lock()

    def _finish(self, key: str, result: str):
        entry = self.pending.pop(key, None)
        if entry:
            entry["result"] = result; entry["event"].set()

    def public(self, context) -> dict | None:
        entry = self.pending.get(context.key)
        if not entry: return None
        tab = context.active_tab()
        if self.clock() >= entry["expires"] or not tab or tab.target_id != entry["tab"] or tab.url != entry["url"]:
            self._finish(context.key, "Sign-in expired or the page changed. Request a new sign-in."); return None
        return {"id": entry["id"], "origin": entry["origin"], "needsUsername": entry["username"],
                "needsPassword": entry["password"], "hasSaved": self.vault.available(entry["origin"], entry["username"], entry["password"]), **({"purpose": "subscription-cancellation"} if entry.get("purpose") == "subscription-cancellation" else {})}

    async def form_url(self, context):
        """Check the same fields as request() without arming or replacing a pending sign-in."""
        tab = context.active_tab()
        if not tab or not tab.url.startswith("https://"):
            return None
        url = tab.url
        fields = await context.agent_eval(PREPARE_SCRIPT % "null")
        if (context.active_tab() is tab and tab.url == url and isinstance(fields, dict)
                and fields.get("origin") == https_origin(url)
                and (fields.get("username") is True or fields.get("password") is True)):
            return url
        return None

    async def chooser(self, context) -> str | None:
        """The next step on a sign-in method chooser page (buttons, no fields), or None."""
        try:
            found = await context.agent_eval(CHOOSER_SCRIPT)
            data = json.loads(found) if isinstance(found, str) else found
        except Exception:
            return None
        if not isinstance(data, dict):
            return None
        return chooser_step(chooser_methods(data.get("names")))

    async def request(self, context, expected=None) -> dict:
        async with self.lock:
            return await self._request(context, expected)

    async def _request(self, context, expected=None) -> dict:
        if expected is not None:
            tab = context.active_tab()
            if not isinstance(expected, dict) or not tab or tab.url != expected.get('url') or https_origin(tab.url) != expected.get('origin'):
                raise CredentialError('The approved sign-in page changed. Request approval again.')
        for key, entry in list(self.pending.items()):
            if self.clock() >= entry["expires"]: self._finish(key, "Sign-in request expired.")
        if self.public(context): return self.pending[context.key]
        tab = context.active_tab()
        if not tab: raise CredentialError("Open the site's sign-in page first.")
        origin = https_origin(tab.url)
        nonce = secrets.token_urlsafe(24)
        target, url = tab.target_id, tab.url
        fields = await context.agent_eval(PREPARE_SCRIPT % json.dumps(nonce))
        current = context.active_tab()
        if not current or current.target_id != target or current.url != url or not isinstance(fields, dict) or fields.get("origin") != origin:
            # No fields: say what to press first on a method chooser instead of a bare refusal.
            step = await self.chooser(context) if current and current.target_id == target and current.url == url else None
            raise CredentialError(step or "No unambiguous sign-in form. Use Take control for this page.")
        entry = {"id": nonce, "origin": origin, "tab": target, "url": url,
                 "username": fields.get("username") is True, "password": fields.get("password") is True,
                 "expires": self.clock() + REQUEST_SECONDS, "event": asyncio.Event(), "result": ""}
        if not entry["username"] and not entry["password"]: raise CredentialError("No sign-in fields found.")
        self.pending[context.key] = entry
        return entry

    async def answer(self, context, data: dict):
        async with self.lock:
            return await self._answer(context, data)

    async def _answer(self, context, data: dict):
        public = self.public(context)
        request_id = data.get("id")
        if not public or not isinstance(request_id, str) or not request_id.isascii() or not secrets.compare_digest(request_id, public["id"]):
            raise CredentialError("This sign-in request expired. Ask for a new one.")
        entry = self.pending[context.key]
        action = data.get("action")
        if action == "decline":
            self._finish(context.key, "Owner declined sign-in. Do not retry without his request."); return
        if action not in ("fill", "saved"): raise CredentialError("Unknown sign-in action.")
        values = self.vault.load(entry["origin"]) if action == "saved" else data
        if data.get('automatic') is True and values.get('allowCancellation') is not True:
            raise CredentialError('Automatic credential reuse was revoked.')
        username, password = values.get("username", ""), values.get("password", "")
        if not isinstance(username, str) or not isinstance(password, str) or len(username) > MAX_SECRET or len(password) > MAX_SECRET:
            raise CredentialError("Sign-in fields are too long.")
        if (entry["username"] and not username.strip()) or (entry["password"] and not password):
            raise CredentialError("Enter the required sign-in fields.")
        # Consume before awaiting CDP so double clicks and another panel cannot fill twice.
        self.pending.pop(context.key)
        object_id = None
        tab = None
        try:
            tab = context.active_tab()
            if not tab or tab.target_id != entry["tab"] or tab.url != entry["url"]:
                raise CredentialError("The page changed. Request sign-in again.")
            window = await context.owner.send("Runtime.evaluate", {"expression": "window", "returnByValue": False}, session=tab.session_id)
            object_id = (window.get("result") or {}).get("objectId")
            if not object_id: raise CredentialError("Sign-in page unavailable.")
            context.assert_agent_control() if hasattr(context,"assert_agent_control") else None
            result = await context.owner.send("Runtime.callFunctionOn", {
                "functionDeclaration": FILL_FUNCTION,
                "arguments": [{"value": x} for x in (entry["id"], entry["origin"], username, password)],
                "returnByValue": True,
                "objectId": object_id,
            }, session=tab.session_id)
            if result.get("exceptionDetails") or (result.get("result") or {}).get("value") is not True:
                raise CredentialError("The sign-in form changed. Request sign-in again.")
            if action == "fill" and data.get("save") is True:
                # Multi-step login: preserve the other saved field, never silently erase it.
                previous = self.vault.load(entry["origin"]) if self.vault.has(entry["origin"]) else {}
                # Changing the account on a username-only step must not reuse the old account's password.
                previous_password = previous.get("password", "") if not username or username == previous.get("username") else ""
                self.vault.save(entry["origin"], username or previous.get("username", ""), password or previous_password, data.get("allowCancellation") is True)
            entry["result"] = "Owner filled sign-in privately. Credentials were not provided to you. Take a fresh snapshot, submit sign-in through the normal approval path, then continue the requested task. Verify the site's outcome; filling credentials is not proof of login or cancellation."
        except Exception:
            entry["result"] = "Sign-in could not be completed. Ask Owner to retry private sign-in or use Take control."
            raise CredentialError("Sign-in could not be completed. Request it again or use Take control.") from None
        finally:
            entry["event"].set()
            if object_id and tab:
                try: await context.owner.send("Runtime.releaseObject", {"objectId": object_id}, session=tab.session_id)
                except Exception: pass
