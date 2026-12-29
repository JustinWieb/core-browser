"""Passkeys in real Chrome: a page makes one and signs in with it later, after Chrome and this service restart.

The browser is the engine's own ChatBrowser, unchanged, with the two overrides agents.py needs. The site is a
local https server reached under public test names, so nothing here leaves this machine."""
import asyncio
import base64
import hashlib
import json
import os
import shutil
import ssl
import unittest
from unittest.mock import patch

from test_logins import SITES, Case, certificate, logged

from aiohttp import web
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import ct_browser
import ct_browser_actions
import logins
from logins import LoginError, Passkeys

HOSTS = ["example.com", "login.example.com", "other.example.org"]
SITE, LOGIN = "https://example.com", "https://login.example.com"
PAGE = """<!doctype html><title>Test</title><script>
const b64 = data => btoa(String.fromCharCode(...new Uint8Array(data)));
const bytes = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));
const challenge = new TextEncoder().encode('challenge'), rp = 'example.com';
async function make(user, residentKey = 'required') {
  try {
    const made = await navigator.credentials.create({publicKey: {challenge, rp: {id: rp, name: 'Test'},
      user: {id: new TextEncoder().encode(user), name: user, displayName: user},
      pubKeyCredParams: [{type: 'public-key', alg: -7}],
      authenticatorSelection: {residentKey, userVerification: 'required'}, timeout: 5000}});
    return {id: b64(made.rawId), key: b64(made.response.getPublicKey())};
  } catch (error) { return {error: error.name}; }
}
async function enter(allowed = [], mediation = 'optional') {
  try {
    const got = await navigator.credentials.get({mediation, publicKey: {challenge, rpId: rp, userVerification: 'required',
      allowCredentials: allowed.map(id => ({type: 'public-key', id: bytes(id)})), timeout: 5000}});
    return {id: b64(got.rawId), data: b64(got.response.authenticatorData), client: b64(got.response.clientDataJSON),
            signature: b64(got.response.signature)};
  } catch (error) { return {error: error.name}; }
}
</script><button onclick="enter().then(got => document.title = JSON.stringify(got))">Sign in</button>"""


class Browser(ct_browser.ChatBrowser):
    """What agents.py's subclass does."""

    async def _configure(self, context, tab):
        await super()._configure(context, tab)
        await self.passkeys.attach(self, tab)
        return tab

    async def stop(self, **more):
        await self.passkeys.detach(self)
        return await super().stop(**more)

    async def host_is_public(self, host):  # Only for this test: its names lead to this machine.
        return host in HOSTS


@unittest.skipUnless(shutil.which("google-chrome"), "needs Chrome")
class PasskeyTests(Case):
    async def asyncSetUp(self):
        app = web.Application()

        async def page(_request):
            return web.Response(text=PAGE, content_type="text/html")
        app.router.add_get("/{path:.*}", page)
        runner = web.AppRunner(app)
        await runner.setup()
        self.addAsyncCleanup(runner.cleanup)
        path, public = certificate(self.tmp, HOSTS)
        tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        tls.load_cert_chain(path)
        await web.TCPSite(runner, "127.0.0.1", 0, ssl_context=tls).start()
        self.port = runner.addresses[0][1]
        chrome = self.tmp / "chrome"
        chrome.write_text(f'#!/bin/sh\nexec google-chrome --ignore-certificate-errors-spki-list={public} "$@"\n')
        chrome.chmod(0o755)
        binary = patch.dict(os.environ, CHROME_BIN=str(chrome))
        binary.start()
        self.addCleanup(binary.stop)
        self.lines, self.starts, self.browser = [], 0, None
        lines = logged(self.lines)
        lines.__enter__()
        self.addCleanup(lines.__exit__, None, None, None)
        self.addAsyncCleanup(self.stop)
        await self.start()

    async def start(self):
        """A new Chrome with an empty profile and a store read again from disk: only the store remembers."""
        self.store, self.starts = self.open(), self.starts + 1
        self.browser = Browser(profile=self.tmp / f"profile-{self.starts}")
        self.browser.passkeys = Passkeys(self.store, "legacy")

        async def connect(_host, _port):
            return await asyncio.open_connection("127.0.0.1", self.port)
        self.browser._egress._connect = connect
        self.context = self.browser.context("core:claude:one")
        await self.context.ensure_started()
        await self.go(SITE)

    async def stop(self):
        if self.browser:
            await self.browser.stop()

    async def settle(self):
        """Until the changes an event or a click on the screen started have reached every tab."""
        for _ in range(100):
            await asyncio.sleep(0.02)
            if not self.browser._fired:
                return

    async def run_in(self, session: str, expression: str) -> dict:
        found = await self.browser.send("Runtime.evaluate", {
            "expression": f"{expression}.then(JSON.stringify)", "awaitPromise": True, "returnByValue": True,
            "userGesture": True}, session=session)
        await self.settle()
        return json.loads(found["result"]["value"])

    async def page(self, expression: str, tab=None) -> dict:
        return await self.run_in((tab or self.context.active_tab()).session_id, expression)

    async def go(self, url: str):
        await self.context.navigate(url)
        for _ in range(200):
            found = await self.browser.send("Runtime.evaluate", {
                "expression": "document.readyState === 'complete' && location.origin", "returnByValue": True},
                session=self.context.active_tab().session_id)
            if found["result"].get("value") == url:
                return await self.settle()
            await asyncio.sleep(0.02)
        self.fail("the test page did not open")

    async def popup(self):
        first = self.context.active_tab()
        await self.browser.send("Runtime.evaluate", {"expression": f"void window.open('{LOGIN}')", "userGesture": True},
                                session=first.session_id)
        for _ in range(200):
            await asyncio.sleep(0.02)
            tab = self.context.active_tab()
            if tab is not first and tab.url.startswith(LOGIN) and tab.status == "success":
                await self.settle()
                return tab
        self.fail("the popup did not open")

    def signed(self, answer: dict, made: dict) -> int:
        """Check the signature as a site does, and give back the use count it saw."""
        self.assertEqual(answer.get("id"), made["id"], answer)
        data, client = base64.b64decode(answer["data"]), base64.b64decode(answer["client"])
        key = serialization.load_der_public_key(base64.b64decode(made["key"]))
        key.verify(base64.b64decode(answer["signature"]), data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        self.assertEqual(data[:32], hashlib.sha256(b"example.com").digest())
        self.assertEqual(data[32] & 0b11101, 0b11101, "present, verified, backed up")
        return int.from_bytes(data[33:37], "big")

    def saved(self) -> list[dict]:
        return [one for one in self.store.entries("legacy") if one["kind"] == "passkey"]

    async def test_made_once_and_used_after_a_restart_only_with_approval(self):
        refused = {"error": "NotAllowedError"}
        made = await self.page("make('ann@example.com')")
        entry, = self.saved()
        self.assertEqual((entry["site"], entry["name"], entry["sites"], entry["allow"], entry["hasPassword"]),
                         (SITE, "a" + logins.DOTS, ["example.com"], "ask", False))
        self.assertEqual(self.signed(await self.page("enter()"), made), 2, "usable once where it was made")
        self.assertEqual(await self.page("enter()"), refused)

        await self.stop()
        await self.start()
        self.assertEqual(await self.page("enter()"), refused, "ask: a page cannot use it by itself")
        tab = self.context.active_tab()
        await self.browser.passkeys.allow_once(self.browser, tab, entry["id"])
        self.assertEqual(self.signed(await self.page("enter()"), made), 3)
        self.assertEqual(await self.page("enter()"), refused, "one yes is one sign-in")

        self.store.allow(entry["id"], "always", by="Owner")
        await self.settle()
        self.assertEqual(self.signed(await self.page("enter()"), made), 4)
        await self.stop()
        await self.start()
        self.assertEqual(self.signed(await self.page("enter()"), made), 5, "always: ready after a restart")
        self.assertEqual(self.signed(await self.page("enter([], 'conditional')"), made), 6)
        await self.go("https://other.example.org")
        self.assertEqual((await self.page("enter()"))["error"], "SecurityError", "another site cannot use it")
        await self.go(LOGIN)
        self.assertEqual(self.signed(await self.page("enter()"), made), 7, "still attached after other sites")
        self.store.forget(entry["id"], by="Owner")
        await self.settle()
        self.assertEqual(await self.page("enter()"), refused)

        done = [one for one in self.history.entries() if "passkey" in one["what"]]
        self.assertEqual([one["what"] for one in reversed(done)][:3],
                         ["saved a passkey", "signed in with a passkey", "signed in with a passkey"])
        self.assertEqual({(one["who"], one["session"]) for one in done}, {("claude", "one"), ("Owner", "")})
        self.assertNotIn("ann@", str([self.history.entries(), self.lines]))

    async def test_every_tab_shares_one_use_count(self):
        made = await self.page("make('ann')")
        self.store.allow(self.saved()[0]["id"], "always", by="Owner")
        first, popup = self.context.active_tab(), await self.popup()
        counts = [self.signed(await self.page("enter()", tab), made) for tab in (first, popup, first, popup, popup)]
        self.assertEqual(counts, [2, 3, 4, 5, 6])
        await self.context.close_tab(popup.target_id)
        self.assertEqual(self.signed(await self.page("enter()", first), made), 7)
        self.assertEqual(list(self.browser.passkeys.seats), [first.session_id])

    async def test_two_accounts_and_a_passkey_the_site_must_name(self):
        ann, bob = await self.page("make('ann')"), await self.page("make('bob')")
        named = await self.page("make('cat', 'discouraged')")
        ids = {one["name"][0]: one["id"] for one in self.saved()}
        passkeys, tab = self.browser.passkeys, self.context.active_tab()
        for name, made in (("a", ann), ("b", bob), ("a", ann)):
            await passkeys.allow_once(self.browser, tab, ids[name])
            self.signed(await self.page("enter()"), made)
        self.store.allow(ids["c"], "always", by="Owner")
        await self.settle()
        self.signed(await self.page(f"enter(['{named['id']}'])"), named)

        again = await self.page("make('ann')")
        self.assertEqual(len(self.saved()), 4, "the older one is kept until Owner deletes it")
        for one in self.saved():
            self.store.allow(one["id"], "always" if one["name"][0] == "a" else "ask", by="Owner")
        await self.settle()
        self.signed(await self.page("enter()"), again)

    async def test_with_the_engines_own_click(self):
        """The engine clicks through Playwright, whose short-lived sessions make Chrome drop authenticators."""
        self.addAsyncCleanup(ct_browser_actions.stop_driver)
        made = await self.page("make('ann')")
        entry, = self.saved()
        self.store.allow(entry["id"], "always", by="Owner")
        first, second = self.context.active_tab(), await self.popup()
        link = ct_browser_actions.link_for(self.browser)
        for tab, count in ((second, 2), (first, 3)):
            page = await link.page_for(tab.target_id)
            await page.click("button")
            for _ in range(100):
                await asyncio.sleep(0.02)
                if (await page.title()).startswith("{"):
                    break
            self.assertEqual(self.signed(json.loads(await page.title()), made), count)
            await self.settle()
        await link.close()
        self.store.allow(entry["id"], "ask", by="Owner")
        await self.browser.passkeys.allow_once(self.browser, first, entry["id"])
        await link.page_for(first.target_id)
        self.assertEqual(self.signed(await self.page("enter()", first), made), 4, "a yes survives the engine's look")
        self.assertIn("error", await self.page("enter()", first))

    async def test_inside_a_frame(self):
        made = await self.page("make('ann')")
        self.store.allow(self.saved()[0]["id"], "always", by="Owner")
        await self.go("https://other.example.org")
        tab = self.context.active_tab()
        await self.browser.send("Runtime.evaluate", {"awaitPromise": True, "expression": """new Promise(done => {
            const frame = document.createElement('iframe'); frame.allow = 'publickey-credentials-get *';
            frame.src = '%s'; frame.onload = done; document.body.append(frame); })""" % LOGIN}, session=tab.session_id)
        child = next(session for session, (_, parent, _) in self.browser._children.items() if parent is tab)
        self.assertEqual(self.signed(await self.run_in(child, "enter()"), made), 2)

    async def test_protected_sites_ask_every_time_and_permits_end(self):
        await self.go(LOGIN)
        made = await self.page("make('ann')")
        with patch.object(SITES, "protected", lambda origin: "Bank" if origin == LOGIN else None):
            entry, = self.saved()
            self.assertEqual((entry["site"], entry["protected"]), (LOGIN, True))
            with self.assertRaises(LoginError):
                self.store.allow(entry["id"], "always", by="Owner")
            passkeys, tab = self.browser.passkeys, self.context.active_tab()
            for _ in range(2):
                await passkeys.allow_once(self.browser, tab, entry["id"])
                self.signed(await self.page("enter()"), made)
                self.assertIn("error", await self.page("enter()"))
            with patch.object(logins, "PERMIT_SECONDS", -0.9):  # Over at once; the clean-up follows in 0.1 s.
                with self.assertRaises(LoginError):
                    await passkeys.allow_once(self.browser, tab, entry["id"])
            self.assertIn("error", await self.page("enter()"))
            self.context.take_control("Owner")
            self.assertEqual(passkeys._who(tab.session_id), ("Owner", ""))

    async def test_private_names_are_not_saved_and_a_failed_save_does_not_end_the_browser(self):
        self.assertIsNone(self.store._add_passkey("legacy", "http://localhost:3000", {"rpId": "localhost"}, "x", ""))
        with patch.object(self.store.files, "write", side_effect=OSError("disk full")):
            self.assertIn("id", await self.page("make('ann')"))
        self.assertEqual(self.saved(), [])
        self.assertIn("could not save a passkey change", self.did())
        self.assertIn("id", await self.page("make('bob')"))
        self.assertEqual(len(self.saved()), 1)

    async def test_no_private_key_is_shown_anywhere(self):
        await self.page("make('ann')")
        await self.page("enter()")
        entry, = self.saved()
        secret = self.store.files.read(entry["id"])["secret"]["credential"]["privateKey"]
        self.assertGreater(len(secret), 100)
        with self.assertRaises(LoginError):
            self.store.reveal(entry["id"])
        passkeys = self.browser.passkeys
        shown = str([self.store.entries(), self.store.for_site("legacy", SITE), self.history.entries(), self.lines,
                     self.store.records, repr(passkeys), passkeys.seats])
        raw = (self.tmp / "logins" / f"{entry['id']}.enc").read_bytes()
        for piece in (secret, secret[60:90]):
            self.assertNotIn(piece, shown)
            self.assertNotIn(piece.encode(), raw)


if __name__ == "__main__":
    unittest.main()
