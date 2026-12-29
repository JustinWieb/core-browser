#!/usr/bin/env python3
"""Hermetic credentials/continuation contracts. No real logins, services or secrets."""
import asyncio
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import ct_credentials as c
import ct_browser_tools as bt


class Context:
    def __init__(self, broker, key="ct:1"):
        self.key = key
        self.tab = SimpleNamespace(target_id="tab-1", session_id="session-1", url="https://subscriptions.example/login")
        self.owner = SimpleNamespace(credentials=broker, send=self.send)
        self.form = {"origin": "https://subscriptions.example", "username": True, "password": True}
        self.calls = []
        self.accept = True
    def active_tab(self): return self.tab
    async def agent_eval(self, _expression): return self.form
    async def ensure_started(self): pass
    def mark_agent(self): pass
    def owner_holds(self): return False
    async def send(self, method, params, **kwargs):
        self.calls.append((method, params))
        if method == "Runtime.evaluate": return {"result": {"objectId": "window-1"}}
        if method == "Runtime.callFunctionOn": return {"result": {"value": self.accept}}
        return {}


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.v = c.CredentialVault(Path(self.tmp.name) / "vault")
    def test_encrypt_restart_origin_isolation_and_explicit_removal(self):
        origin = "https://subscriptions.example"
        self.v.save(origin, "synthetic-user", "SYNTHETIC-PASSWORD")
        raw = b"".join(p.read_bytes() for p in self.v.directory.iterdir())
        self.assertNotIn(b"SYNTHETIC-PASSWORD", raw)
        self.assertNotIn(b"synthetic-user", raw)
        fresh = c.CredentialVault(self.v.directory)
        self.assertEqual(fresh.load(origin)["password"], "SYNTHETIC-PASSWORD")
        self.assertEqual(fresh.sites(), [origin])
        self.assertFalse(fresh.has("https://other.example"))
        self.assertEqual(self.v.directory.stat().st_mode & 0o777, 0o700)
        for p in self.v.directory.iterdir(): self.assertEqual(p.stat().st_mode & 0o777, 0o600)
        fresh.forget(origin)
        self.assertFalse(fresh.has(origin))
    def test_refuses_tampering_cross_origin_replay_missing_key_and_public_storage(self):
        a, b = "https://one.example", "https://two.example"
        self.v.save(a, "u", "p")
        self.v._path(b).write_bytes(self.v._path(a).read_bytes()); os.chmod(self.v._path(b), 0o600)
        with self.assertRaises(c.CredentialError): self.v.load(b)
        self.v._path(a).write_bytes(b"corrupted")
        with self.assertRaises(c.CredentialError): self.v.load(a)
        (self.v.directory / "key").unlink()
        with self.assertRaises(c.CredentialError): self.v.save(a, "u", "p")
        os.chmod(self.v.directory, 0o755)
        with self.assertRaises(c.CredentialError): self.v.sites()
    def test_origin_rejections(self):
        for value in ["http://site.example", "https://user:pass@site.example", "https://localhost", "https://127.0.0.1", "https://a.local", "https://site.example:444", "file:///etc/passwd"]:
            with self.subTest(value=value), self.assertRaises(c.CredentialError): c.https_origin(value)


class BrokerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.now = 0
        self.broker = c.SignInBroker(c.CredentialVault(Path(self.tmp.name) / "vault"), clock=lambda: self.now)
        self.ctx = Context(self.broker)
    async def test_form_probe_does_not_create_a_request_on_a_method_chooser(self):
        self.ctx.form = None
        self.assertIsNone(await self.broker.form_url(self.ctx))
        self.assertFalse(self.broker.pending)
        self.ctx.form = {"origin": "https://subscriptions.example", "username": True, "password": False}
        self.assertEqual(await self.broker.form_url(self.ctx), self.ctx.tab.url)
        self.assertFalse(self.broker.pending)

    async def test_approved_sign_in_refuses_changed_page_even_with_pending_request(self):
        expected = {"url": self.ctx.tab.url, "origin": "https://subscriptions.example"}
        entry = await self.broker.request(self.ctx, expected)
        self.assertIs(await self.broker.request(self.ctx, expected), entry)
        for changed in ("https://subscriptions.example/other", "https://other.example/login"):
            self.ctx.tab.url = changed
            with self.assertRaises(c.CredentialError):
                await self.broker.request(self.ctx, expected)
        self.assertFalse(any(m == "Runtime.callFunctionOn" for m, _ in self.ctx.calls))

    async def test_private_fill_save_and_second_request_reuse(self):
        entry = await self.broker.request(self.ctx)
        self.assertEqual(set(self.broker.public(self.ctx)), {"id","origin","needsUsername","needsPassword","hasSaved"})
        await self.broker.answer(self.ctx, {"id":entry["id"],"action":"fill","username":"synthetic","password":"SYNTHETIC-SECRET","save":True})
        self.assertTrue(entry["event"].is_set())
        self.assertNotIn("SYNTHETIC-SECRET", entry["result"])
        self.assertNotIn("synthetic", entry["result"])
        self.assertIsNone(self.broker.public(self.ctx))
        self.assertIn("Verify the site's outcome", entry["result"])
        entry2 = await self.broker.request(self.ctx)
        self.assertTrue(self.broker.public(self.ctx)["hasSaved"])
        await self.broker.answer(self.ctx, {"id":entry2["id"],"action":"saved"})
        fills = [p for m,p in self.ctx.calls if m=="Runtime.callFunctionOn"]
        self.assertEqual(len(fills), 2)
        self.assertEqual(fills[-1]["arguments"][-1]["value"], "SYNTHETIC-SECRET")
        self.assertFalse(any(m.startswith("Input.") for m,_ in self.ctx.calls), "filling never clicks/submits")
    async def test_wrong_conversation_nonce_expiry_navigation_and_replay_never_fill(self):
        entry = await self.broker.request(self.ctx)
        data = {"id":entry["id"],"action":"fill","username":"u","password":"p"}
        other = Context(self.broker, "ct:2")
        with self.assertRaises(c.CredentialError): await self.broker.answer(other,data)
        with self.assertRaises(c.CredentialError): await self.broker.answer(self.ctx,{**data,"id":"wrong"})
        self.ctx.tab.url = "https://other.example/login"
        with self.assertRaises(c.CredentialError): await self.broker.answer(self.ctx,data)
        self.assertTrue(entry["event"].is_set())
        self.ctx.tab.url = "https://subscriptions.example/login"
        entry2=await self.broker.request(self.ctx)
        self.now=181
        with self.assertRaises(c.CredentialError): await self.broker.answer(self.ctx,{**data,"id":entry2["id"]})
        self.assertFalse(any(m=="Runtime.callFunctionOn" for m,_ in self.ctx.calls))
    async def test_dom_race_fails_without_saving_or_claiming_success(self):
        entry=await self.broker.request(self.ctx); self.ctx.accept=False
        with self.assertRaises(c.CredentialError):
            await self.broker.answer(self.ctx,{"id":entry["id"],"action":"fill","username":"u","password":"p","save":True})
        self.assertFalse(self.broker.vault.has(entry["origin"]))
        self.assertNotIn("Owner filled",entry["result"])
    async def test_partial_save_waits_for_missing_password_and_preserves_username(self):
        self.ctx.form["password"]=False
        entry=await self.broker.request(self.ctx)
        await self.broker.answer(self.ctx,{"id":entry["id"],"action":"fill","username":"u","password":"","save":True})
        self.ctx.form.update(username=False,password=True)
        entry=await self.broker.request(self.ctx)
        self.assertFalse(self.broker.public(self.ctx)["hasSaved"])
        await self.broker.answer(self.ctx,{"id":entry["id"],"action":"fill","username":"","password":"p","save":True})
        self.assertEqual(self.broker.vault.load(entry["origin"])["username"],"u")
        self.ctx.form.update(username=True, password=False)
        entry = await self.broker.request(self.ctx)
        await self.broker.answer(self.ctx, {"id": entry["id"], "action": "fill", "username": "other-account", "password": "", "save": True})
        self.assertEqual(self.broker.vault.load(entry["origin"])["password"], "")
    async def test_wrong_saved_sign_in_can_be_requested_again_and_replaced_only_when_saved(self):
        origin = "https://subscriptions.example"
        entry = await self.broker.request(self.ctx)
        await self.broker.answer(self.ctx, {"id": entry["id"], "action": "fill", "username": "wrong", "password": "WRONG", "save": True})
        # The site rejected it; the agent asks again on the same login page.
        entry = await self.broker.request(self.ctx)
        self.assertTrue(self.broker.public(self.ctx)["hasSaved"])
        await self.broker.answer(self.ctx, {"id": entry["id"], "action": "fill", "username": "right", "password": "RIGHT", "save": False})
        self.assertEqual(self.broker.vault.load(origin)["password"], "WRONG", "unticked Save never overwrites")
        entry = await self.broker.request(self.ctx)
        await self.broker.answer(self.ctx, {"id": entry["id"], "action": "fill", "username": "right", "password": "RIGHT", "save": True})
        saved = self.broker.vault.load(origin)
        self.assertEqual((saved["username"], saved["password"]), ("right", "RIGHT"))
        self.assertEqual(len(self.broker.vault.sites()), 1)

    def test_prepare_script_excludes_search_and_scopes_formless_logins(self):
        script = c.PREPARE_SCRIPT
        for needle in ("type === 'search'", "searchbox", "[role=search],search", "/search/i", "password.parentElement", "e.autocomplete === 'username'"):
            self.assertIn(needle, script)
        self.assertNotIn(".value", script, "preparation never reads field values")

    async def test_agent_waits_and_receives_only_status_and_action_approval_stays(self):
        tool=asyncio.create_task(bt.run_tool(bt.BrowserTools(self.ctx),"browser_sign_in",{}))
        await asyncio.sleep(0)
        entry=self.broker.pending[self.ctx.key]
        await self.broker.answer(self.ctx,{"id":entry["id"],"action":"decline"})
        result=await tool
        self.assertIn("declined",result["content"][0]["text"])

    async def test_successful_private_answer_resumes_agent_without_authorizing_cancellation(self):
        tool = asyncio.create_task(bt.run_tool(bt.BrowserTools(self.ctx), "browser_sign_in", {}))
        await asyncio.sleep(0)
        self.assertFalse(tool.done())
        entry = self.broker.pending[self.ctx.key]
        await self.broker.answer(self.ctx, {"id": entry["id"], "action": "fill",
                                            "username": "fixture-user", "password": "fixture-secret"})
        result = json.dumps(await tool)
        self.assertIn("fresh snapshot", result)
        self.assertIn("not proof of login or cancellation", result)
        self.assertNotIn("fixture-user", result)
        self.assertNotIn("fixture-secret", result)

if __name__ == "__main__": unittest.main()
