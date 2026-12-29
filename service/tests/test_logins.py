"""The logins store: encryption, rules, codes, the engine's vault and requests with a key. No real secrets."""
import asyncio
import base64
import contextlib
import datetime
import gzip
import hashlib
import json
import logging
import os
import re
import sqlite3
import ssl
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, os.environ["FB_ENGINE"])
os.environ.setdefault("CT_BROWSER_STATE_DIR", tempfile.mkdtemp(prefix="fb-test-"))

from aiohttp import web
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import ct_credentials
import logins
from logins import DOTS, LoginError, Logins
from shared import History

SITE = "https://shop.example.com"
BANK = "https://bank.example.com"
PASSWORD = "SYNTHETIC+pass/word 1"
CODE = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
KEY = "sk_test+SYNTHETIC/key=0123"
SITES = SimpleNamespace(protected=lambda origin: "Bank" if origin == BANK else None)


def certificate(folder: Path, hosts: list[str]) -> tuple[Path, str]:
    """A throwaway certificate for test hosts, and the hash that makes one Chrome accept it."""
    key, now = ec.generate_private_key(ec.SECP256R1()), datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    made = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host) for host in hosts]), False)
            .add_extension(x509.BasicConstraints(True, None), True)
            .sign(key, hashes.SHA256()))
    path = folder / "test.pem"
    path.write_bytes(made.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return path, base64.b64encode(hashlib.sha256(public).digest()).decode()


@contextlib.contextmanager
def logged(lines: list[str]):
    handler = logging.Handler(logging.DEBUG)
    handler.emit = lambda record: lines.append(record.getMessage())
    root = logging.getLogger()
    level = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        yield
    finally:
        root.setLevel(level)
        root.removeHandler(handler)


class Case(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        self.history, self.changes = History(db), 0
        stand_in = patch.dict(sys.modules, sites=SITES)
        stand_in.start()
        self.addCleanup(stand_in.stop)
        self.store = self.open()

    def open(self) -> Logins:
        return Logins(self.tmp / "logins", self.history, self.count)

    def count(self):
        self.changes += 1

    def entry(self, id: str) -> dict:
        return next(one for one in self.store.entries() if one["id"] == id)

    def did(self) -> list[str]:
        return [one["what"] for one in reversed(self.history.entries())]

    def refused(self, *args, **more):
        """The message of a refusal, checked for the test secrets."""
        with self.assertRaises(LoginError) as caught:
            args[0](*args[1:], **more)
        self.clean(repr(caught.exception))
        return str(caught.exception)

    def clean(self, shown: object):
        for secret in (PASSWORD, CODE, KEY, "synthetic@example.com"):
            for form in logins._forms(secret):
                self.assertNotIn(form, str(shown))


class StoreTests(Case):
    def save(self, **more) -> str:
        return self.store.save_login("legacy", SITE, "synthetic@example.com", PASSWORD, CODE, by="Owner", **more)

    def test_capitals_do_not_make_another_account_and_agents_only_add(self):
        store = self.open()
        first = store.save_login("legacy", SITE, "Ann@example.com", PASSWORD, by="Owner")
        for again in (dict(password="other"), dict(password="other", code_secret=CODE)):
            with self.assertRaisesRegex(LoginError, "only Owner"):
                store.save_login("legacy", SITE, "ann@example.com", by="claude", replace=False, **again)
        self.assertEqual(store.save_login("legacy", SITE, "ann@EXAMPLE.com ", code_secret=CODE, by="claude", replace=False), first)
        self.assertEqual((store.account("legacy", SITE, "ANN@example.com")["id"], store.account("legacy", SITE, "bob")), (first, None))
        self.assertEqual(store.reveal(first).password, PASSWORD)
        self.assertEqual(store.save_login("legacy", SITE, "ann@example.com", "newer", by="Owner"), first)
        other = store.save_login("legacy", SITE, "bob", by="Owner")
        with self.assertRaisesRegex(LoginError, "already saved"):
            store.update(other, username="ANN@example.com", by="Owner")
        self.assertEqual(len(store.entries()), 2)

    def test_records_are_encrypted_private_and_survive_a_restart(self):
        login = self.save()
        key = self.store.save_key("Shop", ["api.example.com"], KEY, by="Owner")
        folder = self.tmp / "logins"
        self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
        self.assertEqual({path.name for path in folder.iterdir()}, {"key", f"{login}.enc", f"{key}.enc"})
        for path in folder.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            for word in (PASSWORD, CODE, KEY, "synthetic", "shop.example", "password"):
                self.assertNotIn(word.encode(), path.read_bytes())
        before = self.store.entries()
        self.store = self.open()
        self.assertEqual(self.store.entries(), before)
        found = self.store.reveal(login)
        self.assertEqual((found.username, found.password), ("synthetic@example.com", PASSWORD))
        self.assertEqual(self.store.reveal(key).value, KEY)

    def test_a_missing_or_damaged_key_fails_closed_and_is_never_made_again(self):
        self.save()
        key = self.tmp / "logins" / "key"
        good = key.read_bytes()
        key.unlink()
        self.assertIn("missing", self.refused(self.open))
        self.assertFalse(key.exists())
        self.refused(self.store.save_login, "legacy", SITE, "other", "x", by="Owner")
        for bad in (b"", good[:16], os.urandom(32)):
            key.write_bytes(bad)
            key.chmod(0o600)
            self.refused(self.open)
            self.assertEqual(key.read_bytes(), bad)
        key.write_bytes(good)
        self.assertEqual(len(self.open().entries()), 1)

    def test_links_and_files_others_can_read_are_refused(self):
        login = self.save()
        folder = self.tmp / "logins"
        (self.tmp / "link").symlink_to(folder)
        self.refused(Logins, self.tmp / "link", self.history, self.count)
        folder.chmod(0o750)
        self.refused(self.store.reveal, login)
        self.refused(self.open)
        folder.chmod(0o700)
        path = folder / f"{login}.enc"
        path.chmod(0o640)
        self.refused(self.store.reveal, login)
        path.rename(self.tmp / "moved")
        path.symlink_to(self.tmp / "moved")
        self.refused(self.store.reveal, login)
        with patch("os.getuid", return_value=os.getuid() + 1):
            self.refused(self.open)

    def test_a_changed_or_swapped_record_is_not_used(self):
        one, two = self.save(), self.store.save_login("legacy", BANK, "b", "two", by="Owner")
        folder = self.tmp / "logins"
        good = (folder / f"{one}.enc").read_bytes()
        (folder / f"{one}.enc").write_bytes((folder / f"{two}.enc").read_bytes())
        self.refused(self.store.reveal, one)
        (folder / f"{one}.enc").write_bytes(good[:-1] + bytes([good[-1] ^ 1]))
        self.refused(self.store.reveal, one)
        self.assertEqual([entry["id"] for entry in self.open().entries()], [two], "the others still work")
        self.assertIn("could not read 1 of 2 saved logins", self.did())

    def test_a_failed_write_keeps_the_old_record(self):
        login = self.save()
        with patch("os.fsync", side_effect=OSError("disk full")), self.assertRaises(OSError):
            self.store.update(login, password="new", by="Owner")
        self.assertEqual(self.open().reveal(login).password, PASSWORD)
        self.assertEqual(len(list((self.tmp / "logins").iterdir())), 2, "no leftovers")

    def test_entries_have_the_contract_shape(self):
        login = self.save()
        key = self.store.save_key("Shop", ["https://api.example.com", "files.example.com"], KEY, by="Owner")
        entry = self.entry(login)
        self.assertEqual({**entry, "updated": 0}, {
            "id": login, "kind": "login", "profile": "legacy", "site": SITE, "name": "s" + DOTS, "hasPassword": True,
            "hasCode": True, "allow": "ask", "protected": False, "sites": ["shop.example.com"], "updated": 0, "used": None})
        self.assertAlmostEqual(entry["updated"], time.time(), delta=5)
        entry = self.entry(key)
        self.assertEqual((entry["kind"], entry["name"], entry["sites"], entry["profile"], entry["site"]),
                         ("key", "Shop", ["api.example.com", "files.example.com"], "", ""))
        self.assertEqual([one["id"] for one in self.store.entries("legacy")], [login], "a key belongs to no profile")

    def test_saving_updates_a_match_and_keeps_what_was_not_given(self):
        login = self.save()
        self.store.allow(login, "always", by="Owner")
        self.assertEqual(self.store.save_login("legacy", SITE + "/login", "synthetic@example.com", "new", by="Claude"), login)
        self.assertEqual(self.entry(login)["allow"], "always")
        self.assertTrue(self.entry(login)["hasCode"])
        self.store.update(login, password=None, code_secret="", by="Owner")
        self.assertEqual(self.store.reveal(login).password, "new")
        self.assertFalse(self.entry(login)["hasCode"])
        other = self.store.save_login("legacy", SITE, "second", "two", by="Owner")
        self.assertNotEqual(other, login)
        self.assertEqual(self.store.reveal(login).password, "new")
        self.refused(self.store.update, other, username="synthetic@example.com", by="Owner")

    async def test_logins_from_another_password_manager(self):
        kept = self.store.save_login("legacy", SITE, "ann", "mine", by="Owner")
        self.store.allow(kept, "always", by="Owner")
        file = [{"site": host, "username": name, "password": password, "code_secret": code} for host, name, password, code in (
            ("shop.example.com", "Ann", "theirs", ""), ("shop.example.com", "bob", PASSWORD, CODE), ("shop.example.com", "bob", PASSWORD, ""),
            ("news.example.com", "", "only-a-password", "not a code"), ("localhost", "x", "y", ""), ("127.0.0.1", "x", "y", ""), ("a b.com", "x", "y", ""))]
        file.append({"site": "short.example.com"})
        self.changes = 0
        self.assertEqual(await self.store.bring("legacy", file, by="Owner"), {"added": 2, "same": 1, "other": 1, "bad": 4})
        self.assertEqual((self.changes, self.did()[-1]), (1, "imported 2 logins"))
        self.assertEqual(self.store.reveal(kept).password, "mine")
        store = self.open()  # From the files.
        found = {(one["site"], one["name"]): one for one in store.entries(full=True)}
        bob, news = found[SITE, "bob"], found["https://news.example.com", "Saved sign-in"]
        self.assertEqual((store.reveal(bob["id"]).password, bob["hasCode"], bob["allow"]), (PASSWORD, True, "ask"))
        self.assertEqual((store.reveal(news["id"]).password, news["hasCode"]), ("only-a-password", False))
        self.assertEqual(await store.bring("legacy", file, by="Owner", replace=True), {"added": 1, "same": 3, "other": 0, "bad": 4})
        self.assertEqual((store.reveal(kept).password, store.entries()[0]["allow"]), ("theirs", "ask"))
        self.assertIn("mine", store.used_passwords("legacy"))  # A page may still show the one it replaced.
        self.clean(self.history.entries())

    def test_what_he_can_fill_in_himself(self):
        shop = self.save()
        for site, name in (("https://www.shop.example.com", "www"), ("https://accounts.example.com", "ann"), ("https://example.com.evil.test", "evil"), ("https://other.test", "other")):
            self.store.save_login("legacy", site, name, "x", by="Owner")
        self.store.save_login("another", SITE, "theirs", "x", by="Owner")
        found = self.store.for_him("legacy", SITE)
        self.assertEqual([(one["name"], one["site"]) for one in found], [("www", ""), ("synthetic@example.com", ""), ("ann", "accounts.example.com")])
        self.assertEqual({one["id"]: one["hasCode"] for one in found}[shop], True)
        for site in ("https://owner.github.io", "https://shop.co.uk"):  # Names where every site has another owner.
            self.store.save_login("legacy", site, "me", "x", by="Owner")
        for origin in ("https://evil.github.io", "https://github.io", "https://www.github.io", "https://evil.co.uk", "https://co.uk"):
            self.assertEqual((self.store.for_him("legacy", origin), self.store.for_site("legacy", origin)), ([], []), origin)
        self.assertEqual([one["site"] for one in self.store.for_him("legacy", "https://my.shop.co.uk")], ["shop.co.uk"])
        self.assertNotIn("synthetic@example.com", str(self.store.entries()))
        self.assertIn("synthetic@example.com", str(self.store.entries(full=True)))  # Only for his own screen.

    def test_for_site_is_one_site_and_newest_use_first(self):
        first = self.save()
        second = self.store.save_login("legacy", SITE, "second", "two", by="Owner")
        self.store.save_login("other-profile", SITE, "third", "three", by="Owner")
        self.store.reveal(first)
        self.assertEqual([one["id"] for one in self.store.for_site("legacy", SITE + "/account?x=1")], [first, second])
        self.assertEqual([one["id"] for one in self.store.for_site("legacy", "https://www.shop.example.com")], [first, second])  # The same site.
        for origin in ("https://example.com", "https://my.shop.example.com", "http://shop.example.com",
                       "https://shop.example.com:8443", "https://shop.example.com.evil.example", "about:blank", "", None):
            self.assertEqual(self.store.for_site("legacy", origin), [], origin)

    def test_approval_starts_at_ask_and_ends_when_what_was_approved_changes(self):
        login = self.save()
        key = self.store.save_key("Shop", ["api.example.com"], KEY, by="Owner")
        for id, changes in ((login, {"username": "new"}), (login, {"site": "https://other.example.com"}),
                            (key, {"sites": ["api.example.com", "more.example.com"]})):
            self.assertEqual(self.entry(id)["allow"], "ask")
            self.store.allow(id, "always", by="Owner")
            self.store.update(id, by="Owner", **({"value": "another-value"} if id == key else {"password": "another"}))
            self.assertEqual(self.entry(id)["allow"], "always", "the same account with a new value")
            self.store.update(id, by="Owner", **changes)
            self.assertEqual(self.entry(id)["allow"], "ask", changes)
        self.refused(self.store.allow, login, "never", by="Owner")

    def test_a_protected_site_always_asks(self):
        login = self.store.save_login("legacy", BANK, "b", "x", by="Owner")
        key = self.store.save_key("Bank", ["api.example.com", "bank.example.com"], KEY, by="Owner")
        for id in (login, key):
            self.assertTrue(self.entry(id)["protected"])
            self.assertIn("protected", self.refused(self.store.allow, id, "always", by="Owner"))
        shop = self.save()
        self.store.allow(shop, "always", by="Owner")
        with patch.object(SITES, "protected", lambda origin: "Now protected"):
            self.assertEqual(self.entry(shop)["allow"], "ask", "a site protected later")

    def test_bad_input_is_refused_without_repeating_it(self):
        save, key = self.store.save_login, self.store.save_key
        for site in ("http://shop.example.com", "https://localhost", "https://10.0.0.1", "https://u:p@shop.example.com", None):
            self.refused(save, "legacy", site, "synthetic@example.com", PASSWORD, by="Owner")
        self.refused(save, "", SITE, "u", PASSWORD, by="Owner")
        self.refused(save, "legacy", SITE, "u", PASSWORD * 400, by="Owner")
        self.refused(save, "legacy", SITE, "u", PASSWORD, "123456", by="Owner")
        for bad in ("short", KEY + "\r\nX-Other: 1", "clé" * 9, None):
            self.refused(key, "Shop", ["api.example.com"], bad, by="Owner")
        for hosts in ([], None, "api.example.com", ["localhost"], ["*.example.com"], ["192.168.20.21"]):
            self.refused(key, "Shop", hosts, KEY, by="Owner")
        for header in ("Host", "X Key", "X-Key: 1", ""):
            self.refused(key, "Shop", ["api.example.com"], KEY, header=header, by="Owner")
        self.refused(key, " ", ["api.example.com"], KEY, by="Owner")
        self.assertEqual(self.store.entries(), [])
        self.assertEqual(len(list((self.tmp / "logins").iterdir())), 1)
        key("Shop", ["api.example.com"], KEY, by="Owner")
        self.refused(key, "shop", ["api.example.com"], KEY, by="Owner")
        for id in ("missing", None, ["x"], "../key"):
            self.refused(self.store.reveal, id)
        self.refused(self.store.update, self.save(), value=KEY, by="Owner")

    def test_forgetting_removes_the_file(self):
        login = self.save()
        self.store.forget(login, by="Owner")
        self.assertEqual(self.store.entries(), [])
        self.assertEqual([path.name for path in (self.tmp / "logins").iterdir()], ["key"])
        self.refused(self.store.reveal, login)

    def test_every_change_and_use_is_in_history_without_a_value(self):
        lines = []
        with logged(lines):
            login = self.save()
            key = self.store.save_key("Shop", ["api.example.com"], KEY, by="Owner")
            self.store.update(login, password=PASSWORD + "2", by="Owner")
            self.store.allow(login, "always", by="Owner")
            found = [self.store.reveal(login, by="Claude"), self.store.reveal(key, by="Claude")]
            self.store.code(login, by="Claude")
            vault = self.store.vault("legacy")
            vault.load(SITE)
            shown = [self.store.entries(), self.store.for_site("legacy", SITE), vault.masked_accounts(), vault.sites(),
                     repr(found), str(found[0]), f"{found[1]}", repr(self.store), repr(vault), repr(self.store.files)]
            self.store.forget(login, by="Owner")
        self.assertEqual(self.did(), [
            "saved a login", "saved the key Shop", "changed a login", "set a login to use without asking",
            "used a saved login", "used a saved key", "used a sign-in code", "used a saved login", "deleted a login"])
        self.assertEqual({one["who"] for one in self.history.entries()}, {"Owner", "Claude", "Host Chat"})
        self.assertEqual(self.changes, 9)
        self.clean([shown, self.history.entries(), lines])


class CodeTests(Case):
    def test_rfc_6238_vectors(self):
        seeds = {"SHA1": b"12345678901234567890", "SHA256": b"12345678901234567890123456789012",
                 "SHA512": b"1234567890123456789012345678901234567890123456789012345678901234"}
        for at, *codes in (
                (59, "94287082", "46119246", "90693936"), (1111111109, "07081804", "68084774", "25091201"),
                (1111111111, "14050471", "67062674", "99943326"), (1234567890, "89005924", "91819424", "93441116"),
                (2000000000, "69279037", "90698825", "38618901"), (20000000000, "65353130", "77737706", "47863826")):
            for (name, seed), code in zip(seeds.items(), codes):
                secret = base64.b32encode(seed).decode().rstrip("=")
                uri = f"otpauth://totp/Shop:a%40b.example?secret={secret}&issuer=Shop&algorithm={name}&digits=8"
                self.assertEqual(logins.totp(logins.parse_code_secret(uri), at), code)

    def test_secrets_as_sites_show_them(self):
        plain = logins.parse_code_secret("jbsw y3dp-ehpk 3pxp")
        self.assertEqual(plain, {"secret": "JBSWY3DPEHPK3PXP", "algorithm": "sha1", "digits": 6, "period": 30})
        self.assertEqual(logins.parse_code_secret("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=60&digits=7"),
                         {**plain, "digits": 7, "period": 60})
        for bad in ("123456", "234567", "not a secret!", "", None, "otpauth://hotp/x?secret=" + CODE, "otpauth://totp/x",
                    f"otpauth://totp/x?secret={CODE}&digits=9", f"otpauth://totp/x?secret={CODE}&algorithm=MD5",
                    f"otpauth://totp/x?secret={CODE}&period=0", f"otpauth://totp/x?secret={CODE}&period=x"):
            self.refused(logins.parse_code_secret, bad)

    async def test_a_code_about_to_end_is_waited_out(self):
        login = self.store.save_login("legacy", SITE, "u", "p", CODE, by="Owner")
        now, slept = [1_000_000_018.0], []

        async def sleep(seconds):
            slept.append(seconds)
            now[0] += seconds
        with patch.object(logins, "time", SimpleNamespace(time=lambda: now[0])), \
                patch.object(logins.asyncio, "sleep", sleep):
            self.assertEqual(await self.store.fresh_code(login), self.store.code(login))
            self.assertAlmostEqual(slept[0], 2.05, places=2)
            await self.store.fresh_code(login)
            self.assertEqual(len(slept), 1)
        self.refused(self.store.code, self.store.save_login("legacy", SITE, "no code", "p", by="Owner"))


class VaultTests(Case):
    def test_it_behaves_like_the_engines_vault(self):
        theirs, ours = ct_credentials.CredentialVault(self.tmp / "engine"), self.store.vault("legacy")
        for vault in (theirs, ours):
            self.assertEqual((vault.has(SITE), vault.sites(), vault.masked_accounts()), (False, [], {}))
            self.assertFalse(vault.available(SITE, True, True))
            for method in (vault.load, vault.revoke):
                with self.assertRaises(ct_credentials.CredentialError):
                    method(SITE)
            for bad in ("http://shop.example.com", None):
                for method in (vault.has, vault.load, vault.forget, vault.revoke, lambda origin: vault.save(origin, "u", "p")):
                    with self.assertRaises(ct_credentials.CredentialError):
                        method(bad)
            vault.save(SITE, "synthetic@example.com", PASSWORD, True)
            vault.save(BANK, "", "only-a-password")
            self.assertEqual(vault.load(SITE), {"origin": SITE, "username": "synthetic@example.com",
                                                "password": PASSWORD, "allowCancellation": True})
            self.assertEqual(vault.sites(), [BANK, SITE])
            self.assertEqual(vault.masked_accounts(), {BANK: "Saved sign-in", SITE: "s" + DOTS})
            self.assertEqual([vault.available(BANK, *need) for need in ((False, True), (True, True))], [True, False])
            vault.revoke(SITE)
            self.assertFalse(vault.load(SITE)["allowCancellation"])
            self.assertEqual(vault.load(SITE)["password"], PASSWORD)
            vault.forget(SITE)
            vault.forget(SITE)
            self.assertEqual((vault.has(SITE), vault.has(BANK)), (False, True))

    def test_it_is_one_profiles_view_of_the_same_logins(self):
        self.store.save_login("legacy", SITE, "first", "one", by="Owner")
        second = self.store.save_login("legacy", SITE, "second", "two", by="Owner")
        vault = self.store.vault("legacy")
        self.assertFalse(self.store.vault("other").has(SITE))
        self.store.reveal(second)
        self.assertEqual(vault.load(SITE)["username"], "second", "the most recently used")
        vault.save(SITE, "first", "changed")
        self.assertEqual(vault.load(SITE)["password"], "changed")
        self.assertEqual(vault.sites(), [SITE])
        self.assertEqual(len(self.store.for_site("legacy", SITE)), 2)
        vault.forget(SITE)
        self.assertEqual(vault.load(SITE)["username"], "second", "the account the panel did not show is kept")

    def test_whatever_uses_a_password_makes_it_one_to_hide(self):
        id = self.store.save_login("legacy", SITE, "first", "one", by="Owner")
        self.store.save_login("other", SITE, "first", "elsewhere", by="Owner")
        self.assertEqual(self.store.used_passwords("legacy"), set())
        vault = self.store.vault("legacy")
        vault.load(SITE)
        self.assertEqual(self.store.used_passwords("legacy"), {"one"})
        self.store.update(id, password="two", by="Owner")
        vault.save(SITE, "second", "three")
        self.assertEqual(self.store.used_passwords("legacy"), {"one", "two", "three"})
        self.assertEqual(self.open().used_passwords("legacy"), {"two", "three"}, "after a restart")
        self.assertEqual(self.store.used_passwords("other"), set())

    def test_storage_trouble_reaches_the_panel_as_the_engines_own_error(self):
        vault = self.store.vault("legacy")
        vault.save(SITE, "u", PASSWORD)
        (self.tmp / "logins").chmod(0o755)
        for call in (lambda: vault.load(SITE), lambda: vault.save(SITE, "u", "x"), lambda: vault.forget(SITE)):
            with self.assertRaises(ct_credentials.CredentialError) as caught:
                call()
            self.clean(repr(caught.exception))


def engine_broker_tests():
    """The engine's own SignInBroker tests, run unchanged over this store."""
    import test_credentials

    class EngineBrokerTests(test_credentials.BrokerTests):
        async def asyncSetUp(self):
            db = sqlite3.connect(":memory:")
            self.addCleanup(db.close)
            with patch.object(ct_credentials, "CredentialVault",
                              lambda folder: Logins(folder, History(db), lambda: None).vault("legacy")):
                await super().asyncSetUp()
            assert isinstance(self.broker.vault, logins.EngineVault)
    return EngineBrokerTests


EngineBrokerTests = engine_broker_tests()


class ImportTests(Case):
    def test_it_copies_and_leaves_the_source_alone(self):
        folder = self.tmp / "engine"
        theirs = ct_credentials.CredentialVault(folder)
        theirs.save(SITE, "synthetic@example.com", PASSWORD, True)
        theirs.save(BANK, "banker", "x")
        theirs.save("https://broken.example.com", "u", "p")
        theirs._path("https://broken.example.com").write_bytes(b"broken")

        def source():
            return {path.name: (path.read_bytes(), path.stat().st_mtime_ns, path.stat().st_mode) for path in folder.iterdir()}
        before = source()
        kept = self.store.save_login("legacy", BANK, "banker", "newer", by="Owner")
        self.assertEqual(self.store.import_engine_vault(folder, "legacy"), {"imported": 1, "already": 1, "failed": 1})
        self.assertEqual(self.store.import_engine_vault(folder, "legacy"), {"imported": 0, "already": 2, "failed": 1})
        self.assertEqual(source(), before)
        self.assertEqual(self.store.reveal(kept).password, "newer")
        loaded = self.store.vault("legacy").load(SITE)
        self.assertEqual((loaded["password"], loaded["allowCancellation"]), (PASSWORD, True))
        self.assertEqual(self.entry(self.store.for_site("legacy", SITE)[0]["id"])["allow"], "ask")
        (folder / "key").unlink()
        self.refused(self.store.import_engine_vault, folder, "legacy")
        self.assertFalse((folder / "key").exists())
        self.clean(self.history.entries())


class RequestTests(Case):
    HOSTS = ["api.example.com", "other.example.com"]

    async def asyncSetUp(self):
        self.seen, self.core = [], SimpleNamespace(logins=self.store)
        app = web.Application(client_max_size=1 << 26)
        app.router.add_route("*", "/{path:.*}", self.answer)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        self.addAsyncCleanup(self.runner.cleanup)
        path, _ = certificate(self.tmp, self.HOSTS)
        tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        tls.load_cert_chain(path)
        await web.TCPSite(self.runner, "127.0.0.1", 0, ssl_context=tls).start()
        port = self.runner.addresses[0][1]

        async def lookup(_host):
            return [("127.0.0.1", port)]
        for name, value in (("_lookup", lookup), ("_tls", lambda: ssl.create_default_context(cafile=path))):
            one = patch.object(logins, name, value)
            one.start()
            self.addCleanup(one.stop)
        self.key = self.store.save_key("Shop", ["api.example.com"], KEY, by="Owner")

    async def answer(self, request):
        self.seen.append((request.method, request.host, request.path, dict(request.headers), await request.read()))
        got = request.headers.get("Authorization", "")
        key = got.removeprefix("Bearer ")
        if request.path == "/echo":
            headers = {"X-Echo": key, "X-Quoted": quote(key, safe=""), "X-" + re.sub(r"\W", "", key): "1"}
            body = {"plain": got, "url": quote(key, safe=""), "lower": quote(key, safe="").lower().replace("synthetic", "SYNTHETIC"),
                    "base64": base64.b64encode(key.encode()).decode(), "whole": base64.b64encode(got.encode()).decode(),
                    "urlsafe": base64.urlsafe_b64encode(b"a" + key.encode()).decode(), "ok": "still here"}
            return web.json_response(body, headers=headers)
        if request.path == "/zip":
            return web.Response(body=gzip.compress(got.encode()), headers={"Content-Encoding": "gzip"})
        if request.path == "/odd":
            return web.Response(body=b"x", headers={"Content-Encoding": "compress"})
        if request.path == "/move":
            return web.Response(status=302, headers={"Location": f"https://other.example.com/{key}"})
        if request.path == "/big":
            size = int(request.query["before"])
            return web.Response(text="x" * size + key * 3 + "y" * 100_000)
        if request.path == "/drop":
            request.transport.abort()
        return web.Response(text="ok")

    async def send(self, path="/", method="GET", headers=None, body=None, id=None, by="Claude"):
        return await logins.send_request(self.core, id or self.key, method, "https://api.example.com" + path, headers, body, by=by)

    async def test_the_key_is_used_and_never_comes_back(self):
        lines = []
        with logged(lines):
            answer = await self.send("/echo?q=private", "POST", {"X-Mine": "1"}, {"a": 1})
        _, host, _, headers, body = self.seen[0]
        self.assertEqual((host, headers["Authorization"], headers["X-Mine"], headers["Content-Type"], json.loads(body)),
                         ("api.example.com", "Bearer " + KEY, "1", "application/json", {"a": 1}))
        self.assertEqual((answer["status"], answer["truncated"]), (200, False))
        shown = json.loads(answer["body"])
        self.assertEqual((shown["ok"], shown["plain"], shown["url"], shown["lower"]), ("still here", "Bearer " + DOTS, DOTS, DOTS))
        self.assertEqual(shown["base64"], DOTS)
        for name in ("whole", "urlsafe"):
            self.assertIn(DOTS, shown[name])
        self.assertEqual((answer["headers"]["X-Echo"], answer["headers"]["X-Quoted"]), (DOTS, DOTS))
        self.clean([answer, lines, self.history.entries(), self.store.entries()])
        last = self.history.entries()[0]
        self.assertEqual((last["who"], last["what"], last["site"]), ("Claude", "sent a POST with the key Shop", "https://api.example.com"))
        self.assertNotIn("private", str(self.history.entries()))
        self.assertIsNotNone(self.entry(self.key)["used"])

    async def test_packed_answers_are_read_or_refused(self):
        self.assertEqual((await self.send("/zip"))["body"], "Bearer " + DOTS)
        with self.assertRaises(LoginError):
            await self.send("/odd")

    async def test_other_headers_prefixes_and_basic_pairs(self):
        plain = self.store.save_key("Plain", ["api.example.com"], KEY, header="X-Api-Key", prefix="", by="Owner")
        await self.send(id=plain)
        self.assertEqual(self.seen[-1][3]["X-Api-Key"], KEY)
        forms = logins._forms(base64.b64encode(b"account-1:" + KEY.encode()).decode(), "Basic ")
        self.assertEqual(logins._hide(f"account-1:{KEY} {KEY}", forms), f"{DOTS} {DOTS}")

    async def test_only_this_keys_https_sites(self):
        for url in ("http://api.example.com/", "https://other.example.com/", "https://api.example.com:8443/",
                    "https://sub.api.example.com/", "https://api.example.com@other.example.com/", "https://127.0.0.1/",
                    "https://other.example.com\\@api.example.com/", "https://api.example.com.evil.example/", "api.example.com", "", None):
            with self.assertRaises(LoginError, msg=url):
                await logins.send_request(self.core, self.key, "GET", url, None, None, by="Claude")
        login = self.store.save_login("legacy", SITE, "u", PASSWORD, by="Owner")
        with self.assertRaises(LoginError):
            await self.send(id=login)
        self.assertEqual(self.seen, [])

    async def test_headers_the_caller_may_not_set(self):
        for headers in ({"authorization": "x"}, {"Host": "other.example.com"}, {"Range": "bytes=9-"}, {"X-A": "1\r\nHost: b"},
                        {"X A": "1"}, {"X-HTTP-Method-Override": "DELETE"}, ["X-A"]):
            with self.assertRaises(LoginError, msg=headers):
                await self.send(headers=headers)
        with self.assertRaises(LoginError):
            await self.send(method="TRACE")
        self.assertEqual(self.seen, [])

    async def test_a_redirect_is_returned_and_not_followed(self):
        answer = await self.send("/move")
        self.assertEqual((answer["status"], answer["headers"]["Location"]), (302, "https://other.example.com/" + DOTS))
        self.assertEqual(len(self.seen), 1)

    async def test_a_long_answer_is_cut_without_leaving_half_a_key(self):
        spare = len(logins._forms(KEY, "Bearer ")[0])
        for before in (10, logins.ANSWER_LIMIT - 5, logins.ANSWER_LIMIT + spare - 2 * len(KEY) - 5):
            answer = await self.send(f"/big?before={before}")
            self.assertEqual(answer["truncated"], before > 10)
            self.assertLessEqual(len(answer["body"]), logins.ANSWER_LIMIT)
            self.assertNotIn(KEY[:4], answer["body"])

    async def test_a_failure_says_nothing_about_the_key(self):
        with self.assertRaises(LoginError) as caught:
            await self.send("/drop")
        error = caught.exception
        self.clean([repr(error), repr(error.__context__), repr(error.__cause__)])
        self.assertIsNone(error.__context__)


class AddressTests(unittest.IsolatedAsyncioTestCase):
    async def test_every_address_must_be_public(self):
        loop = asyncio.get_running_loop()
        for addresses, fine in ((["93.184.216.34"], True), (["2606:4700::1111"], True), (["93.184.216.34", "10.0.0.1"], False),
                                (["127.0.0.1"], False), (["192.168.20.21"], False), (["100.88.1.2"], False),
                                (["169.254.169.254"], False), (["::1"], False), (["::ffff:10.0.0.1"], False), ([], False)):
            async def found(*_args, **_more):
                return [(0, 0, 0, "", (address, 443)) for address in addresses]
            with patch.object(loop, "getaddrinfo", found):
                if fine:
                    self.assertEqual(await logins._lookup("api.example.com"), [(addresses[0], 443)])
                else:
                    with self.assertRaises(LoginError, msg=addresses):
                        await logins._lookup("api.example.com")

    async def test_the_connection_uses_only_the_checked_addresses(self):
        pinned = logins._Pinned("api.example.com", [("93.184.216.34", 443)])
        self.assertEqual([one["host"] for one in await pinned.resolve("api.example.com", 443)], ["93.184.216.34"])
        with self.assertRaises(OSError):
            await pinned.resolve("other.example.com", 443)


class PasswordTests(unittest.TestCase):
    def test_new_passwords_pass_common_rules(self):
        made = {logins.new_password() for _ in range(500)}
        self.assertEqual(len(made), 500)
        for text in made:
            self.assertRegex(text, r"^[A-Za-z][A-Za-z0-9]{5}-[A-Za-z0-9]{6}-[A-Za-z0-9]{5}!$")
            for rule in ("[a-z]", "[A-Z]", "[0-9]"):
                self.assertRegex(text, rule)
            self.assertNotRegex(text, r"[iloIO01]|(.)\1")


if __name__ == "__main__":
    unittest.main()
