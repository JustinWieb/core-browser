"""The screen's server: who gets in, what its buttons do, and what happens to the browser behind it."""
import asyncio
import base64
import io
import json
import time
import unittest

import aiohttp
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from PIL import Image

from screen_stand import Stand, on_page, soon
import screen
from ct_browser import BrowserUnavailable

KEY, OTHER = (rsa.generate_private_key(65537, 2048) for _ in range(2))
KEYS = {"k1": KEY.public_key()}
PNG = b"\x89PNG\r\n\x1a\n" + b"0" * 20


def pack(value) -> str:
    raw = value if isinstance(value, bytes) else json.dumps(value).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def token(key=KEY, header=None, **claims) -> str:
    head = pack({"alg": "RS256", "kid": "k1", **(header or {})})
    body = pack({"aud": ["aud-1"], "iss": "https://team.example", "exp": time.time() + 60, "email": "me@example.com", **claims})
    return f"{head}.{body}." + pack(key.sign(f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256()))


class Phone:
    """The page's side of the connection."""

    def __init__(self, stand):
        self.stand, self.heard, self.pictures, self.count, self.answers = stand, [], 0, 0, True

    async def join(self, **headers):
        self.http = aiohttp.ClientSession(headers={"Origin": self.stand.origin, **headers})
        self.socket = await self.http.ws_connect(self.stand.origin + "/app/ws", max_msg_size=0)
        self.reader = asyncio.create_task(self.read())
        return self

    async def read(self):
        async for raw in self.socket:
            if raw.type is aiohttp.WSMsgType.BINARY:
                self.pictures += 1
                if self.answers:
                    await self.send("ack")
            else:
                message = json.loads(raw.data)
                self.heard.append({**self.last("state"), **message} if message["t"] == "state" else message)  # Only what changed comes.

    async def send(self, kind, **more):
        await self.socket.send_json({"t": kind, **more})

    async def act(self, kind, **more):
        self.count += 1
        number = self.count
        await self.send(kind, n=number, **more)
        return await soon(lambda: next((m for m in self.heard if m["t"] == "did" and m["n"] == number), None), kind, 25)

    def last(self, kind) -> dict:
        return next((m for m in reversed(self.heard) if m["t"] == kind), {})

    def page_of(self, view) -> dict:
        """The last page of this view. One of the view before it can still come after he opened another."""
        begins = [n for n, m in enumerate(self.heard) if m["t"] == "view" and m["view"] == view]
        return next((m for m in reversed(self.heard[begins[-1]:]) if m["t"] == "page"), {}) if begins else {}

    async def look(self, view, w=390, h=700, touch=True):
        await self.send("size", w=w, h=h, sharp=2, touch=touch)
        await self.send("open", view=view)
        return await soon(lambda: self.last("page"), "the page", 20)

    async def leave(self):
        await self.socket.close()
        await self.http.close()
        self.reader.cancel()


class SignIn(unittest.TestCase):
    config = type("Config", (), {"access_aud": "aud-1", "access_team": "team.example", "emails": ("me@example.com",)})

    def ok(self, text):
        return screen.access_ok(text, KEYS, time.time(), self.config)

    def test_signed_in(self):
        self.assertTrue(self.ok(token()))

    def test_everything_else_is_refused(self):
        head, body, signature = token().split(".")
        for name, text in {
            "empty": "", "junk": "a.b.c", "another key": token(OTHER), "old": token(exp=time.time() - 1), "another app": token(aud=["aud-2"]),
            "another person": token(email="you@example.com"), "another team": token(iss="https://evil.example"), "no signature": f"{head}.{body}.",
            "alg none": token(header={"alg": "none"}), "unknown key": token(header={"kid": "k2"}), "no email": token(email=None),
            "changed": ".".join((head, pack({"aud": ["aud-1"], "iss": "https://team.example", "exp": time.time() + 999, "email": "me@example.com"}), signature)),
        }.items():
            with self.subTest(name):
                self.assertFalse(self.ok(text))


class Names(unittest.TestCase):
    def test_addresses(self):
        for text, want in {"example.com": "https://example.com", " http://a.b/c ": "http://a.b/c", "pink dress": "https://www.google.com/search?q=pink+dress", "javascript:alert(1)": "https://www.google.com/search?q=javascript%3Aalert%281%29", "file:///etc/passwd": "https://www.google.com/search?q=file%3A%2F%2F%2Fetc%2Fpasswd"}.items():
            self.assertEqual(screen.web_address(text), want)

    def test_sites(self):
        for text in ("example.com", "https://Example.com/login?x=1", " http://example.com "):
            self.assertEqual(screen.site_of(text), "https://example.com")
        for text in ("", "localhost", "127.0.0.1", "me@example.com"):
            with self.subTest(text), self.assertRaises(ValueError):
                screen.site_of(text)


class Base(unittest.IsolatedAsyncioTestCase):
    config = {}

    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = 1
        self.stand = await Stand().start(**self.config)
        self.addAsyncCleanup(self.stand.stop)
        self.core, self.phones = self.stand.core, []

    async def asyncTearDown(self):
        for phone in self.phones:
            await phone.leave()

    async def phone(self, **headers) -> Phone:
        self.phones.append(await Phone(self.stand).join(**headers))
        return self.phones[-1]


class Doors(Base):
    config = {"local": False, "access_team": "team.example", "access_aud": "aud-1", "emails": ("me@example.com",)}

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.core.screen.access.keys, self.core.screen.access.at = KEYS, time.time()

    async def ask(self, path, method="GET", **headers):
        async with aiohttp.ClientSession() as http, http.request(method, self.stand.origin + path, allow_redirects=False, headers={name.replace("_", "-"): value for name, value in headers.items()}) as reply:
            return reply.status, await reply.text(), reply.headers

    async def test_nothing_without_a_sign_in(self):
        for path in ("/app/", "/app", "/app/ws", "/app/picture/x", "/app/file", "/app/download/t=1/x", "/", "/nope"):
            for sign_in in ({}, {"Cf_Access_Jwt_Assertion": token(OTHER)}, {"Cf_Access_Jwt_Assertion": token(email="you@example.com")}):
                status, text, _ = await self.ask(path, Origin=self.stand.origin, **sign_in)
                self.assertEqual((status, text), (403, "Not signed in"), path)

    async def test_signed_in(self):
        good = {"Cf_Access_Jwt_Assertion": token()}
        status, text, headers = await self.ask("/app/", **good)
        self.assertEqual(status, 200)
        nonce = headers["Content-Security-Policy"].split("'nonce-")[1].split("'")[0]
        self.assertIn(f'<script nonce="{nonce}">', text)
        self.assertNotIn("unsafe-inline", headers["Content-Security-Policy"])
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        for path in ("/", "/app"):
            self.assertEqual((await self.ask(path, **good))[2]["Location"], "/app/")
        status, _, headers = await self.ask("/app/?a=1", Host="old.example", **good)
        self.assertEqual((status, headers["Location"]), (302, self.stand.origin + "/app/?a=1"))
        status, _, headers = await self.ask("/nope", **good)
        self.assertEqual((status, headers["X-Content-Type-Options"], headers["Cache-Control"]), (404, "nosniff", "no-store"))

    async def test_another_site_cannot_change_anything(self):
        good = {"Cf_Access_Jwt_Assertion": token()}
        for origin in ({}, {"Origin": "https://evil.example"}, {"Origin": "null"}):
            self.assertEqual((await self.ask("/app/ws", **good, **origin))[0], 403)
            self.assertEqual((await self.ask("/app/file", "POST", **good, **origin))[0], 403)
        self.assertEqual((await self.ask("/app/file", "POST", **good, Origin=self.stand.origin))[0], 409)  # Let in, but no page asked for a file.

    async def test_a_connection_ends_with_the_sign_in(self):
        phone = await self.phone(**{"Cf-Access-Jwt-Assertion": token(exp=time.time() + 1.5)})
        await soon(lambda: phone.last("state"), "state")
        self.assertFalse(phone.socket.closed)
        await soon(lambda: phone.socket.closed, "the end of the sign-in", 5)
        await soon(lambda: not self.core.screen.viewers, "nobody left")


class Buttons(Base):
    async def test_logins_and_keys_go_in_and_never_come_out(self):
        phone = await self.phone()
        secrets = {"password": "hunter2-secret", "code_secret": "JBSWY3DPEHPK3PXP"}
        self.assertNotIn("error", await phone.act("save_login", profile="legacy", site="shop.test/login", username="owner@shop.test", **secrets))
        self.assertNotIn("error", await phone.act("save_key", name="Stripe", sites="api.shop.test, https://files.shop.test/v1", value="sk_live_9", header="Authorization", prefix="Bearer "))
        self.assertEqual(self.core.logins.typed, [("login", "https://shop.test", "owner@shop.test", *secrets.values()), ("key", "Stripe", ["api.shop.test", "files.shop.test"], "sk_live_9", "Authorization", "Bearer ")])
        login, key = (await soon(lambda: (found := phone.last("state")["logins"]) and len(found) == 2 and found, "both"))
        self.assertEqual((login["site"], login["hasPassword"], login["hasCode"], login["allow"], key["sites"]), ("https://shop.test", True, True, "ask", ["api.shop.test", "files.shop.test"]))
        self.assertNotIn("error", await phone.act("allow", id=login["id"], how="always"))
        self.assertNotIn("error", await phone.act("change_login", id=login["id"], username="", password="new-secret-3"))
        self.assertEqual(self.core.logins.typed[-1], ("update", {"password": "new-secret-3"}))
        self.assertNotIn("error", await phone.act("forget", id=key["id"]))
        await phone.act("save_login", profile="legacy", site="bank.test", username="j")
        bank = await soon(lambda: next((one for one in phone.last("state")["logins"] if one["protected"]), None), "bank")
        self.assertEqual((await phone.act("allow", id=bank["id"], how="always"))["error"], "This site always asks.")
        for wrong in ({"site": "localhost"}, {"username": " "}, {"profile": "nope"}):
            self.assertIn("error", await phone.act("save_login", **{"profile": "legacy", "site": "a.test", "username": "x", **wrong}))
        self.assertIn("error", await phone.act("save_key", name="x", sites="", value="v", header="", prefix=""))
        heard = json.dumps(phone.heard) + json.dumps(self.core.history.entries())
        for value in (*secrets.values(), "sk_live_9", "new-secret-3", "NEVER-SHOWN"):
            self.assertNotIn(value, heard)

    async def test_what_belongs_to_other_people_is_not_here(self):
        """Host Chat's other members have profiles in this service too."""
        phone, pool, store = await self.phone(), self.core.pool, self.core.logins
        other = next(one["id"] for one in pool.create("u:7:ct:1", "Theirs")["profiles"] if one["name"] == "Theirs")
        blank = "blank-1"
        store.save_login(other, "https://theirs.test", "ann", "their-password", by="Host Chat")
        store.save_login("legacy", "https://mine.test", "owner", "my-password", by="Owner")
        for profile in (other, "legacy", blank, ""):
            self.core.history.add("claude", f"in {profile}", profile=profile)
        seen = await soon(lambda: phone.last("state").get("logins"), "his login")
        self.assertEqual([one["site"] for one in seen], ["https://mine.test"])
        theirs = next(one["id"] for one in store.entries() if one["profile"] == other)
        for button in ({"t": "forget"}, {"t": "allow", "how": "always"}, {"t": "change_login", "password": "x"}):
            self.assertIn("no longer here", (await phone.act(button.pop("t"), id=theirs, **button))["error"])
        self.assertEqual(len(store.entries()), 2)
        self.assertIn("error", await phone.act("delete_profile", profile=other))
        self.assertIn("error", await phone.act("save_login", profile=other, site="a.test", username="x"))
        kept = [one["what"] for one in (await phone.act("history"))["entries"] if one["who"] == "claude"]
        self.assertEqual(kept, ["in ", "in blank-1", "in legacy"])
        self.assertNotIn("theirs.test", json.dumps(phone.heard))
        self.assertNotIn("Theirs", json.dumps(phone.heard))

    async def test_profiles(self):
        phone = await self.phone()
        await phone.act("add_profile", name="Work")
        work = await soon(lambda: next((one for one in phone.last("state").get("profiles", []) if one["name"] == "Work"), None), "Work")
        self.assertIn("already", (await phone.act("add_profile", name="Work"))["error"])
        self.assertIn("already", (await phone.act("rename_profile", profile=work["id"], name="Personal"))["error"])
        self.assertIn("error", await phone.act("rename_profile", profile="nope", name="X"))
        self.assertNotIn("error", await phone.act("rename_profile", profile=work["id"], name=" Studio "))
        await phone.act("save_login", profile=work["id"], site="shop.test", username="x", password="y")
        self.core.agents.list.append({"id": "a1", "client": "codex", "purpose": "", "profile": work["id"], "blank": False, "at": 0})
        self.assertIn("Stop it first", (await phone.act("delete_profile", profile=work["id"]))["error"])
        self.core.agents.list.clear()
        self.assertNotIn("error", await phone.act("delete_profile", profile=work["id"]))
        self.assertEqual(self.core.logins.list, [])
        self.assertIn("error", await phone.act("delete_profile", profile="legacy"))
        self.assertEqual([one["what"] for one in (await phone.act("history"))["entries"]], ["Deleted the profile Studio", "Renamed a profile to Studio", "Added the profile Work"])

    async def test_requests_and_stopping(self):
        phone = await self.phone()
        self.core.agents.list.append({"id": "a1", "client": "codex", "purpose": "Order ink", "profile": "legacy", "blank": False, "at": 0})
        ask = self.core.desk.add("sign_in", session="a1", title="Sign in", site="https://shop.test", picture=PNG, choices=["once", "new", "no"], form={"username": True, "password": True})
        seen = await soon(lambda: phone.last("state").get("requests"), "the request")
        self.assertEqual((seen[0]["title"], seen[0]["hasPicture"], "picture" in seen[0]), ("Sign in", True, False))
        async with phone.http.get(f"{self.stand.origin}/app/picture/{ask['id']}") as reply:
            self.assertEqual((reply.status, reply.content_type, await reply.read()), (200, "image/png", PNG))
        self.assertIn("error", await phone.act("answer", id=ask["id"], choice="always"))  # Not one of the choices it came with.
        self.assertNotIn("error", await phone.act("answer", id=ask["id"], choice="new", data={"username": "u", "password": "p-secret"}))
        self.assertEqual(self.core.desk.answers, [("sign_in", "new", {"username": "u", "password": "p-secret"})])
        self.assertIn("no longer", (await phone.act("answer", id=ask["id"], choice="no"))["error"])
        self.assertNotIn("error", await phone.act("stop_all"))
        await soon(lambda: phone.last("state")["paused"] and not phone.last("state")["sessions"], "everything stopped")
        await phone.act("resume")
        await soon(lambda: not phone.last("state")["paused"], "running again")
        self.assertNotIn("p-secret", json.dumps(phone.heard))
        for wrong in ("nope", "conversation", "__class__"):
            self.assertIn("error", await phone.act(wrong))


class Hands(Base):
    """Real Chrome: whose hands are on the page, and what size it is."""

    async def size(self, context):
        return await on_page(context, "[innerWidth,innerHeight,devicePixelRatio].join()")

    async def test_watching_an_agent_changes_nothing(self):
        ident = await self.core.agents.begin("codex", "Order ink", "https://shop.test/")
        context, phone = self.core.agents.context(ident), await self.phone()
        await self.core.agents.press(ident, "add")
        page = await phone.look(f"s={ident}")
        self.assertEqual((page["fitted"], page["held"], page["size"]), (False, False, [1280, 800]))
        await soon(lambda: phone.pictures > 0, "a picture")
        await self.core.agents.press(ident, "add")
        self.assertEqual(await self.size(context), "1280,800,2")
        await phone.send("mouse", do="move", x=5, y=5, held=0)  # Only moving over it.
        await asyncio.sleep(0.5)
        self.assertFalse(context.owner_holds())
        self.assertEqual(await on_page(context, "sizes.length+'/'+added"), "0/2")

    async def test_a_yes_with_the_page_in_his_hands_is_about_how_it_is_now(self):
        ident = await self.core.agents.begin("codex", "Order ink", "https://shop.test/")
        context, phone, other = self.core.agents.context(ident), await self.phone(), await self.phone()
        await phone.look(f"s={ident}")
        for touched, who, live in ((False, phone, False), (True, other, False), (True, phone, True)):
            ask = self.core.desk.add("approve", session=ident, title="Click", site="https://shop.test", choices=["yes", "no"])
            if touched:
                await phone.send("tap", x=50, y=50)
                await soon(context.owner_holds, "control")
            self.assertNotIn("error", await who.act("answer", id=ask["id"], choice="yes", data={"live": True}))
            self.assertEqual(self.core.desk.answers[-1], ("approve", "yes", {"live": live}), (touched, live))
            self.assertFalse(context.owner_holds())

    async def test_the_first_touch_takes_control_and_giving_back_returns_it(self):
        ident = await self.core.agents.begin("codex", "Order ink", "https://shop.test/")
        other = await self.core.agents.begin("claude", "Same profile", "https://shop.test/two")
        context, phone = self.core.agents.context(ident), await self.phone()
        await self.core.agents.press(ident, "add")
        await phone.look(f"s={ident}")
        spot = json.loads(await on_page(context, "(r=>JSON.stringify([r.x+9,r.y+9]))(add.getBoundingClientRect())"))
        await phone.send("tap", x=spot[0], y=spot[1])
        await soon(lambda: phone.last("page")["held"] and phone.last("page")["fitted"], "control")
        self.assertEqual(await self.size(context), "390,700,2")
        self.assertIn(context.key, self.core.agents.hands)
        self.assertEqual(await on_page(context, "added"), 1)  # The page changed under that tap, so it did not land.
        for one in (ident, other):
            with self.assertRaises(BrowserUnavailable):
                await self.core.agents.press(one, "add")
        self.assertTrue(next(one for one in phone.last("state")["sessions"] if one["id"] == ident)["controlled"])
        await phone.send("give")
        await soon(lambda: not phone.last("page")["held"], "given back")
        await soon(lambda: self.is_size(context, "1280,800,2"), "the agent's size")
        await self.core.agents.press(ident, "add")
        self.assertEqual(await on_page(context, "added"), 2)
        self.assertEqual([one["what"] for one in self.core.history.entries()], ["Gave control back", "Took control"])

    async def is_size(self, context, want):
        return await self.size(context) == want

    async def test_leaving_gives_the_tab_its_size_back(self):
        ident = await self.core.agents.begin("codex", "Order ink", "https://shop.test/")
        context = self.core.agents.context(ident)
        for how in ("leave", "hang up"):
            with self.subTest(how):
                phone = await self.phone()
                await phone.look(f"s={ident}")
                await phone.send("take")
                await soon(lambda: self.is_size(context, "390,700,2"), "the phone's size")
                await (phone.send("leave") if how == "leave" else phone.leave())
                await soon(lambda: self.is_size(context, "1280,800,2"), "its own size")
                await soon(lambda: context.viewer is None, "nobody watching")
                # Leaving lets go. A phone that only went to sleep keeps the page for the engine's two minutes.
                self.assertEqual(context.owner_holds(), how == "hang up")
        context.control.at -= 121
        await self.core.agents.press(ident, "add")

    async def test_the_engine_taking_its_own_picture_does_not_change_the_size(self):
        phone = await self.phone()
        view = (await phone.act("new", profile="legacy", url="shop.test"))["view"]
        await phone.look(view)
        context = self.core.pool.context("core:owner:" + view[2:])
        await soon(lambda: self.is_size(context, "390,700,2"), "the phone's size")
        await context.owner.send("Page.captureScreenshot", {"format": "png"}, session=context.active_tab().session_id)
        await soon(lambda: self.is_size(context, "390,700,2"), "the phone's size again")
        self.assertFalse(context.owner_holds())

    async def test_two_viewers(self):
        ident = await self.core.agents.begin("codex", "Order ink", "https://shop.test/")
        context, first, second = self.core.agents.context(ident), await self.phone(), await self.phone()
        context._agent_at = 0
        await first.look(f"s={ident}")
        await soon(lambda: self.is_size(context, "390,700,2"), "the first one's size")
        await second.look(f"s={ident}", 500, 600, touch=False)
        await soon(lambda: first.last("taken"), "the first one told")
        await soon(lambda: self.is_size(context, "500,600,2"), "the second one's size")
        pictures = first.pictures
        await first.send("tap", x=5, y=5)  # Looking at nothing any more.
        await asyncio.sleep(0.4)
        self.assertFalse(context.owner_holds())
        self.assertEqual(first.pictures, pictures)
        await second.leave()
        await soon(lambda: self.is_size(context, "1280,800,2"), "its own size")

    async def test_a_lost_answer_stops_nothing(self):
        """A phone's player can drop a picture, or keep it until the next one comes."""
        ident = await self.core.agents.begin("codex", "Order ink", "https://shop.test/")
        phone, context = await self.phone(), self.core.agents.context(ident)
        phone.answers = False
        await phone.send("size", w=390, h=700, sharp=2, touch=True, films=True)
        await phone.send("open", view="s=" + ident)
        await soon(lambda: phone.pictures > 1, "a still page, sent again", 5)
        for colour in ("#0a0", "#00a"):
            before = phone.pictures
            await on_page(context, f"document.body.style.background='{colour}'")
            await soon(lambda: phone.pictures > before, "the change", 8)

    async def test_an_answer_gives_the_page_back(self):
        ident = await self.core.agents.begin("claude", "Read the bill", "https://shop.test/")
        context, phone = self.core.agents.context(ident), await self.phone()
        await self.core.agents.press(ident, "add")
        ask = self.core.desk.add("help", session=ident, title="Enter the code", site="https://shop.test", choices=["done", "cant"])
        page = await phone.look(f"s={ident}")
        self.assertTrue(page["fitted"])  # That agent is waiting for him, not using the page.
        await phone.send("text", add="x")
        await soon(context.owner_holds, "control")
        await phone.act("answer", id=ask["id"], choice="done")
        await self.core.agents.press(ident, "add")
        await soon(lambda: self.is_size(context, "1280,800,2"), "the agent's size")

    async def test_pictures_for_the_list(self):
        ident = await self.core.agents.begin("codex", "Order ink", "https://shop.test/")
        context, phone = self.core.agents.context(ident), await self.phone()
        def seen():
            return [m["picture"] for m in phone.heard if m["t"] == "glance" and m["view"] == f"s={ident}"]
        await asyncio.sleep(1.5)
        self.assertEqual(seen(), [])  # Only while the list is open.
        context._agent_at = context.used_at = 5.0  # An agent that stopped long ago.
        await phone.send("watch", on=True)
        await soon(seen, "a picture")
        kind, data = seen()[-1].split(",")
        with Image.open(io.BytesIO(base64.b64decode(data))) as picture:
            self.assertEqual((kind, picture.size), ("data:image/jpeg;base64", (760, 475)))
        await on_page(context, "document.body.style.background='#0a0'")
        await soon(lambda: len(set(seen())) > 1, "the changed page", 12)
        self.assertEqual((context.used_at, context.busy(), await self.size(context), await on_page(context, "sizes.length")), (5.0, False, "1280,800,2", 0))
        await phone.send("watch", on=False)
        await asyncio.sleep(1)
        count = len(seen())
        await on_page(context, "document.body.style.background='#00a'")
        await asyncio.sleep(1.5)
        self.assertEqual(len(seen()), count)

    async def test_only_open_browsers_can_be_seen(self):
        await self.core.agents.begin("codex", "Order ink", "https://shop.test/")
        phone = await self.phone()
        for view in ("s=nope", "t=1", "t=0", "s=", "", "x=1", "s=../x"):
            phone.heard.clear()
            await phone.send("open", view=view)
            await soon(lambda: phone.last("gone"), view)
        async with phone.http.get(f"{self.stand.origin}/app/download/t%3D1/x") as reply:
            self.assertEqual(reply.status, 404)
        self.assertEqual(set(self.core.pool.legacy.contexts), {f"core:codex:{self.core.agents.list[0]['id']}"})


if __name__ == "__main__":
    unittest.main()
