"""The whole service as service.py runs it: agents on one port, Owner's screen on the other, the real store
and real Chrome between them. The sites are a local https server under made-up names."""
import asyncio
import json
import logging
import os
import shutil
import signal
import ssl
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import aiohttp
from aiohttp import web

from screen_stand import ENGINE, free_port, on_page, soon
from test_logins import certificate
from test_screen import Phone
import ct_browser
import ct_browser_egress
import logins
import service
from shared import Config

SHOP, HOSTS = "https://shop.example.com", ["shop.example.com"]
PASSWORD, CODE_KEY = "typed-by-Owner-1", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
PAGES = {
    "/": "<title>Shop</title><h1>Teapots</h1><button id=add onclick=\"document.title='In cart'\" style='position:fixed;left:0;top:0;width:200px;height:200px'>Add to cart</button>",
    "/login": "<title>Sign in</title><form method=post action=/welcome><input name=email type=email aria-label=Email>"
              "<input name=password type=password><button>Sign in</button></form>",
    "/code": "<title>Code</title><form method=post action=/welcome><input name=code aria-label=Code inputmode=numeric><button>Go on</button></form>",
    "/pay": "<title>Checkout</title><h1>One teapot, $24.10</h1><button>Place order</button>",
    "/robot": "<title>Just a moment...</title><h1>Verify you are human by completing the action below.</h1><button id=human>Verify you are human</button>",
    "/passkey": """<title>Passkey</title><button id=make style='position:fixed;left:0;top:0;width:100px;height:100px'>Make</button>
        <button id=use style='position:fixed;left:0;top:120px;width:100px;height:100px'>Use a passkey</button>
        <button id=other style='position:fixed;left:0;top:240px;width:100px;height:100px'>Try another way</button><script>
        const challenge = new TextEncoder().encode('x'), rp = 'shop.example.com', say = (work) => work.then(() => 'yes', (error) => error.name);
        make.onclick = async () => document.title = 'made ' + await say(navigator.credentials.create({publicKey: {challenge, rp: {id: rp, name: 'Shop'},
          user: {id: challenge, name: 'owner@example.com', displayName: 'Owner'}, pubKeyCredParams: [{type: 'public-key', alg: -7}],
          authenticatorSelection: {residentKey: 'required', userVerification: 'required'}}}));
        use.onclick = async () => { document.title = 'asking'; document.title = 'used ' + await say(navigator.credentials.get({publicKey: {challenge, rpId: rp, timeout: 60000}})); };
        other.onclick = () => { window.others = (window.others || 0) + 1; };</script>""",
}


@unittest.skipUnless(shutil.which("google-chrome"), "needs Chrome")
class Whole(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="core-together-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.posted, self.lines = [], []
        handler = logging.Handler()
        handler.emit = lambda record: self.lines.append(record.getMessage())
        logging.getLogger().addHandler(handler)
        self.addCleanup(logging.getLogger().removeHandler, handler)
        await self.sites()
        self.agents, screen_port = free_port(), free_port()
        self.origin = f"http://127.0.0.1:{screen_port}"
        preview = f"127.0.0.1:{self.preview}"
        self.core = service.build(Config(self.tmp / "state", ENGINE, agents_port=self.agents, screen_port=screen_port, origin=self.origin, dev_hosts=(preview,), local=True))
        self.key = self.core.agents.keys.add("claude")
        self.running = asyncio.create_task(service.serve(self.core))
        self.http, self.phones = aiohttp.ClientSession(headers={"Authorization": f"Bearer {self.key}"}), []
        await soon(self.up, "the service")

    async def up(self):
        try:
            return (await self.health())["ok"]
        except aiohttp.ClientError:
            return False

    async def health(self):
        async with self.http.get(f"http://127.0.0.1:{self.agents}/health") as reply:
            return await reply.json()

    async def sites(self):
        async def page(request):
            if request.method == "POST":
                self.posted.append((request.path, dict(await request.post())))
            return web.Response(text=PAGES.get(request.path, "<title>Welcome</title><h1>Welcome</h1>"), content_type="text/html")
        path, public = certificate(self.tmp, HOSTS)
        tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        tls.load_cert_chain(path)
        ports = []
        for context in (tls, None):  # The pretend shop, and a preview an agent serves.
            app = web.Application()
            app.router.add_route("*", "/{path:.*}", page)
            runner = web.AppRunner(app, shutdown_timeout=0.1)
            await runner.setup()
            self.addAsyncCleanup(runner.cleanup)
            await web.TCPSite(runner, "127.0.0.1", 0, ssl_context=context).start()
            ports.append(runner.addresses[0][1])
        shop, self.preview = ports
        chrome = self.tmp / "chrome"
        chrome.write_text(f'#!/bin/sh\nexec google-chrome --ignore-certificate-errors-spki-list={public} "$@"\n')
        chrome.chmod(0o755)
        public_host, connect = ct_browser.ChatBrowser.host_is_public, ct_browser_egress.PublicNetworkProxy._connect

        async def known(browser, host):
            return host in HOSTS or await public_host(browser, host)

        async def reach(proxy, host, port):
            return await asyncio.open_connection("127.0.0.1", shop) if host in HOSTS else await connect(proxy, host, port)
        for change in (patch.dict(os.environ, CHROME_BIN=str(chrome)), patch.object(ct_browser.ChatBrowser, "host_is_public", known),
                       patch.object(ct_browser_egress.PublicNetworkProxy, "_connect", reach)):
            change.start()
            self.addCleanup(change.stop)

    async def asyncTearDown(self):
        for phone in self.phones:
            await phone.leave()
        await self.http.close()
        os.kill(os.getpid(), signal.SIGTERM)  # As systemd stops it.
        await asyncio.wait_for(self.running, 30)

    # -- the two sides --

    async def call(self, tool, **args):
        async with self.http.post(f"http://127.0.0.1:{self.agents}/tool", json={"tool": tool, "args": args}) as reply:
            self.last = await reply.json()
        return self.last

    async def do(self, tool, **args):
        answer = await self.call(tool, **args)
        self.assertFalse(answer.get("isError"), answer)
        return answer["content"][-1]["text"]

    async def start(self, path, **more):
        answer = await self.call("start", purpose="Buy a teapot", url=path if path.startswith("http") else SHOP + path, **more)
        self.assertFalse(answer.get("isError"), answer)
        return answer["structuredContent"]["session"]

    async def press(self, session, name):
        outline = await self.do("snapshot", session=session)
        line = next(line for line in outline.splitlines() if name in line and "[" in line)
        return await self.call("click", session=session, ref=line.partition("[")[2].partition("]")[0])

    async def phone(self):
        stand = type("At", (), {"origin": self.origin})
        self.phones.append(await Phone(stand).join())
        return self.phones[-1]

    async def look(self, phone, session):
        phone.heard = [m for m in phone.heard if m["t"] != "page"]  # What the last look said is old.
        return await phone.look("s=" + session)

    async def asked(self, phone) -> dict:
        return await soon(lambda: next(iter(phone.last("state").get("requests") or []), None), "a request on the phone")

    async def told(self, waiting) -> str:
        return (await self.call("waiting", id=waiting, seconds=30))["content"][0]["text"]

    def context(self, session):
        return self.core.pool.context(f"core:claude:{session}")

    def what(self):
        return [(one["who"], one["what"]) for one in reversed(self.core.history.entries())]


class Together(Whole):

    async def test_a_login_typed_once_is_saved_and_used_again(self):
        phone, s = await self.phone(), await self.start("/login")
        waiting = (await self.call("sign_in", session=s))["structuredContent"]["waiting"]
        ask = await self.asked(phone)
        self.assertEqual((ask["id"], ask["choices"], ask["form"]), (waiting, ["new", "no"], {"username": True, "password": True, "logins": []}))
        async with phone.http.get(f"{self.origin}/app/picture/{waiting}") as reply:
            self.assertEqual((reply.status, (await reply.read())[:3]), (200, b"\xff\xd8\xff"))
        self.assertNotIn("error", await phone.act("answer", id=waiting, choice="new", data={"username": "owner@example.com", "password": PASSWORD, "save": True}))
        self.assertIn("saved it", await self.told(waiting))
        await self.press(s, "Sign in")
        await soon(lambda: self.posted, "the form")
        self.assertEqual(self.posted.pop(), ("/welcome", {"email": "owner@example.com", "password": PASSWORD}))
        saved = await soon(lambda: phone.last("state")["logins"], "the login on the phone")
        self.assertEqual((saved[0]["site"], saved[0]["hasPassword"], saved[0]["allow"]), (SHOP, True, "ask"))

        # The same site again: his yes, and from then on none.
        await self.do("open", session=s, url=SHOP + "/login")
        s2 = await self.start("/login")
        waiting = (await self.call("sign_in", session=s2))["structuredContent"]["waiting"]
        await phone.act("answer", id=waiting, choice="always")
        self.assertIn("Filled the saved login", await self.told(waiting))
        await self.press(s2, "Sign in")
        await soon(lambda: self.posted, "the second form")
        self.assertEqual(self.posted.pop()[1]["password"], PASSWORD)
        await phone.act("change_login", id=saved[0]["id"], code_secret=CODE_KEY)
        s3 = await self.start("/login")
        self.assertIn("Filled the saved login", await self.do("sign_in", session=s3))
        await self.do("open", session=s3, url=SHOP + "/code")
        outline = await self.do("snapshot", session=s3)
        ref = next(line for line in outline.splitlines() if "Code" in line and "[textbox" in line).partition("[")[2].partition("]")[0]
        self.assertIn("Typed the sign-in code", await self.do("code", session=s3, ref=ref))
        await self.press(s3, "Go on")
        await soon(lambda: self.posted, "the code")
        self.assertRegex(self.posted.pop()[1]["code"], r"^\d{6}$")
        said = self.what()
        self.assertIn(("claude", "used a saved login"), said)
        self.assertLessEqual({("Owner", "typed a login for Claude"), ("Owner", "let Claude always use a login")}, set(said))
        self.assertIn(("claude", "used a sign-in code"), said)
        self.assertNotIn("service", {who for who, what in said if "used" in what})
        for value in (PASSWORD, CODE_KEY):
            self.assertNotIn(value, json.dumps([phone.heard, said, self.lines, self.last]))

    async def test_he_picks_which_login(self):
        for name in ("one@example.com", "two@example.com"):
            self.core.logins.save_login("legacy", SHOP, name, "pw-" + name, by="Owner")
        phone, s = await self.phone(), await self.start("/login")
        waiting = (await self.call("sign_in", session=s))["structuredContent"]["waiting"]
        choices = (await self.asked(phone))["form"]["logins"]
        self.assertEqual({one["name"][0] for one in choices}, {"o", "t"})
        pick = next(one["id"] for one in choices if one["name"][0] == "t")
        await phone.act("answer", id=waiting, choice="once", data={"login": pick})
        await self.told(waiting)
        self.assertEqual(await on_page(self.context(s), "document.querySelector('[name=email]').value"), "two@example.com")

    async def test_he_fills_a_login_in_himself(self):
        """From the list under the page's box. No agent in this profile can read it afterwards."""
        store, value = self.core.logins, lambda name: f"document.querySelector('[name={name}]')?.value"
        login = store.save_login("legacy", SHOP, "owner@example.com", PASSWORD, CODE_KEY, by="Owner")
        store.save_login("legacy", "https://other.example.org", "elsewhere", "x", by="Owner")
        phone, s = await self.phone(), await self.start("/login")
        self.assertEqual((await self.look(phone, s))["logins"], [])  # An agent's page, until he takes control.
        self.assertEqual((await phone.act("fill", login=store.entries()[0]["id"], url=SHOP + "/login"))["error"], "That login is not for this page.")
        await phone.send("take")
        fits = await soon(lambda: phone.last("page").get("logins"), "his logins for this page")
        self.assertEqual(fits, [{"id": login, "name": "owner@example.com", "site": "", "hasPassword": True, "hasCode": True}])
        await on_page(self.context(s), "document.querySelector('[name=email]').focus()")
        for wrong in ({"url": "https://evil.example.org/login"}, {}, {"url": "http://shop.example.com/"}):  # He chose it for another page.
            self.assertIn("error", await phone.act("fill", login=login, **wrong))
        self.assertEqual(await on_page(self.context(s), value("password")), "")
        self.assertNotIn("error", await phone.act("fill", login=login, url=SHOP + "/login"))
        self.assertEqual([await on_page(self.context(s), value(name)) for name in ("email", "password")], ["owner@example.com", PASSWORD])
        await on_page(self.context(s), "document.body.append(document.querySelector('[name=password]').value)")
        await phone.send("give")
        await soon(lambda: not self.context(s).owner_holds(), "the agent's turn")
        self.assertIn("••••", await self.do("read", session=s))
        await phone.send("take")
        await soon(lambda: phone.last("page").get("held"), "his control")
        await self.context(s).navigate(SHOP + "/code")
        await soon(lambda: phone.last("page")["url"].endswith("/code"), "the next page")
        self.assertIn("Click the box", (await phone.act("fill", login=login, code=True, url=SHOP))["error"])
        await on_page(self.context(s), "document.querySelector('[name=code]').focus()")
        self.assertNotIn("error", await phone.act("fill", login=login, code=True, url=SHOP))
        self.assertRegex(await on_page(self.context(s), value("code")), r"^\d{6}$")
        await self.context(s).navigate(SHOP + "/login")
        await soon(lambda: phone.last("page")["url"].endswith("/login"), "the form again")
        for wrong in ({}, {"password": "x", "save": True}):
            self.assertIn("Enter", (await phone.act("fill", url=SHOP, **wrong))["error"])
        self.assertIn("The page changed", (await phone.act("fill", url="https://evil.example.org/", username="new@example.com", password="typed-pw-2", save=True))["error"])
        self.assertEqual((await on_page(self.context(s), value("password")), len(store.entries())), ("", 2))  # Neither filled nor saved.
        self.assertNotIn("error", await phone.act("fill", url=SHOP + "/login", username="new@example.com", password="typed-pw-2", save=True))
        self.assertEqual(await on_page(self.context(s), value("password")), "typed-pw-2")
        self.assertEqual(len(store.entries()), 3)
        self.assertEqual([what for who, what in self.what() if who == "Owner" and ("used" in what or "saved" in what)][-3:], ["used a saved login", "used a sign-in code", "saved a login"])
        for secret in (PASSWORD, "typed-pw-2", CODE_KEY):
            self.assertNotIn(secret, json.dumps([phone.heard, self.what(), self.lines, self.last]))
        sibling = store.save_login("legacy", "https://accounts.example.com", "sibling", "sibling-pw", by="Owner")
        self.assertIn("not for this page", (await phone.act("fill", login=sibling, url=SHOP))["error"])  # Only once he has seen whose it is.
        self.assertNotIn("error", await phone.act("fill", **{"login": sibling, "url": SHOP, "from": "accounts.example.com"}))
        self.assertEqual(await on_page(self.context(s), value("password")), "sibling-pw")
        store.forget(sibling, by="Owner")
        view = (await phone.act("new", url=SHOP + "/login", profile="private", phone=True))["view"]
        await phone.look(view)
        context = self.core.screen.mine()["core:owner:" + view[2:]]
        await soon(lambda: "/login" in phone.page_of(view).get("url", ""), "the private tab")
        self.assertEqual(phone.page_of(view)["logins"], [])
        self.assertNotIn("error", await phone.act("fill", url=SHOP, username="p@example.com", password="private-pw", save=True))
        self.assertEqual((await on_page(context, value("password")), len(store.entries())), ("private-pw", 3))

    async def test_a_blank_browser_on_the_phone(self):
        s = await self.start(f"http://127.0.0.1:{self.preview}/", blank=True)
        self.assertIsNone(self.context(s).owner.passkeys)
        phone = await self.phone()
        self.assertEqual((await self.look(phone, s))["title"], "Shop")
        await soon(lambda: phone.pictures, "a picture")
        await soon(self.health_is(True), "in use")
        await phone.send("tap", x=50, y=50)  # The first touch only takes control: the page changed size for him.
        await soon(lambda: phone.last("page").get("held"), "his control")
        await phone.send("tap", x=50, y=50)
        await soon(lambda: on_page(self.context(s), "document.title === 'In cart'"), "his tap")
        self.assertIn("Owner", (await self.call("click", session=s, ref="button-e1"))["content"][0]["text"])
        await phone.send("leave")
        await soon(self.health_is(False), "free again")
        self.assertIn("In cart", await self.do("snapshot", session=s))
        await self.do("stop", session=s)
        await soon(lambda: not phone.last("state")["sessions"], "the end")

    def health_is(self, busy):
        async def check():
            return (await self.health())["busy"] is busy
        return check

    async def test_a_private_tab(self):
        """No sign-ins from any profile, nothing kept, and gone when it is closed."""
        phone = await self.phone()
        contexts = []
        for profile in ("legacy", "private"):
            view = (await phone.act("new", url=SHOP, profile=profile, phone=True))["view"]
            contexts.append(await soon(lambda: self.core.screen.mine().get("core:owner:" + view[2:]), "his tab"))
            await soon(lambda: contexts[-1].title == "Shop", "the page")
            self.assertEqual(await on_page(contexts[-1], "/Mobile/.test(navigator.userAgent) + '/' + performance.getEntriesByType('navigation')[0].type"), "true/navigate")  # Never loaded first for a computer.
            if profile == "legacy":
                await on_page(contexts[-1], "document.cookie = 'who=me; max-age=9999'")
        self.assertEqual(await on_page(contexts[0], "document.cookie"), "who=me")
        self.assertEqual(await on_page(contexts[1], "document.cookie"), "")
        self.assertTrue(view.startswith("t=blank-"))
        self.assertEqual(sum(view[2:] in one.name for one in self.core.pool.root.iterdir()), 1)
        await phone.act("close", tab=view[2:])
        await soon(lambda: not any(view[2:] in one.name for one in self.core.pool.root.iterdir()), "its folder gone")
        self.assertEqual(len(self.core.screen.mine()), 1)

    async def test_a_robot_check_goes_to_him(self):
        phone, s = await self.phone(), await self.start("/")
        self.assertTrue((await self.call("open", session=s, url=SHOP + "/robot"))["isError"])
        self.assertIn("ask_owner", await self.do("snapshot", session=s))
        waiting = (await self.call("ask_owner", session=s, what="Pass the check"))["structuredContent"]["waiting"]
        self.assertEqual((await self.asked(phone))["kind"], "help")
        await self.look(phone, s)
        await phone.send("tap", x=60, y=60)
        await soon(lambda: phone.last("page").get("held"), "his control")
        await phone.act("answer", id=waiting, choice="done")
        self.assertIn("it is done", await self.told(waiting))
        self.assertFalse((await self.call("open", session=s, url=SHOP + "/")).get("isError"))

    async def test_passkeys_and_his_screen(self):
        s = await self.start("/passkey")
        context = self.context(s)
        phone = await self.phone()
        await self.look(phone, s)
        await phone.send("tap", x=50, y=170)
        await soon(lambda: phone.last("page").get("held"), "his control")

        # No passkey is saved. Chrome's own box must not come up, because nobody could close it here.
        await phone.send("tap", x=50, y=170)
        await soon(lambda: on_page(context, "document.title !== 'Passkey'"), "the page asked for a passkey")
        await phone.send("tap", x=50, y=290)
        await soon(lambda: on_page(context, "window.others === 1"), "his tap after that")

        # He makes one by hand. It is kept in the store.
        await phone.send("tap", x=50, y=50)
        await soon(lambda: on_page(context, "document.title === 'made yes'"), "a new passkey")
        made = await soon(lambda: next((one for one in phone.last("state")["logins"] if one["kind"] == "passkey"), None), "the passkey in his list")
        self.assertEqual(made["allow"], "ask")
        await phone.send("leave")
        await soon(lambda: not context.owner_holds() and context.viewer is None, "he left")

        # An agent asks, and his yes is for one sign-in.
        await self.do("open", session=s, url=SHOP + "/passkey")
        waiting = (await self.call("sign_in", session=s))["structuredContent"]["waiting"]
        await phone.act("answer", id=waiting, choice="once")
        self.assertIn("The passkey is ready", await self.told(waiting))
        await self.press(s, "Use a passkey")
        await soon(lambda: on_page(context, "document.title === 'used yes'"), "the agent's sign-in")
        await self.press(s, "Use a passkey")
        await asyncio.sleep(1)
        self.assertNotEqual(await on_page(context, "document.title"), "used yes")
        self.assertNotIn("error", await phone.act("allow", id=made["id"], how="always"))
        await self.look(phone, s)

        # Leaving closes a connection to the tab, which makes Chrome drop the tab's passkeys. They must come back.
        for _ in range(3):
            await phone.send("leave")
            await soon(lambda: not context.owner_holds() and context.viewer is None, "he left")
            await asyncio.sleep(0.3)
            await self.do("open", session=s, url=SHOP + "/passkey")
            await self.press(s, "Use a passkey")
            await soon(lambda: on_page(context, "document.title.startsWith('used')"), "the sign-in")
            self.assertEqual(await on_page(context, "document.title"), "used yes")
            await self.look(phone, s)
            # And while he watches, by his own hand.
            await phone.send("tap", x=50, y=290)
            await soon(lambda: phone.last("page").get("held"), "his control again")
            await on_page(context, "document.title = 'again'")
            await phone.send("tap", x=50, y=170)
            await soon(lambda: on_page(context, "document.title.startsWith('used')"), "his own sign-in")
            self.assertEqual(await on_page(context, "document.title"), "used yes")

    async def test_stop_everything(self):
        phone, s = await self.phone(), await self.start("/login")
        waiting = (await self.call("sign_in", session=s))["structuredContent"]["waiting"]
        await phone.act("stop_all")
        self.assertTrue((await self.health())["paused"])
        self.assertIn("paused", (await self.call("snapshot", session=s))["content"][0]["text"])
        await phone.act("resume")
        self.assertIn("Nothing was done", await self.told(waiting))
        await self.do("snapshot", session=s)


if __name__ == "__main__":
    unittest.main()
