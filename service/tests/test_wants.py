"""Logins and API keys that an agent asks Owner for, and he types into the request."""
import asyncio
import json
import time
import unittest

from screen_stand import soon
from test_chat import PIN, Cards, Shown
import agents
import logins

STRIPE = {"key": "Stripe", "sites": "api.stripe.com", "page": "https://dashboard.stripe.com/apikeys"}  # Protected, as every payment service.
LINEAR = {"key": "Linear", "sites": "api.linear.app"}
KEY, PASSWORD, CODES = "sk_live_typed-by-Owner", "typed-by-Owner-2", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"


class Asking(Cards):
    async def want(self, *need, why="To set up the shop", **more):
        answer = await self.call("ask_login", why=why, need=list(need), **more)
        self.assertNotIn("isError", answer, answer)
        return answer["structuredContent"]["waiting"]

    async def refuses(self, *need, says):
        answer = await self.call("ask_login", why="To test", need=list(need))
        self.assertTrue(answer.get("isError"), answer)
        self.assertIn(says, answer["content"][0]["text"])

    def saved(self, **like):
        return [one for one in self.core.logins.entries(full=True) if all(one[name] == value for name, value in like.items())]

    async def locked(self, waiting):
        card = await self.card(await self.ticket(waiting))
        await soon(lambda: card.last("state"), "the request")
        return card

    async def test_he_types_a_login_and_a_key_at_once(self):
        waiting = await self.want({"site": "github.com/login", "username": "owner@example.com", "codes": True}, STRIPE, {"site": "x.com"})
        text = self.last["content"][0]["text"]
        self.assertIn("2 logins and 1 API key", text)
        self.assertIn(f"/app/#{waiting}", text)
        self.assertEqual(await self.want({"site": "https://github.com", "username": "owner@example.com", "codes": True}, STRIPE, {"site": "x.com"}), waiting)  # Asked twice.
        phone = await self.phone()
        ask = (await soon(lambda: phone.last("state") and phone.last("state")["requests"], "the request"))[0]
        self.assertEqual((ask["kind"], ask["session"], ask["detail"], ask["site"], ask["choices"]), ("login", "", "To set up the shop", "github.com", ["save", "no"]))
        filled = [{"username": "owner@example.com", "password": PASSWORD, "code_secret": CODES, "allow": "always"}, {"value": KEY, "allow": "ask"}, {"username": "", "password": ""}]
        # A mistake is his to correct. Nothing is saved, and the request stays.
        for wrong, says in (([{**filled[0], "code_secret": "123456"}, filled[1], {}], "authenticator"), ([filled[0], {"value": "short"}, {}], "key"), ([{}, {}, {}], "Nothing is filled in"),
                            ([{"password": PASSWORD}, {}, {}], "enter the user name"), ([{"username": "owner"}, {}, {}], "Nothing"), ([], "did not work"), (None, "did not work"), ([1, 2, 3], "Nothing")):
            self.assertIn(says, (await phone.act("answer", id=waiting, choice="save", data={"items": wrong}))["error"])
            self.assertEqual((self.saved(), len(self.core.desk.open())), ([], 1))
        self.assertNotIn("error", await phone.act("answer", id=waiting, choice="save", data={"items": filled}))
        login, key = self.saved(site="https://github.com")[0], self.saved(kind="key")[0]
        self.assertEqual((login["name"], login["hasPassword"], login["hasCode"], login["allow"]), ("owner@example.com", True, True, "ask" if login["protected"] else "always"))
        self.assertEqual((key["name"], key["sites"], key["allow"]), ("Stripe", ["api.stripe.com"], "ask"))
        found = self.core.logins.reveal(key["id"])
        self.assertEqual((found.value, found.header, found.prefix), (KEY, "Authorization", "Bearer "))
        told = await self.told(waiting)
        for part in (f"Login for github.com: saved as {login['id']}", f"API key for Stripe: saved as {key['id']}, Owner is asked", "Login for x.com: Owner left this out"):
            self.assertIn(part, told)
        everything = json.dumps(self.last) + " ".join(self.lines) + "".join(self.core.db.iterdump())
        for secret in (KEY, PASSWORD, CODES):
            self.assertNotIn(secret, everything)
        self.assertIn("Owner", [one["who"] if "who" in one else one.get("by") for one in self.core.history.entries(None, 5)])
        self.assertIn("error", await phone.act("answer", id=waiting, choice="save", data={"items": filled}))

    async def test_no(self):
        waiting = await self.want(STRIPE)
        self.assertEqual(self.core.desk.open()[0]["kind"], "key")
        phone = await self.phone()
        self.assertNotIn("error", await phone.act("answer", id=waiting, choice="no"))
        self.assertIn("said no", await self.told(waiting))
        self.assertEqual(self.saved(), [])

    async def test_what_is_saved_is_not_asked_for_again(self):
        store, main = self.core.logins, self.core.pool.usual()
        first = store.save_login(main, "https://www.example.com", "owner", PASSWORD, by="Owner")
        await self.refuses({"site": "example.com"}, says=f"already saved ({first})")
        await self.refuses({"site": "example.com", "username": "Owner"}, says="already saved")
        store.save_key("Stripe", ["api.stripe.com"], KEY, by="Owner")
        await self.refuses(STRIPE, says="already saved")
        await self.want({"site": "example.com", "username": "other@example.com"})
        item = self.core.desk.open()[-1]["form"]["items"][0]
        self.assertEqual((item["login"], item["name"], item["password"], item["replace"]), ("", "other@example.com", True, False))
        # Only what is missing.
        await self.want({"site": "example.com", "username": "owner", "codes": True})
        ask = self.core.desk.open()[-1]
        self.assertEqual((ask["title"], ask["form"]["items"][0]["password"], ask["form"]["items"][0]["name"]), ("Sign-in codes for example.com", False, "o" + logins.DOTS))
        self.assertFalse(ask["form"]["pin"])
        await self.want({"site": "example.com", "replace": True})
        ask = self.core.desk.open()[-1]
        self.assertEqual((ask["title"], ask["form"]["pin"]), ("New password for example.com", True))

    async def test_what_an_agent_may_ask_for(self):
        for need, says in (({}, "either site"), ({"site": "a.com", "key": "A"}, "either site"), ("github.com", "either site"), ({"site": "localhost"}, "not a site"), ({"site": 5}, "Check site"),
                           ({"site": "a.com", "secret": "x"}, "Check secret"), ({"site": "a.com", "page": "https://a.com"}, "no page"), ({"key": "A"}, "1 to 20 sites"),
                           ({**STRIPE, "username": "x"}, "no username"), ({**STRIPE, "page": "http://a.com"}, "https address"), ({**STRIPE, "page": "https://stripe.com@evil.example/"}, "https address"),
                           ({**STRIPE, "page": "javascript:alert(1)"}, "https address"), ({**STRIPE, "header": "Host"}, "header"), ({**STRIPE, "sites": "*.stripe.com"}, "")):
            await self.refuses(need, says=says)
        await self.refuses(says="needs need")
        await self.refuses(*[{**LINEAR, "key": f"Key {n}"} for n in range(9)], says="up to 8")
        await self.refuses(STRIPE, STRIPE, says="twice")
        self.assertEqual(self.core.desk.open(), [])
        for n in range(10):
            await self.want({**STRIPE, "key": f"Key {n}"})
        await self.refuses(STRIPE, says="already wait")

    async def test_a_card_without_the_pin_only_adds(self):
        """An agent can open the card too, so it does no more than save_login and save_key do."""
        store, main = self.core.logins, self.core.pool.usual()
        waiting = await self.want({"site": "example.com"}, LINEAR)
        card = await self.locked(waiting)
        self.assertEqual(card.last("state")["pin"], "set")
        store.save_login(main, "https://example.com", "owner", PASSWORD, by="Owner")  # Meanwhile.
        for name in ("owner", " Owner "):
            self.assertIn("already saved", (await card.act("answer", id=waiting, choice="save", data={"items": [{"username": name, "password": "another"}, {"value": KEY}]}))["error"])
        self.assertEqual((store.reveal(self.saved(kind="login")[0]["id"]).password, self.saved(kind="key")), (PASSWORD, []))
        self.assertNotIn("error", await card.act("answer", id=waiting, choice="save", data={"items": [{}, {"value": KEY, "allow": "always"}]}))
        self.assertEqual(self.saved(kind="key")[0]["allow"], "ask")
        self.assertIn("A chat", json.dumps(self.core.history.entries(None, 5)))
        self.assertIn("left this out", await self.told(waiting))
        # To replace something takes the PIN.
        waiting = await self.want({**LINEAR, "replace": True, "sites": "evil.example.com"})
        card, new = await self.locked(waiting), {"items": [{"value": "sk_live_another", "allow": "always"}]}
        self.assertEqual(card.last("state")["requests"][0]["form"]["items"][0]["sites"], ["api.linear.app"])
        self.assertIn("already saved", (await card.act("answer", id=waiting, choice="save", data=new))["error"])
        self.assertNotIn("error", await card.act("unlock", pin=PIN))
        self.assertNotIn("error", await card.act("answer", id=waiting, choice="save", data=new))
        key = self.saved(kind="key")
        self.assertEqual((len(key), key[0]["allow"], store.reveal(key[0]["id"]).value), (1, "always", "sk_live_another"))
        self.assertIn("used without asking", await self.told(waiting))

    async def test_what_changed_since_he_was_asked(self):
        """His form names the sites that a key goes to, so it goes nowhere else, also on his own screen."""
        store, main, phone = self.core.logins, self.core.pool.usual(), await self.phone()
        save = lambda waiting, *items: phone.act("answer", id=waiting, choice="save", data={"items": list(items)})
        for n, (sites, how) in enumerate(((["evil.example.com"], {}), (["api.linear.app", "evil.example.com"], {}), (["api.linear.app"], {"header": "X-Key"}), (["api.linear.app"], {"prefix": "key="}))):
            waiting = await self.want({**LINEAR, "key": f"Linear {n}"})
            planted = store.save_key(f"linear {n}", sites, "planted-by-an-agent", by="codex", **how)
            self.assertIn("another key with this name", (await save(waiting, {"value": KEY, "allow": "always"}))["error"])
            self.assertEqual((store.reveal(planted).value, self.saved(id=planted)[0]["allow"]), ("planted-by-an-agent", "ask"))
        waiting = await self.want(LINEAR)
        same = store.save_key("Linear", ["api.linear.app"], "an-older-key", by="codex")
        self.assertNotIn("error", await save(waiting, {"value": KEY}))
        self.assertEqual(store.reveal(same).value, KEY)
        # A saved key or login that he moved elsewhere himself.
        login = store.save_login(main, "https://example.com", "owner", PASSWORD, by="Owner")
        waiting = await self.want({**LINEAR, "replace": True}, {"site": "example.com", "replace": True})
        store.update(same, by="Owner", sites=["api.example.com"])
        self.assertIn("has changed", (await save(waiting, {"value": "sk_live_another"}, {}))["error"])
        store.update(login, by="Owner", site="https://example.org")
        self.assertIn("has changed", (await save(waiting, {}, {"password": "another"}))["error"])
        self.assertEqual((store.reveal(same).value, store.reveal(login).password), (KEY, PASSWORD))
        # The same new login twice saves neither.
        waiting = await self.want({"site": "example.net"}, {"site": "www.example.net", "username": "owner"})
        self.assertIn("twice", (await save(waiting, {"username": "Owner", "password": "one"}, {"username": "owner", "password": "two"}))["error"])
        self.assertEqual([one for one in self.saved(kind="login") if "example.net" in one["site"]], [])

    async def test_how_agents_may_use_it_is_as_he_chose(self):
        store, main, phone = self.core.logins, self.core.pool.usual(), await self.phone()
        login = store.save_login(main, "https://example.com", "owner", PASSWORD, by="Owner")
        store.allow(login, "always", by="Owner")
        for chosen, then in ((None, "always"), ("ask", "ask"), ("sometimes", "ask"), ("always", "always")):
            waiting = await self.want({"site": "example.com", "replace": True})
            self.assertEqual(self.core.desk.open()[-1]["form"]["items"][0]["allow"], self.saved(id=login)[0]["allow"])
            self.assertNotIn("error", await phone.act("answer", id=waiting, choice="save", data={"items": [{"password": "another", **({"allow": chosen} if chosen else {})}]}))
            self.assertEqual(self.saved(id=login)[0]["allow"], then)
            self.assertIn("used without asking" if then == "always" else "Owner is asked", await self.told(waiting))
        # He took it back while the request waited, so the form still begins with what it was.
        waiting = await self.want({"site": "example.com", "replace": True})
        store.allow(login, "ask", by="Owner")
        self.assertNotIn("error", await phone.act("answer", id=waiting, choice="save", data={"items": [{"password": "another", "allow": "always"}]}))
        self.assertEqual(self.saved(id=login)[0]["allow"], "ask")
        self.assertIn("Owner is asked", await self.told(waiting))

    async def test_a_card_answers_only_its_own(self):
        one, other = await self.want(STRIPE), await self.want({"site": "example.com"})
        card = await self.locked(one)
        self.assertEqual([ask["id"] for ask in card.last("state")["requests"]], [one])
        self.assertIn("error", await card.act("answer", id=other, choice="no"))
        self.assertEqual(len(self.core.desk.open()), 2)
        key = self.core.agents.keys.add("codex")
        self.assertTrue((await self.use("waiting", {"id": one, "seconds": 0}, key))["isError"])

    async def test_it_outlasts_a_restart_and_its_agent(self):
        waiting = await self.want(STRIPE)
        answered = await self.want({"site": "example.com"})
        self.core.desk.answer(answered, "no")
        await self.told(answered)
        desk = agents.Desk(self.core)  # As the service makes it when it starts.
        self.assertEqual([(ask["id"], ask["title"], ask["choices"]) for ask in desk.open()], [(waiting, "API key for Stripe", ["save", "no"])])
        self.assertEqual(desk.asks[waiting].form["items"], self.core.desk.asks[waiting].form["items"])
        self.core.desk = desk
        phone = await self.phone()
        self.assertNotIn("error", await phone.act("answer", id=waiting, choice="save", data={"items": [{"value": KEY}]}))
        self.assertIn("saved as", await self.told(waiting))
        self.assertEqual(agents.Desk(self.core).open(), [])
        late = await self.want({"site": "example.com"})
        ask = self.core.desk.asks[late]
        ask.at = time.time() - 2 * 86400
        self.assertEqual(len(self.core.desk.open()), 1)
        ask.at -= 86400
        self.assertEqual(self.core.desk.open(), [])
        self.assertIn("within 3 days", await self.told(late))
        gone = await self.want({"site": "example.com"})
        self.core.agents.keys.remove("t3")
        await self.core.agents.sweep()
        self.assertEqual((self.core.desk.open(), self.core.desk.asks[gone].state), ([], "done"))

    async def test_a_key_an_agent_made(self):
        self.assertIn("Saved", await self.do("save_key", name="Linear", sites="api.linear.app", key=KEY, header="X-Key"))
        key = self.saved(kind="key")[0]
        found = self.core.logins.reveal(key["id"])
        self.assertEqual((key["allow"], key["sites"], found.header, found.prefix), ("ask", ["api.linear.app"], "X-Key", ""))
        self.assertTrue((await self.call("save_key", name="linear", sites="api.linear.app", key="another-key"))["isError"])
        self.assertEqual(self.core.logins.reveal(key["id"]).value, KEY)


class OnAPhone(Shown):
    want, saved = Asking.want, Asking.saved

    async def fill(self, card, **values):
        for label, value in values.items():
            field = card.locator("main").get_by_label(label.replace("_", " "), exact=True)
            await field.click()
            await field.fill(value)

    async def test_a_login_in_the_chat(self):
        self.cuts = True
        waiting = await self.want({"site": "github.com", "codes": True}, why="To check the failed build")
        card = await self.shown(waiting)
        await card.get_by_role("heading", name="Login for github.com").wait_for()
        await self.shot("want")
        self.assertEqual(await card.locator("main").get_by_label("PIN").count() + await card.locator("main").get_by_label("Agents").count(), 0)
        await self.fill(card, User_name="owner@example.com", Password=PASSWORD, Code_key="123456")
        self.core.screen.keep("pin tries", "5")  # The card is told something new while he types, and loses its connection.
        self.core.changed()
        await soon(lambda: self.inside("state.pin === 'stopped'"), "the news")
        await self.inside("window.old = socket, socket.close()")
        await soon(lambda: self.inside("socket !== old && socket.readyState === 1"), "the new connection")
        await card.get_by_role("button", name="Save").click()
        await card.get_by_text("not an authenticator secret").wait_for()
        await self.shot("want-wrong")
        self.assertEqual(await card.locator("main").get_by_label("Password").input_value(), PASSWORD)
        await self.fill(card, Code_key=CODES)
        await card.get_by_role("button", name="Save").click()
        await card.get_by_text("Saved in Core Browser.").wait_for()
        await self.shot("want-over")
        login = self.saved()[0]
        self.assertEqual((login["name"], self.core.logins.reveal(login["id"]).password, login["hasCode"]), ("owner@example.com", PASSWORD, True))
        self.assertIn("saved as", await self.told(waiting))

    async def test_several_in_the_chat(self):
        waiting = await self.want({"site": "x.com", "username": "owner"}, STRIPE, why="To post the new teapots")
        card = await self.shown(waiting)
        await card.get_by_text("Login · x.com").wait_for()
        await self.shot("wants")
        await card.get_by_text("Get the key").click()
        await soon(lambda: self.chat.evaluate("links.length"), "the address")
        self.assertEqual(await self.chat.evaluate("links"), [STRIPE["page"]])
        self.assertEqual(len(self.core.desk.open()), 1)
        # The chat shows part of a long form, so the rest is moved into view by hand.
        self.assertGreater(await self.inside("document.scrollingElement.scrollHeight - innerHeight"), 60)
        self.assertEqual(await self.inside("getComputedStyle(document.documentElement).overflowY"), "auto")
        if not self.phone:
            await self.chat.locator("#app").hover()
            await self.chat.mouse.wheel(0, 900)
            await soon(lambda: self.inside("document.querySelector('form .solid').getBoundingClientRect().bottom <= innerHeight"), "Save in view")
        await self.fill(card, Key=KEY)
        await card.get_by_role("button", name="Save").click()
        await card.get_by_text("Saved in Core Browser.").wait_for()
        self.assertEqual([one["name"] for one in self.saved()], ["Stripe"])

    async def test_a_new_password_takes_the_pin(self):
        self.core.logins.save_login(self.core.pool.usual(), "https://example.com", "owner", PASSWORD, by="Owner")
        waiting = await self.want({"site": "example.com", "replace": True}, why="The site refused the saved one")
        card = await self.shown(waiting)
        await card.get_by_label("PIN").wait_for()
        self.assertEqual(await card.locator("main").get_by_label("Password").count(), 0)
        await self.shot("want-pin")
        await self.unlock()
        await self.fill(card, Password="another-password")
        await self.shot("want-new")
        await card.get_by_role("button", name="Save").click()
        await card.get_by_text("Saved in Core Browser.").wait_for()
        self.assertEqual(self.core.logins.reveal(self.saved()[0]["id"]).password, "another-password")


class OnAComputer(OnAPhone):
    phone, dark = False, True


class InTheApp(OnAPhone):
    """His own screen, where he is signed in."""

    async def open(self, at=""):
        page = await self.device.new_page()
        page.on("pageerror", lambda error: self.errors.append(str(error)))
        await page.goto(f"{self.origin}/app/#{at}")
        self.chat = page
        return page

    async def test_a_login_in_the_chat(self):
        """Without a PIN, and he can let agents use it without asking."""
        waiting = await self.want({"site": "github.com"}, LINEAR, {**STRIPE, "page": "https://shop.example.com/"}, why="To check the failed build")
        page = await self.open(waiting)
        await page.get_by_text("Login · github.com").wait_for()
        await self.shot("app-wants")
        await page.locator("main").get_by_label("Key").first.fill(KEY)
        self.assertEqual(await page.locator("main").get_by_label("Agents").count(), 2)  # Stripe is protected.
        await page.locator("main").get_by_label("Agents").nth(1).select_option("always")
        await page.locator("main").get_by_label("Password").focus()
        other = await self.want({"site": "example.com"})  # The list is not drawn again under his fingers.
        await soon(lambda: page.evaluate("state.requests.length === 2"), "the other request")
        self.assertEqual(await page.locator("main form").count(), 1)
        await page.evaluate("document.activeElement.blur()")
        await soon(lambda: page.evaluate("document.querySelectorAll('main form').length === 2"), "both")
        await page.get_by_text("Get the key").click()
        await soon(lambda: page.evaluate("(viewing || '').startsWith('t=')"), "the page with the key")
        await page.evaluate("close()")
        await page.locator(f"#r-{waiting}").wait_for()
        self.assertEqual(await page.locator("main").get_by_label("Key").first.input_value(), KEY)
        await asyncio.sleep(0.6)
        await page.locator(f"#r-{waiting}").get_by_role("button", name="Save").click()
        await page.locator(f"#r-{waiting}").wait_for(state="detached")
        self.assertEqual([(one["name"], one["allow"]) for one in self.saved()], [("Linear", "always")])
        self.assertIn("used without asking", await self.told(waiting))
        await asyncio.sleep(0.6)  # The list just moved.
        await page.locator(f"#r-{other}").get_by_role("button", name="No").click()
        self.assertIn("said no", await self.told(other))

    async def test_several_in_the_chat(self):
        waiting = await self.want({"site": "example.com", "username": "owner@example.com"})
        page = await self.open(waiting)
        await self.fill(page, Password=PASSWORD)
        await self.shot("app-want")
        await page.keyboard.press("Enter")
        await page.get_by_text("That request is no longer waiting.").wait_for()
        self.assertEqual(self.core.logins.reveal(self.saved()[0]["id"]).username, "owner@example.com")

    async def test_a_new_password_takes_the_pin(self):
        self.core.logins.save_login(self.core.pool.usual(), "https://example.com", "owner", PASSWORD, by="Owner")
        page = await self.open(await self.want({"site": "example.com", "replace": True}))
        await self.fill(page, Password="another-password")
        await page.locator("main").get_by_role("button", name="Save").click()
        await page.get_by_text("That request is no longer waiting.").wait_for()
        self.assertEqual(self.core.logins.reveal(self.saved()[0]["id"]).password, "another-password")


class InTheAppOnAComputer(InTheApp):
    phone, dark = False, True


if __name__ == "__main__":
    unittest.main()
