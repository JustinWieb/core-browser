"""Owner's screen as he uses it: WebKit as an iPhone, Chromium as a computer, with real Chrome behind it.

Set FB_SHOTS to a folder to keep pictures of every step.
"""
import asyncio
import base64
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from playwright.async_api import async_playwright

from screen_stand import Stand, on_page, soon
from ct_browser import BrowserUnavailable
from io import BytesIO
from PIL import Image

WEBKIT = os.environ.get("FB_WEBKIT")
CHROME = "/usr/bin/google-chrome"
SHOTS = os.environ.get("FB_SHOTS")
FINGERS = """([kind, points]) => {
  const at = document.getElementById("stage").getBoundingClientRect(), target = document.getElementById("stage");
  const touches = points.map(([x, y]) => ({ clientX: at.x + x, clientY: at.y + y })), event = new Event(kind, { bubbles: true, cancelable: true });
  target.dispatchEvent(Object.assign(event, { touches: kind === "touchend" ? [] : touches, changedTouches: touches })); // WebKit on Linux cannot make a real touch event.
}"""


class Device(unittest.IsolatedAsyncioTestCase):
    phone, dark = True, False

    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = 2
        self.stand = await Stand().start()
        self.addAsyncCleanup(self.stand.stop)
        self.core = self.stand.core
        self.playwright = await async_playwright().start()
        self.addAsyncCleanup(self.playwright.stop)
        if self.phone:
            self.browser = await self.playwright.webkit.launch(executable_path=WEBKIT)
            about = {**self.playwright.devices["iPhone 15"]}
            about.pop("default_browser_type", None)
        else:
            self.browser = await self.playwright.chromium.launch(executable_path=CHROME)
            about = {"viewport": {"width": 1360, "height": 860}, "permissions": ["clipboard-read", "clipboard-write"]}
        self.device = await self.browser.new_context(**about, color_scheme="dark" if self.dark else "light")
        self.device.set_default_timeout(9000)
        self.errors = []
        self.page = await self.visit()

    async def visit(self, to=""):
        page = await self.device.new_page()
        page.on("pageerror", lambda error: self.errors.append(str(error)))
        # WebKit reports its own style for a <select>, and the one its screenshots add.
        page.on("console", lambda message: message.type == "error" and not (self.phone and "apply a stylesheet" in message.text) and self.errors.append(message.text))
        await page.goto(f"{self.stand.origin}/app/{to}")
        await page.wait_for_selector("h1, #viewer:not([hidden])")
        return page

    async def asyncTearDown(self):
        await self.device.close()
        await self.browser.close()
        self.assertEqual(self.errors, [])

    async def shot(self, name, page=None):
        if SHOTS:
            await asyncio.sleep(0.6)
            await (page or self.page).screenshot(path=f"{SHOTS}/{'phone' if self.phone else 'computer'}-{'dark' if self.dark else 'light'}-{name}.png", caret="initial")

    async def drawn(self, page=None):
        """The view is open and its first picture is on screen."""
        await (page or self.page).wait_for_selector("#note", state="hidden", timeout=20000)

    async def section(self, name):
        """One of the lists, from wherever he is."""
        if await self.page.evaluate("!!viewing"):
            await self.page.locator("#all" if self.phone else "#home").click()
        await self.page.locator("nav button", has_text=name).click()

    async def tab(self, address="shop.test", profile=None):
        """A tab of his own, opened the way he does it."""
        if self.phone:
            await self.section("Browsers")
        await self.page.get_by_role("button", name="New tab").last.click()
        if profile:
            await self.page.locator(".whose button", has_text=profile).click()
        before = set(self.core.screen.mine())
        await self.page.fill("#search", address)
        await self.page.keyboard.press("Enter")
        await self.drawn()
        context = await soon(lambda: next((context for key, context in self.core.screen.mine().items() if key not in before), None), "his tab")
        await soon(lambda: self.ready(context, address), "the page")
        return context

    async def ready(self, context, address):
        return address in context.url and await on_page(context, "document.readyState") == "complete" and await self.page.evaluate("page.fitted && page.url || ''")

    async def spot(self, context, name):
        """Where something on the page is on this device, once the screen knows the page as it is now."""
        rect = [float(one) for one in (await on_page(context, f"(r=>[r.x+Math.min(30,r.width/2),r.y+r.height/2].join())(document.getElementById('{name}').getBoundingClientRect())")).split(",")]
        view = await self.page.evaluate("(() => { const r = stage.getBoundingClientRect(); return [r.x + view.x, r.y + view.y, view.s]; })()")
        return view[0] + rect[0] * view[2], view[1] + rect[1] * view[2]

    async def press(self, context, name):
        await asyncio.sleep(0.6)  # The page's boxes are read a few times a second.
        x, y = await self.spot(context, name)
        await (self.page.touchscreen.tap(x, y) if self.phone else self.page.mouse.click(x, y))

    async def write(self, label, value):
        box = self.page.locator("#sheet").get_by_label(label, exact=True)
        await box.click()
        await box.fill(value)

    async def shows(self, script):
        await soon(lambda: self.page.evaluate(script), script)

    async def says(self, context, script, want):
        async def now():
            return await on_page(context, script) == want
        try:
            await soon(now, script)
        except AssertionError:
            self.assertEqual(await on_page(context, script), want)

    async def typing(self, context):
        """A sign-in form: typing, a password, correcting, pasting, Enter."""
        await self.press(context, "email")
        await self.page.keyboard.type("owner@shop.tesx")
        await self.page.keyboard.press("Backspace")
        await self.page.keyboard.type("t")
        await self.says(context, "email.value", "owner@shop.test")
        await self.press(context, "pass")
        if self.phone:
            await self.shows("document.activeElement.id === 'secret'")
        await self.page.keyboard.type("Pa55 wörd")
        await self.says(context, "pass.value", "Pa55 wörd")
        await self.press(context, "note")
        await self.page.evaluate("""() => { const e = new Event("paste", { bubbles: true, cancelable: true }); e.clipboardData = { getData: () => "two\\nlines" }; document.activeElement.dispatchEvent(e); }""")
        await self.says(context, "note.value", "two\nlines")
        await self.shot("typing")
        await self.press(context, "go")
        await self.says(context, "out.textContent", "sent owner@shop.test/Pa55 wörd")
        self.assertEqual(await self.page.evaluate("$('secret').value + $('words').value.replace('\\u200b', '')"), "")

    async def signing_in(self):
        """A saved login under the page's own box, and a new one through a real form, where a password manager works."""
        context, page, offer = await self.tab(), self.page, self.page.locator("#offer")
        self.assertFalse(await offer.is_visible())
        await self.press(context, "pass")
        await offer.get_by_role("button", name="Enter login").wait_for()
        await self.shot("offer-none")
        self.core.logins.save_login("legacy", "https://shop.test", "owner", "x", by="Owner")
        await self.press(context, "email")
        await offer.get_by_text("ju•••").wait_for()
        await self.shot("offer")
        await page.keyboard.type("x")
        await offer.wait_for(state="hidden")  # He types it himself.
        await self.press(context, "pass")
        await offer.get_by_text("ju•••").click()
        await self.says(context, "email.value+'/'+pass.value", "owner@shop.test/saved-pw")
        await offer.wait_for(state="hidden")
        await self.press(context, "pass")
        await offer.get_by_role("button", name="Enter login").click()
        await self.write("User name", "other@shop.test")
        await self.write("Password", "typed-pw")
        await self.shot("enter-login")
        await page.get_by_role("button", name="Fill", exact=True).click()
        await self.says(context, "email.value+'/'+pass.value", "other@shop.test/typed-pw")
        await soon(lambda: self.core.logins.typed[-1] == ("login", "https://shop.test", "other@shop.test", "typed-pw", None), "the new login")
        self.assertEqual(self.core.agents.hidden, ["saved-pw", "", "typed-pw", ""])
        await self.press(context, "go")
        await self.says(context, "out.textContent", "sent other@shop.test/typed-pw")
        with patch.object(self.core.logins, "for_him", lambda profile, origin: [{"id": "other", "name": "me", "site": "id.shop.test", "hasPassword": True, "hasCode": False}]):
            await self.press(context, "email")
            await offer.get_by_text("id.shop.test").click()
            await page.get_by_text("Fill the login for id.shop.test into shop.test?").wait_for()
            await self.shot("offer-other")
            await page.get_by_role("button", name="Fill", exact=True).click()
            await self.says(context, "email.value+'/'+pass.value", "owner@shop.test/saved-pw")
        await self.press(context, "note")
        await asyncio.sleep(0.8)
        self.assertFalse(await offer.is_visible())

    async def importing(self):
        """A file from NordPass, with what such files hold: commas, quotes, new lines, cards and notes."""
        page = self.page
        await self.section("Logins")
        await page.get_by_role("button", name="Import logins").click()
        await self.shot("import")
        text = ('\ufeffname,url,additional_urls,username,password,note,cardholdername,cardnumber,folder,email,type\r\n'
                'Shop,https://shop.test/login?a=1,"https://m.shop.test, https://shop.test/x",owner,"a,b""c ","two\r\nlines",,,,,password\r\n'
                'Bare,bank.test,,,only-a-password,,,,,mail@x.test,password\r\n'
                'Card,,,,,,JW,4111,,,credit_card\r\nNote,,,,,text,,,,,note\r\n')
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "wrong.csv").write_text("a,b\n1,2\n")
            (Path(folder) / "nordpass.csv").write_text(text, newline="")
            await page.locator("#device").set_input_files(Path(folder) / "wrong.csv")
            await page.get_by_text("no website and password columns").wait_for()
            await page.locator("#device").set_input_files(Path(folder) / "nordpass.csv")
            await page.get_by_role("heading", name="Import 3 logins").wait_for()  # The file has to be there until it was read.
        await self.shot("import-where")
        await page.get_by_role("button", name="Import", exact=True).click()
        await page.get_by_role("heading", name="2 logins imported").wait_for()
        await page.get_by_text("2 items without a website or a password left out.").wait_for()
        await self.shot("imported")
        self.assertEqual(self.core.logins.brought, [("legacy", [
            {"site": "shop.test", "username": "owner", "password": 'a,b"c ', "code_secret": ""}, {"site": "m.shop.test", "username": "owner", "password": 'a,b"c ', "code_secret": ""},
            {"site": "bank.test", "username": "mail@x.test", "password": "only-a-password", "code_secret": ""}], False)])
        await page.get_by_role("button", name="Use the file's passwords").click()
        await page.get_by_role("heading", name="3 logins imported").wait_for()
        await page.get_by_role("button", name="Done").click()
        for number in range(12):
            self.core.logins.save_login("legacy", f"https://site{number}.test", "owner", "x", by="Owner")
        await page.locator("#hunt").fill("site11")
        await self.shows("[...document.querySelectorAll('[data-find]')].filter((row) => !row.hidden).length === 1")
        await self.shot("search-logins")
        self.core.logins.save_login("legacy", "https://site11b.test", "owner", "x", by="Owner")  # A new list keeps what he searches for.
        await self.shows("[...document.querySelectorAll('[data-find]')].filter((row) => !row.hidden).length === 2 && document.activeElement.id === 'hunt'")

    async def dropdown_and_dialog(self, context):
        await self.press(context, "color")
        await self.shot("menu")
        await self.page.locator("#sheet button", has_text="Green").click()
        await self.says(context, "color.value", "Green")
        await self.press(context, "ask")
        await self.page.get_by_text("Buy it for $5?").wait_for()
        self.assertEqual(await self.page.locator("#sheet h2").text_content(), "shop.test says")
        await self.shot("dialog")
        await self.page.get_by_role("button", name="OK", exact=True).click()
        await self.says(context, "said", True)

    async def upload(self, context):
        await self.press(context, "pick")
        await self.page.get_by_text("shop.test asks for files.").wait_for()
        await self.shot("upload")
        with tempfile.TemporaryDirectory() as folder:
            for name in ("one.txt", "two é.txt"):
                (Path(folder) / name).write_text("hello from " + name)
            await self.page.locator("#device").set_input_files([Path(folder) / "one.txt", Path(folder) / "two é.txt"])
            await self.says(context, "[...file.files].map((f) => f.name).join()", "one.txt,two é.txt")
        await self.page.wait_for_selector("#sheet", state="hidden")
        await on_page(context, "file.files[1].text().then((text) => { window.sent = text; })")
        await self.says(context, "sent", "hello from two é.txt")

    async def download(self, context):
        await self.press(context, "save")
        link = self.page.get_by_role("link", name="Save")
        await link.wait_for()
        await self.shot("download")
        async with self.page.expect_download() as waiting:
            await link.click()
        got = await waiting.value
        self.assertEqual((got.suggested_filename, Path(await got.path()).read_text()), ("bill.csv", "date,total\n2026-12-01,5\n"))

    async def answers(self):
        """Every kind of request, answered from its card."""
        ident = await self.core.agents.begin("codex", "Order printer ink", "https://shop.test/")
        context, desk = self.core.agents.context(ident), self.core.desk
        picture = base64.b64decode((await context.owner.send("Page.captureScreenshot", {"format": "jpeg", "quality": 60}, session=context.active_tab().session_id))["data"])
        about = {"session": ident, "site": "https://shop.test", "picture": picture}
        first = desk.add("approve", title="Buy XL black ink for $24.10", detail="Ships to the studio. Arrives Tuesday.", choices=["yes", "no"], **about)
        await self.section("Requests")
        await self.page.locator(".card img").wait_for()
        self.assertEqual(await self.page.evaluate("document.querySelector('.card img').decode().then(() => 1)"), 1)
        await self.shot("approve")
        await asyncio.sleep(0.5)
        await self.page.get_by_role("button", name="Yes").click()
        await self.page.get_by_text("Nothing is waiting").wait_for()
        desk.add("sign_in", title="Sign in to shop.test", detail="Saved login: ju•••@shop.test", choices=["once", "always", "new", "no"], form={"username": True, "password": True, "logins": [{"id": "l1", "name": "ju•••@shop.test", "kind": "login"}]}, **about)
        await self.page.get_by_role("button", name="Enter a new one").wait_for()
        await self.shot("sign-in")
        await asyncio.sleep(0.5)
        await self.page.get_by_role("button", name="Enter a new one").click()
        password = self.page.locator("#sheet").get_by_label("Password")
        self.assertEqual([await password.get_attribute(name) for name in ("type", "autocomplete")], ["password", "current-password"])
        self.assertEqual(await self.page.locator("#sheet").get_by_label("User name").get_attribute("autocomplete"), "username")
        self.assertTrue(await self.page.get_by_label("Save login").is_checked())
        await self.write("User name", "owner")
        await self.write("Password", "new-secret-1")
        await self.shot("new-login")
        await self.page.get_by_role("button", name="Use", exact=True).click()
        await self.page.get_by_text("Nothing is waiting").wait_for()
        for choice, label in (("once", "Use once"), ("always", "Always"), ("no", "No")):
            desk.add("sign_in", title="Sign in to shop.test", choices=["once", "always", "new", "no"], **about)
            await self.page.get_by_role("button", name=label, exact=True).wait_for()
            await asyncio.sleep(0.6)
            await self.page.get_by_role("button", name=label, exact=True).click()
            await self.page.get_by_text("Nothing is waiting").wait_for()
        two = [{"id": "l1", "name": "ju•••@shop.test", "kind": "login"}, {"id": "l2", "name": "em•••@shop.test", "kind": "login"}]
        desk.add("sign_in", title="Sign in to shop.test", choices=["once", "always", "new", "no"], form={"username": True, "password": True, "logins": two}, **about)
        await self.page.get_by_role("button", name="Use once").wait_for()
        await asyncio.sleep(0.6)
        await self.page.get_by_role("button", name="Use once").click()
        await self.page.locator("#sheet").get_by_label("Login").select_option("l2")
        await self.shot("which-login")
        await self.page.locator("#sheet").get_by_role("button", name="Use once").click()
        await self.page.get_by_text("Nothing is waiting").wait_for()
        ask = desk.add("help", title="Enter the code shop.test texted you", choices=["done", "cant"], **about)
        second = await self.visit("#" + ask["id"])  # From a link.
        await second.locator(".card.linked").wait_for()
        await self.shot("help", second)
        await asyncio.sleep(0.5)
        await second.get_by_role("button", name="Open page").click()
        await self.drawn(second)
        await self.shot("help-open", second)
        await second.locator("#done").click()
        await second.get_by_text("Nothing is waiting").wait_for()
        await second.close()
        self.assertEqual(desk.answers, [("approve", "yes", {"live": False}), ("sign_in", "new", {"username": "owner", "password": "new-secret-1", "save": True}), ("sign_in", "once", None), ("sign_in", "always", None), ("sign_in", "no", None), ("sign_in", "once", {"login": "l2"}), ("help", "done", None)])
        late = await self.visit("#" + first["id"])
        await late.get_by_text("That request is no longer waiting.").wait_for()
        await late.close()

    async def handover(self):
        """An agent works, he touches the page, the agent is refused, he gives it back."""
        ident = await self.core.agents.begin("claude", "Compare card stock", "https://shop.test/")
        context = self.core.agents.context(ident)
        await self.core.agents.press(ident, "add")
        await self.section("Browsers")
        await self.page.locator(".fold").click()
        await self.page.locator(".window button", has_text="Compare card stock").first.click()
        await self.drawn()
        await self.page.get_by_role("button", name="Take control").wait_for()
        await self.shot("watching")
        box = await self.page.locator("#stage").bounding_box()
        x, y = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2
        await (self.page.touchscreen.tap(x, y) if self.phone else self.page.mouse.click(x, y))
        await self.page.get_by_text("You have control").wait_for()
        with self.assertRaises(BrowserUnavailable):
            await self.core.agents.press(ident, "add")
        await self.shows("page.fitted")
        await self.press(context, "add")
        await self.says(context, "added", 2)
        await self.shot("control")
        await self.page.get_by_role("button", name="Give back").click()
        await self.page.get_by_role("button", name="Take control").wait_for()
        await self.core.agents.press(ident, "add")
        await self.says(context, "added+'/'+innerWidth", "3/1280")

    async def lists(self):
        """Every section, with something in it."""
        core = self.core
        icon = BytesIO()
        Image.new("RGB", (32, 32), "blue").save(icon, "PNG")
        core.screen.icons["shop.test"] = (icon.getvalue(), 0)
        ident = await self.core.agents.begin("codex", "Order printer ink", "https://shop.test/")
        core.pool.create("core:owner:0", "Studio")
        for site, name, code in (("https://accounts.google.test", "owner", True), ("https://bank.test", "demo", False), ("https://shop.test", "studio", False)):
            core.logins.save_login("legacy", site, name, "x", code, by="Owner")
        core.logins.allow(core.logins.list[2]["id"], "always", by="Owner")
        core.logins.save_key("Stripe", ["api.stripe.test"], "x", by="Owner")
        for who, what, site in (("codex", "Signed in", "https://shop.test"), ("Owner", "Allowed one use of a login", "https://shop.test"), ("claude", "Opened a page", "https://paper.test")):
            core.history.add(who, what, site=site, profile="legacy")
        for name in ("Browsers", "Logins", "History"):
            await self.section(name)
            await self.page.locator(".item,.tile").nth(2).wait_for()
            if name == "Browsers":
                await self.page.locator(".fold").click()
            if name == "Browsers":  # Each with its page as it is now, and a new picture when the page changes.
                # The site icon stays centered behind the page picture, even when both are images.
                offset = await self.page.locator(".glance img.mark").evaluate("""img => {
                    const box = img.closest('.glance').getBoundingClientRect(), icon = img.getBoundingClientRect();
                    return icon.x + icon.width / 2 - (box.x + box.width / 2);
                }""")
                self.assertAlmostEqual(offset, 0, delta=1)
                await self.shows("(img => img && img.naturalWidth === 760)(document.querySelector('.glance>img:not(.glow)'))")
                before = await self.page.evaluate("document.querySelector('.glance>img:not(.glow)').src")
                await on_page(self.core.agents.context(ident), "document.body.style.background='#0a0'")
                await soon(lambda: self.page.evaluate("before => document.querySelector('.glance>img:not(.glow)').src !== before", before), "a new picture", 12)
            await self.shot(name.lower())
        await self.page.get_by_text("Allowed one use of a login").wait_for()

    async def manage(self):
        """Profiles, logins and keys, from their forms."""
        page, core = self.page, self.core
        await self.section("Logins")
        await page.get_by_role("button", name="Add a login").click()
        for label, value in (("Site", "shop.test"), ("User name", "owner"), ("Password", "pw-1"), ("Code key", "JBSW Y3DP")):
            await self.write(label, value)
        await self.shot("add-login")
        await page.get_by_role("button", name="Save").click()
        await page.locator(".item", has_text="shop.test").get_by_role("button").click()
        await self.shot("login")
        await page.get_by_role("button", name="Always").click()
        await soon(lambda: core.logins.list[0]["allow"] == "always", "always")
        await page.get_by_role("button", name="Add an API key").click()
        for label, value in (("Name", "Stripe"), ("Key", "sk_live_1"), ("Sites", "api.shop.test")):
            await self.write(label, value)
        await page.locator("#sheet").get_by_label("Sent as").select_option("other")
        await self.write("Header", "X-Token")
        await self.shot("add-key")
        await page.get_by_role("button", name="Save").click()
        await soon(lambda: core.logins.typed[-1][0] == "key", "the key")
        self.assertEqual(core.logins.typed, [("login", "https://shop.test", "owner", "pw-1", "JBSW Y3DP"), ("key", "Stripe", ["api.shop.test"], "sk_live_1", "X-Token", "")])
        await page.locator(".item", has_text="Stripe").get_by_role("button").click()
        await page.get_by_role("button", name="Delete").click()
        self.assertEqual(len(core.logins.list), 2)  # It asks first.
        await self.shot("delete")
        await page.get_by_role("button", name="Delete").click()
        await soon(lambda: len(core.logins.list) == 1, "the key gone")
        self.assertNotIn("pw-1", await page.content())
        await page.get_by_role("button", name="PIN for chats").click()
        await self.write("PIN", "402815")
        await self.shot("set-pin")
        await page.get_by_role("button", name="Save").click()
        await page.locator(".item", has_text="PIN for chats").get_by_text("Set", exact=True).wait_for()
        self.assertTrue(await core.screen.unlock("402815"))
        await self.section("Browsers")
        await page.get_by_role("button", name="New profile").click()
        await self.write("Name", "Personal")
        await page.get_by_role("button", name="Add", exact=True).click()
        await page.get_by_text("already has that name").wait_for()
        await self.write("Name", "Work")
        await page.get_by_role("button", name="Add", exact=True).click()
        await page.locator(".tile", has_text="Work").click()
        await page.get_by_role("button", name="Rename").click()
        await self.write("Name", "Studio")
        await page.get_by_role("button", name="Save").click()
        await page.locator(".tile", has_text="Studio").click()
        await page.get_by_role("button", name="Delete").click()
        await page.get_by_role("button", name="Delete").click()
        await page.locator(".tile", has_text="Studio").wait_for(state="detached")


    async def moving(self):
        """Pictures while he scrolls, then as sharp as his screen and nothing more, in the page's own colours."""
        context = await self.tab()
        await on_page(context, "document.body.innerHTML = '<div style=\"position:fixed;inset:0 0 auto 0;height:200px;background:rgb(200,30,90)\"></div>' + '<p>Row</p>'.repeat(400)")
        await asyncio.sleep(1)
        await self.page.evaluate("""() => { window.seen = []; const real = pen.drawImage.bind(pen); pen.drawImage = (picture, ...at) => { real(picture, ...at);
          seen.push([typeof VideoFrame !== "undefined" && picture instanceof VideoFrame ? "video" : "picture", ...pen.getImageData(screen_.width / 2, 60 * screen_.height / size.h, 1, 1).data.slice(0, 3)]); }; }""")
        for _ in range(20):
            await self.page.evaluate("mayTouch() && send('scroll', { x: 100, y: 400, dx: 0, dy: 30 })")
            await asyncio.sleep(0.04)
        await asyncio.sleep(1.2)
        seen = await self.page.evaluate("seen")
        self.assertGreater(len(seen), 8)
        for _, *colour in seen:
            self.assertTrue(all(abs(one - want) < 14 for one, want in zip(colour, (200, 30, 90))), seen)
        self.assertAlmostEqual(await self.page.evaluate("screen_.width / size.w"), await self.page.evaluate("Math.min(2, devicePixelRatio)"), delta=0.002)  # Video has even sides.
        count = len(seen)
        await asyncio.sleep(1)
        self.assertEqual(len(await self.page.evaluate("seen")), count, "a still page sends nothing")
        return {kind for kind, *_ in seen}


class Phone(Device):
    async def test_moving_pictures(self):
        await self.moving()

    async def test_a_page_by_hand(self):
        context = await self.tab()
        await self.shot("page")
        self.assertEqual(await on_page(context, "innerWidth"), 393)
        await self.typing(context)
        await self.dropdown_and_dialog(context)

    async def test_moving_around(self):
        context, page = await self.tab(), self.page
        for y in range(600, 100, -50):
            await page.evaluate(FINGERS, ["touchstart" if y == 600 else "touchmove", [[200, y]]])
            await asyncio.sleep(0.02)
        await page.evaluate(FINGERS, ["touchend", [[200, 150]]])
        await soon(lambda: self.at_least(context, "scrollY", 300), "scrolled")
        self.assertFalse(context.owner_holds())  # His own tab. Agents in the same profile go on.
        await page.evaluate(FINGERS, ["touchstart", [[150, 300], [250, 300]]])
        await page.evaluate(FINGERS, ["touchmove", [[50, 300], [350, 300]]])
        await page.evaluate(FINGERS, ["touchend", [[50, 300]]])
        self.assertAlmostEqual(await page.evaluate("view.s"), 3, delta=0.1)
        self.assertEqual(await on_page(context, "innerWidth"), 393)  # Pinching only magnifies the picture.
        await self.shot("pinched")
        await page.locator("#more").click()
        await self.shot("more")
        self.assertIn("Mobile", await on_page(context, "navigator.userAgent"))
        await page.get_by_role("button", name="Desktop site").click()
        await self.says(context, "innerWidth+'/'+/Mobile/.test(navigator.userAgent)", "1100/false")
        await page.locator("#all").click()
        await self.says(context, "innerWidth+'/'+devicePixelRatio", "1280/2")

    async def at_least(self, context, script, want):
        return await on_page(context, script) >= want

    async def test_holding_a_word(self):
        context, page = await self.tab(), self.page
        x, y = await page.evaluate("(([x, y]) => [x, y])([40, 40])")
        await page.evaluate(FINGERS, ["touchstart", [[x, y]]])
        await asyncio.sleep(0.6)
        await page.evaluate(FINGERS, ["touchend", [[x, y]]])
        await page.locator("#copy").wait_for()
        self.assertEqual(await on_page(context, "String(getSelection()).trim()"), "Card")
        await self.shot("copy")

    async def test_files_in_and_out(self):
        context = await self.tab()
        await self.upload(context)
        await self.download(context)

    async def test_a_new_window_is_followed_and_its_closing_too(self):
        context = await self.tab()
        await self.press(context, "blank")
        await self.shows("page.url?.endsWith('/two') && page.fitted")
        await self.says(context, "innerWidth", 393)
        await self.shot("second")
        await self.press(context, "shut")
        await self.shows("page.url === 'https://shop.test/'")
        await self.says(context, "innerWidth", 393)

    async def test_requests(self):
        await self.answers()

    async def test_handover(self):
        await self.handover()

    async def test_lists(self):
        await self.lists()

    async def test_managing(self):
        await self.manage()

    async def test_signing_in(self):
        await self.signing_in()

    async def test_importing(self):
        await self.importing()

    async def test_a_hostile_page_cannot_fake_anything(self):
        context, page = await self.tab("evil.test"), self.page
        self.assertEqual(await page.locator("#place").text_content(), "evil.test")
        await self.shows("page.fields.length === 1")
        self.assertEqual(await page.evaluate("[page.fields.length, page.fields[0].secret, innerWidth, size.w].join()"), "1,false,393,393")
        await self.shot("hostile")
        await self.press(context, "lie")
        await page.locator("#sheet h2", has_text="evil.test says").wait_for()
        await self.shot("hostile-dialog")
        await page.get_by_role("button", name="OK", exact=True).click()
        self.assertEqual(await page.evaluate("state.requests.length"), 0)
        await self.press(context, "pop")  # A blank window the page fills in itself.
        await self.shows("page.url === 'about:blank' && page.fields.length === 1")
        self.assertEqual(await page.locator("#place").text_content(), "New tab")
        await page.locator("#all").click()
        await page.locator(".window", has_text="New tab").wait_for()
        await self.shot("hostile-list")

    async def test_two_devices(self):
        context = await self.tab()
        second = await self.visit("#" + await self.page.evaluate("viewing"))
        await self.drawn(second)
        await self.page.get_by_text("Open on another device").wait_for()
        await self.shot("taken")
        await self.page.get_by_role("button", name="Show here").click()
        await self.drawn()
        await second.get_by_text("Open on another device").wait_for()
        await second.close()
        await self.press(context, "add")
        await self.says(context, "added", 1)
        await self.page.close()  # The phone is put away.
        await self.says(context, "innerWidth+'/'+devicePixelRatio", "412/2")


class DarkPhone(Device):
    dark = True
    test_requests, test_lists, test_managing, test_handover = Phone.test_requests, Phone.test_lists, Phone.test_managing, Phone.test_handover


class Computer(Device):
    async def test_moving_pictures(self):
        self.assertIn("video", await self.moving())

    phone = False

    async def test_a_page_by_hand(self):
        context = await self.tab()
        await self.shot("page")
        await self.typing(context)
        await self.dropdown_and_dialog(context)

    async def test_mouse_and_keys(self):
        context, page = await self.tab(), self.page
        await self.press(context, "note")
        await page.keyboard.type("one two")
        await page.keyboard.press("Control+a")
        await page.keyboard.press("Control+c")
        await soon(lambda: self.clipboard("one two"), "copied")
        await page.keyboard.press("End")
        await page.keyboard.press("Control+v")
        await self.says(context, "note.value", "one twoone two")
        await page.keyboard.press("Control+a")
        await page.keyboard.press("Control+x")
        await self.says(context, "note.value", "")
        await page.mouse.wheel(0, 600)
        await self.says(context, "scrollY > 300", True)

    async def test_the_rows_at_the_top(self):
        """Back, forward, favorites, find, zoom, the mobile site, PDF and tabs."""
        context, page = await self.tab(), self.page
        await self.shows("$('back').disabled && $('forward').disabled")  # Nothing to go back to, so never a blank page.
        await page.locator("#place").click()
        await page.fill("#url", "shop.test/two")
        await page.keyboard.press("Enter")
        await self.shows("page.url.endsWith('/two') && !$('back').disabled && $('forward').disabled")
        await page.locator("#back").click()
        await self.shows("page.url === 'https://shop.test/' && $('back').disabled && !$('forward').disabled")
        await page.locator("#forward").click()
        await self.shows("page.url.endsWith('/two')")
        await page.locator("#star").click()
        await page.locator("#marks button", has_text="Second page").wait_for()
        await page.locator("#back").click()
        await self.shows("page.url === 'https://shop.test/'")
        await page.locator("#marks button", has_text="Second page").click()
        await self.shows("page.url.endsWith('/two') && $('star').classList.contains('on')")
        await page.locator("#star").click()
        await page.locator("#marks button", has_text="Second page").wait_for(state="detached")
        await page.locator("#back").click()
        await self.shows("page.url === 'https://shop.test/'")
        await page.keyboard.press("Control+f")
        await page.locator("#seek").fill("the end")
        await self.shows("$('find').querySelector('small').textContent === '1'")
        await self.says(context, "scrollY > 1000", True)
        await self.shot("find")
        await page.locator("#seek").fill("nowhere")
        await self.shows("$('find').querySelector('small').textContent === 'None'")
        await page.keyboard.press("Escape")
        wide = await on_page(context, "innerWidth")
        self.assertEqual(wide, round(1360 / 0.9))
        await page.keyboard.press("Control+0")
        await self.says(context, "innerWidth", 1360)
        await page.locator("#more").click()
        await self.shot("more")
        await page.get_by_role("button", name="Mobile site").click()
        await self.says(context, "innerWidth+'/'+/Mobile/.test(navigator.userAgent)", "412/true")
        await self.shot("mobile-site")
        await page.locator("#more").click()
        async with page.expect_download() as waiting:
            await page.get_by_role("link", name="Save as PDF").click()
        got = await waiting.value
        self.assertEqual((got.suggested_filename, Path(await got.path()).read_bytes()[:5]), ("Card Shop.pdf", b"%PDF-"))
        await self.tab("shop.test/two")
        self.assertEqual(await page.locator(".tab").count(), 2)
        await page.locator(".tab.now button").last.click()
        await self.shows("page.url === 'https://shop.test/' && document.querySelectorAll('.tab').length === 1")

    async def test_agents_go_on_beside_him(self):
        """His own tab in the same profile takes nothing from an agent, and the agents' row folds away."""
        ident = await self.core.agents.begin("claude", "Compare card stock", "https://shop.test/")
        context, page = await self.tab(), self.page
        await self.press(context, "note")
        await page.keyboard.type("mine")
        await self.core.agents.press(ident, "add")
        await self.says(context, "note.value+(window.added||0)", "mine0")
        await self.says(self.core.agents.context(ident), "added", 1)
        self.assertFalse(await page.locator("#agents").is_visible())
        places = "['fold', 'bar', 'stage'].map((id) => JSON.stringify($(id).getBoundingClientRect())).join()"
        before = await page.evaluate(places)
        await page.locator("#fold").click()
        await page.locator("#agents button", has_text="Compare card stock").wait_for()
        await self.shot("agents-list")
        self.assertEqual(await page.evaluate(places), before)  # It opens over the page, and nothing moves.
        for closes in (page.locator("#fold").click, lambda: page.keyboard.press("Escape"), lambda: page.mouse.click(300, 500)):
            await closes()
            await page.locator("#agents").wait_for(state="hidden")
            await page.locator("#fold").click()
        await page.locator("#agents button", has_text="Compare card stock").click()
        await page.locator("#agents").wait_for(state="hidden")
        await page.get_by_role("button", name="Take control").wait_for()
        self.assertLessEqual(await page.evaluate("view.s"), 1)  # Never larger than it is.

    async def test_a_profile_with_an_icon(self):
        page = self.page
        await self.section("Browsers")
        await page.locator(".tile", has_text="Personal").click()
        await page.get_by_role("button", name="home", exact=True).click()
        await soon(lambda: page.evaluate("state.profiles[0].icon === 'home'"), "the icon")
        await page.locator(".tile .face svg").first.wait_for()
        self.assertGreater(await page.evaluate("document.querySelectorAll('.places .plate').length"), 5)
        await self.shows("[...document.querySelectorAll('.places img')].filter((img) => img.naturalWidth === 96).length > 5")  # Google and the others have theirs from the start.

    async def clipboard(self, want):
        return await self.page.evaluate("navigator.clipboard.readText()") == want

    async def test_pasting(self):
        """Control or Command and V, as a password manager's Copy needs, also right after a click on one of our buttons."""
        context, page = await self.tab(), self.page
        await page.evaluate("navigator.clipboard.writeText('Copied pä55')")
        await self.press(context, "pass")
        await page.keyboard.press("ControlOrMeta+v")
        await self.says(context, "pass.value", "Copied pä55")
        await self.press(context, "email")
        await page.evaluate("document.activeElement.blur()")
        await page.keyboard.press("ControlOrMeta+v")
        await self.says(context, "email.value", "Copied pä55")

    async def test_signing_in(self):
        await self.signing_in()

    async def test_importing(self):
        await self.importing()

    async def test_files_in_and_out(self):
        context = await self.tab()
        await self.upload(context)
        await self.download(context)

    async def test_requests(self):
        await self.answers()

    async def test_handover(self):
        await self.handover()

    async def test_lists(self):
        await self.lists()

    async def test_managing(self):
        await self.manage()


class DarkComputer(Computer):
    dark = True
    test_pasting = test_mouse_and_keys = test_files_in_and_out = test_the_rows_at_the_top = test_agents_go_on_beside_him = test_a_profile_with_an_icon = None


if __name__ == "__main__":
    unittest.main()
