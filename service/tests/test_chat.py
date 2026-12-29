"""A request answered inside an agent's chat: the card as a chat program shows it, with the whole service behind it."""
import asyncio
import base64
import io
import json
import re
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import aiohttp
from PIL import Image
from playwright.async_api import async_playwright

from screen_stand import on_page, soon
from test_screen import Phone
from test_screen_pages import CHROME, SHOTS, WEBKIT
from test_together import PAGES, PASSWORD, SHOP, Whole
import agents
import screen

CARD, PIN = "ui://core-browser/request", "402815"


class Chat(Whole):
    """The agent is one whose chat can show cards."""

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.http.headers["Authorization"] = f"Bearer {self.core.agents.keys.add('t3')}"
        await self.core.screen.set_pin(PIN)

    async def mcp(self, method, key="", **params):
        headers = {"Authorization": f"Bearer {key}"} if key else {}
        async with self.http.post(f"http://127.0.0.1:{self.agents}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, headers=headers) as reply:
            return await reply.json()

    async def use(self, name, args, key=""):
        return (await self.mcp("tools/call", key, name=name, arguments=args))["result"]

    async def ask(self, path="/robot", what="Tick the box"):
        s = (await self.call("start", purpose="Buy a teapot", url=SHOP + path))["structuredContent"]["session"]
        return s, (await self.call("ask_owner", session=s, what=what))["structuredContent"]["waiting"]


class Cards(Chat):
    """The card's connection alone."""

    async def card(self, first):
        """What the service says to a connection that begins with this."""
        card = Phone(type("At", (), {"origin": self.origin}))
        card.http = aiohttp.ClientSession(headers={"Origin": "null"})
        card.socket = await card.http.ws_connect(self.origin + "/card", max_msg_size=0)
        card.reader = asyncio.create_task(card.read())
        self.phones.append(card)
        if first is not None:
            await card.socket.send_str(first)
        return card

    async def refused(self, first):
        card = await self.card(first)
        await soon(lambda: card.socket.closed, "the refusal")
        self.assertEqual((card.heard, card.pictures, card.socket.close_code), ([], 0, 4403))

    async def ticket(self, waiting):
        return (await self.use("ticket", {"id": waiting}))["_meta"]["core-browser/ticket"]

    async def live(self, s):
        card = await self.card(await self.ticket(s))
        self.assertEqual((await soon(lambda: card.last("state"), "the session"))["live"], s)
        return card

    def at(self, session):
        return self.core.pool.context(f"core:t3:{session}")


class Tickets(Cards):
    async def test_only_a_chat_that_shows_cards_has_them(self):
        ours, other = (await self.mcp("tools/list"))["result"]["tools"], (await self.mcp("tools/list", self.key))["result"]["tools"]
        mine = {tool["name"]: tool for tool in ours}
        self.assertEqual(set(mine) - {tool["name"] for tool in other}, {"show", "ticket"})
        self.assertEqual(mine["show"]["_meta"], {"ui": {"resourceUri": CARD}})
        self.assertEqual((mine["ticket"]["_meta"], mine["ticket"]["annotations"]), ({"ui": {"visibility": ["app"]}}, {"readOnlyHint": True}))
        for name in ("show", "ticket"):
            self.assertIn("error", await self.mcp("tools/call", self.key, name=name, arguments={"id": "x"}))
        self.assertIn("error", await self.mcp("resources/read", self.key, uri=CARD))
        self.assertIn("error", await self.mcp("resources/read", uri="ui://core-browser/other"))
        self.assertEqual([one["uri"] for one in (await self.mcp("resources/list"))["result"]["resources"]], [CARD])
        page = (await self.mcp("resources/read", uri=CARD))["result"]["contents"][0]
        self.assertEqual(page["_meta"]["ui"]["csp"], {"connectDomains": [self.origin.replace("http", "ws")]})
        self.assertNotIn("<link", page["text"])
        self.assertRegex(page["text"], r"(?s)<head>.*</head>\s*<body>")

    async def test_a_ticket_works_once_for_its_own_request(self):
        s, waiting = await self.ask()
        self.assertIn("in this chat", (await self.use("show", {"id": waiting}))["content"][0]["text"])
        ticket = await self.ticket(waiting)
        self.assertNotIn(ticket, json.dumps((await self.use("ticket", {"id": waiting}))["content"]))
        card = await self.card(ticket)
        state = await soon(lambda: card.last("state"), "the request")
        self.assertEqual(([one["id"] for one in state["requests"]], [one["id"] for one in state["sessions"]]), ([waiting], [s]))
        self.assertTrue(state["picture"].startswith("data:image/jpeg;base64,/9j/"))
        for first in (ticket, "", "x" * 43, json.dumps({"t": "open", "view": "s=" + s})):
            await self.refused(first)
        late = await self.ticket(waiting)
        with patch.object(screen.time, "time", lambda now=time.time: now() + screen.TICKET + 1):
            await self.refused(late)

        # Another program's agent cannot get one, and a request that is over has none.
        key = self.core.agents.keys.add("codex")
        self.assertIn("error", await self.mcp("tools/call", key, name="ticket", arguments={"id": waiting}))
        with patch.dict(self.core.desk.asks[waiting].__dict__, client="codex"):
            self.assertTrue((await self.use("ticket", {"id": waiting}))["isError"])
        self.assertNotIn("error", await card.act("unlock", pin=PIN))
        self.assertNotIn("error", await card.act("answer", id=waiting, choice="done"))
        await soon(lambda: card.socket.closed, "the end")
        over = await self.use("ticket", {"id": waiting})
        self.assertEqual((over["isError"], over["content"][0]["text"]), (True, "You did this."))
        self.assertTrue((await self.use("show", {"id": waiting}))["isError"])

    async def page_key(self, id):
        """The key in the page that a chat keeps when its agent calls show."""
        text = (await self.mcp("resources/read", uri=CARD))["result"]["contents"][0]["text"]
        self.assertNotIn("isError", await self.use("show", {"id": id}))
        return re.search(r'window\.KEY = "([\w-]{43})"', text)[1]

    async def test_a_cards_own_key_outlasts_the_agent_and_shows_only_that(self):
        s, other = await self.start("/"), await self.start("/login")
        old = await self.page_key(s)
        card = await self.card(f"@{old} {s}")
        self.assertEqual([one["id"] for one in (await soon(lambda: card.last("state"), "the session"))["sessions"]], [s])
        self.assertNotIn(old, "".join(self.core.db.iterdump()))
        # It opens nothing else, and answers nothing without the PIN.
        for first in (f"@{old} {other}", f"@{old}", f"@{'x' * 43} {s}", "@ " + s):
            await self.refused(first)
        waiting = (await self.call("ask_owner", session=s, what="Tick the box"))["structuredContent"]["waiting"]
        self.assertIn("error", await card.act("answer", id=waiting, choice="done"))

        # Shown again further down, that one is live, until Owner wants it here.
        with patch.object(agents.time, "time", lambda now=time.time: now() + 400):
            new = await self.page_key(s)
        self.assertEqual(await soon(lambda: card.last("aside"), "the move"), {"t": "aside", "moved": True})
        later = await self.card(f"@{new} {s}")
        await soon(lambda: later.last("state"), "the session further down")
        card.heard.clear()
        self.assertNotIn("error", await card.act("here"))
        await soon(lambda: card.last("state"), "the session here again")
        await soon(lambda: later.last("aside"), "the move back")

        # A key ends after a week, with a service that never restarts too, and with its program's.
        with patch.object(agents.time, "time", lambda now=time.time: now() + agents.KEPT + 60):
            self.assertIsNone(self.core.agents.card(old, s))
        self.assertTrue(self.core.agents.card(new, s))
        with patch.object(agents, "KEPT", -1000):
            await self.core.agents.sweep()
        self.assertEqual(self.core.db.execute("select count(*) from cards").fetchone(), (0,))
        new = await self.page_key(s)
        self.core.agents.keys.remove("t3")
        await self.refused(f"@{new} {s}")

    async def test_a_closed_browser_opens_again_with_its_pages(self):
        s = await self.start("/login")
        key = await self.page_key(s)
        await self.core.agents.stop(s, by="service")
        card = await self.card(f"@{key} {s}")
        self.assertEqual(await soon(lambda: card.last("aside"), "the end"), {"t": "aside", "over": "This browser was closed.", "again": True})
        self.assertIn("has ended", (await self.use("snapshot", {"session": s}))["content"][0]["text"])
        self.assertNotIn("error", await card.act("reopen"))
        await soon(lambda: card.last("state"), "the session again")
        context = self.core.pool.context(f"core:t3:{s}")
        await soon(lambda: context.running and not context.suspended and "/login" in context.url, "its page")
        await self.use("snapshot", {"session": s})  # Says that its pages were loaded again.
        self.assertIn("/login", (await self.use("snapshot", {"session": s}))["content"][0]["text"])

    async def test_what_owner_closed_stays_closed(self):
        s = await self.start("/login")
        key = await self.page_key(s)
        card = await self.card(f"@{key} {s}")
        await self.core.agents.stop(s, by="Owner")
        self.assertEqual(await soon(lambda: card.last("aside"), "the end"), {"t": "aside", "over": "This browser was closed.", "again": False})
        await card.act("reopen")
        self.assertNotIn(s, self.core.agents.live)

    async def test_a_new_turn_is_told_to_show_it_again(self):
        s = await self.start("/")
        self.assertNotIn("call show", json.dumps(await self.use("snapshot", {"session": s})))
        await self.use("show", {"id": s})
        self.assertNotIn("call show", json.dumps(await self.use("snapshot", {"session": s})))
        self.core.agents.live[s].at -= agents.PAUSE + 1
        self.assertIn("call show", (await self.use("snapshot", {"session": s}))["content"][-1]["text"])
        self.assertNotIn("call show", json.dumps(await self.use("snapshot", {"session": s})))

    async def test_an_agent_with_a_ticket_still_needs_his_pin(self):
        s, waiting = await self.ask()
        card = await self.card(await self.ticket(waiting))
        self.assertEqual((await soon(lambda: card.last("state"), "the request"))["pin"], "set")

        async def nothing_works():
            self.assertIn("error", await card.act("answer", id=waiting, choice="done"))
            await card.send("size", w=390, h=400, sharp=2, touch=True)
            await card.send("open", view="s=" + s)
            await card.send("tap", x=60, y=100)
            await asyncio.sleep(0.5)
            self.assertEqual((card.pictures, card.last("page"), self.core.desk.asks[waiting].state), (0, {}, "open"))
        await nothing_works()
        wrong = await asyncio.gather(*(card.act("unlock", pin=pin) for pin in ("000000", "", "4028150", "40281５", "123456", "999999")))
        self.assertTrue(all("error" in one for one in wrong))
        await soon(lambda: card.last("state")["pin"] == "stopped", "the stop")
        self.assertIn("error", await card.act("unlock", pin=PIN))  # Too late, also for the right one.
        await nothing_works()
        self.assertEqual(self.what().count(("A chat", "had a wrong PIN typed in")), 5)

        phone = await self.phone()  # Core Browser itself, where he is signed in.
        self.assertEqual((await soon(lambda: phone.last("state"), "his list"))["pin"], "stopped")
        self.assertIn("error", await phone.act("pin", pin="12345"))
        self.assertNotIn("error", await phone.act("pin", pin="777777"))
        await soon(lambda: phone.last("state")["pin"] == "set", "the new PIN")
        await soon(lambda: card.socket.closed, "the old card's end")
        card = await self.card(await self.ticket(waiting))
        await soon(lambda: card.last("state"), "the request again")
        self.assertIn("error", await card.act("unlock", pin=PIN))
        self.assertNotIn("error", await card.act("unlock", pin="777777"))

        # A new PIN also closes a card that the old one opened, and one that is being opened with it right now.
        stuck = await self.card(await self.ticket(waiting))  # One that does not answer must not keep the others open.
        await stuck.act("unlock", pin="777777")
        opened = [viewer for viewer in self.core.screen.viewers if getattr(viewer, "unlocked", False)]
        self.assertEqual(len(opened), 2)
        stuck.reader.cancel()
        setting = asyncio.create_task(phone.act("pin", pin="888888"))
        await soon(lambda: not any(viewer.unlocked for viewer in opened), "every card locked", 2)
        await soon(lambda: card.socket.closed, "the opened card's end", 2)
        await stuck.socket.close()
        self.assertNotIn("error", await setting)
        self.assertEqual(self.core.desk.asks[waiting].state, "open")
        real, new_one = screen.slow_hash, threading.Event()
        with patch.object(screen, "slow_hash", lambda pin, salt: (pin == "888888" and new_one.wait(5), real(pin, salt))[1]):
            late = asyncio.create_task(self.core.screen.unlock("888888"))
            await asyncio.sleep(0.1)
            await self.core.screen.set_pin("777777")
            new_one.set()
            self.assertFalse(await late)
        card = await self.card(await self.ticket(waiting))
        self.assertNotIn("error", await card.act("unlock", pin="777777"))
        self.assertNotIn("error", await card.act("answer", id=waiting, choice="done"))
        self.assertNotIn("777777", " ".join([*self.lines, *map(str, self.what()), self.core.screen.kept("pin")]))

    async def test_the_pin_once_for_each_card(self):
        """A card that lost its connection comes back open. What it keeps opens nothing else, and a new PIN ends it."""
        s, waiting = await self.ask()
        other, elsewhere = await self.ask()

        async def pin(id, again):
            card = await self.card(f"{await self.ticket(id)} {again}")
            return card, (await soon(lambda: card.last("state"), "the card"))["pin"]
        card, now = await pin(s, "")
        self.assertEqual(now, "set")
        self.assertNotIn("again", await card.act("unlock", pin="000000"))
        again = (await card.act("unlock", pin=PIN))["again"]
        self.assertEqual((await pin(s, again))[1], "right")
        for id, secret in ((waiting, again), (other, again), (elsewhere, again), (s, "x" * 43), (s, again + " "), (s, "None")):
            self.assertEqual((await pin(id, secret))[1], "set")
        await self.refused("x" * 43 + " " + again)  # It is no ticket.
        with patch.object(screen, "AGAIN", 0):
            self.assertEqual((await pin(s, again))[1], "set")
        again = (await card.act("unlock", pin=PIN))["again"]
        self.assertNotIn(again, " ".join([*self.lines, *map(str, self.what())]))
        await self.core.screen.set_pin("777777")
        self.assertEqual((await pin(s, again))[1], "set")

    async def test_a_card_reaches_nothing_else(self):
        s, waiting = await self.ask()
        other, elsewhere = await self.ask(what="Something else")
        card = await self.card(await self.ticket(waiting))
        state = await soon(lambda: card.last("state"), "the request")
        self.assertEqual([state[name] for name in ("logins", "profiles", "favorites", "mine")], [[], [], [], []])
        await card.act("unlock", pin=PIN)
        for kind, more in {"answer": {"id": elsewhere, "choice": "done"}, "stop_all": {}, "stop": {"session": other}, "new": {"url": SHOP}, "history": {}, "allow": {"id": "x", "how": "always"}, "pin": {"pin": "111111"}}.items():
            self.assertIn("error", await card.act(kind, **more), kind)
        self.assertFalse((await self.health())["paused"])
        self.assertEqual(self.core.desk.asks[elsewhere].state, "open")
        for view in ("s=" + other, "t=1"):
            await card.send("size", w=390, h=400, sharp=2, touch=True)
            await card.send("open", view=view)
        await asyncio.sleep(1)
        self.assertEqual((card.pictures, card.last("page")), (0, {}))
        await card.look("s=" + s)
        await soon(lambda: card.pictures, "a picture of its own page")
        await card.send("goto", url=SHOP + "/")  # Not in a card.
        await asyncio.sleep(0.5)
        self.assertEqual(await on_page(self.at(s), "location.pathname"), "/robot")

    async def test_a_session_live(self):
        """What the agent can see itself needs no PIN. Everything else does, and looking on is not using."""
        answer = await self.call("start", purpose="Buy a teapot", url=SHOP + "/login")
        s = answer["structuredContent"]["session"]
        self.assertIn("Call the MCP tool show", answer["content"][0]["text"])
        shown = await self.use("show", {"id": s})
        self.assertIn("live in this chat", shown["content"][0]["text"])
        self.assertEqual(set(shown), {"content"})  # An agent that gets more than text may be shown only that.
        with patch.dict(self.core.agents.live[s].__dict__, client="codex"):
            self.assertTrue((await self.use("show", {"id": s}))["isError"])
            self.assertTrue((await self.use("ticket", {"id": s}))["isError"])
        other, elsewhere = await self.ask()
        card, context = await self.live(s), self.at(s)
        state = card.last("state")
        self.assertEqual(([(one["id"], one["url"], one["title"]) for one in state["sessions"]], state["requests"], state["pin"]), ([(s, SHOP, "")], [], "set"))
        await asyncio.sleep(0.5)
        self.assertEqual(card.last("glimpse"), {})  # Only while it is on a screen.
        await on_page(context, "document.querySelector('[name=password]').style.cssText = 'position:fixed;inset:0;width:100vw;height:100vh'")
        await on_page(context, "document.querySelector('[name=password]').value = 'x'")
        context.used_at = context._agent_at = 1000.0
        await card.send("watch", on=True)
        picture = (await soon(lambda: card.last("glimpse"), "a picture"))["picture"]
        self.assertTrue(picture.startswith("data:image/jpeg;base64,/9j/"))
        with Image.open(io.BytesIO(base64.b64decode(picture.partition(",")[2]))) as image:
            self.assertLess(max(image.convert("L").resize((40, 25)).getdata()), 12)  # The box is covered.
        self.assertEqual((context.used_at, context._agent_at), (1000.0, 1000.0))
        self.assertIsNone(await on_page(context, "document.querySelector('[id^=ct-look]')"))

        for _ in range(2):  # Without the PIN, then with a wrong one.
            for kind, more in {"size": {"w": 390, "h": 400, "sharp": 2, "touch": True}, "open": {"view": "s=" + other}, "take": {}, "tap": {"x": 9, "y": 9}}.items():
                await card.send(kind, **more)  # Its own page he can use. See test_hands.py.
            self.assertIn("error", await card.act("fill", username="a", password="b", url=SHOP + "/login"))
            self.assertIn("error", await card.act("unlock", pin="000000"))
        self.assertEqual((card.pictures, card.last("page"), context.owner_holds()), (0, {}, False))

        await self.call("open", session=s, url=SHOP + "/robot")  # The next page, and what its agent asks there.
        old = len(card.heard)
        await soon(lambda: any(m["t"] == "glimpse" and m["picture"] for m in card.heard[old:]), "the next picture")
        waiting = (await self.call("ask_owner", session=s, what="Tick the box"))["structuredContent"]["waiting"]
        await soon(lambda: [one["id"] for one in card.last("state")["requests"]] == [waiting], "its request")
        self.assertIn("error", await card.act("answer", id=waiting, choice="done"))
        context.take_control("owner")
        self.core.changed()
        await soon(lambda: card.last("state")["sessions"][0]["url"] == "", "no address while he has control")
        context.release_control()
        self.assertNotIn("error", await card.act("unlock", pin=PIN))
        await soon(lambda: card.last("state")["sessions"][0]["url"] == SHOP + "/robot", "the whole address for him")
        self.assertIn("error", await card.act("answer", id=elsewhere, choice="done"))
        for kind in ("stop_all", "history"):
            self.assertIn("error", await card.act(kind))
        await card.send("open", view="s=" + other)
        await asyncio.sleep(0.5)
        self.assertEqual(card.last("page"), {})
        await card.look("s=" + s)
        await soon(lambda: card.pictures, "the page itself")
        await card.send("take")
        await soon(context.owner_holds, "his control")
        await soon(lambda: card.last("glimpse")["picture"] is None, "no pictures now, as for the agent", 12)
        self.assertNotIn("error", await card.act("answer", id=waiting, choice="done"))
        self.assertEqual(self.core.desk.asks[elsewhere].state, "open")
        await self.do("stop", session=s)
        await soon(lambda: card.socket.closed, "the end")
        over = await self.use("ticket", {"id": s})
        self.assertEqual((over["isError"], over["content"][0]["text"]), (True, "This browser was closed."))

    async def test_a_chat_picture_and_the_agent_resuming_on_a_wide_screen(self):
        # A blue rectangle fills the page. A stale screenshot size leaves white to its right and below.
        with patch.dict(PAGES, {"/wide": '<!doctype html><body style="margin:0"><div style="height:100vh;background:blue"></div>'}):
            s = await self.start("/wide")
        context, desktop = self.at(s), await self.phone()
        context._agent_at = 0
        self.assertTrue((await desktop.look("s=" + s, 2415, 1046, touch=False))["fitted"])
        viewer = next(one for one in self.core.screen.viewers if one.context is context)
        await soon(lambda: desktop.pictures, "the desktop picture")
        frames, sizes = [], []
        send_bytes, send = viewer.socket.send_bytes, context.agent_send

        async def watch(data):
            with Image.open(io.BytesIO(data)) as frame:
                frame.draft("RGB", (160, 100))
                frames.append((frame.size, frame.getpixel((frame.width - 8, frame.height - 8))))
            await send_bytes(data)

        async def pause(method, params=None):
            if method == "Page.captureScreenshot":
                viewer.wake.set()  # The viewer sees the active operation and wants the agent's size back.
                await asyncio.sleep(0.5)
                sizes.append(await on_page(context, "[innerWidth, innerHeight]"))
            return await send(method, params)

        with patch.object(viewer.socket, "send_bytes", watch):
            with patch.object(context, "agent_send", pause):
                picture = await self.core.agents.glimpse(s, fresh=True)
            self.assertEqual(sizes, [[2415, 1046]])
            with Image.open(io.BytesIO(picture)) as chat:
                self.assertEqual(chat.width, 1280)
                self.assertLess(chat.getpixel((chat.width - 8, chat.height - 8))[0], 50)
            context.mark_agent()
            await soon(lambda: not desktop.last("page")["fitted"], "the agent's size")
            await soon(lambda: any(abs(w / h - 1280 / 800) < 0.01 for (w, h), _ in frames), "the live agent picture")
            self.assertTrue(await self.core.agents.glimpse(s, fresh=True))
        self.assertEqual(await on_page(context, "[innerWidth, innerHeight]"), [1280, 800])
        for size, (red, _, blue) in frames:
            self.assertGreater(blue - red, 200, size)

    async def test_pictures_wait_for_nobody(self):
        """A long step keeps the last picture, a payment page has none, and a card that goes leaves no cover behind."""
        s = await self.start("/login")
        agents, context = self.core.agents, self.at(s)
        first = await agents.glimpse(s)
        self.assertTrue(first)
        await asyncio.sleep(0.9)
        real = agents._picture

        async def slow(*args):
            await asyncio.sleep(0.4)
            return await real(*args)
        with patch.object(agents, "_picture", slow):
            looks = [asyncio.create_task(agents.glimpse(s)) for _ in range(3)]
            await asyncio.sleep(0.1)
            looks[0].cancel()
            task = agents.live[s].looking
            pictures = await asyncio.gather(*looks[1:])
        self.assertTrue(task.done() and not task.cancelled() and all(pictures))
        self.assertIsNone(await on_page(context, "document.querySelector('[id^=ct-look]')"))
        await asyncio.sleep(0.9)
        async with context.agent_operation():
            with patch.object(asyncio, "wait", lambda tasks, timeout, wait=asyncio.wait: wait(tasks, timeout=0.2)):
                self.assertEqual(await agents.glimpse(s), pictures[0])
        await soon(lambda: not agents.live[s].looking, "that look")
        session = agents.live[s]
        session.acted = True  # An agent's step that is about to begin. Its own end must find this.
        session.seen = (0.0, None)
        self.assertTrue(await agents.glimpse(s))
        self.assertTrue(session.acted)
        session.seen = (0.0, first)
        with patch.object(agents, "_picture", slow):  # Owner stops all agents in the middle of one.
            look = asyncio.create_task(agents.glimpse(s))
            await asyncio.sleep(0.1)
            await agents.stop_all(by="Owner")
            self.assertIsNone(await look)
        session.seen = (0.0, first)
        self.assertIsNone(await agents.glimpse(s))
        self.assertIsNone(session.looking)
        agents.resume(by="Owner")
        self.assertTrue(await agents.glimpse(s))
        await on_page(context, "document.body.append('Card number')")
        await asyncio.sleep(0.9)
        self.assertIsNone(await agents.glimpse(s))
        self.assertIsNone(await agents.glimpse("nothing"))


class Shown(Chat):
    """The card itself, in a frame with no rights, as T3 Code shows it."""
    phone, dark = True, False
    cuts = False  # The test ends a connection itself, and the browser may say so later.

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.playwright = await async_playwright().start()
        self.addAsyncCleanup(self.playwright.stop)
        if self.phone:
            self.browser = await self.playwright.webkit.launch(executable_path=WEBKIT)
            about = {**self.playwright.devices["iPhone 15"]}
            about.pop("default_browser_type", None)
        else:
            self.browser, about = await self.playwright.chromium.launch(executable_path=CHROME), {"viewport": {"width": 820, "height": 860}}
        self.addAsyncCleanup(self.browser.close)
        self.device = await self.browser.new_context(**about, color_scheme="dark" if self.dark else "light")
        self.device.set_default_timeout(9000)
        self.errors = []

    async def asyncTearDown(self):
        await self.device.close()
        await super().asyncTearDown()
        self.assertEqual([error for error in self.errors if not (self.cuts and "WebSocket" in error)], [])

    async def shown(self, waiting, show=True, first=""):
        """The chat after the agent called show. `first` is a script that runs before the card's own."""
        read = (await self.mcp("resources/read", uri=CARD))["result"]["contents"][0]
        if show:
            await self.call("show", id=waiting)
        rule = f"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; connect-src {' '.join(read['_meta']['ui']['csp']['connectDomains'])}"
        text = read["text"].replace("<head>", f'<head><meta http-equiv="Content-Security-Policy" content="{rule}"><script>{first}</script>', 1)
        page = await self.device.new_page()
        page.on("pageerror", lambda error: self.errors.append(str(error)))
        page.on("console", lambda message: message.type == "error" and not re.search("apply a stylesheet|Blocked autofocusing", message.text) and self.errors.append(message.text))
        await page.expose_function("callTool", self.use)
        await page.goto((Path(__file__).parent / "chat.html").as_uri())
        await page.evaluate("([request, text]) => { window.request = request; app.srcdoc = window.card = text; }", [waiting, text])
        self.chat, self.card = page, page.frame_locator("#app")
        return self.card

    async def inside(self, script):
        return await self.chat.frames[1].evaluate(script)

    async def shot(self, name):
        if SHOTS:
            await asyncio.sleep(0.7)
            await self.chat.screenshot(path=f"{SHOTS}/chat-{'phone' if self.phone else 'computer'}-{'dark' if self.dark else 'light'}-{name}.png", caret="initial")

    async def unlock(self, pin=PIN):
        box = self.card.get_by_label("PIN")
        await box.click()
        await box.press_sequentially(pin)

    async def height(self):
        return (await self.chat.locator("#app").bounding_box())["height"]

    async def tap(self, x, y):
        box = await self.chat.locator("#app").bounding_box()
        at = await self.inside("(([x, y]) => { const b = stage.getBoundingClientRect(); return [b.left + view.x + x * view.s, b.top + view.y + y * view.s]; })(%s)" % json.dumps([x, y]))
        await (self.chat.touchscreen.tap if self.phone else self.chat.mouse.click)(box["x"] + 1 + at[0], box["y"] + 1 + at[1])


class Page(Shown):
    async def test_a_robot_check(self):
        s, waiting = await self.ask()
        card = await self.shown(waiting)
        await card.get_by_label("PIN").wait_for()
        await self.shot("pin")
        await self.unlock("111111")
        await card.get_by_text("That PIN is wrong.").wait_for()
        await self.unlock()
        await card.locator("#ask").wait_for()
        await card.locator("#note").wait_for(state="hidden", timeout=20000)
        await card.locator("#ask").get_by_text("Tick the box").wait_for()
        await self.shot("robot")
        self.assertGreaterEqual(await self.height(), 400)
        context = self.core.pool.context(f"core:t3:{s}")
        await on_page(context, "document.getElementById('human').onclick = () => document.title = 'A person'")
        spot = await on_page(context, "(() => { const b = document.getElementById('human').getBoundingClientRect(); return [b.x + b.width / 2, b.y + b.height / 2]; })()")
        await self.tap(*spot)
        await soon(lambda: on_page(context, "document.title === 'A person'"), "his tap on the page")
        await card.locator("#ask .grow").click()
        await soon(lambda: self.inside("full() && !document.getElementById('viewer').hidden"), "the full screen")
        await self.shot("robot-full")
        await card.locator("#done").click()
        await card.get_by_text("You did this.").wait_for()
        self.assertIn("done", (await self.told(waiting)).lower())
        await soon(lambda: self.chat.evaluate("app.className === '' && heights.at(-1) < 90"), "a small card")
        await self.shot("robot-over")

    async def test_a_sign_in(self):
        s = await self.start("/login")
        waiting = (await self.call("sign_in", session=s))["structuredContent"]["waiting"]
        card = await self.shown(waiting)
        await card.locator(".card img").wait_for()
        await self.unlock()
        await card.get_by_role("button", name="Enter login").wait_for()
        await self.shot("sign-in")
        await asyncio.sleep(0.5)
        await card.get_by_role("button", name="Enter login").click()
        for label, value in (("User name", "owner@example.com"), ("Password", PASSWORD)):
            field = card.locator("#sheet").get_by_label(label)
            await field.click()
            await field.fill(value)
        await self.shot("sign-in-form")
        await card.get_by_role("button", name="Use", exact=True).click()
        await card.get_by_text("You entered a login.").wait_for()
        await self.shot("sign-in-over")
        self.assertIn("saved it", await self.told(waiting))
        self.assertNotIn(PASSWORD, " ".join(self.lines))

    async def test_his_login_on_the_page_in_the_card(self):
        """Through the card he can fill in a saved login, or paste one, on that agent's page only."""
        self.core.logins.save_login("legacy", SHOP, "owner@example.com", PASSWORD, by="Owner")
        s = await self.start("/login")
        waiting = (await self.call("ask_owner", session=s, what="Sign in for me"))["structuredContent"]["waiting"]
        card = await self.shown(waiting)
        await self.unlock()
        await card.locator("#note").wait_for(state="hidden", timeout=20000)
        context = self.core.pool.context(f"core:t3:{s}")
        await soon(lambda: self.inside("page.fitted && page.fields.length > 1"), "the boxes")
        await card.locator("#note").wait_for(state="hidden")  # He cannot press what he does not see yet.
        spot = await on_page(context, "(() => { const b = document.querySelector('[name=password]').getBoundingClientRect(); return [b.x + b.width / 2, b.y + b.height / 2]; })()")
        await self.tap(*spot)
        await card.locator("#offer").get_by_text("owner@example.com").wait_for()
        await self.shot("offer")
        await card.locator("#offer").get_by_text("owner@example.com").click()
        await soon(lambda: on_page(context, "document.querySelector('[name=password]').value === '%s'" % PASSWORD), "the password")
        if not self.phone:
            await self.chat.evaluate("(() => { const box = document.body.appendChild(document.createElement('textarea')); box.value = 'Pasted-1'; box.select(); document.execCommand('copy'); box.remove(); })()")
            await self.tap(*spot)
            await self.chat.keyboard.press("ControlOrMeta+a")
            await self.chat.keyboard.press("ControlOrMeta+v")
            await soon(lambda: on_page(context, "document.querySelector('[name=password]').value === 'Pasted-1'"), "what he pasted")

    async def test_a_live_page(self):
        """He watches, takes control with his PIN, gives it back, answers, and it ends."""
        s = await self.start("/")
        card, context = await self.shown(s), self.core.pool.context(f"core:t3:{s}")
        await card.get_by_alt_text("The page now").wait_for()
        await card.locator(".tv").get_by_text("Buy a teapot").wait_for()
        await self.shot("live")
        self.assertFalse(await self.inside("document.documentElement.scrollWidth > innerWidth"))
        height = await self.height()
        self.assertGreater(height, 200)
        await self.call("open", session=s, url=SHOP + "/robot")
        waiting = (await self.call("ask_owner", session=s, what="Tick"))["structuredContent"]["waiting"]
        await card.locator(".tv").get_by_text("Tick").wait_for()
        await card.get_by_role("button", name="Take control").click()  # Something waits for him, so the PIN comes first.
        await card.get_by_label("PIN").wait_for()
        self.assertTrue(await self.inside("document.activeElement.id === 'pin'"))
        await self.chat.keyboard.type("402")
        self.core.desk.asks[waiting].title = "Tick the box"  # The card is drawn again meanwhile.
        self.core.changed()
        await card.locator(".tv").get_by_text("Tick the box").wait_for()
        await self.shot("live-pin")
        await soon(lambda: self.inside("document.querySelector('#main .choices button').getBoundingClientRect().bottom <= innerHeight"), "the way without the PIN in sight")
        await self.chat.keyboard.type("815")
        await soon(lambda: context.owner_holds(), "his control")
        await card.locator("#note").wait_for(state="hidden", timeout=20000)
        await card.locator("#hand").get_by_text("You have control").wait_for()
        await soon(lambda: self.inside("page.fitted && page.held"), "the page at this size")
        await self.shot("live-control")
        await on_page(context, "document.getElementById('human').onclick = () => document.title = 'A person'")
        spot = await on_page(context, "(() => { const b = document.getElementById('human').getBoundingClientRect(); return [b.x + b.width / 2, b.y + b.height / 2]; })()")
        await self.tap(*spot)
        await soon(lambda: on_page(context, "document.title === 'A person'"), "his tap on the page")
        await card.locator("#hand").get_by_role("button", name="Give back").click()
        await card.get_by_alt_text("The page now").wait_for()
        await soon(lambda: not context.owner_holds(), "the agent's turn")
        await card.locator(".tv").get_by_text("Tick the box").wait_for()
        await self.shot("live-waiting")
        await card.locator(".tv .grow").click()
        await soon(lambda: self.inside("full()"), "the full screen")
        await self.shot("live-full")
        await card.get_by_role("button", name="Take control").click()  # Without the PIN now.
        await card.locator("#note").wait_for(state="hidden", timeout=20000)
        await self.shot("live-full-control")
        await card.locator("#done").click()
        self.assertIn("done", (await self.told(waiting)).lower())
        await card.get_by_alt_text("The page now").wait_for()
        await self.do("stop", session=s)
        await card.get_by_text("This browser was closed.").wait_for()
        await soon(lambda: self.chat.evaluate("app.className === ''"), "the card in its place")
        await self.shot("live-over")

    async def test_a_page_in_his_hands_without_the_pin(self):
        """He clicks, types and scrolls in the card at once. What needs him takes the PIN, on the spot, and then the page is all his."""
        PAGES["/desk"] = """<title>Desk</title><meta name=viewport content="width=device-width"><style>body{font:16px system-ui;margin:16px}input,button,select{font:inherit;padding:10px;display:block;margin:12px 0}</style>
            <h1>Teapots</h1><input id=hunt aria-label=Search placeholder=Search><button id=add onclick="this.textContent='Added'">Add to cart</button><button id=buy onclick="this.textContent='Bought'">Place order</button>
            <input id=secret type=password aria-label=Password placeholder=Password><button id=ask onclick="window.said=confirm('Empty the cart?')">Empty</button><div style="height:3000px"></div>"""
        s = await self.start("/desk")
        card, context = await self.shown(s), self.core.pool.context(f"core:t3:{s}")
        await card.get_by_alt_text("The page now").wait_for()

        async def press(what):
            await self.tap(*await on_page(context, f"(() => {{ const b = {what}.getBoundingClientRect(); return [b.x + b.width / 2, b.y + b.height / 2]; }})()"))
        await card.get_by_role("button", name="Take control").click()
        await card.locator("#note").wait_for(state="hidden")
        await card.locator("#hand").get_by_text("You have control").wait_for()
        await soon(lambda: self.inside("page.light && size.w === own.w"), "the page at this size")
        self.assertFalse(context.owner_holds())
        self.assertEqual(await card.get_by_label("PIN").count(), 0)
        await press("add")
        await soon(lambda: on_page(context, "add.textContent === 'Added'"), "his click")
        await press("hunt")
        await soon(lambda: on_page(context, "document.activeElement === hunt"), "the box")
        await self.chat.keyboard.type("blue cups")
        await self.chat.keyboard.press("Backspace")
        await soon(lambda: on_page(context, "hunt.value === 'blue cup'"), "what he typed")
        await self.shot("light")
        await press("ask")
        await card.get_by_text("Empty the cart?").wait_for()
        await card.get_by_role("button", name="Cancel").click()
        await soon(lambda: on_page(context, "window.said === false"), "his no")
        if not self.phone:
            await self.chat.mouse.move(200, 300)
            await self.chat.mouse.wheel(0, 120)
            await soon(lambda: on_page(context, "scrollY > 50"), "the page further down")
            await self.chat.mouse.wheel(0, -400)
            await soon(lambda: on_page(context, "scrollY === 0"), "the page further up")
        await press("buy")
        await card.get_by_text("This may buy or pay for something.").wait_for()
        self.assertTrue(await self.inside("document.activeElement.id === 'pin'"))
        await self.shot("light-pin")
        await self.chat.keyboard.press("Escape")
        await soon(lambda: self.inside("!sheet.open && !taking"), "the page again")
        await press("secret")
        await card.get_by_text("This is a password box.").wait_for()
        self.assertEqual(await on_page(context, "buy.textContent"), "Place order")
        await self.chat.keyboard.type(PIN)
        await soon(lambda: context.owner_holds(), "his control")
        await soon(lambda: self.inside("page.held && !page.light && !sheet.open"), "the page itself")
        await card.locator("#note").wait_for(state="hidden")
        await press("buy")
        await soon(lambda: on_page(context, "buy.textContent === 'Bought'"), "his click")
        await card.get_by_role("button", name="Give back").click()
        await card.get_by_role("button", name="Take control").wait_for()
        await soon(lambda: on_page(context, "innerWidth === 1280"), "the agent's size")
        await self.do("snapshot", session=s)

    async def test_full_screen_in_the_phone_app(self):
        """T3's phone app opens a new copy of the card there. He goes on with the page in it, and gives it back when he closes that."""
        s = await self.start("/")
        context, card = self.core.pool.context(f"core:t3:{s}"), await self.shown(s)
        await self.chat.evaluate("window.remounts = true")
        await card.get_by_alt_text("The page now").wait_for()
        await card.get_by_role("button", name="Full screen").first.click()  # Only to look.
        await card.locator(".full .tv").wait_for()
        await card.get_by_alt_text("The page now").wait_for()
        self.assertFalse(await self.inside("!!viewing"))
        await self.chat.evaluate("remount('inline')")
        await card.locator("html:not(.full) .tv").wait_for()
        await card.get_by_role("button", name="Take control").click()
        await card.locator("#note").wait_for(state="hidden")
        await card.locator("#hand").get_by_role("button", name="Full screen").click()
        await card.locator(".full #hand").get_by_text("You have control").wait_for()
        await card.locator("#note").wait_for(state="hidden")
        await soon(lambda: self.inside("page.light && size.h === own.h"), "the page at the size of the whole screen")
        await self.shot("full-screen")
        await self.chat.evaluate("remount('inline')")
        await card.locator("html:not(.full) .tv").get_by_role("button", name="Take control").wait_for()
        await soon(lambda: on_page(context, "innerWidth === 1280"), "the agent's size")

    async def test_where_pictures_cannot_be_drawn_the_usual_way(self):
        """An app's web view may refuse createImageBitmap, or never answer."""
        s = await self.start("/")
        for broken in ("Promise.reject(new Error('Not here <b>'))", "new Promise(() => {})"):
            with self.subTest(broken), self.assertLogs(level="WARNING") as said:
                card = await self.shown(s, first=f"window.createImageBitmap = () => {broken}")
                await card.get_by_role("button", name="Take control").click()
                await card.locator("#note").wait_for(state="hidden")
                self.assertGreater(await self.inside("screen_.width"), 300)
                self.assertTrue(await self.inside("[...pen.getImageData(0, 0, screen_.width, screen_.height).data].some((one) => one && one < 200)"))
                await card.get_by_role("button", name="Give back").click()
                await self.chat.close()
            [line] = [line for line in said.output if "a card got" in line]
            self.assertRegex(line, r"a card got \d+ pictures and drew 0: (Error: Not here bb|Error: Not here b|no answer)$")

    async def test_no_picture_comes(self):
        """It does not say Opening for ever, and nothing he cannot see is pressed."""
        s = await self.start("/")
        context, card = self.core.pool.context(f"core:t3:{s}"), await self.shown(s)
        await card.get_by_alt_text("The page now").wait_for()
        real = self.core.agents.glimpse

        async def none(id, fresh=False):
            return await (asyncio.sleep(60) if fresh else real(id))
        touched = []
        with patch.object(self.core.agents, "glimpse", none), patch.object(self.core.agents, "touch", lambda *what: touched.append(what)), self.assertLogs(level="WARNING"):
            await card.get_by_role("button", name="Take control").click()
            await card.get_by_text("Opening").wait_for()
            await card.locator("#hand").get_by_text("You have control").wait_for()
            box = await self.chat.locator("#app").bounding_box()
            await (self.chat.touchscreen.tap if self.phone else self.chat.mouse.click)(box["x"] + 60, box["y"] + 120)
            await card.get_by_text("No picture yet").wait_for()
            await self.shot("no-picture")
            self.assertEqual((touched, await self.inside("typing()")), ([], False))
        await card.get_by_role("button", name="Try again").click()
        await card.locator("#note").wait_for(state="hidden")
        await card.locator("#hand").get_by_text("You have control").wait_for()
        await soon(lambda: on_page(context, "innerWidth < 900"), "the page at this size")

    async def test_out_of_sight(self):
        """A card that nobody sees costs nothing."""
        s = await self.start("/")
        card = await self.shown(s)
        await card.get_by_alt_text("The page now").wait_for()
        viewer = next(iter(self.core.screen.viewers))
        self.assertTrue(viewer.watching)
        await self.chat.evaluate("app.before(Object.assign(document.createElement('div'), { style: 'height:4000px' })), scrollTo(0, 0)")
        await soon(lambda: not viewer.watching, "no more pictures")
        await self.chat.evaluate("scrollTo(0, 9999)")
        await soon(lambda: viewer.watching, "pictures again")

    async def test_an_approval_and_a_lost_connection(self):
        self.cuts = True
        s = await self.start("/pay")
        waiting = (await self.press(s, "Place order"))["structuredContent"]["waiting"]
        card = await self.shown(waiting, show=False)  # Its own key is good for nothing, so it asks the agent for a ticket.
        await self.unlock()
        await card.get_by_role("button", name="Yes").wait_for()
        await self.shot("approve")
        self.assertFalse(await self.inside("document.documentElement.scrollWidth > innerWidth"))
        for viewer in list(self.core.screen.viewers):
            await viewer.socket.close()
        await soon(lambda: self.core.screen.viewers, "the card again")
        await card.get_by_role("button", name="No", exact=True).wait_for()
        await asyncio.sleep(0.6)
        await card.get_by_role("button", name="No", exact=True).click()
        await card.get_by_text("You said no.").wait_for()

    async def test_without_a_pin(self):
        self.core.screen.keep("pin", "")
        s, waiting = await self.ask()
        card = await self.shown(waiting)
        await card.get_by_text("Set a PIN under Logins").wait_for()
        await self.shot("no-pin")
        await card.get_by_role("button", name="Open Core Browser").click()
        await soon(lambda: self.chat.evaluate("links.length"), "the link")
        self.assertEqual(await self.chat.evaluate("links"), [f"{self.origin}/app/#{waiting}"])

    async def test_a_page_that_goes_on_without_its_agent(self):
        """The chat's program answers nothing any more: the card is live by its own key, moves, ends and opens again."""
        self.cuts, s = True, await self.start("/")
        with patch.object(self, "use", self.gone):
            card = await self.shown(s)
            await card.get_by_alt_text("The page now").wait_for()
            await self.shot("own-key")
            await self.call("show", id=s)
            await asyncio.sleep(0.1)
            self.core.agents.fronts[s] = "a later card"
            self.core.changed()
            await card.get_by_text("This page is live further down.").wait_for()
            await soon(lambda: self.chat.evaluate("heights.at(-1) < 60"), "one line")
            await self.shot("moved")
            await card.get_by_role("button", name="Show it here").click()
            await card.get_by_alt_text("The page now").wait_for()
            await self.core.agents.stop(s, by="service")
            await card.get_by_text("This browser was closed.").wait_for()
            await self.shot("closed")
            await card.get_by_role("button", name="Open again").click()
            await card.get_by_role("button", name="Take control").wait_for()
            await card.get_by_alt_text("The page now").wait_for()
            for viewer in list(self.core.screen.viewers):
                await viewer.socket.close()
            await soon(lambda: self.core.screen.viewers, "the card again")
            await card.get_by_alt_text("The page now").wait_for()

    async def test_when_the_agent_has_gone(self):
        s, waiting = await self.ask()
        with patch.object(self, "use", self.gone):
            card = await self.shown(waiting, show=False)
            await card.get_by_text("This is in Core Browser.").wait_for()
            await self.shot("gone")
            await card.get_by_role("button", name="Open Core Browser").click()
        await soon(lambda: self.chat.evaluate("links.length"), "the link")
        self.assertEqual(await self.chat.evaluate("links"), [f"{self.origin}/app/#{waiting}"])

    async def gone(self, name, args):
        raise ConnectionError("session-stopped")


class DarkPage(Page):
    dark = True


class Computer(Page):
    phone = False


class DarkComputer(Computer):
    dark = True


if __name__ == "__main__":
    unittest.main()
