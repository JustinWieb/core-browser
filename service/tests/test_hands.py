"""His hands on an agent's page in its chat without the PIN: they do what the agent could do without asking, and nothing more."""
import asyncio
import io
import json
import time
import unittest
from unittest.mock import patch

from PIL import Image

from screen_stand import on_page, soon
from test_chat import PIN, Cards
from test_together import PASSWORD, SHOP
import hands
import screen

SPOT = "position:fixed;left:20px;top:20px;width:240px;height:60px"
COUNT = """window.hits = 0; for (const one of [document, ...Array.from(document.querySelectorAll('iframe')).map(one => one.contentDocument).filter(Boolean)])
  one.counted ||= !one.addEventListener('click', (e) => { hits++; e.preventDefault(); }, true)"""
FREE = {
    "a button": f"<button style='{SPOT}'>Add to cart</button>",
    "a link": f"<a href=/two style='{SPOT}'>Buying a teapot</a>",
    "the page itself": "<h1 style='margin-top:300px'>Teapots</h1>",
    "something to read": f"<p style='{SPOT}'>Your old teapot can be repaired by us, whatever its age, its make or its colour may be. Send it to us for free.</p>",
    "a place around long words": f"<section style='{SPOT}'><i style='display:block;height:50px'></i><p>Buy now, whatever its age, its make or its colour may be, and we will send it to you.</p></section>",
    "a label that listens": f"<label class=hears style='{SPOT}'><input type=checkbox><span>Blue</span></label>",
    "a box to tick": f"<label style='{SPOT}'><input type=checkbox><span>Subscribe to news</span></label>",
    "a frame of the same site": f"<iframe style='{SPOT};border:5px solid;padding:3px' srcdoc=\"<body style='margin:0'><button style='width:200px;height:40px'>Next</button>\"></iframe>",
}
TAKES = {
    "a button that buys": (f"<button style='{SPOT}'>Place order</button>", "buy or pay"),
    "long words": (f"<p style='{SPOT}'>Buy now, whatever its age, its make or its colour may be, with the card that we already know.</p>", "buy or pay"),
    "a place that acts": (f"<section class=hears style='{SPOT}'><i style='display:block;height:50px'></i><p>Buy now, whatever its age, its make or its colour may be, and we will send it to you.</p></section>", "buy or pay"),
    "a whole page that acts": (f"<main class=hears style='position:fixed;inset:0'><i style='display:block;height:300px'></i><p>Buy now, whatever its age, its make or its colour may be, and we will send it to you.</p></main>", "buy or pay"),
    "words that act in a label": (f"<label style='{SPOT}'><input type=checkbox><span class=hears style='display:inline-block;width:200px;height:50px'>Buy now</span></label>", "buy or pay"),
    "words that act in a button": (f"<button style='{SPOT}'>Blue <span class=hears style='position:absolute;inset:0'><i>Buy now, whatever its age, its make or its colour may be, with the card that we know</i></span></button>", "buy or pay"),
    "many controls": ("<div role=button>" * 13 + f"<b style='{SPOT}'>Next</b>" + "</div>" * 13, "Too many"),
    "its icon": (f"<button style='{SPOT}'><svg viewBox='0 0 9 9' style='width:200px;height:40px'><path d='M0 0h9v9H0z'/></svg><i style='font-size:1px'>Publish</i></button>", "publish"),
    "words that act as a button": (f"<div style='{SPOT}'>Buy now</div>", "buy or pay"),
    "words in a box that acts": (f"<div tabindex=0 role=dialog aria-label=Teapot style='{SPOT}'><div><b style='display:block;height:50px'></b><b>Send</b></div></div>", "publish"),
    "a button in a link": (f"<a href=/two style='{SPOT}'>Blue teapot <b style='position:absolute;inset:0'>Buy now</b></a>", "buy or pay"),
    "a button around a button": (f"<div role=button aria-label='Delete account' style='{SPOT}'><span role=button style='display:block;height:50px'>Next</span></div>", "account"),
    "a yes to a question": (f"<div role=dialog><h2>Delete your account?</h2><button style='{SPOT}'>Yes</button></div>", "account"),
    "a control of its own kind": (f"<x-one style='{SPOT}'></x-one>", "to itself"),
    "a place that nobody can look into": (f"<div id=hidden_ style='{SPOT}'></div>", "to itself"),
    "a button inside one": (f"<x-two style='{SPOT}'></x-two>", "buy or pay"),
    "a button around its words": (f"<x-three style='{SPOT}'><i style='display:block;height:50px'>Go on</i></x-three>", "buy or pay"),
    "a password box": (f"<input type=password style='{SPOT}'>", "password box"),
    "a file box": (f"<label style='{SPOT}'>Add a photo<input type=file hidden></label>", "file"),
    "a drawing": (f"<canvas style='{SPOT}'></canvas>", "drawing"),
    "another site's frame": (f"<iframe sandbox style='{SPOT}' srcdoc='<button>Next</button>'></iframe>", "another site"),
    "a frame drawn at another size": (f"<iframe style='{SPOT};transform:scale(.8)' srcdoc='<button>Next</button>'></iframe>", "another site"),
    "a button in a frame": (f"<iframe style='{SPOT}' srcdoc=\"<body style='margin:0'><button style='width:200px;height:50px'>Pay now</button>\"></iframe>", "buy or pay"),
    "a robot check": (f"<button style='{SPOT}'>Verify you are human</button>", "robot check"),
}
OWN = """for (const [name, mode, inside] of [['x-one', 'closed', '<button style="width:240px;height:60px">Pay now</button>'], ['x-two', 'open', '<button style="width:240px;height:60px">Pay now</button>'],
  ['x-three', 'open', '<button aria-label="Buy now" style="width:240px;height:60px"><slot></slot></button>']])
  customElements.get(name) || customElements.define(name, class extends HTMLElement { constructor() { super(); this.attachShadow({ mode }).innerHTML = inside; } });"""


class Light(Cards):

    async def begin(self, path="/", html=""):
        """A card that he took control in without the PIN."""
        s = await self.start(path)
        card, context = await self.live(s), self.at(s)
        if html:
            await on_page(context, f"document.body.innerHTML = {json.dumps(html)}")
        await card.look("s=" + s, w=400, h=500)
        await soon(lambda: card.pictures and card.last("page"), "the page")
        return s, card, context

    async def told_after(self, card, kind, **more):
        """What the card is told about one touch."""
        card.heard.clear()
        done, real = asyncio.Event(), self.core.agents.touch

        async def touch(*args):
            try:
                return await real(*args)
            finally:
                done.set()
        with patch.object(self.core.agents, "touch", touch):
            await card.send(kind, **more)
            await asyncio.wait_for(done.wait(), 9)
        await asyncio.sleep(0.05)
        return card.last("locked").get("why") or card.last("said").get("text") or ""

    async def test_a_tap_does_what_the_agent_could_do(self):
        s, card, context = await self.begin()
        await on_page(context, OWN)
        for name, html in {**FREE, **TAKES}.items():
            html, why = html if isinstance(html, tuple) else (html, "")
            with self.subTest(name):
                await on_page(context, f"(document.body.innerHTML = {json.dumps(html)}, new Promise(done => setTimeout(done, 150)))")
                await on_page(context, "window.hidden_ && (hidden_.attachShadow({ mode: 'closed' }).innerHTML = '<button style=\\'width:240px;height:60px\\'>Next</button>')")
                await on_page(context, "document.querySelectorAll('.hears').forEach(one => one.addEventListener('click', () => {}))")
                await on_page(context, COUNT)
                answer = await self.told_after(card, "tap", x=80, y=45)
                self.assertEqual((bool(answer), await on_page(context, "hits")), (bool(why), 0 if why else 1), answer)
                self.assertIn(why, answer)
        self.assertEqual(self.core.desk.asks, {})
        self.assertFalse(context.owner_holds())

    async def test_the_mouse(self):
        s, card, context = await self.begin(html=f"<button style='{SPOT}'>Add</button>")
        await on_page(context, COUNT)
        await card.send("mouse", do="down", x=80, y=45, button=0, held=1, count=1)
        self.assertEqual(await self.told_after(card, "mouse", do="up", x=82, y=46, button=0, held=0, count=1), "")
        await soon(lambda: on_page(context, "hits === 1"), "the click")
        for down, up in (((80, 45, 2), (80, 45, 2)), ((80, 45, 0), (180, 45, 0))):
            await card.send("mouse", do="down", x=down[0], y=down[1], button=down[2], held=1, count=1)
            await card.send("mouse", do="move", x=90, y=45, button=0, held=1)
            await card.send("mouse", do="up", x=up[0], y=up[1], button=up[2], held=0, count=1)
        await soon(lambda: card.last("said"), "what it takes to drag")
        self.assertIn("PIN", card.last("said")["text"])
        self.assertEqual(await on_page(context, "hits"), 1)

    async def test_typing(self):
        s, card, context = await self.begin(html="<form onsubmit='event.preventDefault(); sent.push(1)'><input id=a style='width:200px;height:40px'><input id=secret type=password><button>Search</button></form>"
                                            "<textarea id=note aria-label=Message></textarea><iframe id=other sandbox srcdoc='<input autofocus>'></iframe>")
        await on_page(context, "window.sent = []")
        self.assertEqual(await self.told_after(card, "tap", x=60, y=30), "")
        self.assertEqual(await self.told_after(card, "text", add="teapotts"), "")
        self.assertEqual(await self.told_after(card, "text", back=2, add="s"), "")
        self.assertEqual(await on_page(context, "a.value"), "teapots")
        self.assertEqual(await self.told_after(card, "key", key="Enter", keys=0), "")
        await soon(lambda: on_page(context, "sent.length === 1"), "the search")
        self.assertEqual(await self.told_after(card, "key", key="a", keys=2), "")
        self.assertEqual(await self.told_after(card, "text", add="cups"), "")
        self.assertEqual(await on_page(context, "a.value"), "cups")

        await on_page(context, "secret.focus()")
        for kind, more in (("text", {"add": "x"}), ("text", {"back": 1}), ("key", {"key": "Enter", "keys": 0}), ("key", {"key": "Delete", "keys": 0})):
            self.assertIn("password", await self.told_after(card, kind, **more))
        await on_page(context, "note.focus()")
        self.assertEqual(await self.told_after(card, "text", add="Hello"), "")
        self.assertIn("send", await self.told_after(card, "key", key="Enter", keys=0))
        self.assertIn("send", await self.told_after(card, "key", key="Enter", keys=4))
        await on_page(context, "document.body.append(Object.assign(document.createElement('div'), { id: 'shut' })), (window.inner = shut.attachShadow({ mode: 'closed' })).innerHTML = '<input>', inner.firstChild.focus()")
        self.assertIn("to itself", await self.told_after(card, "text", add="x"))
        await on_page(context, "document.activeElement.blur(), note.blur(), document.body.focus()")
        self.assertEqual(await self.told_after(card, "text", add="x"), "")
        await on_page(context, "other.focus()")
        self.assertIn("another site", await self.told_after(card, "text", add="x"))
        self.core.agents.hide(self.core.agents.live[s], PASSWORD)
        await on_page(context, f"(note.value = 'x{PASSWORD}', note.focus())")
        self.assertIn("password", await self.told_after(card, "text", back=1))
        self.assertEqual(await on_page(context, "[secret.value, note.value, sent.length].join()"), f",x{PASSWORD},1")
        self.assertIn("PIN", await self.told_after(card, "copy"))
        self.assertIn("PIN", await self.told_after(card, "copy", cut=True))
        self.assertEqual(self.core.desk.asks, {})

    async def test_menus_scrolling_and_questions(self):
        s, card, context = await self.begin(html="<select id=color><option>Red<option>Green</select><div style='height:4000px'></div>")
        [menu] = card.last("page")["fields"]
        self.assertEqual(await self.told_after(card, "choose", field=menu["menu"], option=1), "")
        self.assertEqual(await on_page(context, "color.value"), "Green")
        for _ in range(12):
            await card.send("scroll", x=100, y=200, dx=0, dy=50)
        await soon(lambda: on_page(context, "Math.round(scrollY) === 600"), "all of it")
        for ask, ok, why in (("alert('Hello')", True, ""), ("confirm('Buy it?')", False, ""), ("confirm('Buy it?')", True, "yes to a question")):
            card.heard.clear()
            await on_page(context, f"setTimeout(() => {{ window.said = {ask}; }})")
            await soon(lambda: card.last("dialog").get("text"), "the question")
            self.assertIn(why, await self.told_after(card, "dialog", ok=ok, text=""))
            self.assertEqual(bool(context.active_tab().dialog), bool(why))

    async def test_what_was_filled_in_stays_hidden(self):
        """In the names of a menu and in the page's questions, as in every answer to the agent."""
        s, card, context = await self.begin(html=f"<select><option>{'x' * 74}{PASSWORD}<option>Green</select>")
        self.assertIn("Green", json.dumps(card.last("page")))
        self.core.agents.hide(self.core.agents.live[s], PASSWORD)
        await on_page(context, f"(document.body.innerHTML += '<select><option>{PASSWORD}<option>{'x' * 74}{PASSWORD}</select>', setTimeout(() => {{ confirm('Is it {PASSWORD}?'); }}, 1500))")
        card.heard.clear()
        await soon(lambda: len(card.last("page").get("fields", ())) == 2, "both menus")
        self.assertEqual(card.last("page")["fields"][1]["options"], ["••••", "x" * 74 + "••••"])
        await soon(lambda: card.last("dialog").get("text"), "the question")
        self.assertEqual(card.last("dialog")["text"], "Is it ••••?")
        self.assertNotIn(PASSWORD[:6], json.dumps(card.heard))
        await self.told_after(card, "dialog", ok=False, text="")

    async def test_what_he_sees(self):
        """The agent's own pictures and the site's name: no title, no whole address, and nothing at all of a payment page."""
        s, card, context = await self.begin("/login?token=abc123")
        page = card.last("page")
        self.assertEqual((page["url"], page["title"], page["light"], page["logins"], page["size"]), (SHOP, "", True, [], [400, 500]))
        self.assertNotIn("abc123", json.dumps(card.heard))
        await on_page(context, "document.querySelector('[name=password]').style.cssText = 'position:fixed;inset:0;width:100vw;height:100vh'")
        for _ in range(3):  # None is made while the box moves.
            if picture := await self.core.agents.glimpse(s, fresh=True):
                break
        with Image.open(io.BytesIO(picture)) as image:
            self.assertEqual(image.size, (800, 1000))  # As sharp as his screen.
            self.assertLess(max(image.convert("L").resize((40, 25)).getdata()), 12)
        await on_page(context, "document.body.append('Card number')")
        await soon(lambda: card.last("unseen"), "no more pictures")
        count = card.pictures
        await asyncio.sleep(0.5)
        self.assertEqual(card.pictures, count)

    async def test_the_agent_waits_and_goes_on(self):
        s = await self.start("/")
        outline = await self.do("snapshot", session=s)
        ref = outline.partition("[button-")[2].partition("]")[0]
        await self.do("scroll", session=s, dy=0)
        size = await on_page(self.at(s), "[innerWidth, innerHeight].join()")
        card, context = await self.live(s), self.at(s)
        await card.look("s=" + s, w=400, h=500)
        await soon(lambda: card.last("page").get("size") == [400, 500], "his size")
        answer = await self.call("click", session=s, ref="button-" + ref)
        self.assertIn("Owner has control", answer["content"][0]["text"])
        self.assertNotEqual(await on_page(context, "document.title"), "In cart")
        await self.told_after(card, "tap", x=300, y=300)  # Nothing is there.
        await card.send("give")
        await soon(lambda: on_page(context, f"[innerWidth, innerHeight].join() === '{size}'"), "its own size")
        await soon(lambda: self.core.agents.live[s].his == 0, "its turn")
        await self.do("click", session=s, ref="button-" + ref)  # What it knew before still holds.
        self.assertEqual(await on_page(context, "document.title"), "In cart")

        for end in ("the connection", "two minutes"):
            await card.look("s=" + s, w=400, h=500)
            await soon(lambda: on_page(context, "innerWidth === 400"), "his size")
            if end == "two minutes":
                viewer = next(one for one in self.core.screen.viewers if one.lit)
                viewer.touched = time.time() - hands.HOLD - 1
                viewer.wake.set()
                await soon(lambda: card.last("gone"), "the end")
            else:
                await card.leave()
            await soon(lambda: on_page(context, f"[innerWidth, innerHeight].join() === '{size}'"), "its own size")
            await soon(lambda: self.core.agents.live[s].his == 0, "its turn")
            await self.do("snapshot", session=s)
            if end == "the connection":
                card = await self.live(s)
        self.assertEqual(self.what().count(("A chat", "took control of a page")), 3)

    async def test_requests(self):
        """A touch is a use of the page, so a request about how it was does not outlive it. One to him does."""
        s = await self.start("/pay")
        waiting = (await self.press(s, "Place order"))["structuredContent"]["waiting"]
        card, context = await self.live(s), self.at(s)
        await card.look("s=" + s, w=400, h=500)
        await soon(lambda: card.last("page"), "the page")
        await card.send("scroll", x=100, y=200, dx=0, dy=50)
        await asyncio.sleep(0.3)
        self.assertEqual(self.core.desk.asks[waiting].state, "open")
        self.assertIn("error", await card.act("answer", id=waiting, choice="yes"))
        self.assertEqual(await self.told_after(card, "tap", x=300, y=400), "")
        self.assertIn("withdrawn", await self.told(waiting))
        await card.send("give")
        await soon(lambda: self.core.agents.live[s].his == 0, "its turn")
        waiting = (await self.call("ask_owner", session=s, what="Look at it"))["structuredContent"]["waiting"]
        await card.look("s=" + s, w=400, h=500)
        await soon(lambda: self.core.agents.live[s].size, "the page")
        await self.told_after(card, "tap", x=300, y=400)
        self.assertEqual(self.core.desk.asks[waiting].state, "open")

    async def test_one_screen_at_a_time(self):
        s, card, context = await self.begin()
        second = await self.live(s)
        await second.look("s=" + s, w=400, h=500)
        await soon(lambda: card.last("taken"), "the first one's end")
        await soon(lambda: second.last("page"), "the page on the second")
        phone = await self.phone()  # Core Browser itself comes first.
        await phone.look("s=" + s)
        await soon(lambda: second.last("taken"), "the second one's end")
        await soon(lambda: phone.pictures, "the page itself")
        await second.look("s=" + s, w=400, h=500)
        await soon(lambda: second.last("locked"), "the answer")
        await phone.send("take")
        await soon(context.owner_holds, "his control")
        await phone.send("give")
        await soon(lambda: not context.owner_holds(), "the end of that")
        await phone.leave()
        self.phones.remove(phone)

        # With the PIN the card goes on with the page itself.
        card = await self.live(s)
        await card.look("s=" + s, w=400, h=500)
        await soon(lambda: card.last("page").get("light"), "the page")
        self.assertNotIn("error", await card.act("unlock", pin=PIN))
        await card.look("s=" + s, w=400, h=500)
        await soon(lambda: card.last("page") and "light" not in card.last("page"), "the page itself")
        await card.send("take")
        await soon(context.owner_holds, "his control again")

    async def test_all_agents_stopped(self):
        s, card, context = await self.begin(html=f"<button style='{SPOT}'>Add</button>")
        await on_page(context, COUNT)
        await self.core.agents.stop_all(by="Owner")
        await card.send("tap", x=80, y=45)
        await asyncio.sleep(0.5)
        self.assertEqual(await on_page(context, "hits"), 0)
        card.heard.clear()
        await card.send("open", view="s=" + s)
        self.assertIn("stopped", (await soon(lambda: card.last("locked"), "the answer"))["why"])


if __name__ == "__main__":
    unittest.main()
