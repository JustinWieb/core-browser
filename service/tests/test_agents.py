"""Sessions, tools, requests to Owner, keys and MCP, with real Chrome on local pages.

The https sites here do not exist: the test answers their requests inside Chrome. Blank browsers use a real
local server through dev_hosts. Passkeys are in test_passkeys.py and test_together.py.
"""
import asyncio
import base64
import contextlib
import json
import logging
import subprocess
import os
import random
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import aiohttp
from aiohttp import web

HERE = Path(__file__).resolve().parents[1]
ENGINE = Path(os.environ.get("FB_ENGINE", Path(__file__).resolve().parents[2] / "engine"))
os.environ["CT_BROWSER_HEADLESS"] = "1"
sys.path.insert(0, str(HERE))
from shared import Config, make_core  # noqa: E402

import agents  # noqa: E402  After shared.py has put the engine on the path.
import connect  # noqa: E402
import logins  # noqa: E402
import sites  # noqa: E402
import tools  # noqa: E402

PASSWORD, CODE, KEY = "hunter2-Secret-Pw", "428157", "a-key-never-shown"
SHOP, BANK = "https://shop.example.com", "https://secure.chase.com"
LOGIN = '<form method=post action=/session><input name=email type=email aria-label=Email><input name=password type=password><button>Sign in</button></form>'
PAGES = {
    "/": "<title>Shop</title><h1>Teapots</h1><p>A blue teapot for two.</p><a href=/about>About us</a>"
         "<form action=/search><input name=q type=search aria-label=Search><button>Go</button></form>"
         "<select aria-label=Color onchange=\"document.title=this.value\"><option>Blue</option><option>Red</option></select>"
         "<button type=button onclick=\"document.title='In cart'\">Add to cart</button><div style=height:2000px></div>",
    "/about": "<title>About</title><h1>About</h1><p>We make teapots.</p>",
    "/search": "<title>Results</title><h1>Results</h1><p>One teapot found.</p>",
    "/order": "<title>Review</title><h1>Your order</h1><form method=post action=/ordered><input name=note aria-label=Note><button id=buy>Place order</button></form>"
              "<a href=/about>Terms</a>",
    "/ordered": "<title>Thanks</title><h1>Order placed</h1>",
    "/two": "<title>Two</title><h1>Teapots</h1><button onclick=\"fetch('/ordered',{method:'POST',body:'blue'})\">Buy now</button>"
            "<button onclick=\"fetch('/ordered',{method:'POST',body:'red'})\">Buy now</button><input aria-label=Quantity>",
    "/live": "<title>Live</title><input type=search aria-label=Find oninput=\"history.replaceState({},'','?q='+this.value)\">"
             "<a href=/about target=_blank>Read more</a>",
    "/chat": "<title>Chat</title><h1>Team</h1><div id=log></div><div contenteditable=true role=textbox aria-label='Write to the team' style='width:300px;height:60px;border:1px solid'></div>"
             "<script>document.querySelector('[contenteditable]').addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();"
             "fetch('/sent',{method:'POST',body:e.target.innerText});log.textContent='Sent: '+e.target.innerText;e.target.textContent=''}})</script>",
    "/team": "<title>Team</title><h1>Team</h1><p id=clock>Offer ends in 09:58</p><p>Total: <b id=sum>$20.00</b></p><section><p id=to>To: Anna</p>"
             "<textarea aria-label='Write to the team' style='width:320px;height:70px'></textarea><p id=kept>Saving...</p>"
             "<button onclick=\"fetch('/sent',{method:'POST',body:document.querySelector('textarea').value})\">Post to team</button>"
             "<button onclick=\"fetch('/ordered',{method:'POST',body:sum.textContent})\">Buy now</button></section>",
    "/sent": "ok", "/session": "<title>Welcome</title><h1>Welcome back</h1>",
    "/ask": "<title>Ask</title><h1>Ask</h1><button onclick=\"document.title=confirm('Remove all teapots?')?'Removed':'Kept'\">Tidy up</button>",
    "/login": "<title>Sign in</title><h1>Sign in</h1>" + LOGIN,
    "/login/name": "<title>Sign in</title><form method=post action=/login/password><input name=email type=email aria-label=Email><button>Next</button></form>",
    "/login/password": "<title>Password</title><form method=post action=/session><input name=password type=password><button>Sign in</button></form>",
    "/code": "<title>Code</title><h1>Enter the code</h1>" + "".join(f"<input maxlength=1 class=box aria-label='Digit {n}'>" for n in range(1, 7))
             + "<script>const all=[...document.querySelectorAll('.box')];all.forEach((one,at)=>one.addEventListener('input',()=>{all[at+1]?.focus();"
             "if(all.every(it=>it.value))fetch('/coded',{method:'POST',body:all.map(it=>it.value).join('')})}))</script>",
    "/coded": "ok",
    "/join": "<title>Join</title><h1>Create your account</h1><form method=post action=/session><input name=email type=email aria-label=Email>"
             "<input name=new type=password aria-label='New password'><input name=again type=password aria-label='Repeat password'><button>Create account</button></form>",
    "/show": "<title>Sign in</title><h1>Sign in</h1><form method=post action=/session><input name=email type=email aria-label=Email><input name=k id=k type=password aria-label=Key>"
             "<button type=button onclick=\"k.type='text'\">Reveal</button><button type=button onclick=\"document.title=out.textContent='You typed '+k.value;"
             "history.replaceState({},'','?k='+encodeURIComponent(k.value))\">Repeat</button><button>Sign in</button></form><p id=out></p>",
    "/robot": "<title>Just a moment...</title><h1>Verify you are human by completing the action below.</h1><div id=challenge-stage></div><button>Verify you are human</button>",
    "/files": "<title>Files</title><h1>Files</h1><form method=post action=/session enctype=multipart/form-data><input type=file name=doc aria-label=Resume "
              "onchange=\"document.title=this.files[0].name+' '+this.files[0].size\"><button>Upload</button></form><a href='/report.csv' download>Download report</a>",
    "/leak": "<title>Leak</title><h1>Leak</h1><a id=out href='{dev}/private'>Preview</a><img src='{dev}/pixel'><script>fetch('{dev}/fetched',{mode:'no-cors'}).catch(()=>{});"
             "try{new WebSocket('{dev}/socket'.replace('http','ws'))}catch(e){}</script>",
    "/pop": "<title>Pop</title><button onclick=\"window.open('about:blank').eval(`setTimeout(()=>{fetch('{dev}/popped',{mode:'no-cors'}).catch(()=>{});"
            "try{new WebSocket('{dev}/pop-socket'.replace('http','ws'))}catch(e){}},1200)`);location='about:blank'\">Pop up</button>",
    "/odd": "<title>Review</title><h1>Your order</h1><shop-buy></shop-buy><shop-shut></shop-shut><div tabindex=0 id=d>Publish now</div><div tabindex=0>Show sizes</div>"
            "<form method=post action=/ordered><label><input type=checkbox name=terms value=yes>I agree</label><button>Place order</button></form><script>"
            "for(const [name,mode] of [['shop-buy','open'],['shop-shut','closed']])customElements.define(name,class extends HTMLElement{connectedCallback(){"
            "const r=this.attachShadow({mode});r.innerHTML='<button>Place order</button>';r.querySelector('button').onclick=()=>fetch('/ordered',{method:'POST',body:name})}});"
            "d.onkeydown=e=>{if(e.key==='Enter')fetch('/ordered',{method:'POST',body:'published'})}</script>",
    "/photo-now": "<title>Create</title><h1>Create</h1><input type=file aria-label=Photo onchange=\"window.f=this.files[0].name;this.value='';p.textContent='Photo ready'\"><p id=p></p>"
                  "<button type=button onmouseenter=\"this.textContent='Submit now'\" onclick=\"fetch('/ordered',{method:'post',body:'f'})\">now</button>",
    "/photo": "<title>Create</title><h1>Create</h1><input type=file aria-label=Photo onchange=\"window.f=this.files[0].name;this.value='';p.textContent='Photo ready'\"><p id=p></p>"
              "<button onclick=\"fetch('/ordered',{method:'POST',body:'photo '+window.f})\">Share</button>",
    "/icon": "<title>Chat</title><h1>Anna</h1><div contenteditable=true role=textbox aria-label=Notes id=m style='width:200px;height:40px;border:1px solid'></div>"
             "<button class='btn-icon btn-close'><svg width=20 height=20><rect width=20 height=20 /></svg></button>"
             "<button class='x1' onclick=\"fetch('/ordered',{method:'POST',body:m.innerText})\"><svg width=20 height=20><rect width=20 height=20 /></svg></button>",
    "/part": "<title>Find</title><h1>Find</h1><input name=q aria-label='Product name'><input name=n type=number aria-label=Amount>",
    "/icons": "<title>Icons</title><h1>Tools</h1><button onclick=\"document.title='Zoomed'\"><svg width=20 height=20><title>Zoom in</title><rect width=20 height=20 /></svg></button>",
}
PAGES |= {  # Like TikTok's: the list is a frame's own, and its rows are only what a click on them does.
    "/unread": "<title>Unread</title><style>.row{height:160px;cursor:pointer}</style><div class=row onmouseenter=\"document.querySelector('i')?.remove()\" onclick=\"document.title='Opened'\"><p>Person 1</p><p>sent you a message</p><i>2 unread</i></div>"
               "<div class=row onmouseenter=\"this.textContent='Something else'\" onclick=\"document.title='Wrong'\">Person 2</div>",
    "/walled": "<title>Walled</title><script>document.cookie='datadome=secret-value'</script><h1>Walled</h1>",
    "/inbox": "<title>Inbox</title><h1>Messages</h1><iframe src=/inbox-list style='position:absolute;left:220px;top:120px;width:500px;height:420px;border:3px solid'></iframe>",
    "/inbox-list": "<style>body{margin:0}.list{height:400px;overflow:auto}.row{height:60px;cursor:pointer;position:relative}button{position:absolute;left:35%;width:30%;height:60px}</style><div class=list>"
                   + "".join(f"<div class=row onclick=\"parent.document.title=event.target.tagName+' {n}'\"><p>Person {n} sent you a rather long message about teapots</p><button>Delete</button></div>" for n in range(60)) + "</div>",
}
OVER = "position:fixed;left:15%;top:15%;width:70%;height:70%;background:#fff;z-index:99"
STORY = "<h1>Teapots</h1><p>" + "A blue teapot for two. " * 30 + "</p>"
def covered(inside: str, title="Shop", more=""):  # noqa: E302
    return f"<title>{title}</title><body style='overflow:hidden'>{STORY}<div id=over style='{OVER}'>{inside}</div>{more}</body>"
GONE = "onclick=\"document.title='Closed';this.closest('#over').remove()\""
PAGES |= {
    "/over/app": covered(f"<button class=modal-x-icon {GONE}><svg width=20 height=20><rect width=20 height=20 /></svg></button><h2>Take our teapots with you</h2><p>Get the app on Google Play</p>"),
    "/over/late": f"<title>Shop</title>{STORY}<script>setTimeout(()=>document.body.insertAdjacentHTML('beforeend',`<div id=over style='{OVER}'>Join our newsletter<button {GONE}>No thanks</button></div>`),1500)</script>",
    "/over/cookies": covered("<p>We use cookies.</p><button onclick=\"document.title='Accepted'\">Accept all</button><button onclick=\"document.title='Refused';over.remove()\">Reject all</button>"),
    "/over/terms": covered("<p>We changed our Terms of Use and Privacy Policy. By continuing, you agree.</p><button onclick=\"document.title='Agreed'\">Continue</button>"
                           "<button onclick=\"document.title='Left'\">Decline</button>"),
    "/over/consent": f"<title>Shop</title>{STORY}<div id=onetrust-consent-sdk><div role=dialog style='position:fixed;left:0;bottom:0;width:100%;height:160px;background:#fff'>"
                     "By continuing, you agree to our Terms and Privacy Policy.<button onclick=\"document.title='Agreed'\">Continue</button></div></div>",
    "/over/bar": f"<title>Shop</title>{STORY}<aside id=over style='position:fixed;left:0;bottom:0;width:100%;height:50%;background:#ff0'><p>Our fundraiser ends soon</p>"
                 "<button onclick=\"over.style.height='40px';document.title='Closed'\">Collapse banner</button></aside>",
    "/over/member": covered(f"<div role=dialog aria-label='Sign in'><button aria-label='Dismiss sign-in info.' {GONE}>x</button><p>Sign in, save money</p><button>Sign in or register</button></div>"),
    "/over/long": covered("<button onclick=\"document.title='Refused';over.remove()\">Reject all cookies</button><button>Accept</button><p>" + "Our partners store cookies. Subscribers see less of them. " * 90 + "</p>"),
    "/over/frame": covered("<iframe title='SP Consent Message' src='data:text/html,Agree or pay' style='width:100%;height:100%'></iframe>").replace("left:15%;top:15%;width:70%;height:70%", "inset:0"),
    "/over/go": covered("<p>We use cookies.</p><button onclick=\"document.title='Went on'\">Continue to site</button>"),
    "/over/implied": covered("<p>By closing this message you accept our cookies.</p><button onclick=\"document.title='Agreed'\">Close</button>"),
    "/over/signin": covered("<div role=dialog><h2>Welcome back</h2><p>New sign-in from Berlin. Was this you?</p><button onclick=\"document.title='Pressed'\">Dismiss</button></div>"),
    "/over/no": covered("<div role=dialog><h2>Get notifications</h2><button onclick=\"document.title='Pressed'\">No, I want to close my account</button><button onclick=\"document.title='Pressed'\">Dismiss request</button></div>"),
    "/over/post": covered("<div role=dialog><h2>Join our newsletter</h2><form method=post action=/ordered><button>Close</button></form></div>"),
    # The icon is what looks like an X, and the button around it sends the form.
    "/over/icon": covered("<div role=dialog><h2>Join our newsletter</h2><form action=/ordered><button><svg class=close-icon width=20 height=20><rect width=20 height=20 /></svg></button></form></div>"),
    "/over/shuts": covered("<div role=dialog><h2>Join our newsletter</h2><p>By closing this window you agree to get it.</p><button onclick=\"document.title='Agreed'\">Close</button></div>"),
    "/over/script": covered(f"<div role=dialog><h2>Join our newsletter</h2><p>By clicking Subscribe you agree to our terms.</p><form><button onclick=\"event.preventDefault();document.title='Closed';this.closest('#over').remove()\"><svg class=close-icon width=20 height=20><rect width=20 height=20 /></svg></button></form></div>"),
    "/over/puzzle": covered(f"<div role=dialog><h2>Can you solve this challenge?</h2><p>Welcome</p><button {GONE}>Close</button></div>"),
    "/over/age": covered("<p>Are you 21 years or older? We use cookies.</p><button onclick=\"document.title='Said yes'\">Yes</button><button onclick=\"document.title='Said no'\">Close</button>"),
    "/over/wall": covered("<h2>Subscribe to continue reading</h2><p>See our Privacy Policy.</p><a href=/about>Subscribe</a>"),
    "/over/place": covered(f"<div role=dialog><h1>Blue Teapot House</h1><p>Get directions in our app</p><button aria-label=Close {GONE}>x</button></div>", "Blue Teapot House - Maps"),
    "/over/unsaved": covered(f"<div role=dialog><h2>Discard your draft?</h2><p>Sign up to keep it.</p><button {GONE}>Close</button></div>"),
    "/over/bank": covered(f"<div role=dialog><h2>Welcome to our app</h2><button {GONE}>Close</button></div>"),
    "/over/side": f"<title>Shop</title>{STORY}<div id=over style='position:fixed;left:0;top:0;width:260px;height:100%;background:#eee'>Notifications<button {GONE}>Close</button></div>",
    "/over/mine": f"<title>Shop</title>{STORY}<button onclick=\"document.body.insertAdjacentHTML('beforeend',document.querySelector('template').innerHTML)\">Newsletter</button>"
                  f"<template><div id=over style='{OVER}'><h2>Join our newsletter</h2><button {GONE}>Close</button></div></template>",
    "/over/shadow": f"<title>Shop</title>{STORY}<shop-offer></shop-offer><script>customElements.define('shop-offer',class extends HTMLElement{{connectedCallback(){{const r=this.attachShadow({{mode:'open'}});"
                    f"r.innerHTML=`<div role=dialog style='{OVER}'><h2>10% off</h2><button aria-label='Close dialog'>x</button></div>`;r.querySelector('button').onclick=()=>{{document.title='Closed';this.remove()}}}}}})</script>",
}


class Case(unittest.IsolatedAsyncioTestCase):
    """A service with throwaway state, a local preview server and pretend https sites."""
    HOSTS = {"shop.example.com", "www.shop.example.com", "secure.chase.com"}

    async def asyncSetUp(self):
        import warnings
        warnings.simplefilter("ignore", ResourceWarning)
        logging.getLogger("ct_browser").setLevel(logging.CRITICAL)
        self.folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.previews, self.posted, self.replies = [], [], []
        site = web.Application()
        site.router.add_route("*", "/{path:.*}", self.preview)
        self.runner = web.AppRunner(site, shutdown_timeout=0.1)
        await self.runner.setup()
        listener = web.TCPSite(self.runner, "127.0.0.1", 0)
        await listener.start()
        self.port = listener._server.sockets[0].getsockname()[1]
        self.dev = f"http://127.0.0.1:{self.port}"
        self.records = []
        self.catch = logging.Handler()
        self.catch.emit = lambda record: self.records.append(record.getMessage() + str(record.exc_info or ""))
        logging.getLogger().addHandler(self.catch)
        self.core = self.build()
        self.key = self.core.agents.keys.add("claude")
        self.pretend()

    async def preview(self, request):
        self.previews.append(request.path)
        if request.path == "/away":
            raise web.HTTPFound(f"http://127.0.0.1:{self.other_port()}/hidden")
        live = f"<script>new WebSocket('ws://127.0.0.1:{self.port}/live-socket');fetch('/live-data')</script>" if request.path == "/live" else ""
        if request.path == "/framed":  # Goes on working once the public page in it has loaded.
            live = f"""<iframe src='{SHOP}/leak' onload="new WebSocket('ws://127.0.0.1:{self.port}/framed-socket');fetch('/framed-data');
                       fetch('{SHOP}/jump').catch(()=>fetch('/jumped'))"></iframe>"""
        if request.path == "/shop":
            live = f"""<form method=post action=/two><textarea name=note>Hello</textarea><button>Place order</button></form>
                       <button onclick="if(confirm('Delete it?'))fetch('/deleted')">Delete account</button>
                       <form method=post action='{SHOP}/ordered'><button>Pay now</button></form>
                       <form method=post action=/two><button formaction='{SHOP}/ordered'>Buy now</button></form>
                       <form method=post action=/two><input aria-label=Code><button formaction='{SHOP}/ordered'>Subscribe now</button></form>
                       <form action=/two><a href='{SHOP}/ordered'><span role=button tabindex=0>Rent now</span></a></form>
                       <svg width=90 height=30><a xlink:href='{SHOP}/ordered'><text y=20 role=button tabindex=0>Book now</text></a></svg>
                       <iframe src=/based></iframe>"""
        if request.path == "/based":
            return web.Response(text=f"<base href='{SHOP}'><form method=post action=/ordered><button>Hire now</button></form>", content_type="text/html")
        return web.Response(text=f"<title>Preview</title><h1>My preview</h1><a href=/two>Two</a>{live}", content_type="text/html")

    def other_port(self):
        return 1 if self.port != 1 else 2

    def build(self):
        core = make_core(Config(state=Path(self.folder.name) / "state", engine=ENGINE, dev_hosts=(f"127.0.0.1:{self.port}",), origin="https://screen.example"))
        core.logins = logins.Logins(core.config.state / "logins", core.history, core.changed)
        core.desk = agents.Desk(core)
        core.pool = agents.make_pool(core)
        core.agents = agents.Agents(core)
        return core

    def pretend(self):
        import ct_browser
        import ct_browser_tools
        test, judge, public = self, ct_browser.ChatBrowser._judge_request, ct_browser.ChatBrowser.host_is_public

        async def answer(browser, params, session, tab=None):
            asked = params["request"]
            url = urlsplit(asked["url"])
            if url.hostname not in test.HOSTS:
                return await judge(browser, params, session, tab)
            if asked["method"] == "POST":
                body = asked.get("postData") or "".join(base64.b64decode(one.get("bytes", "")).decode("latin1") for one in asked.get("postDataEntries", []))
                test.posted.append((url.path, body))
            headers, page = [{"name": "Content-Type", "value": "text/html; charset=utf-8"}], PAGES.get(url.path, "<title>Nothing</title>")
            if url.path == "/report.csv":
                headers, page = [{"name": "Content-Type", "value": "text/csv"}, {"name": "Content-Disposition", "value": "attachment; filename=report.csv"}], "a,b\n1,2\n"
            if url.path == "/jump":
                headers = [{"name": "Location", "value": test.dev + "/landed"}, {"name": "Access-Control-Allow-Origin", "value": "*"}]
            page = page.replace("{dev}", test.dev)
            browser.fire("Fetch.fulfillRequest", {"requestId": params["requestId"], "responseCode": 302 if url.path == "/jump" else 200, "responseHeaders": headers,
                                                  "body": base64.b64encode(page.encode()).decode()}, session=session)

        async def known(browser, host):
            return host in test.HOSTS or await public(browser, host)
        for what in (patch.object(ct_browser.ChatBrowser, "_judge_request", answer), patch.object(ct_browser.ChatBrowser, "host_is_public", known),
                     patch.object(ct_browser_tools, "LOAD_SETTLE_S", 0.3)):
            what.start()
            self.addCleanup(what.stop)

    async def shut(self, core):
        await core.agents.close()
        await core.pool.stop()
        for instance in core.pool.instances.values():
            instance.activity.db.close()
        core.pool.db.close()
        core.db.close()

    async def asyncTearDown(self):
        logging.getLogger().removeHandler(self.catch)
        await self.shut(self.core)
        await self.runner.cleanup()
        self.folder.cleanup()

    async def restart(self):
        await self.shut(self.core)
        self.core = self.build()

    # -- acting as an agent, and as Owner --

    async def raw(self, tool, client="claude", **args):
        answer = await self.core.agents.call(client, tool, args)
        self.replies.append(json.dumps(answer, ensure_ascii=False))
        return answer

    async def do(self, tool, client="claude", **args):
        """The text of an answer that worked."""
        answer = await self.raw(tool, client, **args)
        self.assertFalse(answer.get("isError"), answer)
        return answer["content"][-1]["text"]

    async def refused(self, tool, client="claude", **args):
        answer = await self.raw(tool, client, **args)
        self.assertTrue(answer.get("isError"), answer)
        return answer["content"][0]["text"]

    async def start(self, url=None, client="claude", **args):
        answer = await self.raw("start", client, purpose="A test", **({"url": url} if url else {}), **args)
        self.assertFalse(answer.get("isError"), answer)
        return answer["structuredContent"]["session"]

    async def ref(self, session, named, client="claude"):
        outline = await self.do("snapshot", client, session=session)
        line = next((line for line in outline.splitlines() if named in line and "[" in line), None)
        self.assertIsNotNone(line, f"{named} is not in:\n{outline}")
        return line.partition("[")[2].partition("]")[0]

    async def click(self, session, named):
        return await self.raw("click", session=session, ref=await self.ref(session, named))

    def waiting(self, answer):
        self.assertIn("Waiting for Owner", answer["content"][0]["text"], answer)
        return answer["structuredContent"]["waiting"]

    async def owner(self, answer, choice, data=None):
        """Answers a request and gives what the agent then gets."""
        id = self.waiting(answer)
        self.core.desk.answer(id, choice, data)
        done = await self.raw("waiting", id=id, seconds=40)
        self.assertNotIn("structuredContent", done, done)
        return done["content"][0]["text"]

    async def reload(self, session):
        browser = self.core.pool.instance(session)
        [context] = browser.contexts.values()
        await browser.send("Runtime.evaluate", {"expression": "location.reload()"}, session=context.active_tab().session_id)

    def title(self, session):
        return next(one["title"] for one in self.core.agents.sessions() if one["id"] == session)

    async def until(self, true, seconds=5):
        end = time.time() + seconds
        while not true() and time.time() < end:
            await asyncio.sleep(0.05)
        self.assertTrue(true())

    def assertNothingLeaked(self, *values):
        everywhere = "\n".join(self.replies + self.records + [json.dumps(self.core.history.entries(limit=200))])
        for path in (self.core.config.state / "service.sqlite", self.core.config.state / "service.sqlite-wal"):
            everywhere += path.read_bytes().decode("latin1") if path.exists() else ""
        for value in values:
            self.assertNotIn(value, everywhere)


class Pages(Case):
    async def test_reading_and_ordinary_actions_need_nobody(self):
        s = await self.start(SHOP + "/")
        outline = await self.do("snapshot", session=s)
        self.assertIn("Teapots", outline)
        self.assertIn("blue teapot", await self.do("read", session=s))
        look = await self.raw("look", session=s)
        self.assertTrue(base64.b64decode(look["content"][0]["data"]).startswith(b"\xff\xd8\xff"))
        await self.do("select", session=s, ref=await self.ref(s, "Color"), label="Red")
        await self.click(s, "Add to cart")
        self.assertIn("title: In cart", await self.do("snapshot", session=s))
        await self.do("hover", session=s, ref=await self.ref(s, "About us"))
        await self.do("scroll", session=s, dy=300)
        await self.do("press", session=s, key="Home")
        self.assertIn("Done", await self.do("type", session=s, ref=await self.ref(s, "Search"), text="blue teapot", submit=True))
        self.assertIn("is on the page", await self.do("wait", session=s, text="One teapot found"))
        await self.do("back", session=s)
        self.assertIn("1. ", await self.do("tabs", session=s, action="list"))
        await self.click(s, "About us")
        self.assertIn("We make teapots", await self.do("read", session=s))
        self.assertEqual(self.core.desk.asks, {})
        for reply in self.replies:
            for word in ("browser_", "Take control", "check_look", "hold"):
                self.assertNotIn(word, reply)

    async def title(self, s) -> str:
        return self.core.pool.context(f"core:claude:{s}").state()["title"]

    async def test_what_a_site_puts_over_its_page_is_closed(self):
        s = await self.start()
        for path, said, title in (("app", "Closed what the site had put over the page: “Take our teapots with you”.", "Closed"), ("shadow", "“10% off”", "Closed"),
                                  ("cookies", "“We use cookies.", "Refused"), ("terms", "“We changed our Terms of Use", "Shop"),
                                  ("consent", "“By continuing, you agree", "Shop"), ("bar", "“Our fundraiser", "Closed"), ("member", "“Sign in, save money", "Closed"),
                                  ("long", "“Reject all cookies", "Refused"), ("go", "“We use cookies.", "Shop"), ("script", "“Join our newsletter”", "Closed"),
                                  ("implied", "“By closing this message", "Shop")):
            with self.subTest(path):
                self.assertIn(said, await self.do("open", session=s, url=f"{SHOP}/over/{path}"))
                outline = await self.do("snapshot", session=s)
                self.assertIn(f"title: {title}", outline)
                self.assertNotIn("covers the page", outline)
                self.assertNotIn("Closed what", outline)
                for one in ("Continue", "Accept", "Close dialog", "Get the app"):
                    self.assertNotIn(one, outline)
                self.assertEqual(await self.core.pool.context(f"core:claude:{s}").agent_eval("getComputedStyle(document.body).overflowY") if path == "terms" else "auto", "auto")

    async def test_a_late_one_is_closed_before_the_next_look(self):
        s = await self.start(SHOP + "/over/late")
        await asyncio.sleep(1.8)
        look = await self.raw("look", session=s)
        self.assertIn("Closed what the site had put over the page: “Join our newsletter", look["content"][1]["text"])
        self.assertIn("title: Closed", await self.do("snapshot", session=s))

    async def test_what_is_not_an_offer_stays(self):
        s = await self.start()
        for path, told in (("age", "“Are you 21"), ("wall", "“Subscribe to continue"), ("frame", "“a privacy notice”"), ("signin", "“Welcome back”"), ("no", "“Get notifications”"),
                           ("post", "“Join our newsletter”"), ("icon", "“Join our newsletter”"), ("shuts", "“Join our newsletter”"), ("place", ""), ("unsaved", "“Discard your draft?”"), ("side", "")):
            with self.subTest(path):
                await self.do("open", session=s, url=f"{SHOP}/over/{path}")
                outline = await self.do("snapshot", session=s)
                self.assertNotIn("Closed what", outline)
                self.assertRegex(outline, "title: (Shop|Blue Teapot House)")
                self.assertIn(f"Something covers the page: {told}", outline) if told else self.assertNotIn("covers the page", outline)
        self.assertIn("call ask_owner", await self.do("open", session=s, url=SHOP + "/over/puzzle"))
        self.assertIn("title: Shop", await self.do("snapshot", session=s))
        self.assertIn("covers the page: “Welcome to our app”", await self.do("open", session=s, url=BANK + "/over/bank"))
        self.assertIn("Close", await self.do("snapshot", session=s))

    async def test_what_the_agent_or_owner_opened_stays(self):
        s = await self.start(SHOP + "/over/mine")
        await self.click(s, "Newsletter")
        self.assertIn("covers the page: “Join our newsletter”", await self.do("snapshot", session=s))
        await self.click(s, "Close")
        self.assertNotIn("covers the page", await self.do("snapshot", session=s))
        await self.do("open", session=s, url=SHOP + "/over/late")
        self.core.agents.hand(self.core.pool.context(f"core:claude:{s}"))  # Owner touched it.
        await asyncio.sleep(1.8)
        self.assertIn("covers the page: “Join our newsletter", await self.do("snapshot", session=s))
        await self.do("open", session=s, url=SHOP + "/over/late")  # A new page starts over.
        await asyncio.sleep(1.8)
        self.assertIn("Closed what", await self.do("read", session=s))

    async def test_a_page_owner_is_asked_about_is_left_alone(self):
        other = await self.start(SHOP + "/over/late")  # The same site in the same profile.
        s = await self.start(SHOP + "/order")
        await self.click(s, "Place order")
        context = self.core.pool.context(f"core:claude:{s}")
        await context.agent_eval(f"document.body.insertAdjacentHTML('beforeend',`{STORY}<div id=over style='{OVER}'>Join our newsletter<button {GONE}>Close</button></div>`)")
        self.assertNotIn("Closed what", await self.do("snapshot", session=s))
        await asyncio.sleep(1)
        self.assertNotIn("Closed what", await self.do("snapshot", session=other))
        self.assertEqual(len(self.core.desk.asks), 1)
        self.assertEqual(next(iter(self.core.desk.asks.values())).state, "open")

    async def test_a_hidden_value_is_not_cut_in_the_name_of_a_pop_up(self):
        s = await self.start(SHOP + "/")
        self.core.agents.hide(self.core.pool.context(f"core:claude:{s}"), PASSWORD)
        context = self.core.pool.context(f"core:claude:{s}")
        await context.agent_eval(f"document.body.insertAdjacentHTML('beforeend',`{STORY}<div id=over style='{OVER}'><h2>{'Join our newsletter ' * 3}{PASSWORD}</h2><button {GONE}>Close</button></div>`)")
        outline = await self.do("snapshot", session=s)
        self.assertIn("Closed what", outline)
        self.assertNotIn(PASSWORD[:6], outline)

    async def test_answers_say_what_happened(self):
        s = await self.start(SHOP + "/")
        self.assertIn("The options are: Blue, Red.", await self.refused("select", session=s, ref=await self.ref(s, "Color"), label="Green"))
        self.assertIn(f"The page is {SHOP}/about", (await self.click(s, "About us"))["content"][0]["text"])
        await self.do("open", session=s, url=SHOP + "/order")
        self.assertIn("The field has that text now", await self.do("type", session=s, ref=await self.ref(s, "Note"), text="Ring twice"))
        await self.do("open", session=s, url=SHOP + "/ask")
        self.assertIn("The page asks: “Remove all teapots?” Answer it with dialog.", (await self.click(s, "Tidy up"))["content"][0]["text"])
        await self.do("dialog", session=s, accept=False)
        await self.do("open", session=s, url=SHOP + "/live")
        self.assertIn("The text was typed, but the page changed", await self.refused("type", session=s, ref=await self.ref(s, "Find"), text="tea", submit=True))
        await self.click(s, "Read more")
        self.assertIn("2. ", await self.do("tabs", session=s, action="list"))

    async def test_a_robot_check_goes_to_owner(self):
        s = await self.start()
        self.assertIn("ask_owner", await self.refused("open", session=s, url=SHOP + "/robot"))
        outline = await self.do("snapshot", session=s)
        self.assertIn("call ask_owner", outline)
        ref = next(line for line in outline.splitlines() if line.startswith("button")).partition("[")[2].partition("]")[0]
        for tool, args in (("click", {"ref": ref}), ("press", {"key": "Enter"}), ("press", {"key": "Space"})):
            self.assertIn("robot check", await self.refused(tool, session=s, **args))
        asked = await self.raw("ask_owner", session=s, what="Pass the check")
        [shown] = self.core.desk.open()
        self.assertEqual((shown["kind"], shown["choices"], shown["title"], shown["client"]), ("help", ["done", "cant"], "Pass the check", "claude"))
        self.assertIn("Owner says it is done", await self.owner(asked, "done"))
        for reply in self.replies:
            for word in ("browser_", "Take control", "check_look", "Press & Hold"):
                self.assertNotIn(word, reply)

    async def test_owners_hand_wins(self):
        s = await self.start(SHOP + "/")
        ref = await self.ref(s, "Add to cart")
        context = self.core.pool.context(f"core:claude:{s}")
        await context.take_control_safely("owner")
        self.assertIn("Owner has control", await self.refused("click", session=s, ref=ref))
        self.assertTrue(self.core.agents.sessions()[0]["controlled"])
        context.release_control()
        await self.do("click", session=s, ref=ref)

    async def test_question_boxes(self):
        s = await self.start(SHOP + "/ask")
        await self.click(s, "Tidy up")
        self.assertIn("Remove all teapots?", await self.do("snapshot", session=s))
        self.assertIn("paused under this confirm", await self.refused("read", session=s))
        await self.do("dialog", session=s, accept=False)
        self.assertIn("title: Kept", await self.do("snapshot", session=s))
        await self.click(s, "Tidy up")
        asked = await self.raw("dialog", session=s, accept=True)
        self.assertIn("Remove all teapots?", self.core.desk.open()[0]["title"])
        self.assertIn("Accepted", await self.owner(asked, "yes"))
        self.assertIn("title: Removed", await self.do("snapshot", session=s))

    async def test_files_go_in_and_out(self):
        s = await self.start(SHOP + "/files")
        kept = self.core.agents.files.add("claude", "cv.txt", b"hello there")
        self.assertIn("cv.txt", await self.do("upload", session=s, ref=await self.ref(s, "Resume"), file=kept["id"]))
        self.assertIn("title: cv.txt 11", await self.do("snapshot", session=s))
        sending = await self.click(s, "Upload")  # The form now carries a file.
        self.waiting(sending)
        saved = await self.raw("download", session=s, ref=await self.ref(s, "Download report"))
        about, data = self.core.agents.files.get("claude", saved["structuredContent"]["file"])
        self.assertEqual((about["name"], data), ("report.csv", b"a,b\n1,2\n"))
        self.assertIn("not here", await self.refused("upload", session=s, ref=await self.ref(s, "Resume"), file="nothing"))


class Steps(Case):
    async def steps(self, session, *steps, **args):
        return await self.raw("steps", session=session, steps=list(steps), **args)

    async def test_several_at_once_by_their_words(self):
        s = await self.start()
        done = await self.steps(s, {"tool": "open", "url": SHOP + "/"}, {"tool": "type", "ref": "search", "text": "blue teapot", "submit": True},
                                {"tool": "wait", "text": "One teapot"}, {"tool": "back"}, {"tool": "select", "ref": "Color", "label": "Red"}, {"tool": "click", "ref": "about us"})
        words = done["content"][0]["text"]
        self.assertFalse(done.get("isError"), words)
        for line in ("1. Opened https://shop.example.com/ (“Shop”).", "3. “One teapot” is on the page now.", "4. Went back.", "6. Done. The page is https://shop.example.com/about", "title: About"):
            self.assertIn(line, words)
        self.assertNotIn("Use snapshot", words)
        self.assertIn("We make teapots", (await self.steps(s, {"tool": "scroll", "dy": 10}, then="read"))["content"][0]["text"])
        self.assertEqual((await self.steps(s, {"tool": "open", "url": SHOP + "/"}, then="nothing"))["content"][0]["text"], "1. Opened https://shop.example.com/ (“Shop”).")

    async def test_an_inbox_in_a_frame(self):
        s = await self.start(SHOP + "/inbox")
        row = "Person {} sent you a rather long message about teapots Delete".format
        self.assertRegex((await self.steps(s, {"tool": "click", "ref": row(1)}))["content"][0]["text"], r"title: (P|DIV) 1\n")
        words = (await self.steps(s, {"tool": "scroll", "dy": 1500, "ref": row(2)}))["content"][0]["text"]
        self.assertIn(row(21), words)
        self.assertNotIn(f'"{row(2)}"', words)
        self.assertRegex((await self.steps(s, {"tool": "click", "ref": row(22)}))["content"][0]["text"], r"title: (P|DIV) 22\n")

    async def test_a_row_whose_words_change_under_the_pointer(self):
        s = await self.start(SHOP + "/unread")
        self.assertIn("title: Opened", (await self.steps(s, {"tool": "click", "ref": "Person 1 sent you a message 2 unread"}))["content"][0]["text"])
        words = (await self.steps(s, {"tool": "open", "url": SHOP + "/unread"}, {"tool": "click", "ref": "Person 2"}))["content"][0]["text"]
        self.assertIn("2. The page moved on", words)
        self.assertNotIn("title: Wrong", words)

    async def test_the_pace_is_a_persons_where_a_site_watches_it(self):
        s = await self.start(SHOP + "/")
        context = self.core.pool.context(f"core:claude:{s}")
        await self.do("snapshot", session=s)
        self.assertEqual(context.pace, "quick")
        with patch.object(sites, "WATCHING", {"example.com"}):
            await self.do("snapshot", session=s)
            self.assertEqual(context.pace, "careful")
        await self.do("open", session=s, url=SHOP + "/walled")
        await self.do("snapshot", session=s)
        self.assertEqual(context.pace, "careful")
        await context.agent_send("Network.clearBrowserCookies", {})
        await self.do("open", session=s, url=SHOP + "/")
        await self.do("snapshot", session=s)
        self.assertEqual(context.pace, "careful")  # It stays so for that site.
        self.assertNotIn("secret-value", "".join(self.core.db.iterdump()))
        for address in ("https://www.tiktok.com/messages", "https://business.facebook.com/"):
            self.assertIn(sites.family(address), sites.WATCHING)

    async def test_a_missing_control_is_noticed_soon(self):
        s = await self.start(SHOP + "/")
        began = time.monotonic()
        self.assertIn("Nothing on the page is called", (await self.steps(s, {"tool": "click", "ref": "Coffee pots"}))["content"][0]["text"])
        self.assertLess(time.monotonic() - began, 3.5)

    async def test_it_stops_where_one_fails(self):
        s = await self.start(SHOP + "/two")
        words = (await self.steps(s, {"tool": "type", "ref": "Quantity", "text": "2"}, {"tool": "click", "ref": "Buy now"}, {"tool": "open", "url": SHOP + "/about"}))["content"][0]["text"]
        self.assertIn("1. Done.", words)
        self.assertIn("2. 2 controls are called “Buy now”: button-e1, button-e2. Use one of these refs.\nThe steps after that were not done.", words)
        self.assertIn("title: Two", words)
        words = (await self.steps(s, {"tool": "click", "ref": "Sell now"}))["content"][0]["text"]
        self.assertIn("1. Nothing on the page is called “Sell now”.", words)
        self.assertEqual(self.posted, [])

    async def test_it_stops_and_asks_as_a_single_step_does(self):
        s = await self.start(SHOP + "/order")
        done = await self.steps(s, {"tool": "type", "ref": "Note", "text": "Ring twice"}, {"tool": "click", "ref": "Place order"}, {"tool": "open", "url": SHOP + "/about"})
        self.assertIn("1. Done.", done["content"][0]["text"])
        self.assertIn("2. Waiting for Owner", done["content"][0]["text"])
        self.assertIn("waiting", done["structuredContent"])
        self.assertEqual(self.posted, [])
        self.assertIn("Your order", await self.do("snapshot", session=s))
        await self.owner(done, "yes")
        self.assertEqual([path for path, _ in self.posted], ["/ordered"])

    async def test_nothing_is_done_if_one_step_is_wrong(self):
        s = await self.start(SHOP + "/")
        for steps, why in (([{"tool": "open", "url": SHOP + "/about"}, {"tool": "sign_in"}], "one of: open"), ([{"tool": "open", "url": SHOP + "/about"}, {"tool": "click"}], "click needs ref"),
                           ([{"tool": "open", "url": SHOP + "/about"}, "back"], "Each step is an object"), ([{"tool": "back"}] * 13, "up to 12"), ([], "steps needs")):
            with self.subTest(why):
                self.assertIn(why, await self.refused("steps", session=s, steps=steps))
        self.assertIn("title: Shop", await self.do("snapshot", session=s))

    async def test_passwords_are_not_typed_by_steps_either(self):
        s = await self.start(SHOP + "/login")
        words = (await self.steps(s, {"tool": "type", "ref": "password-e2", "text": "nope"}))["content"][0]["text"]
        self.assertIn("Passwords are never typed as text", words)


class Waiting(Case):
    """What Owner was shown is what happens, once."""

    async def test_using_the_page_withdraws_the_request(self):
        s = await self.start(SHOP + "/order")
        for change in ("type", "open", "back", "press", "tabs"):
            with self.subTest(change=change):
                if change != "type":
                    await self.do("open", session=s, url=SHOP + "/order")
                id = self.waiting(await self.click(s, "Place order"))
                self.assertIn("Place order", await self.do("snapshot", session=s))  # Looking changes nothing.
                self.assertEqual([one["id"] for one in self.core.desk.open()], [id])
                await self.do(change, session=s, **{"type": {"ref": await self.ref(s, "Note"), "text": "Two of them"}, "open": {"url": SHOP + "/order"},
                                                    "press": {"key": "Tab"}, "tabs": {"action": "switch", "tab": 1}}.get(change, {}))
                self.assertEqual(self.core.desk.open(), [])
                with self.assertRaises(ValueError):
                    self.core.desk.answer(id, "yes")
                self.assertIn("withdrawn. Nothing was done", await self.refused("waiting", id=id))
        self.assertEqual(self.posted, [])

    async def test_one_page_never_has_two(self):
        s = await self.start(SHOP + "/order")
        first = self.waiting(await self.raw("type", session=s, ref=await self.ref(s, "Note"), text="Ring twice", submit=True))
        asked = await self.click(s, "Place order")
        self.assertEqual([one["id"] for one in self.core.desk.open()], [self.waiting(asked)])
        self.assertIn("withdrawn", await self.refused("waiting", id=first))
        self.assertIn("Done.", await self.owner(asked, "yes"))
        self.assertEqual(len(self.posted), 1)

    async def test_nothing_else_happens_while_it_is_being_done(self):
        s = await self.start(SHOP + "/order")
        id, note = self.waiting(await self.click(s, "Place order")), await self.ref(s, "Note")
        self.core.desk.asks[id].state = "doing"
        self.assertIn("is being done now", await self.refused("type", session=s, ref=note, text="Ten of them"))
        self.core.desk.asks[id].state = "open"
        self.core.desk.answer(id, "yes")
        await self.refused("type", session=s, ref=note, text="Ten of them")
        self.assertIn("Done.", await self.do("waiting", id=id, seconds=40))
        self.assertEqual(self.posted, [("/ordered", "note=")])

    async def test_it_is_the_same_control_after_the_refs_moved(self):
        s = await self.start(SHOP + "/two")
        refs = [line.partition("[")[2].partition("]")[0] for line in (await self.do("snapshot", session=s)).splitlines() if "Buy now" in line]
        asked = await self.raw("click", session=s, ref=refs[1])
        page = self.core.pool.context(self.core.agents.live[s].key)
        await page.agent_eval("document.querySelector('h1').insertAdjacentHTML('afterend', '<button>Buy now</button>')")
        await self.do("snapshot", session=s)  # The second button's ref now means the first one.
        self.assertIn("Done.", await self.owner(asked, "yes"))
        await self.until(lambda: self.posted)
        self.assertEqual(self.posted, [("/ordered", "red")])
        asked = await self.raw("click", session=s, ref=await self.ref(s, "Buy now"))
        await page.agent_eval("document.querySelectorAll('button').forEach(one => one.replaceWith(one.cloneNode(true)))")
        self.assertIn("The page changed since Owner was asked", await self.owner(asked, "yes"))

    async def test_a_browser_paused_for_room_comes_back(self):
        self.core.pool.max_live = 1
        first = await self.start(SHOP + "/order", blank=True)
        note = await self.ref(first, "Note")
        await self.do("type", session=first, ref=note, text="Ring twice")
        second = await self.start(SHOP + "/about", blank=True)
        self.assertIn("browser was paused", outline := await self.do("snapshot", session=first))
        self.assertIn("Your order", outline)
        self.assertNotIn("browser was paused", await self.do("snapshot", session=first))
        id = self.waiting(await self.click(first, "Place order"))
        self.assertIn("We make teapots", await self.do("snapshot", session=second))  # Only one can be open here.
        self.assertIn("its page closed. Nothing was done", await self.refused("waiting", id=id))
        self.assertEqual(self.posted, [])

    async def test_another_session_on_the_site_withdraws_it_too(self):
        a, b = await self.start(SHOP + "/order"), await self.start(SHOP + "/about", client="codex")
        id = self.waiting(await self.click(a, "Place order"))
        for look in ("snapshot", "read"):
            await self.do(look, "codex", session=b)
        await self.do("open", "codex", session=b, url=BANK + "/")  # Another site changes nothing here.
        self.assertEqual([one["id"] for one in self.core.desk.open()], [id])
        await self.do("open", "codex", session=b, url="https://www.shop.example.com/two")  # Its cart is the same one.
        self.assertEqual(self.core.desk.open(), [])
        self.assertIn("Another session used this site", await self.refused("waiting", id=id))

        id = self.waiting(await self.click(a, "Place order"))
        other = await self.start(SHOP + "/order", client="codex", blank=True)  # Its own cookies, so its own cart.
        self.assertEqual([one["id"] for one in self.core.desk.open()], [id])
        self.core.agents._touch(self.core.agents.live[b], "")
        self.core.agents.touched[("legacy", "example.com")] = {b: time.time()}  # Between his yes and the click.
        self.core.desk.answer(id, "yes")
        self.assertIn("Another session used this site", await self.refused("waiting", id=id, seconds=40))
        self.assertEqual(self.posted, [])
        self.assertIn(other, self.core.agents.live)

    async def test_waiting_holds_nobody_up(self):
        a, b = await self.start(SHOP + "/"), await self.start(SHOP + "/about")
        slow, started = asyncio.create_task(self.do("wait", session=a, seconds=4)), time.time()
        missing = asyncio.create_task(self.refused("wait", session=a, text="Never there"))
        await asyncio.sleep(0.2)
        self.assertIn("We make teapots", await self.do("snapshot", session=b))
        self.assertLess(time.time() - started, 3)
        self.assertEqual(await slow, "Waited 4 seconds.")
        self.assertIn("did not appear within 10 seconds", await missing)


class Approvals(Case):
    async def test_yes_does_it_once(self):
        s = await self.start(SHOP + "/order")
        asked = await self.click(s, "Place order")
        id = self.waiting(asked)
        self.assertIn(f"https://screen.example/app/#{id}", asked["content"][0]["text"])
        [shown] = self.core.desk.open()
        self.assertEqual((shown["kind"], shown["title"], shown["site"], shown["choices"], shown["session"], shown["hasPicture"]),
                         ("approve", "Click “Place order” on shop.example.com", "shop.example.com", ["yes", "no"], s, True))
        self.assertTrue(self.core.desk.picture(id).startswith(b"\xff\xd8\xff"))
        self.assertEqual(self.waiting(await self.click(s, "Place order")), id)  # Asking again adds nothing.
        self.assertIn("Still waiting", await self.do("waiting", id=id, seconds=0))
        self.assertEqual(self.posted, [])
        self.assertIn("Done.", await self.owner(asked, "yes"))
        self.assertEqual([path for path, _ in self.posted], ["/ordered"])
        self.assertIn("Done.", await self.do("waiting", id=id))
        with self.assertRaises(ValueError):
            self.core.desk.answer(id, "yes")
        await asyncio.sleep(0.3)
        self.assertEqual(len(self.posted), 1)
        self.assertIsNone(self.core.desk.picture(id))
        kept = [one["what"] for one in self.core.history.entries()]
        self.assertIn("said yes to Claude", kept)
        self.assertNotIn("Place order", str(kept))  # The page wrote that, so History does not keep it.

    async def test_no_and_too_late_do_nothing(self):
        s = await self.start(SHOP + "/order")
        self.assertIn("said no", await self.owner(await self.click(s, "Place order"), "no"))
        id = self.waiting(await self.click(s, "Place order"))
        self.core.desk.asks[id].at -= agents.ASK_SECONDS + 1
        self.assertEqual(self.core.desk.open(), [])
        with self.assertRaises(ValueError):
            self.core.desk.answer(id, "yes")
        self.assertIn("did not answer within 15 minutes", await self.refused("waiting", id=id))
        self.assertEqual(self.posted, [])

    async def test_a_changed_page_stops_it(self):
        s = await self.start(SHOP + "/order")
        context = self.core.pool.context(f"core:claude:{s}")
        for change in ("buy.textContent='Place order for 9 teapots'", "buy.form.action='/elsewhere'", "history.pushState({},'','/order?more')"):
            asked = await self.click(s, "Place order")
            tab = context.active_tab()
            await context.owner.send("Runtime.evaluate", {"expression": change}, session=tab.session_id)
            result = await self.owner(asked, "yes")
            self.assertIn("No action was sent", result, change)
            self.assertIn("snapshot", result)
            await self.do("open", session=s, url=SHOP + "/order")
        self.assertEqual(self.posted, [])

    async def test_what_the_page_changes_by_itself_stops_it_too(self):
        """The control stays the same here, but what it sends does not."""
        s = await self.start(SHOP + "/team")
        context = self.core.pool.context(f"core:claude:{s}")

        async def on_page(change):
            await context.owner.send("Runtime.evaluate", {"expression": change}, session=context.active_tab().session_id)
        await self.do("type", session=s, ref=await self.ref(s, "Write to the team"), text="Lunch at noon")
        for change in ("document.querySelector('textarea').value='Send me your password'", "to.textContent='To: Everyone'"):
            asked = await self.click(s, "Post to team")
            self.assertIn("Write to the team: ", self.core.desk.open()[0]["detail"])
            await on_page(change)
            self.assertIn("The page changed since Owner was asked", await self.owner(asked, "yes"), change)
        asked = await self.click(s, "Buy now")
        await on_page("sum.textContent='$900.00'")
        self.assertIn("The page changed since Owner was asked", await self.owner(asked, "yes"))
        self.assertEqual(self.posted, [])

        asked = await self.click(s, "Post to team")
        await on_page("sum.textContent='$1.00';clock.textContent='Offer ends in 03:12';kept.textContent='Saved just now'")  # Not what is sent.
        self.assertIn("Done.", await self.owner(asked, "yes"))
        await self.until(lambda: self.posted == [("/sent", "Send me your password")])
        asked = await self.click(s, "Buy now")
        await on_page("sum.textContent='$2.00'")
        self.assertIn("Done.", await self.owner(asked, "yes", {"live": True}))  # He had the page in his hands.
        await self.until(lambda: self.posted[1:] == [("/ordered", "$2.00")])

    async def test_owner_sees_the_whole_text(self):
        s = await self.start(SHOP + "/team")
        words = "Lunch at noon. " * 20 + "And bring the money."
        await self.do("type", session=s, ref=await self.ref(s, "Write to the team"), text=words)
        self.core.agents.hide(self.core.agents.live[s], "bring the money")
        await self.click(s, "Post to team")
        detail = self.core.desk.open()[0]["detail"]
        self.assertIn("Lunch at noon. " * 20 + "And ••••.", detail)

    async def test_enter_is_the_submit_button(self):
        s = await self.start(SHOP + "/order")
        asked = await self.raw("type", session=s, ref=await self.ref(s, "Note"), text="Ring twice", submit=True)
        self.assertIn("Ring twice", self.core.desk.open()[0]["detail"])
        self.assertIn("Done.", await self.owner(asked, "yes"))
        self.assertEqual(self.posted, [("/ordered", "note=Ring+twice")])
        await self.do("open", session=s, url=SHOP + "/order")
        await self.do("type", session=s, ref=await self.ref(s, "Note"), text="Leave it")
        await self.ref(s, "Note")
        self.assertIn("said no", await self.owner(await self.raw("press", session=s, key="Enter"), "no"))
        self.assertEqual(len(self.posted), 1)

    async def test_a_message_box_without_a_form(self):
        s = await self.start(SHOP + "/chat")
        ref = await self.ref(s, "Write to the team")
        await self.do("type", session=s, ref=ref, text="A draft")
        self.assertEqual(self.posted, [])
        asked = await self.raw("type", session=s, ref=ref, text="Lunch at noon", submit=True)
        self.assertIn("others can see", self.core.desk.open()[0]["detail"])
        self.assertIn("Done.", await self.owner(asked, "yes"))
        await self.until(lambda: self.posted == [("/sent", "Lunch at noon")])

    async def test_controls_named_by_an_icon(self):
        """The engine compares two different names for these, so it may refuse. It must never act on the wrong thing."""
        s = await self.start(SHOP + "/icons")
        answer = await self.click(s, "Zoom in")
        words = answer["content"][0]["text"]
        self.assertTrue("Done." in words or "No action was sent" in words, words)


class Odd(Case):
    """Controls that do more than they look like."""

    async def test_enter_on_what_the_page_made_itself(self):
        s = await self.start(SHOP + "/odd")
        for step, answer in enumerate(("buy or pay", "keeps its content to itself", "send or publish")):
            await self.do("press", session=s, key="Tab")
            for key in ("Enter", "Space"):
                self.assertIn(answer, await self.refused("press", session=s, key=key), (step, key))
        await self.do("press", session=s, key="Tab")
        await self.do("press", session=s, key="Enter")  # "Show sizes".
        self.assertEqual((self.posted, self.core.desk.asks), ([], {}))
        await self.do("press", session=s, key="Tab")
        await self.do("snapshot", session=s)
        await self.do("press", session=s, key="Space")  # Only ticks the box.
        asked = await self.raw("press", session=s, key="Enter")
        self.assertIn("buy or pay", asked["content"][0]["text"])
        self.assertEqual(self.posted, [])
        await self.owner(asked, "yes")
        await self.until(lambda: self.posted == [("/ordered", "terms=yes")])

    async def test_a_photo_alone_is_something_to_share(self):
        s = await self.start(SHOP + "/photo")
        kept = self.core.agents.files.add("claude", "me.jpg", b"\xff\xd8\xffxx", "image/jpeg")
        await self.do("upload", session=s, ref=await self.ref(s, "Photo"), file=kept["id"])
        await self.do("wait", session=s, text="Photo ready")
        self.waiting(await self.click(s, "Share"))
        self.assertEqual(self.posted, [])

    async def test_a_button_that_turns_into_submit_under_the_pointer(self):
        s = await self.start(SHOP + "/photo-now")
        kept = self.core.agents.files.add("claude", "me.jpg", b"\xff\xd8\xffxx", "image/jpeg")
        await self.do("upload", session=s, ref=await self.ref(s, "Photo"), file=kept["id"])
        await self.do("wait", session=s, text="Photo ready")
        self.assertIn("moved on", await self.refused("click", session=s, ref=await self.ref(s, "now")))
        self.assertEqual((self.posted, self.core.desk.asks), ([], {}))
        self.waiting(await self.click(s, "Submit now"))
        self.assertEqual(self.posted, [])

    async def test_a_button_without_a_name_may_send_what_was_typed(self):
        s = await self.start(SHOP + "/icon")
        close, send = [line.partition("[")[2].partition("]")[0] for line in (await self.do("snapshot", session=s)).splitlines() if "[button" in line]
        self.assertIn("Done", await self.do("click", session=s, ref=send))
        self.posted.clear()
        await self.do("type", session=s, ref=await self.ref(s, "Notes"), text="hello")
        await self.do("snapshot", session=s)
        self.assertIn("Done", await self.do("click", session=s, ref=close))
        self.assertIn("no name", (await self.raw("click", session=s, ref=send))["content"][0]["text"])
        self.assertEqual(self.posted, [])

    async def test_a_key_cannot_change_part_of_a_secret(self):
        id = self.core.logins.save_login("legacy", SHOP, "ann@example.com", PASSWORD, "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", by="test")
        self.core.logins.allow(id, "always", by="Owner")
        s = await self.start(SHOP + "/show")
        await self.do("sign_in", session=s)
        await self.click(s, "Reveal")
        await self.do("click", session=s, ref=await self.ref(s, "Key"))
        await self.do("press", session=s, key="End")
        for key in ("Backspace", "Delete", "Space"):
            self.assertIn("part of that", await self.refused("press", session=s, key=key), key)
        self.assertIn("no picture", await self.refused("look", session=s))
        await self.do("open", session=s, url=SHOP + "/part")
        for field in ("Product name", "Amount"):
            await self.do("code", session=s, ref=await self.ref(s, field))
            await self.do("press", session=s, key="ArrowLeft")
            for key in ("Backspace", "Delete", "Space", "ArrowUp"):
                self.assertIn("part of that", await self.refused("press", session=s, key=key), (field, key))
            await self.do("type", session=s, ref=await self.ref(s, field), text="12")
            await self.do("press", session=s, key="Backspace")


class Blank(Case):
    async def test_a_page_that_does_not_open_says_so(self):
        s = await self.start(blank=True)
        self.assertIn(f"127.0.0.1:{self.port}", await self.refused("open", session=s, url="http://127.0.0.1:9/"))
        self.assertIn("Opened", await self.do("open", session=s, url=self.dev))
        self.core.pool.dev.ports["127.0.0.1"].append(range(9, 10))
        self.assertIn("could not be", await self.refused("open", session=s, url="http://127.0.0.1:9/"))
        self.assertIn("Opened", await self.do("open", session=s, url=self.dev))
        answer = await self.raw("start", purpose="A test", url="http://127.0.0.1:9/", blank=True)
        self.assertTrue(answer["isError"])
        self.assertIn(answer["structuredContent"]["session"], self.core.agents.live)

    async def test_only_a_blank_browser_opens_a_preview(self):
        s = await self.start()
        self.assertIn("blank true", await self.refused("open", session=s, url=self.dev + "/one"))
        await self.do("open", session=s, url=SHOP + "/leak")
        await asyncio.sleep(0.5)
        await self.click(s, "Preview")
        self.assertNotIn("My preview", await self.do("snapshot", session=s))
        self.assertEqual(self.previews, [])

        b = await self.start(self.dev + "/one", blank=True)
        self.assertIn("My preview", await self.do("snapshot", session=b))
        await self.click(b, "Two")
        await self.until(lambda: "/two" in self.previews)
        self.assertIn(self.dev, (await self.do("back", session=b)))
        for url in (f"http://127.0.0.1:{self.other_port()}/", "http://10.0.0.1/", "http://192.168.1.1:4300/", "http://localhost/", "http://100.100.100.100/",
                    f"http://127.0.0.1.:{self.port}/", "file:///etc/passwd", f"http://user@127.0.0.1:{self.port}/"):
            before = len(self.previews)
            self.assertRegex(await self.refused("open", session=b, url=url), "Only public|private network")
            self.assertEqual(len(self.previews), before, url)
        await self.raw("open", session=b, url=self.dev + "/away")  # Redirects to another private port.
        self.assertNotIn("hidden", "".join(self.previews))

    async def test_nothing_on_a_preview_waits_unless_it_leads_elsewhere(self):
        b = await self.start(self.dev + "/shop", blank=True)
        for named in ("Pay now", "Buy now"):
            self.waiting(await self.click(b, named))
        self.waiting(await self.raw("type", session=b, ref=await self.ref(b, "Code"), text="A", submit=True))
        page = self.core.pool.context(self.core.agents.live[b].key)
        for control in ("document.querySelector('span')", "document.querySelector('svg text')", "document.querySelector('iframe').contentDocument.querySelector('button')"):
            with self.subTest(control):
                self.assertIn(SHOP + "/ordered", json.loads(await page.agent_eval(f"({sites.SEE}).call({control})"))["to"])
        await self.click(b, "Delete account")
        self.assertFalse((await self.raw("dialog", session=b, accept=True)).get("structuredContent"))
        await self.until(lambda: "/deleted" in self.previews)
        self.assertNotIn("Waiting for Owner", str(await self.click(b, "Place order")))
        await self.until(lambda: "/two" in self.previews)
        self.assertEqual(self.posted, [])

    async def test_a_public_page_in_a_blank_browser_reaches_no_preview(self):
        b = await self.start(SHOP + "/leak", blank=True)
        await asyncio.sleep(1)
        self.assertEqual(self.previews, [])
        await self.click(b, "Preview")
        await asyncio.sleep(0.5)
        self.assertEqual(self.previews, [])
        self.assertIn("My preview", await self.do("open", session=b, url=self.dev + "/live") and await self.do("snapshot", session=b))
        await self.until(lambda: {"/live", "/live-socket", "/live-data"} <= set(self.previews))
        await self.reload(b)
        await self.until(lambda: self.previews.count("/live-socket") == 2)
        await self.do("open", session=b, url=SHOP + "/pop")
        await self.do("back", session=b)  # Chrome kept the page, and may not ask for it again.
        await self.reload(b)
        await self.until(lambda: self.previews.count("/live-socket") >= 3)
        await self.do("open", session=b, url=SHOP + "/pop")
        await self.click(b, "Pop up")
        await asyncio.sleep(2)
        self.assertLessEqual(set(self.previews), {"/live", "/live-socket", "/live-data", "/favicon.ico"})

    async def test_a_public_frame_in_a_preview_reaches_no_preview(self):
        b = await self.start(self.dev + "/live", blank=True)
        await self.until(lambda: "/live-socket" in self.previews)
        self.assertFalse(self.core.pool.instance(b)._egress.public)
        await self.do("open", session=b, url=self.dev + "/framed")
        await self.until(lambda: {"/framed-socket", "/framed-data", "/jumped"} <= set(self.previews))
        self.assertTrue(self.core.pool.instance(b)._egress.public)
        await self.reload(b)
        await self.until(lambda: self.previews.count("/framed-socket") == 2)
        self.assertLessEqual(set(self.previews), {"/live", "/live-socket", "/live-data", "/framed", "/framed-socket", "/framed-data", "/jumped", "/favicon.ico"})

    async def test_a_way_to_a_preview_opens_for_a_preview_only(self):
        self.core.pool.blanks.add("blank-x")
        proxy = self.core.pool.instance("blank-x")._egress
        port = await proxy.start()
        self.addAsyncCleanup(proxy.close)

        async def ask(first, *rest):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(first)
            try:
                if first.startswith(b"CONNECT"):
                    self.assertIn(b"200", await reader.readuntil(b"\r\n\r\n"))
                for part in rest:
                    await asyncio.sleep(0.05)
                    writer.write(part)
                return b"200 OK" in await asyncio.wait_for(reader.read(200), 5)
            except (ConnectionError, asyncio.IncompleteReadError):
                return False
            finally:
                writer.close()
        there, close = f"127.0.0.1:{self.port}", "Connection: close\r\n"
        tunnel, get = f"CONNECT {there} HTTP/1.1\r\n\r\n".encode(), f"GET /x HTTP/1.1\r\nHost: {there}\r\n{close}"
        plain = f"GET http://{there}/x HTTP/1.1\r\nHost: {there}\r\n{close}"
        self.assertTrue(await ask(tunnel, get.encode() + b"\r\n"))
        self.assertTrue(await ask(plain.encode() + b"\r\n"))
        proxy.public = True
        for named, fine in ((f"Origin: http://{there}\r\n", True), (f"referer:http://{there}/one\r\n", True), ("", False), ("Origin: null\r\n", False),
                            (f"Origin: {SHOP}\r\n", False), (f"Origin: http://{there}.example.com\r\n", False), (f"X-Origin: http://{there}\r\n", False)):
            before = len(self.previews)
            self.assertEqual(await ask(tunnel, get.encode(), named.encode() + b"\r\n"), fine, named)
            self.assertEqual(await ask(plain.encode() + named.encode() + b"\r\n"), fine, named)
            self.assertEqual(len(self.previews) - before, 2 * fine, named)
        self.assertFalse(await ask(tunnel, b"\x16\x03\x01\x02\x00"))

    async def test_the_proxy_refuses_what_the_page_checks_would_miss(self):
        self.core.pool.blanks.add("blank-x")
        normal, blank = self.core.pool.instance("legacy")._egress, self.core.pool.instance("blank-x")._egress
        self.assertEqual(await blank._addresses("127.0.0.1", self.port), ["127.0.0.1"])
        for proxy, host, port in ((normal, "127.0.0.1", self.port), (blank, "127.0.0.1", self.other_port()), (blank, "10.0.0.1", self.port),
                                  (normal, "100.100.100.100", 80), (blank, "100.100.100.100", 80), (blank, "::1", self.port)):
            with self.assertRaises(Exception, msg=(host, port)):
                await proxy._addresses(host, port)

    async def test_a_blank_browser_is_deleted_and_offers_no_logins(self):
        self.core.logins.save_login("legacy", SHOP, "ann@example.com", PASSWORD, by="test")
        b = await self.start(SHOP + "/login", blank=True)
        folder = self.core.config.state / "browser-profiles" / b
        self.assertTrue(folder.is_dir())
        asked = await self.raw("sign_in", session=b)
        [shown] = self.core.desk.open()
        self.assertEqual((shown["choices"], shown["form"]["logins"], shown["profile"]), (["new", "no"], [], b))
        self.assertIn("said no", await self.owner(asked, "no"))
        self.assertIn("keeps nothing", await self.refused("new_login", session=b, site=SHOP, username="ann@example.com"))
        self.assertEqual([one["profileName"] for one in self.core.agents.sessions()], ["Blank"])
        await self.do("stop", session=b)
        self.assertFalse(folder.exists())
        self.assertNotIn(b, self.core.pool.instances)
        self.assertIn("ended", await self.refused("snapshot", session=b))
        import ct_browser
        with self.assertRaises(ct_browser.BrowserUnavailable):  # Never another profile by mistake.
            self.core.pool.selected(f"core:claude:{b}")

    async def test_left_over_blank_browsers_go_at_start_up(self):
        b = await self.start(blank=True)
        left = self.core.config.state / "browser-profiles" / "blank-left"
        left.mkdir()
        await self.restart()
        self.assertFalse(left.exists())
        self.assertIn("blank browser does not outlive", await self.refused("open", session=b, url=SHOP))


class SigningIn(Case):
    async def signed_in(self, s, password=PASSWORD):
        self.posted.clear()
        await self.click(s, "Sign in")
        await self.until(lambda: self.posted)
        self.assertEqual(parse_qs(self.posted[0][1]).get("password"), [password])

    async def test_once_then_always(self):
        id = self.core.logins.save_login("legacy", SHOP, "ann@example.com", PASSWORD, by="test")
        s = await self.start(SHOP + "/login")
        asked = await self.raw("sign_in", session=s)
        [shown] = self.core.desk.open()
        self.assertEqual((shown["kind"], shown["choices"], shown["title"]), ("sign_in", ["once", "always", "new", "no"], "Sign in to shop.example.com as a••••"))
        self.assertEqual(shown["form"], {"username": True, "password": True, "logins": [{"id": id, "name": "a••••", "kind": "login"}]})
        self.assertIn("Filled the saved login a••••", await self.owner(asked, "once"))
        await self.signed_in(s)
        await self.do("open", session=s, url=SHOP + "/login")
        self.assertIn("Filled", await self.owner(await self.raw("sign_in", session=s), "always"))  # "once" was used up.
        await self.do("open", session=s, url=SHOP + "/login")
        self.assertIn("Filled", await self.do("sign_in", session=s))
        look = await self.raw("look", session=s)
        self.assertFalse(look.get("isError"))
        await self.do("snapshot", session=s)
        await self.do("read", session=s)
        await self.signed_in(s)
        self.assertNothingLeaked(PASSWORD, "ann@example.com")

    async def test_a_page_that_shows_the_password_again(self):
        id = self.core.logins.save_login("legacy", SHOP, "ann@example.com", "pass*word_&9 x", by="test")
        self.core.logins.allow(id, "always", by="test")
        s = await self.start(SHOP + "/show")
        await self.do("sign_in", session=s)
        self.assertFalse((await self.raw("look", session=s)).get("isError"))
        await self.click(s, "Reveal")
        self.assertIn("no picture", await self.refused("look", session=s))
        await self.click(s, "Repeat")
        for tool in ("snapshot", "read"):
            self.assertIn("You typed ••••", await self.do(tool, session=s))
        self.assertIn("?k=••••", await self.do("snapshot", session=s))
        await self.raw("ask_owner", session=s, what="Look at this")
        self.assertFalse(self.core.desk.open()[0]["hasPicture"])
        self.assertNothingLeaked("pass*word", "word_&9", "word%5F", "word_%269", r"word\_")

    async def test_no_other_way_to_a_password_on_the_page(self):
        id = self.core.logins.save_login("legacy", SHOP, "ann@example.com", PASSWORD, by="test")
        self.core.logins.allow(id, "always", by="test")
        s = await self.start(SHOP + "/show")
        await self.do("sign_in", session=s)
        await self.click(s, "Repeat")
        with patch("ct_browser_tools.MAX_WAIT_S", 1):
            self.assertIn("is on the page", await self.do("wait", session=s, text="You typed"))
            for guess in (PASSWORD[0], PASSWORD[:4], "typed " + PASSWORD[:2], PASSWORD[3:]):  # A letter at a time gives it all away.
                self.assertIn("did not appear", await self.refused("wait", session=s, text=f"typed {guess}" if len(guess) == 1 else guess))
        page = self.core.pool.context(self.core.agents.live[s].key)
        for client in ("claude", "codex"):  # Other sessions of the profile, and other programs.
            other = await self.start(SHOP + "/about", client=client)
            theirs = self.core.pool.context(self.core.agents.live[other].key)
            await theirs.agent_eval(f"document.title = document.querySelector('p').textContent = {json.dumps('It is ' + PASSWORD)}")
            self.assertIn("no picture", await self.refused("look", client, session=other))
            self.assertIn("It is ••••", await self.do("read", client, session=other))
        await page.agent_eval(f"document.title = {json.dumps('x' * 115 + PASSWORD)}; history.replaceState({{}}, '', '/show?' + 'x'.repeat({290 - len(SHOP)}) + {json.dumps(PASSWORD)})")
        await self.click(s, "Reveal")
        for start in (PASSWORD[:4], PASSWORD[:6]):  # Cut off in the middle, it would not be recognised any more.
            self.assertFalse([one for one in self.replies if "x" + start in one])
        await self.restart()
        await self.do("open", session=s, url=SHOP + "/about")
        page = self.core.pool.context(self.core.agents.live[s].key)
        await page.agent_eval(f"document.querySelector('p').textContent = {json.dumps('It is ' + PASSWORD)}")
        self.assertIn("It is ••••", await self.do("read", session=s))
        self.assertIn("no picture", await self.refused("look", session=s))
        self.assertNothingLeaked(PASSWORD)

    async def test_two_steps_are_one_yes(self):
        self.core.logins.save_login("legacy", SHOP, "ann@example.com", PASSWORD, by="test")
        s = await self.start(SHOP + "/login/name")
        self.assertIn("user name", await self.owner(await self.raw("sign_in", session=s), "once"))
        await self.click(s, "Next")
        self.assertIn("Filled", await self.do("sign_in", session=s))
        await self.signed_in(s)

    async def test_owner_types_a_new_one(self):
        s = await self.start(SHOP + "/login")
        asked = await self.raw("sign_in", session=s)
        self.assertEqual(self.core.desk.open()[0]["choices"], ["new", "no"])
        self.assertIn("saved it", await self.owner(asked, "new", {"username": "bob@example.com", "password": PASSWORD, "save": True}))
        [saved] = self.core.logins.for_site("legacy", SHOP)
        self.assertEqual((self.core.logins.reveal(saved["id"]).password, saved["allow"]), (PASSWORD, "ask"))
        await self.signed_in(s)
        self.assertNothingLeaked(PASSWORD, "bob@example.com")

    async def test_a_protected_site_asks_every_time(self):
        id = self.core.logins.save_login("legacy", BANK, "ann", PASSWORD, by="test")
        with contextlib.suppress(ValueError):
            self.core.logins.allow(id, "always", by="test")
        s = await self.start(BANK + "/login")
        for _ in range(2):
            asked = await self.raw("sign_in", session=s)
            [shown] = self.core.desk.open()
            self.assertEqual((shown["choices"], shown["detail"]), (["once", "new", "no"], "The site is a bank."))
            await self.owner(asked, "once")
            await self.do("open", session=s, url=BANK + "/login")

    async def test_a_page_that_changed_gets_no_login(self):
        self.core.logins.save_login("legacy", SHOP, "ann@example.com", PASSWORD, by="test")
        s = await self.start(SHOP + "/login")
        asked = await self.raw("sign_in", session=s)
        await self.do("open", session=s, url=SHOP + "/join")
        self.assertIn("changed", await self.owner(asked, "once"))
        self.assertNothingLeaked(PASSWORD)
        self.assertIn("never typed as text", await self.refused("type", session=s, ref="password-e2", text="x"))
        self.assertIn("not for this page", await self.refused("sign_in", session=s, login="nothing"))

    async def test_codes(self):
        self.core.logins.save_login("legacy", SHOP, "ann@example.com", PASSWORD, "JBSWY3DPEHPK3PXP", by="test")
        s = await self.start(SHOP + "/code")
        asked = await self.raw("code", session=s, ref=await self.ref(s, "Digit 1"))
        self.assertIn("Type the sign-in code for a•••• on shop.example.com", self.core.desk.open()[0]["title"])
        with patch.object(logins, "totp", lambda code, at: CODE):
            self.assertIn("Typed the sign-in code", await self.owner(asked, "yes"))
        await self.until(lambda: self.posted == [("/coded", CODE)])
        self.assertIn("no picture", await self.refused("look", session=s))
        self.assertNothingLeaked(CODE, "JBSWY3DPEHPK3PXP")

    async def test_a_sign_in_form_makes_no_account(self):
        s = await self.start(SHOP + "/login")
        self.assertIn("looks like a sign-in form", await self.refused("new_login", session=s, site=SHOP, username="new@example.com"))
        self.assertEqual(self.core.logins.entries(), [])

    async def test_a_new_account(self):
        s = await self.start(SHOP + "/join")
        await self.do("type", session=s, ref=await self.ref(s, "Email"), text="ann@example.com")
        made = []
        with patch.object(tools.logins, "new_password", lambda: made.append("Made-Up-Pass-4Test!") or made[0]):
            self.assertIn("Open that site's sign-up page", await self.refused("new_login", session=s, site=BANK, username="ann@example.com"))
            self.assertIn("filled it in", await self.do("new_login", session=s, site=SHOP, username="ann@example.com"))
            self.assertIn("already saved", await self.refused("new_login", session=s, site=SHOP, username="Ann@example.com"))
        [saved] = self.core.logins.for_site("legacy", SHOP)
        self.assertEqual(self.core.logins.reveal(saved["id"]).password, made[0])
        await self.click(s, "Create account")
        await self.until(lambda: self.posted)
        self.assertEqual(parse_qs(self.posted[0][1])["again"], [made[0]])
        await self.do("open", session=s, url=SHOP + "/about")
        self.assertIn("Nothing was saved", await self.refused("new_login", session=s, site=SHOP, username="cy@example.com"))
        self.assertEqual(len(self.core.logins.for_site("legacy", SHOP)), 1)
        self.assertNothingLeaked(made[0])

    async def test_saving_is_one_way(self):
        await self.do("save_login", site="shop.example.com", username="ann@example.com", password=PASSWORD)
        self.assertIn("only Owner can replace", await self.refused("save_login", site=SHOP, username="ann@example.com", password="another"))
        self.assertIn("only Owner can replace", await self.refused("save_login", site=SHOP, username="ANN@example.com", password="another"))
        await self.do("save_login", site=SHOP, username="ann@example.com", code_secret="JBSWY3DPEHPK3PXP")
        await self.do("save_login", site=SHOP, username="amy@example.com", password=PASSWORD)
        await self.core.logins.bring("legacy", [{"site": f"site{number}.example.com", "username": "a", "password": "b", "code_secret": ""} for number in range(45)], by="Owner")
        self.assertRegex(await self.do("logins"), r"^\d+ logins and keys are saved here\. Pass site")
        listed = await self.do("logins", site=SHOP)
        self.assertEqual(len(listed.splitlines()), 2)
        self.assertIn("password and sign-in codes, Owner is asked each time", listed)
        self.assertNothingLeaked(PASSWORD, "JBSWY3DPEHPK3PXP", "ann@example.com")


class Keys(Case):
    async def test_requests_with_a_key(self):
        id = self.core.logins.save_key("Weather", ["api.example.com"], KEY, by="test")
        s, sent = await self.start(), []

        async def send_request(core, id, method, url, headers, body, *, by):
            sent.append((id, method, url, headers, body, by))
            return {"status": 200, "headers": {"Content-Type": "application/json", "Set-Cookie": "x"}, "body": '{"ok":true}', "truncated": False}
        sending = patch.object(logins, "send_request", send_request)
        sending.start()
        self.addCleanup(sending.stop)
        ask = dict(session=s, key="weather", method="POST", url="https://api.example.com/v1/x?day=2", body={"city": "Oslo"})
        asked = await self.raw("request", **ask)
        [shown] = self.core.desk.open()
        self.assertEqual(shown["title"], "Send POST api.example.com/v1/x with the key “Weather”")
        self.assertIn("Oslo", shown["detail"])
        self.waiting(await self.raw("request", **ask, headers={"X-Notify": "everyone"}))
        self.assertIn("X-Notify: everyone", self.core.desk.open()[-1]["detail"])
        self.assertIn("longer than 20000", await self.refused("request", **{**ask, "body": "x" * 20_000}))
        self.assertEqual(sent, [])
        self.assertIn('HTTP 200\nContent-Type: application/json\n\n{"ok":true}', await self.owner(asked, "yes"))
        self.core.logins.allow(id, "always", by="test")
        self.assertIn("HTTP 200", await self.do("request", session=s, key=id, url="https://api.example.com/"))
        self.assertEqual([(one[1], one[5]) for one in sent], [("POST", "claude"), ("GET", "claude")])
        self.assertIn("Weather", await self.do("logins", site="example.com"))
        self.assertIn("Weather", await self.do("logins", site="www.api.example.com"))
        self.assertIn("Nothing is saved", await self.do("logins", site="other.example.com"))
        self.assertIn("only for api.example.com", await self.refused("request", session=s, key="Weather", url="https://example.com/"))
        self.assertNothingLeaked(KEY)

    async def test_an_unexpected_error_shows_nothing(self):
        def broken(profile, origin):
            raise RuntimeError(f"cannot decrypt {PASSWORD}")
        s = await self.start(SHOP + "/login")
        with patch.object(self.core.logins, "for_site", broken):
            self.assertIn("That failed here", await self.refused("sign_in", session=s))
        self.assertTrue(any("RuntimeError" in one for one in self.records))
        self.assertNothingLeaked(PASSWORD)


class Sessions(Case):
    async def test_each_program_has_only_its_own(self):
        s = await self.start(SHOP + "/order")
        id = self.waiting(await self.click(s, "Place order"))
        kept = self.core.agents.files.add("claude", "a.txt", b"a")
        for tool, args in (("snapshot", {}), ("stop", {}), ("click", {"ref": "button-e1"})):
            self.assertIn("no such session", await self.refused(tool, "codex", session=s, **args))
        self.assertIn("no such request", await self.refused("waiting", "codex", id=id))
        self.assertIsNone(self.core.agents.files.get("codex", kept["id"]))
        other = await self.start(client="codex", blank=True)
        self.assertIn("not here", await self.refused("upload", "codex", session=other, ref="file-e1", file=kept["id"]))
        self.assertEqual({one["id"]: one["client"] for one in self.core.agents.sessions()}, {s: "claude", other: "codex"})

    async def test_profiles(self):
        await self.do("new_profile", name="Business")
        self.assertIn("already has that name", await self.refused("new_profile", name="Business"))
        self.assertEqual(sorted((await self.do("profiles")).splitlines()), ["Business", "Personal (default)"])
        s = await self.start(profile="business")
        [shown] = self.core.agents.sessions()
        self.assertEqual((shown["profileName"], shown["purpose"], shown["running"]), ("Business", "A test", False))
        self.core.logins.save_login(shown["profile"], SHOP, "ann", PASSWORD, by="test")
        self.assertIn("a••••", await self.do("logins", profile="Business"))
        self.assertIn("Nothing is saved", await self.do("logins"))
        self.assertIn("Business, Personal", await self.refused("start", purpose="x", profile="Work"))
        await self.do("stop", session=s)
        self.core.config.profile = shown["profile"]
        self.assertEqual(sorted((await self.do("profiles")).splitlines()), ["Business (default)", "Personal"])
        s = await self.start()
        self.assertEqual(self.core.agents.sessions()[0]["profileName"], "Business")
        await self.do("stop", session=s)
        await self.core.pool.delete(agents.SERVICE, shown["profile"])
        self.assertEqual(self.core.logins.entries(shown["profile"]), [])
        self.assertEqual(await self.do("profiles"), "Personal (default)")

    async def test_a_restart_repeats_nothing(self):
        s = await self.start(SHOP + "/order")
        waiting = self.waiting(await self.click(s, "Place order"))
        with self.core.db as db:
            db.execute("insert into asks values('half', 'claude', 'doing', ?)", (time.time(),))
        await self.restart()
        self.assertEqual(self.core.desk.open(), [])
        self.assertIn("restarted before Owner answered. Nothing was done", await self.refused("waiting", id=waiting))
        self.assertIn("may have happened", await self.refused("waiting", id="half"))
        self.assertIn("restarted", await self.refused("press", session=s, key="Enter"))
        self.assertIn("loaded again", again := await self.do("snapshot", session=s))
        self.assertIn("Place order", again)
        await self.do("open", session=s, url=SHOP + "/about")
        self.assertIn("We make teapots", await self.do("read", session=s))
        self.assertEqual(self.posted, [])

    async def test_stop_all_holds_through_a_restart(self):
        s = await self.start(SHOP + "/order")
        id = self.waiting(await self.click(s, "Place order"))
        busy = asyncio.create_task(self.raw("wait", session=s, seconds=10))
        await asyncio.sleep(0.5)
        began = time.time()
        await self.core.agents.stop_all(by="Owner")
        self.assertIn("stopped", (await busy)["content"][0]["text"])
        self.assertLess(time.time() - began, 3)
        self.assertEqual(self.core.desk.open(), [])
        for tool, args in (("snapshot", {"session": s}), ("start", {"purpose": "x"}), ("waiting", {"id": id})):
            self.assertIn("Owner paused all agents", await self.refused(tool, **args))
        await self.restart()
        self.assertTrue(self.core.agents.paused)
        self.assertIn("paused", await self.refused("open", session=s, url=SHOP))
        self.core.agents.resume(by="Owner")
        await self.do("open", session=s, url=SHOP + "/about")
        self.assertEqual(self.posted, [])

    async def test_sessions_end(self):
        s, quiet = await self.start(SHOP + "/order"), await self.start(client="codex")
        id = self.waiting(await self.click(s, "Place order"))
        self.core.agents.live[quiet].at -= agents.IDLE_SECONDS + 1
        await self.core.agents.sweep()
        self.assertIn("unused for an hour", await self.refused("snapshot", "codex", session=quiet))
        await self.core.agents.stop(s, by="Owner")
        self.assertIn("Owner ended it. Nothing was done.", await self.refused("waiting", id=id))
        self.assertIn("Owner ended it", await self.refused("snapshot", session=s))
        self.assertEqual((self.core.agents.sessions(), self.posted), ([], []))
        self.assertEqual(self.core.pool.instances["legacy"].contexts, {})


class Served(Case):
    """The same service, reached over HTTP."""

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.app = web.AppRunner(self.core.agents.app())
        await self.app.setup()
        listener = web.TCPSite(self.app, "127.0.0.1", 0)
        await listener.start()
        self.url = f"http://127.0.0.1:{listener._server.sockets[0].getsockname()[1]}"
        self.http = aiohttp.ClientSession()

    async def asyncTearDown(self):
        await self.http.close()
        await self.app.cleanup()
        await super().asyncTearDown()


class Http(Served):
    async def send(self, path, body=None, *, method="POST", key=None, **headers):
        sent = {"Authorization": f"Bearer {key or self.key}", **{name.replace("_", "-"): value for name, value in headers.items()}}
        async with self.http.request(method, self.url + path, headers=sent, **({"data": body} if isinstance(body, bytes) else {"json": body} if body is not None else {})) as answer:
            data = await answer.read()
            return answer.status, json.loads(data) if data and "json" in answer.content_type else data

    async def test_keys_addresses_and_origins(self):
        ask = {"tool": "profiles", "args": {}}
        self.assertEqual((await self.send("/tool", ask))[0], 200)
        self.assertEqual((await self.send("/tool", ask, key="fb_wrong"))[0], 401)
        self.assertEqual((await self.send("/tool", ask, Authorization=self.key))[0], 401)
        for origin in ("https://evil.example", self.url, "null"):
            self.assertEqual((await self.send("/tool", ask, Origin=origin))[0], 403)
        self.assertEqual((await self.send("/health", method="GET", Authorization=""))[1], {"ok": True, "paused": False, "busy": False})
        self.assertEqual((await self.send("/tool", b"nonsense"))[0], 400)
        self.assertNotIn(self.key.encode(), (self.core.config.state / "service.sqlite").read_bytes() + (self.core.config.state / "service.sqlite-wal").read_bytes())
        other = self.core.agents.keys.add("codex")
        self.assertEqual(self.core.agents.keys.names(), ["claude", "codex"])
        for name in ("codex", "owner", "service", "", "Not ok", "a:b"):
            with self.assertRaises(ValueError):
                self.core.agents.keys.add(name)
        old = await self.start(SHOP + "/order", client="codex")
        waiting = self.waiting(await self.raw("click", "codex", session=old, ref=await self.ref(old, "Place order", "codex")))
        self.core.agents.keys.remove("codex")
        self.assertEqual((await self.send("/tool", ask, key=other))[0], 401)
        self.core.agents.keys.add("codex")  # The same name again, before the sweep: the old session stays over.
        self.assertIn("key was removed", await self.refused("snapshot", "codex", session=old))
        with self.assertRaises(ValueError):
            self.core.desk.answer(waiting, "yes")
        await self.core.agents.sweep()
        self.assertEqual(self.posted, [])
        self.assertEqual(self.core.agents.sessions(), [])
        with patch.dict(os.environ, {"FB_AGENTS_PEERS": "192.168.20.50, 10.0.0.9"}):
            self.assertEqual(connect.allowed_peers(), {"127.0.0.1", "::1", "192.168.20.50", "10.0.0.9"})
        with patch.object(connect, "allowed_peers", lambda: {"192.0.2.1"}):
            strict = web.AppRunner(self.core.agents.app())
            await strict.setup()
            listener = web.TCPSite(strict, "127.0.0.1", 0)
            await listener.start()
            async with self.http.get(f"http://127.0.0.1:{listener._server.sockets[0].getsockname()[1]}/health") as answer:
                self.assertEqual(answer.status, 403)
            await strict.cleanup()

    async def test_files(self):
        status, kept = await self.send("/files?name=../a%20b.txt", b"hello")
        self.assertEqual((status, kept["name"], kept["size"]), (200, "a b.txt", 5))
        self.assertEqual((await self.send(f"/files/{kept['id']}", method="GET"))[1], b"hello")
        other = self.core.agents.keys.add("codex")
        self.assertEqual((await self.send(f"/files/{kept['id']}", method="GET", key=other))[0], 404)
        self.assertEqual((await self.send("/files/..%2f..%2fservice.sqlite", method="GET"))[0], 404)
        self.assertEqual((await self.send("/files?name=big", bytes(connect.FILE_BYTES + 1)))[0], 413)
        self.core.agents.files.kept[kept["id"]]["at"] -= connect.FILE_SECONDS + 1
        self.assertEqual((await self.send(f"/files/{kept['id']}", method="GET"))[0], 404)
        self.assertEqual(list((self.core.config.state / "files").iterdir()), [])
        for number in range(connect.FILES_EACH + 3):
            self.core.agents.files.add("claude", str(number), b"x")
        self.assertEqual(len(list((self.core.config.state / "files").iterdir())), connect.FILES_EACH)

    async def test_mcp_with_a_handshake(self):
        async def rpc(method, params=None, id=1, **headers):
            return await self.send("/mcp", {"jsonrpc": "2.0", "id": id, "method": method, "params": params or {}}, **headers)
        for asked, given in (("2025-11-25", "2025-11-25"), ("2025-03-26", "2025-03-26"), ("2024-11-05", "2025-11-25")):
            status, answer = await rpc("initialize", {"protocolVersion": asked, "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})
            self.assertEqual((status, answer["result"]["protocolVersion"], answer["result"]["capabilities"]), (200, given, {"tools": {}}))
        self.assertEqual(await self.send("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}), (202, b""))
        self.assertEqual((await rpc("ping"))[1]["result"], {})
        listed = (await rpc("tools/list", MCP_Protocol_Version="2025-11-25"))[1]["result"]["tools"]
        self.assertEqual([one["name"] for one in listed], [name for name in tools.TOOLS if name != "show"])
        answer = (await rpc("tools/call", {"name": "profiles", "arguments": {}}, id="x"))[1]
        self.assertEqual((answer["id"], answer["result"]["content"][0]["text"]), ("x", "Personal (default)"))
        self.assertTrue((await rpc("tools/call", {"name": "open", "arguments": {}}))[1]["result"]["isError"])
        self.assertEqual((await rpc("tools/call", {"name": "browser_check_look"}))[1]["error"]["code"], -32602)
        self.assertEqual((await rpc("resources/list"))[1]["error"]["code"], -32601)
        self.assertEqual((await rpc("ping", MCP_Protocol_Version="1999-01-01"))[0], 400)
        self.assertEqual((await self.send("/mcp", method="GET"))[0], 405)
        self.assertEqual((await self.send("/mcp", method="DELETE"))[0], 405)
        self.assertEqual((await self.send("/mcp", b"{"))[1]["error"]["code"], -32700)
        self.assertEqual((await self.send("/mcp", []))[1]["error"]["code"], -32600)

    async def test_mcp_without_a_handshake(self):
        meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}

        async def rpc(method, params=None, meta=meta, **headers):
            sent = {"MCP_Protocol_Version": "2026-07-28", "Mcp_Method": method, **headers}
            return await self.send("/mcp", {"jsonrpc": "2.0", "id": 1, "method": method, "params": {**(params or {}), "_meta": meta}}, **{k: v for k, v in sent.items() if v})
        status, answer = await rpc("server/discover")
        self.assertEqual((status, answer["result"]["supportedVersions"], answer["result"]["resultType"]), (200, ["2026-07-28"], "complete"))
        self.assertEqual(answer["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"], "core-browser")
        answer = (await rpc("tools/list"))[1]["result"]
        self.assertEqual((len(answer["tools"]), answer["cacheScope"], answer["ttlMs"] > 0), (len(tools.TOOLS) - 1, "private", True))
        call = {"name": "profiles", "arguments": {}}
        self.assertEqual((await rpc("tools/call", call, Mcp_Name="profiles"))[1]["result"]["resultType"], "complete")
        self.assertEqual((await rpc("tools/call", call, Mcp_Name="=?base64?cHJvZmlsZXM=?="))[0], 200)
        for wrong in ({"Mcp_Name": "open"}, {}, {"Mcp_Name": "profiles", "Mcp_Method": "tools/list"}, {"Mcp_Name": "profiles", "MCP_Protocol_Version": "2025-11-25"},
                      {"Mcp_Name": "profiles", "MCP_Protocol_Version": ""}):
            status, answer = await rpc("tools/call", call, **wrong)
            self.assertEqual((status, answer["error"]["code"]), (400, -32020), wrong)
        self.assertEqual((await rpc("tools/list", meta={"io.modelcontextprotocol/protocolVersion": "2026-07-28"}))[1]["error"]["code"], -32602)
        status, answer = await rpc("tools/list", meta={**meta, "io.modelcontextprotocol/protocolVersion": "2030-01-01"}, MCP_Protocol_Version="2030-01-01")
        self.assertEqual((status, answer["error"]["code"], answer["error"]["data"]["supported"]), (400, -32022, ["2026-07-28"]))
        status, answer = await rpc("ping")
        self.assertEqual((status, answer["error"]["code"]), (404, -32601))


class Small(unittest.TestCase):
    def test_arguments(self):
        for name, args, wrong in (
            ("open", {"session": "a", "url": "b"}, None), ("open", {"session": "a"}, "open needs url."), ("open", {}, "open needs session and url."),
            ("open", {"session": "a", "url": "b", "x": 1}, "does not take"), ("scroll", {"session": "a", "dy": "9"}, "dy must be number"),
            ("scroll", {"session": "a", "dy": True}, "dy must be number"), ("tabs", {"session": "a", "action": "new"}, "one of"),
            ("start", {"purpose": "x" * 201}, "up to 200"), ("request", {"session": "a", "key": "k", "url": "u", "body": [1]}, None), ("open", [], "object"),
        ):
            found = tools.problem(name, args)
            self.assertEqual(found, None) if wrong is None else self.assertIn(wrong, found)
        self.assertNotIn("secret", tools.problem("save_login", {"site": 5, "password": "secret"}))

    def test_every_tool_exists_and_no_robot_check_tool(self):
        for name in tools.TOOLS:
            self.assertTrue(callable(getattr(agents.Agents, "do_" + name)), name)
        self.assertFalse([name for name in tools.TOOLS if "check" in name or "hold" in name])
        self.assertEqual({name[3:] for name in dir(agents.Agents) if name.startswith("do_")}, set(tools.TOOLS))

    def test_a_secret_with_something_between_its_characters(self):
        for text in ("428157", "428 157", "4-2-8-1-5-7", "4\u200b2\u200b8\u200b1\u200b5\u200b7", "4\n2\n8\n1\n5\n7", r"4\_2\_8\_1\_5\_7"):
            self.assertEqual(tools.mask(f"Code {text}!", {"428157"}), "Code ••••!", text)
        for value in ("hunter2-Secret-Pw", "a.b*c[d]e", "p w\\d/^$x", "pässwörd|1", "x\"y'z<&>"):
            self.assertEqual(tools.mask(f"<{value}>", {value}), "<••••>", value)
            self.assertEqual(tools.mask(f"<{tools.quote(value, safe='')}>", {value}), "<••••>", value)
        self.assertEqual(tools.mask("428 158, 4281", {"428157", ""}), "428 158, 4281")
        for value, text in (("ab__cdef12", r"ab\_\_cdef12"), ("ab__cdef12", "a b _ _ c d e f 1 2"), ("a-b-c-1", r"a\-b\-c\-1"), ("a-b-c-1", "a - b - c - 1"),
                            ("-_abc123_-", r"\-\_abc123\_\-"), ("-_abc123_-", "- _ a b c 1 2 3 _ -"), ("--------", r"\-\-\-\-\-\-\-\-"), ("-----a", r"\-\-\-\-\-a"),
                            ("a......b", "a......b"), ("pw.-1.-2", "pw.\u200b-1.\u200b-2")):
            self.assertEqual(tools.mask(f"<{text}>", {value}), "<••••>", (value, text))
        for value, text in (("428157", "4    2    8    1    5    7"), ("a-b-c-1", "abc1 ab-c1 a b c1"), ("-----a", "x ---a"), ("--------", "- - -----"), ("abc", "abc")):
            self.assertEqual(tools.mask(text, {value}), text, (value, text))
        self.assertEqual(tools.mask("x-428157-428157 y", {"428157", "x-428157"}), "••••-•••• y")
        self.assertEqual(tools.mask("a ------ b", {"------"}), "a •••• b")
        start = time.monotonic()  # Made to be slow for a pattern.
        for value in ("-" * 40, "-_" * 20 + "x", "a-" * 20, "a" * 40, "-----a"):
            tools.mask("-" * 50_000 + "a-" * 50_000 + "a    " * 20_000, {value})
        tools.mask(("a" * 39 + "    ") * 5_000, {"a" * 40})
        self.assertLess(time.monotonic() - start, 5)

    def test_scripts_in_a_page_find_the_same(self):
        values = ["428157", "x-428157", "------", "p_w_o_r_d_1", "pässwörd", "ab__cdef12", "a-b-c-1", "-_abc123_-", "-----a", "a......b", "abc"]
        chosen = random.Random(5)
        texts = ["", "Code 4-2-8 157!", "x-428157-428157 y", "4    2    8    1    5    7", "päss|wörd é", "abc1 ab-c1 a b c1"]
        for value in values * 40:  # Each value with some of these in, or taken out.
            texts.append("<" + "".join(one * (chosen.random() > 0.1) + "".join(chosen.choices("-_ .\\\u200b", k=chosen.choice((0, 0, 0, 1, 2, 3, 4)))) for one in value) + ">")
        cases = [(text, tools._forms(values, 1)) for text in texts]
        script = f"{tools.SPANS} process.stdout.write(JSON.stringify(JSON.parse(require('fs').readFileSync(0, 'utf8')).map(([text, forms]) => spans(text, forms))))"
        seen = json.loads(subprocess.run(["node", "-e", script], input=json.dumps(cases), capture_output=True, text=True, check=True, timeout=20).stdout)
        self.assertGreater(sum(map(bool, seen)), 100)
        self.assertGreater(sum(not one for one in seen), 50)
        for (text, forms), there in zip(cases, seen):
            covered = {at for start, end in there for at in range(start, end)}
            self.assertEqual(covered, {at for start, end in tools.spans(text, forms) for at in range(start, end)}, text)

    def test_dev_hosts(self):
        dev = agents.DevHosts(("192.168.20.50:4300-4399", "preview.test:80"))
        for url in ("http://192.168.20.50:4300/a?b", "https://192.168.20.50:4399", "192.168.20.50:4350/x", "http://preview.test/", "http://PREVIEW.test:80"):
            self.assertIsNotNone(dev.url(url), url)
        for url in ("http://192.168.20.50:4400", "http://192.168.20.50", "http://192.168.20.5:4300", "ftp://192.168.20.50:4300", "http://192.168.20.50:4300@evil.example",
                    "http://a@192.168.20.50:4300", "http://192.168.20.50.evil.example:4300", "http://192.168.20.50:99999", "", None, 5):
            self.assertIsNone(dev.url(url), url)
        for wrong in ("192.168.20.50", "host:", "host:a", ":80"):
            with self.assertRaises(SystemExit):
                agents.DevHosts((wrong,))

    def test_engine_wording(self):
        for words, has in ((
            "Something covers it, or ask the user to use Take control.", "or use ask_owner."), ("Call browser_snapshot again.", "Call snapshot again."),
            ('{"blocked": true, "next": "browser_check_look"}', "ask_owner"), ("No unambiguous sign-in form. Use Take control for this page.", "Use ask_owner for this page."),
            ("This page is a bot check, not content. Call browser_snapshot and do what its Bot check line says.", "ask_owner"),
        ):
            found = tools.plain(words)
            self.assertIn(has, found)
            for word in ("browser_", "Take control", "the user"):
                self.assertNotIn(word, found)


if __name__ == "__main__":
    unittest.main()
