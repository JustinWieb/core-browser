"""His hands on an agent's page in that agent's chat, without the PIN.

The card in a chat cannot tell Owner from an agent, so without the PIN it follows the rules for agents (sites.risk):
what would wait for Owner's yes there waits for his PIN here. Nothing here adds a request, and nothing needs one, so an
agent that got hold of a card can do no more with it than with its own tools. screen.Card shows the page meanwhile.
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
from pathlib import Path
from urllib.parse import urlsplit

import sites
import tools

log = logging.getLogger("agents")
HOLD = 120              # Seconds after his last touch in which the page stays his. The engine has the same for real control.
MOST_BACK = 500         # Characters that one message can take away.
KEYS = {"Enter": 13, "Backspace": 8, "Tab": 9, "Escape": 27, "Delete": 46, "ArrowLeft": 37, "ArrowUp": 38, "ArrowRight": 39, "ArrowDown": 40, "Home": 36, "End": 35, "PageUp": 33, "PageDown": 34}
# Chrome on Linux runs these by name, because the shortcut alone does nothing when it comes from DevTools.
EDITS = {"a": "selectAll", "z": "undo", "x": "cut"}
FIELDS = Path(__file__).with_name("web").joinpath("fields.js").read_text()
WHY = {"frame": "This part of the page is from another site.", "drawing": "This part of the page is a drawing, so nothing can tell what a click does there.",
       "many": "Too many controls lie on top of each other here.", "closed": "This part of the page keeps its content to itself.",
       "password": "This is a password box.", "file": "This gives a file to the page.",
       tools.ROBOT: "This is a robot check.", tools.FRAME: "This part of the page is from another site.", tools.WHOLE: "This box has a password or a code in it."}

PRESSES = {"click", "dblclick", "mousedown", "mouseup", "pointerdown", "pointerup", "touchstart", "touchend"}

# Everything that a click at a point reaches and that can act, innermost first: what is there, if it says something, and
# each control around it. `what` names a place where nobody can know that. After those comes what lies inside the first
# control, or around the point when there is none: _under() keeps the ones that listen for a press. An agent can press
# the control but not those. With `again`, the places of the ones it kept, it says whether all is still the same.
AT = r"""function (x, y, again) {
  const PRESS = 'a,area,button,input,select,option,textarea,summary,label,[onclick],[role=button],[role=link],[role^=menuitem],[role=option],' +
    '[role=checkbox],[role=radio],[role=switch],[role=tab],[role=treeitem],[contenteditable=""],[contenteditable=true],[contenteditable=plaintext-only]';
  const attr = (one, name) => Element.prototype.getAttribute.call(one, name) || '';
  const said = one => String(attr(one, 'aria-label') || one.innerText || attr(one, 'title') || attr(one, 'alt')).replace(/\s+/g, ' ').trim();
  const up = one => one.assignedSlot || one.parentElement || one.getRootNode().host || null;
  const hand = one => !!one && getComputedStyle(one).cursor === 'pointer', page = one => /^(BODY|HTML)$/.test(one.tagName);
  const own = one => Array.from(one.childNodes).some(part => part.nodeType === 3 && part.data.trim());
  let root = document, at = null, what = '';
  for (let deep = 0; deep < 10; deep++) {
    let hit = root.elementFromPoint(x, y);
    for (let inner; hit && hit.shadowRoot && (inner = hit.shadowRoot.elementFromPoint(x, y)) && inner !== hit;) hit = inner;
    if (!hit) { what = at ? 'frame' : ''; break; }
    at = hit;
    if (!/^I?FRAME$/.test(at.tagName)) break;
    const box = at.getBoundingClientRect(), css = getComputedStyle(at);
    root = null;
    try { root = at.contentDocument; } catch (error) { /* Another site's. */ }
    if (!root || Math.abs(box.width - at.offsetWidth) > 1 || Math.abs(box.height - at.offsetHeight) > 1) { what = 'frame'; break; }
    x -= box.left + at.clientLeft + parseFloat(css.paddingLeft);
    y -= box.top + at.clientTop + parseFloat(css.paddingTop);
  }
  const list = [];
  let first = null, named = at;
  for (let one = at; one && !page(one); one = up(one)) {
    if (!Element.prototype.matches.call(one, PRESS) && !(hand(one) && !hand(up(one)))) continue;
    first = first || one;
    list.push(one.tagName === 'LABEL' && one.control || one);
  }
  for (let more = 4; more && named && !said(named); more--) {
    const over = up(named);
    if (!over || page(over) || over.getBoundingClientRect().height > 140) break;
    named = over;
  }
  // A place around other things, with a long text and no hand, is only judged if it listens.
  if (named && !page(named) && !list.includes(named) && !(first && (said(first) === said(named) || first.tagName === 'LABEL' && first.control))
    && (said(named).length <= 80 || hand(named) || !first && own(named))) list.unshift(named);
  const around = [];
  for (let one = at; one && !page(one) && (one !== first || one.tagName === 'LABEL' && one.control); one = up(one)) {
    if (!list.includes(one)) around.push(one);
    if (one === first) break;
  }
  if (at && /^(CANVAS|EMBED|OBJECT|FENCEDFRAME)$/.test(at.tagName)) what = 'drawing';
  for (const one of list) {
    if (one.tagName === 'INPUT' && /^(password|file)$/.test(one.type)) what = one.type;
    if (/^(SELECT|OPTION)$/.test(one.tagName)) what = what || 'menu';
    if (one.matches(':disabled') || attr(one, 'aria-disabled') === 'true') what = what || 'off';
  }
  if (list.length > 12) what = what || 'many';
  const parts = list.concat(around), was = window.__at;
  if (again) return !!was && !what && was.count === list.length && was.parts.length === parts.length
    && parts.every((one, i) => one === was.parts[i] && (i >= was.count && !again.includes(i) || said(one).slice(0, 300) === was.words[i]));
  window.__at = {parts, words: list.map(one => said(one).slice(0, 300)), said, count: list.length, what};
  return parts;
}"""

# A shadow root that is closed to scripts shows AT only the element around it. Runs on the element that Chrome itself finds there.
CLOSED = r"""function () {
  for (let root = this.getRootNode(); root.host; root = root.host.getRootNode()) if (root.mode === 'closed') return true;
  return false;
}"""

# Where typing would go: a box, nowhere, or a place where it takes his PIN.
INTO = r"""function () {""" + sites.PARTS + tools.INNER + r"""
  if (!focused) return 'nowhere';
  const tag = focused.tagName;
  if (/^(I?FRAME|EMBED|OBJECT|CANVAS|FENCEDFRAME)$/.test(tag)) return 'frame';
  if (focused.type === 'password') return 'password';
  if (focused.isContentEditable || focused.ownerDocument.designMode === 'on' || tag === 'TEXTAREA') return 'box';
  if (tag === 'INPUT') return /^(button|submit|reset|image|checkbox|radio|file|color|range|hidden)$/.test(focused.type) ? 'nowhere' : 'box';
  return /^(BODY|HTML|A|AREA|BUTTON|SELECT|SUMMARY)$/.test(tag) ? 'nowhere' : 'closed';
}"""


def boxes(found: str, hide=str) -> dict:
    """What FIELDS found. The names in a menu are cut here, because half of a hidden value would not be recognised."""
    found = json.loads(found)
    for one in found.get("fields", ()):
        if "options" in one:
            names = hide("\0".join(one["options"])).split("\0")  # At once, because a menu can have hundreds and this runs many times a second.
            one["options"] = [name[:80] for name in (names if len(names) == len(one["options"]) else map(hide, one["options"]))]
    return found


def strokes(name: str, keys: int = 0) -> tuple[dict, dict]:
    """A key going down and up, as Chrome wants it. Command works as Ctrl."""
    code = KEYS.get(name) or (ord(name.upper()) if len(name) == 1 and name.isalnum() else 0)
    about = {"key": name, "code": name if name in KEYS else f"Key{name.upper()}", "windowsVirtualKeyCode": code, "modifiers": keys & ~4 | (2 if keys & 4 else 0)}
    more = {"type": "keyDown", "text": "\r"} if name == "Enter" else {"type": "rawKeyDown"}
    if keys & 6 and name.lower() in EDITS:
        more["commands"] = [EDITS[name.lower()]]
    return {**about, **more}, {**about, "type": "keyUp"}


class Hands:
    """Part of agents.Agents."""

    async def lend(self, id: str, width: int, height: int, sharp: float) -> None:
        """The page takes the size of his screen, and its agent waits."""
        session = self.live[id]
        if not session.size:
            self.core.history.add("A chat", "took control of a page", profile=self.core.pool.selected(session.key), session=id)
        session.his = time.time() + HOLD
        async with self._page(session, his=True) as page:
            await page._ready(input_tool=True, allow_dialog=True)
            context = page.browser
            session.size = session.size or context.viewport
            await self._bars(context, False)
            await context.set_viewport(width, height)
            session.sharp = min(sharp, 1600 / context.viewport[0])

    async def give_back(self, id: str) -> None:
        """Its agent goes on, with the page at the size it had."""
        session = self.live.get(id)
        if not session:
            return
        size, session.size, session.sharp = session.size, None, 1.0
        try:
            if size:
                async with self._page(session, his=True) as page:
                    await self._bars(page.browser, True)
                    await page.browser.set_viewport(*size)
        except Exception as error:  # noqa: BLE001  Its browser is closing, or he took real control.
            log.info("a page kept its size: %s", type(error).__name__)
        finally:
            session.his = 0.0

    async def _bars(self, context, on: bool) -> None:
        """Pictures of the page leave its scroll bars out, so without them it is as wide as its picture. Chrome applies it with the next size."""
        for tab in context.tabs:
            await context.owner.send("Emulation.setScrollbarsHidden", {"hidden": not on}, session=tab.session_id)

    async def fields(self, id: str) -> dict:
        """Where the page's text boxes and menus are, so his phone opens its keyboard for them."""
        async with self._page(self.live[id], his=True) as page:
            found = await tools.in_page(page.browser, f"function () {{ const found = {FIELDS}; return found; }}")
        filled = self._filled(self.core.pool.selected(self.live[id].key))
        return boxes(found, lambda label: tools.mask(label, filled))

    def question(self, id: str) -> dict | None:
        """The question that the page asks, with the same things hidden as in every answer to its agent."""
        session = self.live[id]
        tab = self.core.pool.context(session.key).active_tab()
        if not tab or not tab.dialog:
            return None
        return {"kind": tab.dialog["type"], "text": tools.mask(tab.dialog["message"], self._filled(self.core.pool.selected(session.key))), "value": ""}

    async def touch(self, id: str, m: dict) -> dict | None:
        """One thing he did on the page. {why}: that takes his PIN, and nothing was done. {said}: something to tell him."""
        from ct_browser import BrowserUnavailable
        from ct_browser_tools import ToolError
        session = self.live.get(id)
        if not session or self.paused:
            return None
        session.his = time.time() + HOLD
        try:
            async with self._page(session, his=True) as page:
                await page._ready(input_tool=True, allow_dialog=True)
                if bool(page.browser.active_tab().dialog) != (m["t"] == "dialog"):
                    return None  # A question stops the page.
                return await getattr(self, "_his_" + m["t"])(session, page, m)
        except tools.Refusal as error:
            return {"why": WHY[str(error)]} if str(error) in WHY else {"said": "The page changed. Try again."}
        except ToolError:
            return {"said": "The page changed. Try again."}
        except BrowserUnavailable:
            return None

    async def _mouse(self, page, kind: str, x: float, y: float, **more) -> None:
        """Straight to the page, without the pointer that shows what an agent does."""
        context = page.browser
        context.assert_agent_control()
        work = asyncio.ensure_future(context.owner.send("Input.dispatchMouseEvent", {"type": kind, "x": x, "y": y, **more}, session=context.active_tab().session_id))
        await asyncio.wait({work}, timeout=1)  # A click that opens a question never answers.
        work.cancel()

    async def _key(self, page, name: str, keys: int = 0) -> None:
        for one in strokes(name, keys):
            await page.browser.agent_send("Input.dispatchKeyEvent", one)

    async def _under(self, page, x: float, y: float) -> tuple[str, dict[int, str]]:
        """What AT finds: a place that takes his PIN, or what acts there, as the page's own objects."""
        context = page.browser
        world = (await context.agent_send("Page.createIsolatedWorld", {"frameId": context.active_tab().target_id, "worldName": tools.WORLD}))["executionContextId"]
        found = await context.agent_send("Runtime.callFunctionOn", {"functionDeclaration": AT, "arguments": [{"value": x}, {"value": y}], "executionContextId": world})
        if "objectId" not in found["result"]:
            raise tools.Refusal(tools.CHANGED)
        about = await context.agent_send("Runtime.callFunctionOn", {
            "functionDeclaration": "function () { return [window.__at.what, window.__at.count, this.length, scrollX, scrollY]; }", "objectId": found["result"]["objectId"], "returnByValue": True})
        what, count, total, left, top = about["result"]["value"]
        if not what:
            hit = await context.agent_send("DOM.getNodeForLocation", {"x": round(x + left), "y": round(y + top), "ignorePointerEventsNone": False})
            node = (await context.agent_send("DOM.resolveNode", {"backendNodeId": hit["backendNodeId"]}))["object"]["objectId"]
            closed = await context.agent_send("Runtime.callFunctionOn", {"functionDeclaration": CLOSED, "objectId": node, "returnByValue": True})
            what = "closed" if closed["result"].get("value") is not False else ""

        async def part(at):
            one = await context.agent_send("Runtime.callFunctionOn", {"functionDeclaration": "function (at) { return this[at]; }", "arguments": [{"value": at}],
                                                                      "objectId": found["result"]["objectId"]})
            node = (await context.agent_send("DOM.describeNode", {"objectId": one["result"]["objectId"]}))["node"]["backendNodeId"]
            object = (await context.agent_send("DOM.resolveNode", {"backendNodeId": node}))["object"]["objectId"]
            if at >= count and not PRESSES & {one["type"] for one in (await context.agent_send("DOMDebugger.getEventListeners", {"objectId": object}))["listeners"]}:
                return None
            return object
        parts = {at: one for at, one in enumerate(await asyncio.gather(*map(part, range(0 if what else total)))) if one}
        # What these say is only read now, because it takes long for a big part of a page and most do not listen.
        await context.agent_send("Runtime.callFunctionOn", {
            "functionDeclaration": "function (...kept) { for (const at of kept) window.__at.words[at] = window.__at.said(this[at]).slice(0, 300); }",
            "arguments": [{"value": at} for at in parts if at >= count], "objectId": found["result"]["objectId"]})
        return what, parts

    async def _his_tap(self, session, page, m):
        x, y = float(m["x"]), float(m["y"])
        await self._mouse(page, "mouseMoved", x, y)  # First, because a page can change under the pointer.
        what, controls = await self._under(page, x, y)
        if what:
            return {"why": WHY[what]} if what in WHY else None
        for control in controls.values():
            *_, why = await self._judge(session, page, "touch", {}, await self._place(page, control))
            if why:
                return {"why": why}
        if not await tools.in_page(page.browser, AT, x, y, list(controls)):
            raise tools.Refusal(tools.CHANGED)
        self._withdraw(session)
        for kind, held in (("mousePressed", 1), ("mouseReleased", 0)):
            await self._mouse(page, kind, x, y, button="left", buttons=held, clickCount=max(1, min(3, int(m.get("count") or 1))))

    async def _his_hold(self, session, page, m):
        return await self._his_tap(session, page, m) or {"copied": True}

    async def _his_scroll(self, session, page, m):
        await self._mouse(page, "mouseWheel", m["x"], m["y"], deltaX=m["dx"], deltaY=m["dy"])

    async def _into(self, page) -> bool:
        """Whether typing goes into a box. Not into a password box or a place that nobody can look into, and not into half a password."""
        if (what := await tools.in_page(page.browser, INTO)) in WHY:
            raise tools.Refusal(what)
        await self._whole(page)
        return what == "box"

    async def _his_text(self, session, page, m):
        if not await self._into(page):
            return
        self._withdraw(session)
        for _ in range(min(int(m.get("back") or 0), MOST_BACK)):
            await self._key(page, "Backspace")
        if m.get("add"):
            await page.browser.agent_send("Input.insertText", {"text": str(m["add"])})

    async def _his_key(self, session, page, m):
        key, keys = str(m["key"]), int(m.get("keys") or 0)
        if key not in KEYS and not (keys & 6 and key.lower() in ("a", "z")):
            return None
        if key not in ("Tab", "Escape", "Home", "End", "PageUp", "PageDown", "ArrowLeft", "ArrowRight", "a", "A"):
            await self._into(page)
        if key == "Enter":
            expected, element, _, why = await self._judge(session, page, "press", {"key": key})
            if why:
                return {"why": why}
            self._withdraw(session)
            await self._pressed(page, key, expected, element)
            return None
        self._withdraw(session)
        await self._key(page, key, keys)

    async def _his_choose(self, session, page, m):
        self._withdraw(session)
        await tools.in_page(page.browser, "function (field, option) { window.__choose && window.__choose(field, option); }", int(m["field"]), int(m["option"]))

    async def _his_dialog(self, session, page, m):
        seen, accept = await page.dialog_observation(), bool(m["ok"])
        if not seen["dialog"]:
            return None
        why = sites.risk("dialog", {"url": seen["url"]}, seen["dialog"], {"accept": accept})
        if why and not self._own_preview(session, seen["url"]):
            return {"why": why}
        self._withdraw(session)
        await page.dialog(accept, str(m["text"]) if accept and m.get("text") else None, {**seen["dialog"], "url": seen["url"]} if why else None)

    async def _his_copy(self, session, page, m):
        return None if m.get("held") else {"said": "Copying takes your PIN."}
