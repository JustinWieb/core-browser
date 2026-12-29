#!/usr/bin/env python3
"""Chat's page actions on Playwright's engine, over the Chrome ct_browser already runs.

The hand-rolled actions (a synthetic el.click(), execCommand typing, a hand-built select) failed on
ordinary sites: a menu that opens on pointerdown, a React field that ignores synthetic input, a
button that is disabled for a moment while the page loads. Playwright's actions are real mouse and
keyboard input with actionability built in: they scroll the control into view and wait until it is
visible, stable, enabled and the thing that would actually receive the press.

What stays in ct_browser: launching Chrome, the conversation's tabs, confinement (Fetch interception
and the egress proxy), popups, the screencast, Take control, the cursor and the snapshot. Playwright
attaches to that same Chrome over its loopback DevTools port, one connection per Chrome process,
and only performs the action. It is given the exact DOM element behind the approved ref
(window.__ctRefs[i]), never a selector.

The safety contract does not change. An approved action runs only if the page address and the
element's fingerprint still match the approval, the press lands on that element (or its own label)
and not something covering it, a password field is never typed into, and a submit is refused if
the form's destination changed. Because a Playwright click is several steps rather than one
synchronous evaluation, the contract is re-checked at EVENT TIME: for the duration of the action a
capture-phase guard on the element's window looks at every real press, key or input event and
cancels any that would land somewhere else or on a page that moved on. The guard lives in a private
isolated world the page cannot reach, and reports each decision through a CDP binding that exists
only in that world, so "nothing was sent" is said only when the guard saw that nothing was.

If Playwright cannot attach, the caller falls back to the original atomic page script; it never
acts without a check.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import math
import random
import secrets
from contextvars import ContextVar

import ct_browser as web
import ct_browser_blocks as blocks

log = logging.getLogger("ct_browser_actions")

ACTION_TIMEOUT_MS = 3000
# A backstop, not the normal path: the guard takes itself off after this long even if removing it
# fails (a tab that closed, a lost session), so a leftover guard can never hold the page's real input
# (Owner's, under Take control) for longer. A click is at most two Playwright steps of
# ACTION_TIMEOUT_MS each (scroll into view, then press); the rest is margin.
GUARD_LIFETIME_MS = 2 * ACTION_TIMEOUT_MS + 6000
GUARD_HELD_MS = ACTION_TIMEOUT_MS + 2000  # Longer than Playwright goes on trying.
# Isolated worlds kept for reuse, one per frame document; older ones are forgotten past this many.
MAX_GUARD_WORLDS = 32
# Inputs Playwright fills by setting the value and firing (untrusted) input and change events,
# rather than by typing (injectedScript.fill). Every other fillable input is typed into.
DIRECT_VALUE_TYPES = ("color", "date", "time", "datetime-local", "month", "range", "week")
# Inputs browser_type may type into (an <input> with no or an unknown type is "text").
TEXT_INPUT_TYPES = ("text", "search", "email", "url", "tel", "number") + DIRECT_VALUE_TYPES
CONNECT_TIMEOUT_MS = 10000
PAGE_LOOKUP_S = 3.0
FINGERPRINT_KEYS = ("kind", "tag", "type", "role", "name", "href", "sameOrigin", "formAction", "formMethod", "formTarget", "challenge")
# Playwright key names for the fixed list ct_browser_tools accepts.
PLAYWRIGHT_KEYS = {"Space": " "}
# browser_hold: how long the press may last (the model tool's own bounds, lib/ct-chat/tools/browser.ts).
HOLD_MIN_S, HOLD_MAX_S = 0.5, 15.0
# Bot walls score the pointer: a press that arrives at the exact centre of a control, from nowhere,
# with no time between down and up, is not a person. Every press therefore travels a curved path
# from where the pointer last was, lands at a varied point inside the control, and is held for a
# moment; typing goes key by key at varied intervals. The safety contract above is unchanged.
_rng = random.SystemRandom()


class ActionsUnavailable(RuntimeError):
    """Playwright is not attached. Nothing was sent; the caller may use the atomic page script."""


# -- the Playwright connection --------------------------------------------------------------------

_driver = None
_driver_loop = None
_driver_lock: asyncio.Lock | None = None


async def _playwright():
    """One Playwright driver (a Node process it ships with) per worker event loop, started on the
    first action. The worker has one loop; tests make one per case."""
    global _driver, _driver_loop, _driver_lock
    loop = asyncio.get_running_loop()
    if _driver_loop is not loop:
        _driver, _driver_loop, _driver_lock = None, loop, asyncio.Lock()
    async with _driver_lock:
        if _driver is None:
            from playwright.async_api import async_playwright
            _driver = await async_playwright().start()
        return _driver


async def stop_driver() -> None:
    """Stop the driver started on this loop, if any. Chrome and its tabs are not touched."""
    global _driver
    if _driver is not None and _driver_loop is asyncio.get_running_loop():
        driver, _driver = _driver, None
        with contextlib.suppress(Exception):
            await driver.stop()


class PlaywrightLink:
    """One Playwright connection to one Chrome process, made lazily and remade after a restart."""

    def __init__(self, owner) -> None:
        self.owner = owner
        self.browser = None
        self.endpoint = ""
        self._lock = asyncio.Lock()
        self._targets: dict[object, str] = {}

    async def connect(self):
        endpoint = str(getattr(self.owner, "devtools_endpoint", "") or "")
        if not endpoint.startswith("ws://127.0.0.1:") or not self.owner.running:
            raise ActionsUnavailable("the browser has no DevTools endpoint")
        async with self._lock:
            if self.browser is not None and self.endpoint == endpoint and self.browser.is_connected():
                return self.browser
            await self._drop()
            try:
                driver = await _playwright()
                browser = await driver.chromium.connect_over_cdp(endpoint, timeout=CONNECT_TIMEOUT_MS)
            except Exception as err:  # noqa: BLE001
                raise ActionsUnavailable(f"could not attach: {type(err).__name__}") from None
            try:
                # Playwright turns downloads on for the default context it adopts (saved into its
                # own temporary folder). Downloads belong in the worker's private folder
                # (ct_browser_files); say so again, last.
                routed = getattr(self.owner, "set_download_behavior", None)
                if routed is not None:
                    await routed()
                else:
                    await self.owner.send("Browser.setDownloadBehavior", {"behavior": "deny"})
                # Playwright dismisses a dialog nobody listens for. Dialogs are the model's to answer
                # (browser_dialog), so listen and leave them open.
                for adopted in browser.contexts:
                    adopted.on("dialog", _leave_dialog)
            except Exception as err:  # noqa: BLE001
                with contextlib.suppress(Exception):
                    await browser.close()
                raise ActionsUnavailable(f"could not route downloads: {type(err).__name__}") from None
            self.browser, self.endpoint = browser, endpoint
            return browser

    async def page_for(self, target_id: str):
        """The Playwright Page for one of this Chrome's tabs, by its CDP target id."""
        browser = await self.connect()
        deadline = asyncio.get_running_loop().time() + PAGE_LOOKUP_S
        while True:
            live = []
            for context in browser.contexts:
                for page in context.pages:
                    live.append(page)
                    known = self._targets.get(page)
                    if known is None:
                        try:
                            session = await context.new_cdp_session(page)
                            try:
                                info = await session.send("Target.getTargetInfo")
                            finally:
                                with contextlib.suppress(Exception):
                                    await session.detach()
                        except Exception:  # noqa: BLE001  (a page closing under us)
                            continue
                        known = str((info.get("targetInfo") or {}).get("targetId") or "")
                        self._targets[page] = known
                    if known == target_id:
                        return page
            for page in [one for one in self._targets if one not in live]:
                self._targets.pop(page, None)
            if asyncio.get_running_loop().time() > deadline:
                raise ActionsUnavailable("the tab is not visible to Playwright")
            await asyncio.sleep(0.1)

    async def _drop(self) -> None:
        browser, self.browser, self.endpoint = self.browser, None, ""
        self._targets.clear()
        if browser is not None:
            # For a browser reached over CDP this disconnects; it closes no tab of ours.
            with contextlib.suppress(Exception):
                await browser.close()

    async def close(self) -> None:
        async with self._lock:
            await self._drop()


def _leave_dialog(dialog) -> None:
    """A page's alert/confirm/prompt stays open for browser_dialog (ct_browser records it)."""


def link_for(owner) -> PlaywrightLink:
    link = getattr(owner, "playwright_link", None)
    if link is None:
        link = PlaywrightLink(owner)
        owner.playwright_link = link
    return link


# -- page scripts -----------------------------------------------------------------------------------

# What a control is called and where a link goes. The snapshot, the approval and the check at the moment
# of the action all use these, because an action is refused when any two of them disagree.
NAME_JS = r"""
  // A file field its page left unnamed says what it accepts, without the quotes and brackets a snapshot line cannot carry.
  function ctFileName(el) {
    if (!el || el.tagName !== 'INPUT' || String(el.type).toLowerCase() !== 'file') return '';
    var accept = String(el.getAttribute('accept') || '').replace(/["\[\]]/g, '').slice(0, 60);
    return 'Choose file' + (accept ? ' (' + accept + ')' : '') + (el.multiple ? ', several' : '');
  }
  function ctNameOf(el, challenge, title) {
    if (title === undefined) title = el.getAttribute('title');
    var label = el.getAttribute('aria-label') || el.getAttribute('alt') || el.getAttribute('placeholder') || '';
    // What such an input shows is its label. No other field's value is read.
    if (!label && el.tagName === 'INPUT' && /^(submit|button|reset)$/i.test(el.type)) label = el.value || {submit: 'Submit', reset: 'Reset'}[el.type] || '';
    if (!label && el.labels && el.labels.length) {
      var copy = el.labels[0].cloneNode(true);
      copy.querySelectorAll('input,textarea,select').forEach(function (e) { e.remove(); });
      label = copy.textContent || '';
    }
    if (!label && !el.isContentEditable && el.tagName !== 'INPUT' && el.tagName !== 'TEXTAREA' && el.tagName !== 'SELECT') label = el.innerText || el.textContent || '';
    if (!String(label).trim()) label = title || ctFileName(el);
    if (!String(label).trim()) label = ctChallengeName(challenge);
    return String(label).replace(/\s+/g, ' ').trim().slice(0, 200);
  }
  // Something a page made clickable without saying what it is: a row of an inbox, a card, an option of its own
  // dropdown. The hand the pointer turns into is the only sign a person gets. One whose own link or button already
  // carries most of its words is left out.
  function ctPressable(el) {
    if (!/^(div|span|li|ul|tr|td|p|section|article|figure|img|dt|dd)$/i.test(String(el.tagName)) || el.isContentEditable) return false;
    var view = el.ownerDocument.defaultView, up = el.parentElement;
    if (!view) return false;
    if (view.getComputedStyle(el).cursor !== 'pointer' || up && view.getComputedStyle(up).cursor === 'pointer') return false;
    if (el.closest('a,button,label,summary,select,[role=button],[role=link],[role=tab],[role=menuitem],[role=checkbox],[role=radio]')) return false;
    var box = el.getBoundingClientRect(), text = String(el.innerText || '').trim();
    if (box.width * box.height > view.innerWidth * view.innerHeight / 2 || !text && !ctNameOf(el, null)) return false;
    var inner = Array.from(el.querySelectorAll('a[href],button,input,select,textarea,[role=button],[role=link]'));
    return !inner.length || inner.reduce(function (sum, one) { return sum + String(one.innerText || '').trim().length; }, 0) * 2 < text.length;
  }
  // A button only because ctPressable says so.
  function ctIsRow(el) {
    return !/^(button|link|searchbox|textbox|checkbox|radio|tab|menuitem|password)$/i.test(el.getAttribute('role') || '') && !ctChallengeOf(el) && ctPressable(el);
  }
  function ctRoleOf(el, challenge) {
    return ctIsRow(el) ? 'button' : el.getAttribute('role') || (challenge ? 'button' : null);
  }
  // Whether a press on `node`, which is somewhere in such a row, would press a control of its own there: the row's
  // Delete button, a link, another site's frame. The row's words do not say what that one does.
  function ctInRow(el, node) {
    var row = el.getBoundingClientRect();
    for (var at = node; at && at !== el; at = at.parentElement || at.getRootNode().host) {
      if (at.matches('a,button,input,select,textarea,summary,label,iframe,object,embed,[contenteditable],[role=button],[role=link],[role=menuitem],[role=checkbox],[role=switch],[role=radio],[role=tab],[role=option],[role=combobox]')) return true;
      var box = at.getBoundingClientRect();
      // These may also be what the whole row is wrapped in.
      if (box.width * box.height * 2 < row.width * row.height && at.matches('svg,[tabindex]:not([tabindex^="-"]),[onclick],[aria-label],[aria-haspopup]')) return true;
    }
    return false;
  }
  // What a press at this point of such a row would press instead of the row, or '' when it presses the row.
  function ctRowCover(el, x, y) {
    var hit = el.ownerDocument.elementFromPoint(x, y);
    if (!hit) return 'nothing to press';
    var ours = el.contains(hit);
    for (var inner; ours && hit.shadowRoot && (inner = hit.shadowRoot.elementFromPoint(x, y)) && inner !== hit;) hit = inner;
    return ours && !ctInRow(el, hit) ? '' : (ctNameOf(hit, null) || hit.tagName.toLowerCase()).slice(0, 80);
  }
  // A link inside an SVG keeps its address in an object of its own.
  function ctLinkOf(el, loc) {
    var raw = String(el.tagName).toLowerCase() !== 'a' ? '' : typeof el.href === 'string' ? el.href : (el.href && typeof el.href.baseVal === 'string' ? el.href.baseVal : '');
    if (!raw) return { href: '', same: false };
    try {
      var parsed = new URL(raw, loc.href);
      return { href: parsed.href.slice(0, 200), same: parsed.origin === loc.origin };
    } catch (err) { return { href: '', same: false }; }
  }
""".strip()

ROW_JS = blocks.CHALLENGE_CONTROL_JS.strip() + "\n" + NAME_JS

# The approval fingerprint, computed exactly as ct_browser_tools.approval_script computes it (the
# parity is tested on real pages). `loc` is the top page's location, which is what the approval saw.
# `title`, when given, stands in for the title attribute (see the guard's hover allowance).
FINGERPRINT_JS = r"""
function (el, loc, title) {
CHALLENGE
  var challenge = ctChallengeOf(el), link = ctLinkOf(el, loc);
  var formProp = function (form, key) { return Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, key).get.call(form); };
  return {
    kind: el.isContentEditable ? 'editable' : 'interactive',
    tag: el.tagName.toLowerCase(), type: el.getAttribute('type'), role: ctRoleOf(el, challenge),
    name: ctNameOf(el, challenge, title),
    href: el.tagName === 'A' ? el.href : link.href, sameOrigin: link.same,
    formAction: el.form ? (el.getAttribute('formaction') !== null ? el.formAction : formProp(el.form, 'action')) : '',
    formMethod: el.form ? (el.getAttribute('formmethod') || formProp(el.form, 'method')).toLowerCase() : '',
    formTarget: el.form ? (el.getAttribute('formtarget') || formProp(el.form, 'target')) : '',
    challenge: ctLoneChallenge(el, challenge)
  };
}
""".replace("CHALLENGE", ROW_JS)

# Shared helpers for the main-world checks. `top` is the top page; refs may live in a same-origin frame.
_COMMON = r"""
  var fingerprint = FINGERPRINT;
  var loc = (function () { try { return window.top.location; } catch (err) { return location; } })();
  var keys = KEYS;
  function matches(expected) {
    if (loc.href !== expected.url) return false;
    var fp = fingerprint(el, loc);
    return keys.every(function (k) { return fp[k] === expected.fingerprint[k]; });
  }
  function formProp(form, key) { return Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, key).get.call(form); }
  function shown(node) {
    if (!node || !node.isConnected) return false;
    var style = node.ownerDocument.defaultView.getComputedStyle(node);
    var box = node.getBoundingClientRect();
    return !!style && style.visibility !== 'hidden' && style.display !== 'none' && box.width >= 4 && box.height >= 4;
  }
""".replace("FINGERPRINT", FINGERPRINT_JS.strip()).replace("KEYS", json.dumps(list(FINGERPRINT_KEYS)))

# Before acting: is it still the approved element on the approved page, and what does a person press?
# Returns {ok, label} or the refusal the caller reports. It changes nothing on the page.
PRECHECK_JS = r"""
(el, cfg) => {
COMMON
  if (!el || !el.isConnected) return {missing: true};
  if (cfg.expected && !matches(cfg.expected)) return {refused: true, reason: 'changed'};
  var action = cfg.action;
  if (action === 'browser_click' || action === 'browser_hold') {
    // A size or colour picker drawn as a visually hidden radio or checkbox under a styled label:
    // the label is the visible control, and the one a person presses. It must belong to this input.
    var labels = Array.from(el.labels || []);
    if ((el.type === 'radio' || el.type === 'checkbox') && !shown(el)) {
      for (var i = 0; i < labels.length; i++) {
        if (labels[i].control === el && shown(labels[i])) return {ok: true, label: i};
      }
      var box = el.getBoundingClientRect();
      if (box.width < 2 || box.height < 2) return {refused: true, reason: 'hidden'};
    }
    return {ok: true, label: -1};
  }
  if (action === 'browser_type') {
    if (el.readOnly || el.type === 'password' || !(el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.isContentEditable)) return {refused: true};
    // Typing presses into the field first: never into a button, checkbox or file input, where that
    // press would be an action the approval did not name.
    if (el.tagName === 'INPUT' && cfg.textTypes.indexOf(String(el.type).toLowerCase()) < 0) return {refused: true};
    if (cfg.submit && !el.form) return {refused: true};
    // A date, time or colour field empties itself when it is given text it cannot hold.
    var takes = el.tagName === 'INPUT' && {date: 'a date like 2027-03-14', time: 'a time like 14:30', 'datetime-local': 'a date and time like 2027-03-14T14:30',
      month: 'a month like 2027-03', week: 'a week like 2027-W11', color: 'a color like #1a2b3c', range: 'a number from ' + (el.min || 0) + ' to ' + (el.max || 100)}[el.type];
    if (takes) {
      var given = String(cfg.text).trim();
      if (el.type === 'color') given = given.toLowerCase();
      var trial = el.ownerDocument.createElement('input');
      trial.type = el.type;
      if (el.type === 'range') { trial.min = el.min; trial.max = el.max; trial.step = 'any'; }
      trial.value = given;
      if (trial.value !== given) return {refused: true, reason: 'format', takes: takes};
    }
    return {ok: true};
  }
  if (action === 'browser_select') {
    if (el.tagName !== 'SELECT' || el.multiple) return {refused: true};
    var found = Array.from(el.options).filter(function (o) { return o.label === cfg.label && !o.disabled && !o.parentElement.disabled; });
    return found.length === 1 ? {ok: true} : {refused: true, reason: 'option',
      options: Array.from(el.options).filter(function (o) { return !o.disabled && !o.parentElement.disabled; }).slice(0, 40).map(function (o) { return o.label; })};
  }
  if (action === 'browser_press') {
    var active = el.ownerDocument.activeElement;
    if (active !== el || el.readOnly || el.type === 'password') return {refused: true};
    return {ok: true};
  }
  return {refused: true};
}
""".replace("COMMON", _COMMON)

# After typing with submit: the form must still be the approved one, on the approved page, and the
# check and the submit happen in the same synchronous evaluation (as in the atomic script).
SUBMIT_JS = r"""
(el, expected) => {
COMMON
  if (!el.isConnected || loc.href !== expected.url || !el.form || el.type === 'password'
      || formProp(el.form, 'action') !== expected.fingerprint.formAction
      || formProp(el.form, 'method').toLowerCase() !== expected.fingerprint.formMethod
      || formProp(el.form, 'target') !== expected.fingerprint.formTarget) return {submitRefused: true};
  HTMLFormElement.prototype.requestSubmit.call(el.form);
  return {submitted: true};
}
""".replace("COMMON", _COMMON)

# Why an action timed out, in the words refusal_answer already speaks.
DIAGNOSE_JS = r"""
(el, target) => {
  if (!el || !el.isConnected || !target || !target.isConnected) return {missing: true};
  if (el.disabled || el.getAttribute('aria-disabled') === 'true') return {missing: true};
  try { target.scrollIntoView({block: 'center', inline: 'center'}); } catch (err) {}
  var style = target.ownerDocument.defaultView.getComputedStyle(target);
  var box = target.getBoundingClientRect();
  if (box.width < 2 || box.height < 2 || style.visibility === 'hidden' || style.display === 'none') return {refused: true, reason: 'hidden'};
  var labels = Array.from(el.labels || []);
  var hit = target.ownerDocument.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
  var ours = !!hit && (hit === el || el.contains(hit) || labels.some(function (l) { return l === hit || l.contains(hit); }));
  if (!ours) {
    var cover = hit ? String(hit.getAttribute('aria-label') || hit.innerText || hit.tagName.toLowerCase()).replace(/\s+/g, ' ').trim().slice(0, 80) : '';
    return {refused: true, reason: 'covered', coveredBy: cover};
  }
  return {refused: true, reason: 'timeout'};
}
"""

# The event-time guard, installed with Runtime.callFunctionOn in a private isolated world, `this`
# being the approved element. Every real press, key or input event on its window passes through it
# first (capture phase on window). It cancels an event that would land on anything other than the
# element or its own label, or that arrives once the page or the element no longer match the
# approval, and reports each decision through the binding only this world can call.
#
# The world is reused for later actions in the same frame document. A reused context id is trusted
# only if it still carries `cfg.mark`, a secret global set when the world was made, so a stale id
# that now names some other context (the page's own world after a process swap) is never used.
GUARD_JS = r"""
function (cfg) {
  if (cfg.fresh) globalThis[cfg.mark] = true;
  else if (globalThis[cfg.mark] !== true) return 'stale';
ROWS
  var el = this;
  var isRow = ctIsRow(el);
  var fingerprint = FINGERPRINT;
  var keys = KEYS;
  var report = globalThis[cfg.binding];
  var win = el.ownerDocument.defaultView;
  var loc = (function () { try { return win.top.location; } catch (err) { return win.location; } })();
  var labels = Array.from(el.labels || []);
  var savedValue = ('value' in el) ? el.value : null;
  var savedIndex = el.tagName === 'SELECT' ? el.selectedIndex : -1;
  var committed = false;
  function send(entry) {
    entry.token = cfg.token;
    try { report(JSON.stringify(entry)); } catch (err) {}
  }
  function matches(title) {
    if (loc.href !== cfg.expected.url || el.type === 'password' || !el.isConnected) return false;
    var fp = fingerprint(el, loc, title);
    return keys.every(function (k) { return fp[k] === cfg.expected.fingerprint[k]; });
  }
  function onPath(event) {
    var path = event.composedPath();
    if (isRow && path.indexOf(el) > 0 && ctInRow(el, path[0].nodeType === 1 ? path[0] : path[0].parentElement)) return false;
    return path.indexOf(el) >= 0 || labels.some(function (l) { return path.indexOf(l) >= 0; });
  }
  function describe(node) {
    if (!node || node.nodeType !== 1) return '';
    return String(node.getAttribute('aria-label') || node.innerText || node.tagName.toLowerCase()).replace(/\s+/g, ' ').trim().slice(0, 80);
  }
  function block(event, reason) {
    event.preventDefault();
    event.stopImmediatePropagation();
    if (event.type === 'input' || event.type === 'change') {
      if (savedIndex >= 0) el.selectedIndex = savedIndex;
      else if (savedValue !== null) el.value = savedValue;
    }
    send({type: event.type, blocked: true, reason: reason, coveredBy: reason === 'covered' ? describe(event.target) : ''});
  }
  function submitAllowed(event) {
    // A form submission from this element must still go where the approval said it would.
    var form = event.target;
    if (!el.form || form !== el.form || !cfg.expected.fingerprint.formAction) return true;
    var by = event.submitter;
    var own = function (key) { return Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, key).get.call(form); };
    var action = by && by.getAttribute('formaction') !== null ? by.formAction : own('action');
    var method = (by && by.getAttribute('formmethod') || own('method')).toLowerCase();
    var target = by && by.getAttribute('formtarget') !== null ? by.getAttribute('formtarget') : own('target');
    return loc.href === cfg.expected.url && action === cfg.expected.fingerprint.formAction
      && method === cfg.expected.fingerprint.formMethod && target === cfg.expected.fingerprint.formTarget;
  }
  var kind = cfg.kind;
  // A field Playwright fills by setting its value, not by typing (date, colour, range and kin).
  var direct = el.tagName === 'INPUT' && cfg.direct.indexOf(String(el.type).toLowerCase()) >= 0;
  var hovered = false;
  var hoverTitle;  // the title as it was when the pointer arrived, if everything matched then
  var presses = ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click'];
  var types = {click: ['pointerover', 'pointermove', 'pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click', 'submit'],
               // Typing first presses the field, as a person does: that press must land on it too.
               type: ['pointerover', 'pointermove', 'pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click',
                      'keydown', 'keypress', 'keyup', 'beforeinput', 'input', 'submit'],
               select: ['input', 'change'],
               press: ['keydown', 'keypress', 'keyup', 'beforeinput', 'submit']}[kind] || [];
  function pass(event) {
    // A tooltip script that moves the title out of the attribute once the pointer is over the
    // element is the one change allowed after the pointer arrives: it is the tooltip itself, not
    // what the control does. Anything else (new text, a new label, a new destination) refuses.
    if (!committed && !matches() && (hoverTitle === undefined || !matches(hoverTitle))) { block(event, 'changed'); return; }
    committed = true;
    send({type: event.type, passed: true, untrusted: !event.isTrusted});
  }
  function handler(event) {
    if (held && event.isTrusted && (presses.indexOf(event.type) >= 0 || /^key|^beforeinput/.test(event.type))) {
      event.preventDefault();  // The action is over: this is the rest of an input that a dialog stopped.
      event.stopImmediatePropagation();
      return;
    }
    if (event.type === 'submit') {
      // Typing never submits; its own submit, when approved, comes after the guard is off.
      if (kind === 'type' || !submitAllowed(event)) block(event, 'changed');
      return;
    }
    var mine = onPath(event);
    if (event.type === 'pointerover' || event.type === 'pointermove') {
      // The pointer arriving is never held back. The first time it reaches the element, before
      // the page's own hover handlers run, the approval is checked and the title remembered.
      if (!event.isTrusted || hovered || !mine) return;
      hovered = true;
      if (!committed && matches()) hoverTitle = el.getAttribute('title');
      send({type: event.type, hovered: true});
      return;
    }
    if (kind === 'type' && presses.indexOf(event.type) >= 0) {
      // The press into the field proves nothing (typing is proven by beforeinput), but one that
      // would land on anything else is held back.
      if (event.isTrusted && !mine) block(event, 'covered');
      return;
    }
    if (kind === 'type' && (event.type === 'keydown' || event.type === 'keypress' || event.type === 'keyup')) {
      // A key that reaches anything but the field (focus moved to a button: Space would press it)
      // is held back.
      if (event.isTrusted && !mine) block(event, 'changed');
      return;
    }
    if (kind === 'click' || kind === 'press' || event.type === 'beforeinput') {
      if (!event.isTrusted) return;  // the page's own synthetic events are the page's business
      if (!mine) { block(event, kind === 'click' ? 'covered' : 'changed'); return; }
      pass(event);
      return;
    }
    if (!mine) return;  // an input or change event on some other field
    if (kind === 'type') {
      // Typing is proven only by the trusted beforeinput above. Its input event adds nothing, and
      // an untrusted one may be the page's own; only a field Playwright fills by value has none.
      if (event.isTrusted || !direct) return;
    }
    pass(event);
  }
  var removed = false, held = false, timer;
  function remove() {
    if (removed) return;
    removed = true;
    clearTimeout(timer);
    types.forEach(function (type) { win.removeEventListener(type, handler, true); });
    delete globalThis['__ctGuardRemove_' + cfg.token];
    delete globalThis['__ctGuardHold_' + cfg.token];
  }
  // Nothing of this action's kind gets through any more. Then the listeners come off by themselves.
  function hold() {
    if (removed || held) return;
    held = true;
    clearTimeout(timer);
    timer = setTimeout(remove, HELDMS);
  }
  types.forEach(function (type) { win.addEventListener(type, handler, true); });
  globalThis['__ctGuardRemove_' + cfg.token] = remove;
  globalThis['__ctGuardHold_' + cfg.token] = hold;
  // Late means that the page stood still, behind a dialog: the rest of a stopped input can come right after this.
  var due = Date.now() + cfg.lifetime;
  timer = setTimeout(function () { if (Date.now() - due > 250) hold(); else remove(); }, cfg.lifetime);
  return true;
}
""".replace("HELDMS", str(GUARD_HELD_MS)).replace("ROWS", ROW_JS).replace("FINGERPRINT", FINGERPRINT_JS.strip()).replace("KEYS", json.dumps(list(FINGERPRINT_KEYS)))

# A point a person might press: somewhere inside the control's first visible box, not its exact
# centre, where the control itself (or its own label, or a frame inside it) is what is hit.
# Coordinates are the top page's viewport (frames add their offset in Python via Playwright's box).
PRESS_POINT_JS = r"""
(el, cfg) => {
ROWS
  var isRow = ctIsRow(el);
  var labels = Array.from((cfg.input || el).labels || []);
  var rects = Array.from(el.getClientRects()).filter(function (r) { return r.width >= 2 && r.height >= 2; });
  if (!rects.length) return null;
  var r = rects[0];
  var win = el.ownerDocument.defaultView;
  var cover = '';
  function ours(node, x, y) {
    if (isRow) return !(cover = ctRowCover(el, x, y));
    return !!node && (node === el || el.contains(node) || labels.some(function (l) { return l === node || l.contains(node); }));
  }
  var fxs = cfg.fx.slice(0, 7).concat(0.5), fys = cfg.fy.slice(0, 7).concat(0.5);
  // A row may have a control of its own in the middle.
  if (isRow) [0.5, 0.25, 0.75].forEach(function (fy) { [0.1, 0.25, 0.4, 0.6, 0.75, 0.9].forEach(function (fx) { fxs.push(fx); fys.push(fy); }); });
  for (var i = 0; i < fxs.length; i++) {
    var fx = fxs[i], fy = fys[i];
    var x = r.left + r.width * fx, y = r.top + r.height * fy;
    if (x < 0 || y < 0 || x >= win.innerWidth || y >= win.innerHeight) continue;
    var hit = el.ownerDocument.elementFromPoint(x, y);
    if (ours(hit, x, y)) {
      var box = el.getBoundingClientRect();
      return {dx: x - box.left, dy: y - box.top, frame: hit.tagName === 'IFRAME' && hit !== el, row: isRow};
    }
  }
  return cover ? {covered: cover} : null;
}
""".replace("ROWS", ROW_JS)

# With the pointer there, just before the press: what it would press instead of this row, or ''. A press that goes into
# another site's frame never reaches the guard.
ROW_COVER_JS = r"""
(el, at) => {
ROWS
  var box = el.getBoundingClientRect();
  return ctRowCover(el, box.left + at.dx, box.top + at.dy);
}
""".replace("ROWS", ROW_JS)
IS_ROW_JS = "el => {\n" + ROW_JS + "\n return ctIsRow(el); }"

# Whether the approved field (or something inside an editable one) has keyboard focus.
FOCUSED_JS = "el => { var a = el.ownerDocument.activeElement; return !!a && (a === el || (el.isContentEditable && el.contains(a))); }"

# Just before a hold presses: still the approved element on the approved page, and the press point
# still hits it (or its own label, or a frame inside it). Returns {frame} or null.
HOLD_POINT_JS = r"""
(el, cfg) => {
ROWS
COMMON
  var target = cfg.target || el;
  if (!el.isConnected || !target.isConnected || !matches(cfg.expected)) return null;
  var box = target.getBoundingClientRect();
  var hit = el.ownerDocument.elementFromPoint(box.left + cfg.dx, box.top + cfg.dy);
  if (!hit || !(hit === el || el.contains(hit) || hit === target || target.contains(hit))) return null;
  if (ctIsRow(el) && ctRowCover(el, box.left + cfg.dx, box.top + cfg.dy)) return null;
  return {ok: true};
}
""".replace("ROWS", ROW_JS).replace("COMMON", _COMMON)

ELEMENT_JS = "(i) => { var el = (window.__ctRefs || [])[i]; return el && el.isConnected && el.ownerDocument === document ? el : null; }"
# A ref inside a same-origin frame: the frame's own context finds it through its parent page. The page's context
# must not hand it out itself: Playwright then takes the control's place for one on the page, looks for it too far
# down and right by the frame's own corner, and never presses (TikTok's inbox, December 2026).
FRAME_ELEMENT_JS = ("(i) => { try { var el = (window.top.__ctRefs || [])[i];"
                    " return el && el.isConnected && el.ownerDocument === document ? el : null; } catch (err) { return null; } }")


# -- the guard, over this client's own CDP session -----------------------------------------------------

class Halted(Exception):
    """The action is over, so the rest of its input is not sent."""


_halt: ContextVar[asyncio.Event | None] = ContextVar("ct_browser_halt", default=None)
_running: set[asyncio.Task] = set()  # Keeps a task that nobody waits for any more.


def _may_go_on(context) -> None:
    """Before each part of an input."""
    context.assert_agent_control()
    halt = _halt.get()
    if halt is not None and halt.is_set():
        raise Halted


async def _or_dialog(context, work, tab=None, left: list | None = None):
    """What `work` returns, or None once the page opened a dialog: it answers nothing until that is closed,
    so whatever opened it is over. (Waiting for it took up to 47 seconds, 2026-12-27.)

    A command that Playwright already sent cannot be called back, and goes on when the dialog closes. So the
    task is not cancelled: it stops before its next input, and `left` gets it, for the guard to outlast it."""
    tab, halt = tab or context.active_tab(), asyncio.Event()
    mark = _halt.set(halt)
    try:
        task = asyncio.ensure_future(work)
    finally:
        _halt.reset(mark)
    _running.add(task)
    task.add_done_callback(lambda done: (_running.discard(done), done.cancelled() or done.exception()))
    try:
        while not task.done():
            await asyncio.wait({task}, timeout=0.05)
            if not task.done() and tab is not None and tab.dialog:
                return None
        return task.result()
    finally:
        if not task.done():
            halt.set()
            if left is not None:
                left.append(task)


async def input_over(context) -> None:
    """Wait until nothing is left of an input that a dialog stopped, before the next one."""
    if unfinished := set(getattr(context, "unfinished", ())):
        await asyncio.wait(unfinished, timeout=GUARD_HELD_MS / 1000)


class Guard:
    """The event-time check for one action, in an isolated world of the element's frame.

    Everything it sends goes to the tab it was installed on, recorded at install. A click that
    opens a popup makes the popup the active tab before the guard comes off; removing it from
    "the active tab" then would leave it on the original page, holding every later real press."""

    def __init__(self, context, kind: str, expected: dict, extra_ms: int = 0) -> None:
        self.context = context
        self.kind = kind
        self.expected = expected
        # A hold or a long text keeps the guard on for as long as the input takes.
        self.lifetime = GUARD_LIFETIME_MS + max(0, int(extra_ms))
        self.token = secrets.token_hex(12)
        self.reports: list[dict] = []
        self.object_id = ""
        self.session: str | None = None
        self.installed = False

    async def _send(self, method: str, params: dict) -> dict:
        self.context.assert_agent_control()
        return await self.context.owner.send(method, params, session=self.session)

    async def install(self, index: int) -> None:
        context, owner = self.context, self.context.owner
        tab = context.active_tab()
        if tab is None:
            raise web.BrowserUnavailable("The browser is not running.")
        self.session = tab.session_id
        owner.action_reports[self.token] = self.reports
        main = await self._send("Runtime.evaluate", {
            "expression": f"(window.__ctRefs || [])[{int(index)}] || null"})
        main_id = str((main.get("result") or {}).get("objectId") or "")
        if not main_id:
            raise ActionsUnavailable("the element could not be guarded")
        try:
            frame = await self._send("Runtime.callFunctionOn", {
                "objectId": main_id, "returnByValue": False,
                "functionDeclaration": "function () { return this.ownerDocument === document ? null : this.ownerDocument.defaultView.frameElement; }"})
            frame_owner = str((frame.get("result") or {}).get("objectId") or "")
            if frame_owner:
                frame_id = str(((await self._send("DOM.describeNode", {"objectId": frame_owner})).get("node") or {}).get("frameId") or "")
                with contextlib.suppress(Exception):
                    await owner.send("Runtime.releaseObject", {"objectId": frame_owner}, session=self.session)
            else:
                frame_id = tab.target_id
            node = (await self._send("DOM.describeNode", {"objectId": main_id})).get("node") or {}
            backend = node.get("backendNodeId")
            if not frame_id or not isinstance(backend, int):
                raise ActionsUnavailable("the element could not be guarded")
            await self._send("Runtime.addBinding", {"name": web.ACTION_GUARD_BINDING,
                                                    "executionContextName": web.ACTION_GUARD_WORLD})
            self.installed = await self._install_in_world(frame_id, backend)
            if not self.installed:
                raise ActionsUnavailable("the element could not be guarded")
        finally:
            with contextlib.suppress(Exception):
                await owner.send("Runtime.releaseObject", {"objectId": main_id}, session=self.session)

    async def _install_in_world(self, frame_id: str, backend: int) -> bool:
        """Install in this frame's guard world, made once per frame document and reused after."""
        worlds, mark = _guard_worlds(self.context.owner)
        key = (self.session, frame_id)
        for _ in range(2):
            context_id, fresh = worlds.pop(key, None), False
            if context_id is None:
                world = await self._send("Page.createIsolatedWorld", {"frameId": frame_id, "worldName": web.ACTION_GUARD_WORLD})
                context_id, fresh = world.get("executionContextId"), True
            self.context.assert_agent_control()
            try:
                resolved = await self.context.owner.send(
                    "DOM.resolveNode", {"backendNodeId": backend, "executionContextId": context_id}, session=self.session)
            except Exception:  # noqa: BLE001  (a kept world that belonged to an earlier document)
                if fresh:
                    raise
                continue
            self.object_id = str((resolved.get("object") or {}).get("objectId") or "")
            installed = await self._send("Runtime.callFunctionOn", {
                "objectId": self.object_id, "functionDeclaration": GUARD_JS, "returnByValue": True,
                "arguments": [{"value": {"token": self.token, "kind": self.kind, "expected": self.expected,
                                          "binding": web.ACTION_GUARD_BINDING, "mark": mark, "fresh": fresh,
                                          "lifetime": self.lifetime, "direct": list(DIRECT_VALUE_TYPES)}}]})
            value = (installed.get("result") or {}).get("value")
            if value is True:
                worlds[key] = context_id
                while len(worlds) > MAX_GUARD_WORLDS:
                    worlds.pop(next(iter(worlds)))
                return True
            with contextlib.suppress(Exception):
                await self.context.owner.send("Runtime.releaseObject", {"objectId": self.object_id}, session=self.session)
            self.object_id = ""
            if fresh or value != "stale":
                return False
        return False

    async def remove(self, left: list | tuple = ()) -> None:
        """Take the listeners off, on the tab the guard was installed on, whoever has control now.
        Also the barrier that makes every report already sent arrive first: CDP replies on one
        session come after the events emitted before them. While something is `left` of the input
        (_or_dialog), they hold back all of it instead, and come off when that is over."""
        owner = self.context.owner
        left = [task for task in left if not task.done()]
        try:
            if left:
                if self.object_id:
                    owner.fire("Runtime.callFunctionOn", {"objectId": self.object_id, "functionDeclaration": self._call("Hold")}, session=self.session)
                task, unfinished = asyncio.ensure_future(self._after(left)), self.context.unfinished
                unfinished.add(task)
                task.add_done_callback(unfinished.discard)
                return
            await _or_dialog(self.context, self._off(), next((tab for tab in self.context.tabs if tab.session_id == self.session), None))
        finally:
            owner.action_reports.pop(self.token, None)

    def _call(self, name: str) -> str:
        return f"function () {{ var f = globalThis['__ctGuard{name}_{self.token}']; if (f) f(); }}"

    async def _after(self, left: list) -> None:
        await asyncio.wait(left)
        await self._off()

    async def _off(self) -> None:
        owner = self.context.owner
        if self.object_id:
            with contextlib.suppress(Exception):
                await owner.send("Runtime.callFunctionOn", {"objectId": self.object_id, "functionDeclaration": self._call("Remove")}, session=self.session)
            with contextlib.suppress(Exception):
                await owner.send("Runtime.releaseObject", {"objectId": self.object_id}, session=self.session)
        elif self.session is not None:
            with contextlib.suppress(Exception):
                await owner.send("Runtime.evaluate", {"expression": "0"}, session=self.session)

    @property
    def hovered(self) -> bool:
        return any(one.get("hovered") is True for one in self.reports)

    @property
    def passed(self) -> list[dict]:
        return [one for one in self.reports if one.get("passed") is True]

    @property
    def blocked(self) -> list[dict]:
        return [one for one in self.reports if one.get("blocked") is True]


def _guard_worlds(owner) -> tuple[dict, str]:
    """This Chrome's reusable guard worlds, by (tab session, frame id), and the secret global that
    marks a context as one of them."""
    worlds = getattr(owner, "action_worlds", None)
    if not isinstance(worlds, dict):
        worlds = {}
        owner.action_worlds = worlds
        owner.action_world_mark = "__ctGuardWorld_" + secrets.token_hex(12)
    return worlds, owner.action_world_mark


# -- the actions -----------------------------------------------------------------------------------

def _timeout(err: BaseException) -> bool:
    return type(err).__name__ == "TimeoutError"


async def _element(page, index: int):
    handle = await page.evaluate_handle(ELEMENT_JS, index)
    element = handle.as_element()
    if element is not None:
        return element
    await handle.dispose()
    for frame in page.frames[1:]:
        with contextlib.suppress(Exception):
            handle = await frame.evaluate_handle(FRAME_ELEMENT_JS, index)
            element = handle.as_element()
            if element is not None:
                return element
            await handle.dispose()
    return None


def attachable(context) -> bool:
    """Whether Playwright could attach to this conversation's Chrome at all (no I/O)."""
    owner = getattr(context, "owner", None)
    return (str(getattr(owner, "devtools_endpoint", "") or "").startswith("ws://127.0.0.1:")
            and isinstance(getattr(owner, "action_reports", None), dict))


async def _page(context):
    if not attachable(context):
        raise ActionsUnavailable("the browser has no DevTools endpoint")
    tab = context.active_tab()
    if tab is None:
        raise web.BrowserUnavailable("The browser is not running.")
    return await link_for(context.owner).page_for(tab.target_id)


async def _paint_cursor(context, x: float, y: float) -> None:
    """Show where Chat is about to press, as the hand-rolled click did. Purely visual."""
    with contextlib.suppress(Exception):
        tab = context.active_tab()
        if tab is not None:
            await context.owner.send("Runtime.evaluate", {"expression": web.agent_cursor_script(x, y, True)},
                                     session=tab.session_id)


# -- human-like input ---------------------------------------------------------------------------------

def _ease(t: float) -> float:
    """Minimum-jerk progress along a reach: slow off the mark, fast in the middle, slow to land."""
    return t * t * t * (10 - 15 * t + 6 * t * t)


def human_path(start: tuple[float, float], end: tuple[float, float], rng=None) -> list[tuple[int, int, float]]:
    """The pointer's way from start to end: (x, y, pause before this step in seconds) per step.

    A cubic curve bowed to one side by a varied amount, sampled on a minimum-jerk schedule, with a
    pixel of tremor, a duration that grows with distance (Fitts), and, on a long reach, a slight
    overshoot that is then corrected. The last step is exactly `end`. Pure, so it is tested alone."""
    rng = rng or _rng
    (x0, y0), (x1, y1) = start, end
    dx, dy = x1 - x0, y1 - y0
    distance = math.hypot(dx, dy)
    if distance < 2:
        return [(round(x1), round(y1), rng.uniform(0.01, 0.03))]
    normal = (-dy / distance, dx / distance)
    bow = distance * rng.uniform(0.04, 0.22) * rng.choice((-1, 1))
    c1 = (x0 + dx * rng.uniform(0.2, 0.4) + normal[0] * bow, y0 + dy * rng.uniform(0.2, 0.4) + normal[1] * bow)
    c2 = (x0 + dx * rng.uniform(0.6, 0.8) + normal[0] * bow * rng.uniform(0.3, 0.9),
          y0 + dy * rng.uniform(0.6, 0.8) + normal[1] * bow * rng.uniform(0.3, 0.9))
    overshoot = distance > 280 and rng.random() < 0.35
    target = (x1 + dx / distance * rng.uniform(4, 12), y1 + dy / distance * rng.uniform(4, 12)) if overshoot else (x1, y1)
    duration = (0.18 + 0.11 * math.log2(1 + distance / 30)) * rng.uniform(0.8, 1.3)
    steps = max(8, min(60, int(distance / rng.uniform(9, 16))))
    points: list[tuple[int, int, float]] = []
    for i in range(1, steps + 1):
        t = _ease(i / steps)
        u = 1 - t
        x = u ** 3 * x0 + 3 * u * u * t * c1[0] + 3 * u * t * t * c2[0] + t ** 3 * target[0]
        y = u ** 3 * y0 + 3 * u * u * t * c1[1] + 3 * u * t * t * c2[1] + t ** 3 * target[1]
        if i < steps:
            x, y = x + rng.uniform(-0.7, 0.7), y + rng.uniform(-0.7, 0.7)
        points.append((round(x), round(y), duration / steps * rng.uniform(0.6, 1.5)))
    if overshoot:
        for i in range(1, rng.randint(3, 5) + 1):
            points.append((round(target[0] + (x1 - target[0]) * i / 5), round(target[1] + (y1 - target[1]) * i / 5),
                           rng.uniform(0.012, 0.03)))
    if points[-1][:2] != (round(x1), round(y1)):
        points.append((round(x1), round(y1), rng.uniform(0.01, 0.025)))
    # Consecutive duplicates are not movement.
    out = [points[0]]
    for point in points[1:]:
        if point[:2] != out[-1][:2]:
            out.append(point)
    return out


def typing_pauses(text: str, rng=None) -> list[float]:
    """A pause before each character: varied, longer after a space or punctuation, now and then a
    hesitation. Long text speeds up so a 2000-character field takes under a minute."""
    rng = rng or _rng
    fast = len(text) > 160
    pauses: list[float] = []
    for i, ch in enumerate(text):
        pause = rng.uniform(0.012, 0.035) if fast and i >= 40 else rng.lognormvariate(math.log(0.085), 0.35)
        if i and text[i - 1] in " .,;:!?@-_/" and not fast:
            pause += rng.uniform(0.02, 0.12)
        if not fast and rng.random() < 0.03:
            pause += rng.uniform(0.15, 0.45)
        pauses.append(min(pause, 0.8))
    return pauses


def press_fractions(rng=None, *, hold: bool = False) -> dict:
    """Seven candidate spots inside a control for PRESS_POINT_JS, clustered near the middle.

    A hold keeps to the middle fifth: a human check's element is often larger than the button it
    draws (a site's #px-captcha also holds an accessibility icon and padding, 2026-11-23), and a hold
    near its edge pressed empty space inside it."""
    rng = rng or _rng
    spread, edge = (0.04, 0.4) if hold else (0.13, 0.22)
    pick = lambda: min(1 - edge, max(edge, rng.gauss(0.5, spread)))  # noqa: E731
    return {"fx": [pick() for _ in range(7)], "fy": [pick() for _ in range(7)]}


def _pointer(context) -> tuple[float, float]:
    """Where this conversation's pointer was left. Unknown at first: somewhere a resting hand might be."""
    pointers = getattr(getattr(context, "owner", None), "agent_pointers", None)
    found = pointers.get(context.key) if isinstance(pointers, dict) else None
    if isinstance(found, tuple) and len(found) == 2:
        return found
    width, height = getattr(context, "viewport", web.VIEWPORT)
    return (width * _rng.uniform(0.3, 0.7), height * _rng.uniform(0.55, 0.9))


async def human_move(context, start: tuple[float, float], end: tuple[float, float], page=None) -> None:
    """Move this conversation's pointer along a human path. Through Playwright when given its page
    (so its own idea of the pointer stays right), otherwise as raw input on the active tab."""
    path = human_path(start, end)
    if quick(context):  # A few points of it, for menus that follow the pointer.
        path = [(x, y, 0.004) for x, y, _ in [*path[:-1:max(1, len(path) // 5)], path[-1]]]
    for x, y, pause in path:
        await asyncio.sleep(pause)
        _may_go_on(context)
        if page is not None:
            await page.mouse.move(x, y)
        else:
            await context.agent_send("Input.dispatchMouseEvent", {"type": "mouseMoved", "button": "none", "x": x, "y": y})
    pointers = getattr(getattr(context, "owner", None), "agent_pointers", None)
    if isinstance(pointers, dict):
        pointers[context.key] = (float(end[0]), float(end[1]))


async def drawn_frame_box(context, index: int) -> dict | None:
    """The visible frame a control draws inside a shadow root of its own, closed ones included, as
    {x, y, width, height} in viewport coordinates, or None.

    PerimeterX's Press & Hold is an iframe in a closed shadow root of #px-captcha,
    and that element is 530x100 while the button is 200x48 in its top half: aiming anywhere by the
    element's own box pressed empty space. Page script cannot see into a closed root; the DevTools
    DOM can (`pierce`). Read-only; the hold's own last check still decides whether to press."""
    found = await context.agent_send("Runtime.evaluate", {"expression": f"(window.__ctRefs || [])[{int(index)}]"})
    object_id = str((found.get("result") or {}).get("objectId") or "")
    if not object_id:
        return None
    try:
        node = (await context.agent_send("DOM.describeNode", {"objectId": object_id, "depth": -1, "pierce": True})).get("node") or {}
    finally:
        with contextlib.suppress(Exception):
            await context.agent_send("Runtime.releaseObject", {"objectId": object_id})
    frames: list[int] = []

    def visit(one: dict, shadowed: bool, depth: int) -> None:
        if depth > 12 or len(frames) >= 8:
            return
        if shadowed and str(one.get("nodeName") or "").upper() == "IFRAME" and isinstance(one.get("backendNodeId"), int):
            frames.append(one["backendNodeId"])
        for root in one.get("shadowRoots") or []:
            visit(root, True, depth + 1)
        for child in one.get("children") or []:
            visit(child, shadowed, depth + 1)

    visit(node, False, 0)
    for backend in frames:
        with contextlib.suppress(Exception):
            quad = ((await context.agent_send("DOM.getBoxModel", {"backendNodeId": backend})).get("model") or {}).get("border") or []
            xs, ys = quad[0::2], quad[1::2]
            if len(xs) == 4 and len(ys) == 4:
                box = {"x": min(xs), "y": min(ys), "width": max(xs) - min(xs), "height": max(ys) - min(ys)}
                if box["width"] >= 20 and box["height"] >= 12:
                    return box
    return None


# A person reads a page before acting on it: the first action on a freshly loaded page waits until
# the page has been up this long (a random point in the range), and the pointer often wanders on
# its way instead of flying straight to the control (bot walls score both).
READING_S = (1.4, 2.8)
WANDER_CHANCE = 0.6



def quick(context) -> bool:
    """Whether the host said that this page needs no person's pace: `context.pace` is "quick" for a site
    without a bot wall. Without it, and with "careful", every pause and path here is a person's."""
    return getattr(context, "pace", None) == "quick"


async def reading_pause(page) -> float:
    """Sleep until the page has been up a human reading time. Returns the seconds slept."""
    try:
        age = float(await page.evaluate("performance.now()")) / 1000.0
    except Exception:  # noqa: BLE001
        return 0.0
    want = _rng.uniform(*READING_S)
    wait = max(0.0, min(want - age, READING_S[1]))
    if wait:
        await asyncio.sleep(wait)
    return wait


def wander_point(start: tuple[float, float], end: tuple[float, float], viewport: tuple[int, int], rng=None) -> tuple[float, float] | None:
    """Somewhere a resting hand drifts through on its way to the control, or None to go straight."""
    rng = rng or _rng
    if rng.random() > WANDER_CHANCE:
        return None
    width, height = viewport
    # Off to one side of the straight line, partway along, kept inside the window.
    t = rng.uniform(0.25, 0.6)
    mx, my = start[0] + (end[0] - start[0]) * t, start[1] + (end[1] - start[1]) * t
    x = min(max(mx + rng.uniform(-0.18, 0.18) * width, 8.0), width - 8.0)
    y = min(max(my + rng.uniform(-0.15, 0.15) * height, 8.0), height - 8.0)
    return (x, y)


class RowCovered(Exception):
    """A press on a row would press something else that is in it or over it, so nothing is pressed."""

    def __init__(self, cover: str, sent: bool = False) -> None:
        super().__init__(cover)
        self.refusal = {"refused": True, "reason": "covered", "coveredBy": cover, "sent": sent}


async def _approach(context, page, target, *, input_el=None, hold: bool = False, region: dict | None = None) -> dict | None:
    """Wait until the control can take a press, pick a varied point on it, and bring the pointer
    there along a human path. Returns {x, y, dx, dy, frame, row} in page coordinates, or None when no
    point on it is hit (then nothing has moved). For a row, whose own controls may be all there is to
    hit, that is RowCovered."""
    with contextlib.suppress(Exception):
        await target.scroll_into_view_if_needed(timeout=ACTION_TIMEOUT_MS)
    # Visible and no longer moving before the pointer sets off. (Not click(trial=True): over a CDP
    # connection Playwright 1.64 really presses during a "trial", a second press nobody approved.)
    # The press itself re-checks enabled and what receives it, at the chosen point.
    await target.wait_for_element_state("visible", timeout=ACTION_TIMEOUT_MS)
    await target.wait_for_element_state("stable", timeout=ACTION_TIMEOUT_MS)
    await target.wait_for_element_state("enabled", timeout=ACTION_TIMEOUT_MS)
    # Read first, then measure: the page may still shift while a person would be reading it.
    if not quick(context) and await reading_pause(page):
        with contextlib.suppress(Exception):
            await target.wait_for_element_state("stable", timeout=ACTION_TIMEOUT_MS)
    box = await target.bounding_box()
    if region and box:
        # Aim at the frame the control draws (drawn_frame_box), near its middle.
        fractions = press_fractions(hold=True)
        x = region["x"] + region["width"] * fractions["fx"][0]
        y = region["y"] + region["height"] * fractions["fy"][0]
        inside = box["x"] <= x <= box["x"] + box["width"] and box["y"] <= y <= box["y"] + box["height"]
        spot = {"dx": x - box["x"], "dy": y - box["y"], "frame": True} if inside else None
    else:
        spot = await target.evaluate(PRESS_POINT_JS, {**press_fractions(hold=hold), "input": input_el})
    if spot and spot.get("covered"):
        raise RowCovered(spot["covered"])
    if not spot or not box:
        return None
    x, y = box["x"] + spot["dx"], box["y"] + spot["dy"]
    # Start from where Playwright last left the pointer on this page, if it moved it.
    start = _pointer(context)
    drift = None if quick(context) else wander_point(start, (x, y), getattr(context, "viewport", web.VIEWPORT))
    if drift is not None:
        await human_move(context, start, drift, page)
        await asyncio.sleep(_rng.uniform(0.08, 0.35))
        start = drift
    await human_move(context, start, (x, y), page)
    await asyncio.sleep(0.02 if quick(context) else _rng.uniform(0.06, 0.22))  # the hand settles before pressing
    return {"x": x, "y": y, "dx": spot["dx"], "dy": spot["dy"], "frame": bool(spot.get("frame")), "row": bool(spot.get("row"))}


def _press_ms(context) -> float:
    return _rng.uniform(15, 30) if quick(context) else _rng.uniform(55, 130)


async def _human_click(context, page, target, input_el=None) -> None:
    spot = await _approach(context, page, target, input_el=input_el)
    _may_go_on(context)
    if spot is None:
        # No varied point is hit; Playwright's own centre press, with its own checks.
        await target.click(timeout=ACTION_TIMEOUT_MS, delay=_press_ms(context))
        return
    if not quick(context):
        await _paint_cursor(context, spot["x"], spot["y"])
    _may_go_on(context)
    if spot["row"] and (cover := await target.evaluate(ROW_COVER_JS, spot)):
        raise RowCovered(cover, sent=True)
    await target.click(position={"x": spot["dx"], "y": spot["dy"]}, timeout=ACTION_TIMEOUT_MS,
                       delay=_press_ms(context))


async def _human_hold(context, page, element, target, seconds: float, expected: dict, index: int | None = None) -> bool | None:
    """Press and hold the control for `seconds`, the hand trembling by a pixel now and then.
    Returns True once pressed after the last check, or None when that check refused (nothing
    pressed)."""
    region = None
    if index is not None and target is element:
        with contextlib.suppress(Exception):  # no region: aim by the element's own box
            region = await drawn_frame_box(context, index)
    _may_go_on(context)
    spot = await _approach(context, page, target, hold=True, region=region)
    _may_go_on(context)
    if spot is None:
        box = await target.bounding_box()
        if not box:
            raise ActionsUnavailable("the control has no box")
        spot = {"x": box["x"] + box["width"] / 2, "y": box["y"] + box["height"] / 2,
                "dx": box["width"] / 2, "dy": box["height"] / 2}
        await human_move(context, _pointer(context), (spot["x"], spot["y"]), page)
    await _paint_cursor(context, spot["x"], spot["y"])
    _may_go_on(context)
    # Playwright's own checks at the press point (enabled, receives events), with no press.
    await target.hover(position={"x": spot["dx"], "y": spot["dy"]}, timeout=ACTION_TIMEOUT_MS)
    # The last look before the button goes down: the approval still matches and the point still
    # hits the control. Inside a frame no guard can see the press, so this is the check that counts.
    final = await element.evaluate(HOLD_POINT_JS, {"expected": expected, "dx": spot["dx"], "dy": spot["dy"], "target": target})
    if not final:
        return None
    _may_go_on(context)
    await page.mouse.down()
    try:
        deadline = asyncio.get_running_loop().time() + seconds
        while True:
            left = deadline - asyncio.get_running_loop().time()
            if left <= 0:
                break
            await asyncio.sleep(min(left, _rng.uniform(0.35, 1.1)))
            _may_go_on(context)
            if asyncio.get_running_loop().time() < deadline - 0.05:
                await page.mouse.move(round(spot["x"] + _rng.choice((-1, 0, 1))), round(spot["y"] + _rng.choice((-1, 0, 1))))
    finally:
        # Never leave the button down, whatever stopped the hold.
        with contextlib.suppress(Exception):
            await page.mouse.move(round(spot["x"]), round(spot["y"]))
        with contextlib.suppress(Exception):
            await page.mouse.up()
    return True


async def _human_type(context, page, element, text: str) -> bool:
    """Press into the field, select what is there, and type the text key by key. Line breaks and
    tabs are inserted as text, never pressed: Enter would submit a form and Tab would move focus,
    neither of which the approval covered."""
    if await element.evaluate("el => el.tagName === 'INPUT'"):
        # A one-line field drops line breaks from its value (as filling it would); inserting one
        # would instead submit its form.
        text = text.replace("\r", "").replace("\n", "")
    await _human_click(context, page, element)
    _may_go_on(context)
    if not await element.evaluate(FOCUSED_JS):
        return False  # focus went elsewhere when the field was pressed: no key is sent
    await page.keyboard.press("ControlOrMeta+A")
    if not text:
        await page.keyboard.press("Backspace")
        return True
    for ch, pause in zip(text, typing_pauses(text)):
        await asyncio.sleep(0 if quick(context) else pause)
        _may_go_on(context)
        if ch in "\r\n\t" or ord(ch) < 32:
            await page.keyboard.insert_text(ch)
        else:
            await page.keyboard.type(ch)
    return True


def _typing_ms(text: str) -> int:
    return int(len(text) * (40 if len(text) > 160 else 160)) + 3000


def _verdict(guard: Guard, *, finished: bool) -> dict | None:
    """What the guard saw, as a result for refusal_answer. None when it saw nothing and the action
    did not finish, so the caller asks the page why."""
    blocked, passed = guard.blocked, guard.passed
    if blocked:
        # An untrusted event (a select's change, a date field set by value) proves the action only
        # when nothing was held back: once anything was, it may as well be the page's own.
        passed = [one for one in passed if not one.get("untrusted")]
    if passed:
        result: dict = {"acted": True}
        if any(one.get("type") == "submit" for one in blocked):
            result["submitRefused"] = True
        elif blocked:
            result["interrupted"] = True
        return result
    if blocked:
        first = blocked[0]
        # A pointer that reached the element before the press was held back is input the page saw.
        return {"refused": True, "reason": str(first.get("reason") or "changed"),
                "coveredBy": str(first.get("coveredBy") or ""), "sent": guard.hovered}
    if finished:
        # Input was dispatched but never reached the approved element: something the guard cannot
        # see (another site's frame over it, or a page that went away mid-move) received it.
        return {"refused": True, "reason": "unconfirmed", "sent": True}
    return None


async def approved_action(context, name: str, index: int, args: dict, expected: dict) -> dict:
    """Perform one approved action with Playwright. Returns the shape approval_script returns
    ({acted}, {acted, submitRefused}, {refused, reason}, {missing}), plus `sent: True` on a refusal
    when input did reach the page. Raises ActionsUnavailable, before sending anything, when
    Playwright cannot be used; the caller then uses the atomic script instead."""
    kind = {"browser_click": "click", "browser_hold": "click", "browser_type": "type", "browser_select": "select",
            "browser_press": "press"}[name]
    hold = 0.0
    if name == "browser_hold":
        hold = float(args.get("seconds"))
        if not HOLD_MIN_S <= hold <= HOLD_MAX_S:
            return {"refused": True}
    await input_over(context)
    page = await _page(context)
    context.assert_agent_control()
    element = await _element(page, index)
    if element is None:
        return {"missing": True}
    target = element
    try:
        check = await element.evaluate(PRECHECK_JS, {"expected": expected, "action": name,
                                                     "submit": bool(args.get("submit")),
                                                     "label": args.get("label"), "text": str(args.get("text") or ""),
                                                     "textTypes": list(TEXT_INPUT_TYPES)})
        if not check.get("ok"):
            return check
        if check.get("label", -1) >= 0:
            target = (await element.evaluate_handle("(el, i) => el.labels[i]", check["label"])).as_element() or element
        text = str(args.get("text") or "")
        direct = kind == "type" and str(await element.evaluate("el => el.tagName === 'INPUT' ? String(el.type).toLowerCase() : ''")) in DIRECT_VALUE_TYPES
        extra = int(hold * 1000) + 2000 if hold else _typing_ms(text) if kind == "type" and not direct else 0
        guard = Guard(context, kind, expected, extra)
        try:
            await guard.install(index)
        except BaseException:
            # It may have gone on before the failure (control taken mid-install); take it off.
            await guard.remove()
            raise
        finished = False
        held = False
        typed: bool | None = True
        left: list[asyncio.Task] = []  # Of the input, once a dialog stopped it.
        try:
            context.assert_agent_control()
            # A frame in a closed shadow root shows up neither in the page's own hit test nor in the guard.
            if kind == "click" and await element.evaluate(IS_ROW_JS) and await drawn_frame_box(context, index):
                raise RowCovered("an embedded frame")
            if name == "browser_hold":
                held = await _human_hold(context, page, element, target, hold, expected, index)
                if held is None:
                    return {"refused": True, "reason": "changed", "sent": True}
            elif kind == "click":
                await _or_dialog(context, _human_click(context, page, target, element if target is not element else None), left=left)
            elif kind == "type" and not direct:
                typed = await _or_dialog(context, _human_type(context, page, element, text), left=left)
                if typed is False:
                    return {"refused": True, "reason": "changed", "sent": True}
            elif kind == "type":
                await _or_dialog(context, element.fill(text, timeout=ACTION_TIMEOUT_MS), left=left)
            elif kind == "select":
                await _or_dialog(context, element.select_option(label=str(args.get("label") or ""), timeout=ACTION_TIMEOUT_MS), left=left)
            else:
                key = str(args.get("key") or "")
                await _or_dialog(context, page.keyboard.press(PLAYWRIGHT_KEYS.get(key, key), delay=_press_ms(context)), left=left)
            finished = True
        except web.BrowserUnavailable:
            raise
        except RowCovered as err:
            return err.refusal
        except Exception as err:  # noqa: BLE001
            if not _timeout(err):
                log.info("browser action stopped: %s", type(err).__name__)
        finally:
            await guard.remove(left)
        verdict = _verdict(guard, finished=finished)
        if held and finished and not guard.passed and not guard.blocked:
            # The hold was pressed at a point that, checked a moment before, hit the approved control,
            # yet this page saw no press at all (at most the pointer crossing the control's edge): the control draws its button in a frame of its own
            # (PerimeterX's press-and-hold puts one in a closed shadow root), whose events never reach
            # this page's guard. It was held, but its effect cannot be confirmed from here.
            verdict = {"acted": True, "framed": True}
        if verdict is None:
            verdict = {}
            with contextlib.suppress(Exception):
                verdict = await element.evaluate(DIAGNOSE_JS, target)
            verdict = verdict or {"refused": True, "reason": "changed"}
            if guard.hovered:
                verdict["sent"] = True
            return verdict
        if verdict.get("acted") and (typed is None or left and kind == "click" and not any(one.get("type") == "click" for one in guard.passed)):
            verdict["interrupted"] = True  # A dialog opened, so the field may hold part of the text, or the press stopped halfway.
        elif verdict.get("acted") and kind == "type" and args.get("submit"):
            # Never submit after the guard held anything back: the field may hold part of the text.
            submitted = {}
            if not guard.blocked:
                with contextlib.suppress(Exception):
                    submitted = await _or_dialog(context, element.evaluate(SUBMIT_JS, expected))
                    submitted = {"submitted": True} if submitted is None else submitted  # The page asks first, as its own form does.
            if not submitted.get("submitted") and not verdict.get("interrupted"):
                verdict["submitRefused"] = True
        return verdict
    finally:
        with contextlib.suppress(Exception):
            if target is not element:
                await target.dispose()
            await element.dispose()


async def hover(context, index: int) -> None:
    """Bring the pointer onto the element behind a ref along a human path, and leave it there, so a
    menu that opens on hover opens. Nothing is pressed."""
    await input_over(context)
    page = await _page(context)
    context.assert_agent_control()
    element = await _element(page, index)
    if element is None:
        raise web.BrowserUnavailable("That element is no longer on the page.")
    try:
        spot = None
        with contextlib.suppress(RowCovered):  # Nothing is pressed here.
            spot = await _approach(context, page, element)
        if spot is None:
            context.assert_agent_control()
            await element.hover(timeout=ACTION_TIMEOUT_MS)
    finally:
        with contextlib.suppress(Exception):
            await element.dispose()


async def wait_for_text(context, text: str, timeout_s: float) -> bool:
    page = await _page(context)
    try:
        await page.wait_for_function(
            "t => ((document.body && document.body.innerText) || '').indexOf(t) >= 0", arg=text,
            timeout=timeout_s * 1000, polling=250)
        return True
    except Exception as err:  # noqa: BLE001
        if _timeout(err):
            return False
        raise


async def press_key(context, key: str) -> None:
    """A key to whatever has focus, for the unapproved browser_press path."""
    await input_over(context)
    page = await _page(context)
    context.assert_agent_control()
    await page.keyboard.press(PLAYWRIGHT_KEYS.get(key, key), delay=_rng.uniform(45, 120))
