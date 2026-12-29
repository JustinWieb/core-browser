"""Pop-ups that a site puts over its page by itself: app offers, newsletters, cookie notices. No agent asked for them,
and they hide the page from the agent and from Owner, so they are closed before either looks.

Only what opened by itself is closed. Once somebody has clicked or typed on a page, what lies over it may be theirs,
so from then on the agent is only told. Nothing is ever accepted: a cookie notice is refused or closed, and one that
offers neither is hidden. Nothing that sends a form is pressed, and nothing about an account's safety is touched. A site that wants a payment, a sign-in or an age before it shows its page keeps that question.
"""
from __future__ import annotations

import json
import re

# Gets the time (ms) of the last click or key on this page. Runs in Chrome's isolated world. What the page itself is
# about has to stay: a map's place, a photo, a card on a board. So an offer needs an offer's words and its own X.
CLEAR = r"""async function (hands) {
  const words = (text, most) => String(text || '').replace(/\s+/g, ' ').trim().slice(0, most);
  const attr = (one, name) => Element.prototype.getAttribute.call(one, name) || '';
  const seen = one => { const box = one.getBoundingClientRect(), style = getComputedStyle(one); return box.width > 1 && box.height > 1 && style.visibility !== 'hidden' && +style.opacity > 0.05; };
  const over = one => one.assignedSlot || one.parentElement || one.getRootNode().host || null;
  const deepest = (x, y) => { let at = document.elementFromPoint(x, y); for (let next; at && at.shadowRoot && (next = at.shadowRoot.elementFromPoint(x, y)) && next !== at;) at = next; return at; };
  const inside = box => {  // Everything in it, also in open shadow roots and frames of the same site.
    const found = [], roots = [box];
    if (box.shadowRoot) roots.push(box.shadowRoot);
    for (let at = 0; at < roots.length && at < 60; at++) for (const one of roots[at].querySelectorAll('*')) {
      found.push(one);
      let inner = one.shadowRoot;
      if (one.tagName === 'IFRAME') try { inner = one.contentDocument; } catch (error) { /* Another site's. */ }
      if (inner) roots.push(inner);
    }
    const text = roots.map(root => root.nodeType === 9 ? root.body && root.body.innerText : root.nodeType === 11 ? Array.from(root.children).map(one => /^(?:STYLE|SCRIPT)$/.test(one.tagName) ? '' : one.innerText).join(' ') : root.innerText);
    return { found, text: words(text.join(' '), 6000) };
  };
  const DIALOG = 'dialog[open],[role=dialog],[role=alertdialog],[aria-modal=true]';
  const CONSENT = '#onetrust-consent-sdk,#CybotCookiebotDialog,.fc-consent-root,#didomi-host,#usercentrics-root,#usercentrics-cmp-ui,#truste-consent-track,#qc-cmp2-container,.osano-cm-window,#ketch-consent-banner,[id^=sp_message_container],#cmpbox,#cookiescript_injected';
  const COOKIE = /\bcookies?\b|\bgdpr\b|\bccpa\b|similar technolog|personali[sz]ed ads|cookie-?(?:hinweis|einstellungen)/i;
  const PRIVACY = /privacy (?:choices?|policy|notice|preferences|settings|statement)|your privacy|terms of (?:use|service)|datenschutz/i;
  const OFFER = /\b(?:sign ?up|subscribe|newsletter|mailing list|join (?:our|the|now|free|us)|\d+ ?% off|discount|coupon|promo|special offer|exclusive|free trial|(?:get|open|download|in|use) (?:the|our) app|mobile app|app store|google play|notifications?|alerts|survey|feedback|rate us|donat(?:e|ion)|contribut(?:e|ion)|fund.?raiser|support us|advertisement|sponsored|welcome|what.?s new|don.?t miss|never miss|stay (?:up to date|in the loop|informed)|your (?:region|location|country)|shipping to|create (?:a |an |your )?(?:free )?account|save (?:money|big|up to|\d+)|sign in or (?:register|create|join)|membership|log in to|sign in to|continue with google)\b|[$€£]\d+ off|\bbring .{2,40} with you\b/i;
  const WALL = /subscri|continue reading|keep reading|\blog ?in\b|\bsign ?(?:in|up)\b|\baccount\b/i;
  const ROBOT = /not a robot|\b(?:verify|confirm|prove)\b.{0,30}\bhuman\b|solve this (?:challenge|puzzle)|press (?:&|and) hold/i;
  const ASKS = /years? (?:of age|old|or older)|date of birth|\b(?:18|21)\+|(?:legal|drinking) age|your age|age verification/i;
  const LEAVE = /unsaved|cancel|refund|billing|\bcharged?\b|discard|payment|card number|\bcvv\b|\bcart\b|\bbasket\b|check ?out|expired|timed? ?out|\bdelete|verification code/i;
  const REFUSE = /^(?:reject|decline|refuse|deny|disagree|opt.?out)(?: (?:all|optional|additional|non.?(?:essential|necessary)))*(?: cookies)?$|^(?:i )?(?:do not|don.?t) (?:accept|agree|consent)$|^(?:use |accept |allow )?(?:only )?(?:strictly )?(?:necessary|essential|required)(?: cookies)?(?: only)?$|^continue without (?:accepting|agreeing|consent)$|^(?:alle(?:s)? ablehnen|ablehnen|nur notwendige.*|tout refuser|continuer sans accepter|rechazar todo|rifiuta tutto|alles weigeren)$/i;
  const CLOSE = /^(?:close|dismiss|hide|collapse|minimi[sz]e|×|✕|✖|⨯|x)$|^(?:close|dismiss|hide|collapse|minimi[sz]e) (?:this |the )?(?:[\w-]+ )?(?:this|pop.?up|modal|dialog|window|banner|ad|advert|advertisement|message|notice|overlay|promo|promotion|offer|newsletter|survey|info|tip|button|icon)\.?$/i;
  const LATER = /^(?:no,? ?thanks?(?: you)?|not (?:now|interested|today)|maybe later|ask me later|remind me later|later)$|^(?:continue|stay) (?:to|in|on|with) (?:the |this |your )?(?:web ?site|site|browser|web|mobile web)$|^no,? (?:thanks?,? )?i.{1,30}(?:full price|sav(?:e|ings?)|discounts?|deals?|offers?|% off)$/i;
  const AGREES = /\bby (?:clos|exit|dismiss|click|press|tapp|continu|us|brows|navigat)ing\b|\bif you (?:close|continue|dismiss)\b|continued use/i;  // Then even its X says yes.
  const SHUTS = /\bby (?:clos|exit|dismiss)ing\b|\bif you (?:close|exit|dismiss)\b|\b(?:closing|exiting|dismissing) (?:this|the|it)\b.{0,60}\b(?:means|constitutes|indicates|confirms|agree|accept|consent)/i;  // An offer's small print is mostly about its other button.
  const SAFETY = /\bwas (?:this|that|it) you\b|recogni[sz]e|suspicious|unusual activity|security (?:alert|check|warning)|new (?:sign.?in|log.?in|device)|two.?(?:factor|step)|2.?step|verify your|confirm your|recovery|trial (?:ends?|ended|is over)/i;
  const ICON = /(?:^|[^a-z])(?:close|dismiss|closebtn|btnclose|modalclose|icon-?x|x-?icon)(?:[^a-z]|$)/i;
  const name = one => words(attr(one, 'aria-label') || (one.tagName === 'INPUT' ? one.value : one.innerText) || attr(one, 'title') || Array.from(one.querySelectorAll('img[alt],svg title')).map(it => attr(it, 'alt') || it.textContent).join(' '), 80);
  const looks = one => [one, ...one.querySelectorAll('svg,i,span,use,img')].slice(0, 6).map(it => ['class', 'id', 'data-testid', 'data-icon', 'slot'].map(key => attr(it, key)).join(' ').replace(/([a-z])([A-Z])/g, '$1-$2')).join(' ');
  // What a press on it sets off: an icon may lie in a link, or in a button that sends a form.
  const acts = one => { for (let at = one; at; at = over(at)) if (at.matches('a,button,input,label')) return at.tagName === 'LABEL' && at.control || at; return one; };
  const plain = one => { const link = acts(one); return !(link.tagName === 'A' && link.href && !/^javascript:/i.test(link.href) && link.href.split('#')[0] !== location.href.split('#')[0]); };
  const sends = one => {
    const button = acts(one), form = button.form;
    if (!form || button.type !== 'submit' && button.type !== 'image') return false;
    const method = attr(button, 'formmethod') || attr(form, 'method');
    return !/^dialog$/i.test(method) && (/^post$/i.test(method) || !!attr(button, 'formaction') || !!attr(form, 'action'));
  };
  const W = innerWidth, H = innerHeight, title = words(document.title, 300).toLowerCase();

  // What lies over the page: at each of these points, the outermost layer that still leaves a page outside it.
  const layers = () => {
    const found = new Set(), whole = document.body.innerText.length;
    for (const y of [0.04, 0.25, 0.5, 0.75, 0.96]) for (const x of [0.04, 0.27, 0.5, 0.73, 0.96]) {
      const up = [];
      for (let one = deepest(W * x, H * y); one && one !== document.body && one !== document.documentElement; one = over(one)) {
        const style = getComputedStyle(one);
        if (style.position === 'fixed' || style.position === 'absolute' && +style.zIndex >= 100 || one.matches(DIALOG) || one.matches(CONSENT)) up.unshift(one);
      }
      const layer = up.find(one => one.matches(DIALOG) || one.matches(CONSENT) || whole - (one.innerText || '').length > 150);
      if (layer) found.add(layer);
    }
    return [...found];
  };
  const about = box => {
    const area = box.getBoundingClientRect(), { found, text } = inside(box), parts = found.filter(seen), dialog = box.matches(DIALOG) || parts.some(one => one.matches(DIALOG));
    const covers = one => { const at = one.getBoundingClientRect(); return Math.max(0, Math.min(W, at.right) - Math.max(0, at.left)) * Math.max(0, Math.min(H, at.bottom) - Math.max(0, at.top)) / (W * H); };
    const frames = parts.filter(one => one.tagName === 'IFRAME' && /sp_message|consent|cookie|trustarc|onetrust|quantcast/i.test([one.id, one.src, one.title].join(' ')));
    const consent = box.matches(CONSENT) || parts.some(one => one.matches(CONSENT)) || frames.length > 0;
    const headings = parts.filter(one => /^H[1-3]$/.test(one.tagName) || attr(one, 'role') === 'heading').map(one => words(one.innerText, 1000)).filter(one => one.length > 3);
    const fields = parts.filter(one => one.tagName === 'TEXTAREA' || one.isContentEditable || one.tagName === 'INPUT' && !/^(?:checkbox|radio|button|submit|image|hidden|range)$/.test(one.type));
    const page = parts.some(one => one.matches('main,[role=main],article,video') && covers(one) > 0.3) || headings.some(one => title.includes(one.toLowerCase()));
    return { box, text, dialog, headings, size: Math.max(covers(box), ...parts.map(covers)),
      controls: parts.filter(one => one.matches('button,[role=button],input[type=button],input[type=submit],a,[tabindex],[aria-label]') || one.tagName !== 'DIV' && ICON.test(attr(one, 'class'))),
      notice: consent || !page && !fields.length && text.length < 4000 && (COOKIE.test(text) || PRIVACY.test(text)) && !WALL.test(text),
      cookies: consent || COOKIE.test(text),
      wall: WALL.test(text) || !text && frames.some(one => covers(one) > 0.5),  // It may be "agree or pay", and nobody here can read it.
      robot: ROBOT.test(text), keep: ROBOT.test(text) || ASKS.test(text) || SAFETY.test(text) || LEAVE.test(text) && !consent && !COOKIE.test(text) || fields.some(one => one.type === 'password' || (one.value || '').trim()),
      offer: !page && text.length < 1500 && OFFER.test(text),
      page: page && !consent,
      // The site's own bars: its top, its menu at the side.
      site: !dialog && !consent && (/^(?:HEADER|NAV|MAIN|VIDEO)$/.test(box.tagName) || /^(?:banner|navigation|main|search)$/.test(attr(box, 'role'))
        || area.top <= 0 && area.height < H * 0.35 && parts.some(one => one.matches('nav,[role=navigation],[role=search],input[type=search],header'))
        || area.height > H * 0.8 && area.width < W * 0.4 && (area.left <= 0 || area.right >= W)) };
  };
  const cross = it => (it.notice ? AGREES : SHUTS).test(it.text) ? null : it.controls.find(one => plain(one) && !sends(one)
    && (CLOSE.test(name(one)) || !it.notice && !it.cookies && LATER.test(name(one)) || !/\w{2}/.test(name(one)) && ICON.test(looks(one))));
  const gone = it => !layers().includes(it.box) || about(it.box).size < it.size / 2;  // Some fold up to a small bar.
  const shade = one => /, 0?\.\d+\)$/.test(getComputedStyle(one).backgroundColor) && !inside(one).found.some(it => it.matches('img,video,canvas,iframe,svg,input,button'));
  const hide = box => {
    if (box.tagName === 'DIALOG') HTMLDialogElement.prototype.close.call(box);
    box.style.setProperty('display', 'none', 'important');
    for (const one of layers()) if (!inside(one).text && shade(one)) one.style.setProperty('display', 'none', 'important');
    for (const one of [document.documentElement, document.body]) {
      if (/hidden|clip/.test(getComputedStyle(one).overflowY)) one.style.setProperty('overflow', 'auto', 'important');
      if (getComputedStyle(one).position === 'fixed') one.style.setProperty('position', 'static', 'important');
    }
  };

  if (!document.body || !W || !H) return '{}';
  const own = performance.timeOrigin > hands, until = performance.now() + 2500, closed = [], tried = new Set();
  let left = '', robot = false, pressed = false;
  for (let turn = 0; turn < 4; turn++) {
    const it = layers().filter(one => !tried.has(one)).map(about).find(one => one.size > 0.05 && !one.site);
    if (!it) break;
    tried.add(it.box);
    const named = (it.headings[0] || it.text.replace(/^[x×✕✖] /i, '')).slice(0, 1000) || (it.notice ? 'a privacy notice' : ''),
      button = own && !it.keep && (it.cookies && it.controls.find(one => plain(one) && !sends(one) && REFUSE.test(name(one)) && (it.notice || / /.test(name(one)))) || (it.notice || it.offer) && cross(it));
    if (button) {
      pressed = true;
      if (button.click) button.click(); else button.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true, composed: true }));  // An icon has no click().
      for (let wait = 0; wait < 8 && !gone(it) && performance.now() < until; wait++) await new Promise(next => setTimeout(next, 100));
    }
    if (own && !it.keep && it.notice && !it.wall && !gone(it)) hide(it.box);
    if (it.robot) robot = true;
    else if (gone(it)) closed.push(named);
    else if ((it.dialog || it.size > 0.3) && !it.page && (own || it.notice || it.offer)) left = left || named;
  }
  return JSON.stringify({ closed: closed.filter(Boolean), left, robot, pressed });
}"""


def told(found: dict, short, robot: str) -> str:
    """A line about it for the agent, or nothing. short() hides saved values before it cuts, so the names come whole."""
    def quoted(name): return f"“{short(re.sub(r'[“”]', '', name), 70)}”"
    lines = []
    if found.get("closed"):
        lines.append(f"Closed what the site had put over the page: {', '.join(map(quoted, found['closed'][:4]))}.")
    if found.get("robot"):
        lines.append(robot)
    if found.get("left"):
        lines.append(f"Something covers the page: {quoted(found['left'])}. If you did not open it, close it before you go on. Do not accept terms or cookies for that.")
    return " ".join(lines)


def parse(answer) -> dict:
    found = json.loads(answer or "{}")
    return {"closed": [str(one) for one in found.get("closed") or []], "left": str(found.get("left") or ""), "robot": found.get("robot") is True, "pressed": found.get("pressed") is True}
