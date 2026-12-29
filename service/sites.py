"""Which sites and which actions need Owner.

protected() is a list of sites. risk() is a list of rules over what the engine read from the page: the
control's label, its form, the text around it and the page's address, never what the agent says it is doing.
Labels are English. A rule can miss something, and it can ask once too often; it cannot act.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

# A name here covers itself and everything under it: chase.com is also secure.chase.com. It never covers
# notchase.com or chase.com.example.net.
PROTECTED = {
    "a bank": """
        chase.com bankofamerica.com wellsfargo.com citi.com citibank.com citibankonline.com usbank.com pnc.com
        truist.com td.com tdbank.com capitalone.com ally.com discover.com americanexpress.com amex.com
        synchrony.com synchronybank.com synchronyfinancial.com barclays.com barclaysus.com barclays.co.uk
        goldmansachs.com marcus.com morganstanley.com jpmorgan.com jpmorganchase.com citizensbank.com 53.com
        key.com regions.com huntington.com mtb.com bmo.com bmoharris.com santander.com santanderbank.com
        santander.co.uk firstcitizens.com svb.com associatedbank.com oldnational.com flagstar.com comerica.com
        zionsbank.com frostbank.com umb.com navyfederal.org penfed.org usaa.com alliantcreditunion.org becu.org
        schoolsfirstfcu.org golden1.com chime.com varomoney.com sofi.com current.com axosbank.com mercury.com
        relayfi.com bluevine.com novo.co brex.com ramp.com lili.co found.com hsbc.com hsbc.co.uk lloydsbank.com
        natwest.com rbs.co.uk halifax.co.uk nationwide.co.uk monzo.com starlingbank.com revolut.com n26.com
        rbc.com rbcroyalbank.com scotiabank.com cibc.com desjardins.com tangerine.ca simplii.com nbc.ca
        commbank.com.au westpac.com.au anz.com.au anz.com nab.com.au ing.com ing.com.au deutsche-bank.de
        commerzbank.de bnpparibas.com ubs.com plaid.com""",
    "a broker": """
        fidelity.com schwab.com vanguard.com etrade.com robinhood.com webull.com interactivebrokers.com ibkr.com
        tdameritrade.com merrilledge.com ml.com tradestation.com tastytrade.com public.com m1.com betterment.com
        wealthfront.com acorns.com stash.com edwardjones.com raymondjames.com lpl.com troweprice.com empower.com
        principal.com tiaa.org computershare.com treasurydirect.gov guideline.com humaninterest.com carta.com
        coinbase.com kraken.com gemini.com binance.com binance.us crypto.com okx.com bitstamp.net blockchain.com
        metamask.io ledger.com wealthsimple.com questrade.com etoro.com trading212.com hl.co.uk""",
    "a payment company": """
        paypal.com paypal.me venmo.com cash.app zellepay.com stripe.com square.com squareup.com wise.com
        payoneer.com remitly.com westernunion.com moneygram.com xoom.com skrill.com adyen.com braintreegateway.com
        braintreepayments.com authorize.net bill.com melio.com meliopayments.com tipalti.com gocardless.com
        mollie.com klarna.com affirm.com afterpay.com sezzle.com zip.co shop.app visa.com mastercard.com
        mastercard.us creditkarma.com experian.com equifax.com transunion.com annualcreditreport.com
        pay.google.com payments.google.com wallet.google.com wallet.apple.com pay.amazon.com""",
    "a payroll service": """
        gusto.com adp.com paychex.com paylocity.com paycom.com paycomonline.net paycor.com rippling.com
        justworks.com trinet.com onpay.com deel.com remote.com oysterhr.com insperity.com surepayroll.com
        patriotsoftware.com wagepoint.com myworkday.com ukg.com ultipro.com dayforcehcm.com""",
    "a tax site": """
        intuit.com turbotax.com quickbooks.com hrblock.com taxact.com taxslayer.com freetaxusa.com
        jacksonhewitt.com avalara.com taxjar.com track1099.com tax1099.com irs.gov eftps.gov
        collective.com canada.ca ato.gov.au tax.service.gov.uk""",
    "a government sign-in": """
        login.gov id.me ssa.gov""",
    "Owner's Google account": """
        accounts.google.com myaccount.google.com passwords.google.com accounts.youtube.com""",
    "Owner's Apple account": """
        appleid.apple.com account.apple.com idmsa.apple.com iforgot.apple.com icloud.com appleid.com""",
}
SITES = {name: why for why, names in PROTECTED.items() for name in names.split()}
# State tax offices: tax.ny.gov, dor.wa.gov, revenue.state.mn.us.
STATE_TAX = re.compile(r"(?:.+\.)?(?:my|e)?(?:tax|taxes|revenue|dor|ftb|cdtfa)\.(?:[a-z]+\.)*(?:gov|us)")

SECOND = {"ac", "co", "com", "edu", "gov", "net", "org"}  # As in co.uk: endings under a country's two letters.


def host_of(address: str) -> str:
    try:
        host = urlsplit(address if "://" in address else "https://" + address).hostname or ""
        return host.rstrip(".").encode("idna").decode().lower()
    except (ValueError, UnicodeError):
        return ""


def family(address: str) -> str:
    """What all hosts of one site share: example.co.uk for www.shop.example.co.uk. An ending that is not listed
    makes a family too large, never too small."""
    labels = host_of(address).split(".")
    if labels[-1].isdigit() or ":" in labels[-1]:  # An IP address.
        return ".".join(labels)
    return ".".join(labels[-(3 if len(labels[-1]) == 2 and labels[-2:-1] and labels[-2] in SECOND else 2):])


def protected(origin: str) -> str | None:
    """Why this site always needs Owner ("a bank"), or None."""
    host = host_of(origin or "")
    labels = host.split(".")
    for start in range(len(labels) - 1):
        if why := SITES.get(".".join(labels[start:])):
            return why
    return "a tax site" if STATE_TAX.fullmatch(host) else None


# "Confirm" says nothing by itself, so the dialog or heading around it is read too.
VAGUE = (r"(?:yes|ok(?:ay)?|confirm|continue|proceed|submit|next|done|finish|complete|accept|i? ?(?:agree|understand|accept)|apply|save|"
         r"update|allow|approve|go ahead|send)\b")
FIRM = r"(?:yes|ok(?:ay)?|confirm|submit|done|finish|complete|accept|i? ?(?:agree|accept)|approve|authori[sz]e|allow)\b"
REMOVE = r"(?:delete|remove|close|deactivate|erase|disable)\b"


@dataclass(frozen=True)
class Rule:
    ask: str             # What Owner reads.
    label: str           # At the start of a button's label.
    link: str = ""       # The same for a plain link. Most links only lead to the page where it happens.
    about: str = ""      # In the dialog or heading around a vague button.
    vague: str = VAGUE   # Which buttons count as vague.
    needs: str = ""      # "fields" or "written": without them, a button with this label only opens the form.


YOURS = r"(?:my |your |this |the |our |a |an |new )*"
ACCOUNT = r"(?:\w+ )?(?:account|profile|channel|workspace|organi[sz]ation)\b(?! (?:photo|picture|image|link|name))"
PAYS = "This may buy or pay for something."
CARD = "This sends card details."
SECRET = "This may change a password, email address or phone number."
ACCESS = "This may give an app access to an account."
SENDS = "This may send or publish something others can see."

TWO_STEP = Rule(
    "This may turn a sign-in protection on or off.",
    rf"(?:turn|switch) (?:on|off) .*(?:2|two|multi|step|factor|verification|authenticat|passkey)|"
    rf"(?:enable|disable|remove|add|set ?up|activate|deactivate) {YOURS}(?:2fa|mfa|2.step|2.factor|two.step|two.factor|"
    rf"multi.factor|passkey|security key|authenticator|recovery|trusted)|(?:2fa|mfa|two.(?:step|factor)|2.(?:step|factor))\b",
    about=r"(?:turn (?:on|off)|enable|disable|remove|add|set ?up) .{0,20}"
          r"(?:2fa|mfa|(?:2|two|multi).(?:step|factor)|passkey|security key|authenticator)",
    vague=rf"turn (?:on|off)|enable|{REMOVE}|{VAGUE}")

RULES = (
    Rule("This may send money.",
         rf"(?:send|transfer|wire|withdraw|move) (?:money|funds|cash|payment|\W?\d)|transfer$|withdraw$|cash out|pay ?out\b|"
         rf"(?:add|deposit) (?:money|funds|cash)|top up",
         about=r"(?:send|transfer|wire|withdraw)\w* .{0,30}(?:money|funds|\$|€|£)|transfer details"),
    Rule(PAYS,
         rf"(?:place|submit|complete|confirm|finish|finali[sz]e|make|authori[sz]e|approve|process) {YOURS}(?:order|purchase|"
         rf"payment|booking|reservation|bid|checkout|transaction)|buy$|buy (?:it )?now|buy (?:with|for|\W?\d|tickets?$)|"
         rf"(?:book|reserve|rent|hire) (?:it )?now|reserve$|pre.?order(?: now)?$|"
         rf"purchase(?: now)?$|purchase (?:for|with|\W?\d)|order now|order$|order and pay|pay$|"
         rf"pay (?:now|with|by|for|in full|{YOURS}(?:bill|invoice|balance|deposit|total|fee|\W{{0,3}}\d))|"
         rf"donate(?: now| \W?\d.*)?$|bid$|request to book|check ?out with",
         link=rf"(?:place|submit|complete|confirm) {YOURS}(?:order|purchase|payment)",
         about=r"(?:confirm|complete|place|review) (?:your |the |this )?(?:order|purchase|payment|booking)|"
               r"(?:will|to) be charged|total due|due today|charge (?:your|my|the) "),
    Rule("This may start, change or end a paid plan or a subscription.",
         rf"subscribe|start {YOURS}(?:free |\d+.day )*(?:trial|membership|subscription|plan)|upgrade|renew(?: now)?$|"
         rf"renew {YOURS}(?:plan|subscription|membership)|(?:become|be) a (?:member|patron|subscriber)|"
         rf"(?:get|go) (?:pro|plus|premium)\b|join for \W?\d|cancel {YOURS}(?:plan|subscription|membership|trial|order|booking|reservation)",
         link=rf"start {YOURS}subscription",
         about=r"(?:start|confirm|change|cancel|renew|upgrade) (?:your |this |the )?(?:\w+ )?(?:subscription|membership|plan|trial)|"
               r"subscribe to|billed (?:monthly|annually|yearly)"),
    Rule("This may delete or close an account.",
         rf"(?:delete|close|deactivate|terminate|cancel|remove|disable|erase) {YOURS}{ACCOUNT}|permanently delete|"
         rf"delete (?:forever|permanently)",
         link=rf"(?:delete|close|deactivate|terminate) {YOURS}{ACCOUNT}",
         about=rf"(?:delete|deleting|close|closing|deactivate|deactivating|remove) {YOURS}{ACCOUNT}|{ACCOUNT} will be",
         vague=REMOVE + "|" + VAGUE),
    TWO_STEP,
    Rule(SECRET,
         rf"(?:change|update|reset|set|save|replace|confirm) {YOURS}(?:password|passcode|pin\b|e-?mail|phone|mobile|user ?name)",
         about=r"(?:change|update|reset|set|new|edit|replace) (?:your |my |a |the )?(?:new )?"
               r"(?:password|passcode|e-?mail address|email\b|phone)", needs="fields"),
    Rule(ACCESS,
         r"authori[sz]e\b|(?:grant|give|allow|approve) (?:access|permission|app)|install (?:app|to|in)\b|"
         r"add to (?:slack|discord|workspace)",
         about=r"(?:wants|would like|is requesting|requests) (?:to |access|permission)|grant .{0,30}access|will be able to"),
    Rule(SENDS,
         rf"publish|tweet|re(?:tweet|post)\b|go live|post (?:now|it|all|reply|comment|update|anonymously|to )|send\b|"
         rf"share (?:now|post|publicly|with (?:everyone|public|followers))|reply (?:all|now|to all)|"
         rf"(?:add|leave|post|submit|write) {YOURS}(?:public )?(?:comment|review|reply)$|submit {YOURS}(?:\w+ )?(?:comment|review|"
         rf"post|reply|answer|question|feedback|message|ticket|application|story)|"
         rf"schedule (?:post|send|tweet|message|email|video)|invite (?:people|member|user|all)",
         about=r"(?:publish|post|send|share) (?:this|your|the) (?:post|message|e-?mail|video|story|campaign|comment|review)|"
               r"(?:leave|write|add|post) a (?:comment|review|reply)|send (?:a |us a )?message|contact us|new message"),
    Rule(SENDS, r"(?:post|reply|comment|share|respond|message|submit|answer|ask|chat)(?: now)?$", needs="written"),
)

HARMLESS = re.compile(
    r"\W*(?:(?:save (?:as |a |my )*)?drafts?\b|discard|cancel$|close$|back$|dismiss|not now|no thanks|skip|preview|edit$|"
    r"send (?:me )?(?:a |the |another |new )*(?:(?:verification|security|sign.?in|log.?in|one.time|magic|access|confirmation|"
    r"text) )*(?:code|link)|unsubscribe\b)", re.I)
SIGN_IN = re.compile(r"\W*(?:sign.?(?:in|on|up)|log.?(?:in|on)|next$|continue$|verify$|submit$|continue with|register|join$|"
                     r"create (?:an |my |your )?(?:\w+ )?account)", re.I)
KEEPS = re.compile(r"\W*(?:save|update|preview|search|filter|translate|apply|next|add$|generate)\b", re.I)
WRITES = re.compile(r"\b(?:message|comment|reply|post|tweet|chat|caption|what.s (?:happening|on your mind))\b", re.I)
# "Skip" is harmless, "Skip the trial and pay $49" is not: what comes after one of these is read too.
JOINED = re.compile(r"\b(?:and|then|or|to)\b|[^\w\s$€£'’]+", re.I)
COOKIES = re.compile(r"\bcookies?\b|\bgdpr\b|\btrack(?:ing|ers)\b|similar technolog", re.I)
# A button without a name still has an id, classes and an icon.
SENDING = re.compile(r"\b(?:send|submit|publish|tweet|reply|pay|buy|purchase|place order|donate|subscribe|checkout)\b", re.I)
ELSE = re.compile(r"\b(?:close|cancel|back|dismiss|menu|more|expand|collapse|emoji|gif|attach|attachment|upload|image|photo|camera|mic|play|pause|"
                  r"mute|search|filter|edit|bold|italic|underline|list|link|quote|format|undo|redo|settings|copy|zoom|prev|previous|next|toggle|"
                  r"dropdown|chevron|caret|plus|add|trash|remove|info|help)\b", re.I)
ROBOT = re.compile(r"i.?m not a robot|(?:verify|confirm|prove).{0,20}\bhuman\b|press (?:&|and) hold|human check", re.I)

# On a checkout page, where a saved card can make any of these the last step.
EXPRESS = (r"(?:book|reserve|rent|hire|get|buy|order|pre.?order|join|donate|proceed|check ?out|start|"
           r"continue to (?:pay|payment|check ?out|book|booking|order|purchase))\b")
STEP = re.compile(r"\W*(?:continue$|continue to (?:shipping|delivery|address|contact|details)|use this|deliver|ship|change|edit|remove|"
                  r"select|choose|sign in|log in|save|update|preview|search|filter|translate|apply|next|add|back)\b", re.I)
CHECKOUT = re.compile(r"/(?:checkouts?|payments?|pay|billing|purchase|place-?order|buy)(?:[/._-]|$)", re.I)
CONSENT = re.compile(r"/(?:oauth2?|authori[sz]e|consent|app-?auth|grant)(?:[/._-]|$)", re.I)
CONSENT_QUERY = re.compile(r"(?=.*\bclient_id=)(?=.*\b(?:scope|redirect_uri)=)", re.I)

# "Agree and pay" and "Yes, delete my account": what matters comes after this.
LEAD = r"\W*(?:yes,? |ok,? |(?:[\w']+ ){1,2}(?:and|&|\+) |click to |i want to )?"


def _starts(pattern: str, text: str) -> bool:
    return bool(pattern and re.match(rf"{LEAD}(?:{pattern})", text, re.I))


def _words(value: object) -> str:
    return " ".join(str(value or "").split())


# Use slower interaction timing for these sites.
WATCHING = set("""google.com youtube.com gmail.com facebook.com instagram.com threads.com threads.net messenger.com whatsapp.com tiktok.com
    x.com twitter.com linkedin.com reddit.com pinterest.com snapchat.com discord.com telegram.org twitch.tv amazon.com ebay.com etsy.com walmart.com
    target.com bestbuy.com ticketmaster.com stubhub.com airbnb.com booking.com expedia.com paypal.com stripe.com apple.com icloud.com microsoft.com
    live.com outlook.com yahoo.com zillow.com indeed.com nike.com craigslist.org""".split())
# The names of the cookies that bot walls set: PerimeterX, DataDome, Akamai, Cloudflare, Imperva, Kasada and AWS.
WALLS = re.compile(r"_px|datadome|_abck|ak_bmsc|bm_s[zv]|cf_clearance|__cf_bm|incap_ses|visid_incap|reese84|kpsdk|KP_|aws-waf", re.I)


def robot(element: dict | None) -> bool:
    """A "prove you are a person" control, which no agent may use."""
    return bool(element) and bool(element.get("challenge") or ROBOT.search(_words(element.get("name"))))


def risk(action: str, page: dict, element: dict | None, args: dict) -> str | None:
    """What to ask Owner before this action, or None.

    page is {url, card: it has card fields}. element is what the engine sees there:
    role, name, hint   its kind, its label, and its id or test name when it has no label
    tag, looks         its HTML tag; the words in its classes and its icon
    link               it only opens another page
    form, submits      it is in a form, and pressing it sends that form
    button, method     that form's own submit button and method
    fields             the kinds of fields in that form or dialog, in order: username, text, password,
                       current-password, new-password, code, card, search, message, file
    written            a message box on the page has text in it, or a file was chosen
    gave               this session put a file into a page of this site
    multiline, around  it is a message box; the dialog or heading it belongs to
    """
    url, element = str(page.get("url") or ""), element or {}
    guarded = protected(url)
    if action == "dialog":
        asks = args.get("accept") is True and element.get("type") != "alert"
        return "This answers yes to a question from the page." if asks else None
    if action == "upload":
        return f"This gives a file to {guarded}." if guarded else None
    role, name = element.get("role") or "", _words(element.get("name"))
    if (action == "touch" or action == "press" and args.get("key") in ("Enter", "Space")) and role in ("text", "heading") and element.get("tag") not in ("BODY", "HTML"):
        # Something else a page put the focus on, or that is at the point of a touch, such as a <div> that acts as a button.
        if not name and "-" in str(element.get("tag") or ""):
            return "This control keeps its content to itself."
        return _press(url, page, guarded, element)
    if action == "type" and args.get("submit") is True or action == "press" and args.get("key") == "Enter":
        if role in ("checkbox", "radio", "textbox", "searchbox", "password", "select", "file", ""):
            # Enter does what the form's submit button does. Without a form, a message box sends.
            if role == "searchbox":
                return None
            if element.get("multiline") is True or role not in ("checkbox", "radio") and WRITES.search(name):
                return SENDS
            if not element.get("form"):
                return None
            return _press(url, page, guarded, {**element, "role": "button", "submits": True, "link": False,
                                               "name": element.get("button"), "hint": "", "looks": ""})
    elif action not in ("click", "touch") and not (action == "press" and args.get("key") == "Space"):
        return None
    if role in ("textbox", "searchbox", "password", "select", "file", "tab", "text", "heading", ""):
        return None
    if role in ("checkbox", "radio"):
        return TWO_STEP.ask if _starts(TWO_STEP.label, name) else None
    return _press(url, page, guarded, element)


def _press(url: str, page: dict, guarded: str | None, element: dict) -> str | None:
    """The rules for pressing a button or a link."""
    name, around = _words(element.get("name")), str(element.get("around") or "")
    label = name or _words(element.get("hint"))
    fields, written, submits = list(element.get("fields") or []), element.get("written") is True, element.get("submits") is True
    sending = written or element.get("gave") is True
    posts = submits and element.get("method") != "get"
    if harmless := HARMLESS.match(name):
        for part in JOINED.split(name[harmless.end():])[1:]:
            for rule in RULES:
                if _starts(rule.label, part.strip()):
                    return rule.ask
        if not (submits and "card" in fields or posts and guarded):
            return None
    if element.get("link") is True:
        return next((rule.ask for rule in RULES if _starts(rule.link, label)), None)
    for rule in RULES:
        if _starts(rule.label, label) and (not rule.needs or (fields if rule.needs == "fields" else sending)):
            return rule.ask

    # The label says nothing risky. What the form sends, and where, can still.
    passwords = [kind for kind in fields if kind.endswith("password")]
    if submits and "card" in fields:
        return CARD
    if submits and (len(passwords) > 2 or {"current-password", "new-password"} <= set(fields)
                    or len(passwords) == 2 and not {"username", "text"} & set(fields)):
        return SECRET
    address = urlsplit(url)
    checkout = page.get("card") is True or bool(CHECKOUT.search(address.path))
    # A checkout asks for an email address too, among other things.
    if (passwords or "username" in fields) and SIGN_IN.match(label) and not (checkout and {"text", "message"} & set(fields)):
        return None
    if not COOKIES.search(around):
        for rule in RULES:
            if rule.about and _starts(rule.vague, label) and re.search(rule.about, around, re.I):
                return rule.ask
        if (CONSENT.search(address.path) or CONSENT_QUERY.search(address.query)) and _starts(rf"{FIRM}|(?:continue|install)\b", label):
            return ACCESS
        if checkout and (_starts(f"{FIRM}|{EXPRESS}", label) or posts and label and not STEP.match(label)):
            return PAYS
        if guarded and (posts or _starts(FIRM, label)):
            return f"This confirms something. The site is {guarded}."
    # A form that a script sends says "get" too, so with a message in it the method proves nothing.
    if submits and written and (posts or "message" in fields) and not KEEPS.match(label):
        return SENDS
    if not name and (checkout or guarded):
        return "This button has no name. " + (f"The site is {guarded}." if guarded else "The page is a checkout.")
    if not label and posts and set(fields) - {"search"}:
        return "This sends a form, and its button has no name."
    looks = f"{element.get('hint') or ''} {element.get('looks') or ''}"
    if not name and element.get("looks") is not None and not ELSE.search(looks) and (sending or SENDING.search(looks)):
        return "This button has no name. It may send or publish something."
    return None


# What scripts in a page start with: every part of it that this world can read, also in open shadow roots and
# frames of the same site, and what has the focus.
PARTS = r"""
  const all = (root, what) => Array.from(({9: Document, 11: DocumentFragment}[root.nodeType] || Element).prototype.querySelectorAll.call(root, what));
  const roots = [document];
  for (let at = 0; at < roots.length && at < 300; at++) for (const one of all(roots[at], '*')) {
    let inner = one.shadowRoot;
    if (one.tagName === 'IFRAME') try { inner = one.contentDocument; } catch (error) { /* Another site's. */ }
    if (inner) roots.push(inner);
  }
  const every = what => roots.flatMap(root => all(root, what));
  let focused = document.activeElement;
  while (focused && focused.shadowRoot && focused.shadowRoot.activeElement) focused = focused.shadowRoot.activeElement;
"""

# What risk() reads about a control: `this`, or the focused one. Runs in Chrome's isolated world, where the
# page's own scripts cannot change what it calls. A form's fields can hide the form's own properties, so
# those are read from the prototype.
SEE = r"""function () {""" + PARTS + r"""
  const el = this.nodeType === 1 ? this : focused, doc = document;
  if (!el) return '{}';
  const words = (text, most) => String(text || '').replace(/\s+/g, ' ').trim().slice(0, most);
  const over = one => one.parentElement || one.getRootNode().host;
  const near = (one, what) => { for (; one; one = one.getRootNode().host) if (one.closest(what)) return one.closest(what); return null; };
  const seen = one => one.getClientRects().length > 0;
  const attr = (one, name) => Element.prototype.getAttribute.call(one, name) || '';
  const name = one => {
    if (!one) return '';
    const by = attr(one, 'aria-labelledby').split(/\s+/).map(id => id && one.getRootNode().getElementById(id)).filter(Boolean).map(it => it.textContent).join(' ');
    const press = one.tagName === 'INPUT' && /^(submit|button|reset|image)$/.test(one.type);
    const inner = all(one, 'img[alt],svg title,[aria-label]').map(it => attr(it, 'alt') || attr(it, 'aria-label') || it.textContent).join(' ');
    return words(attr(one, 'aria-label') || by || (press ? one.value || one.alt || (one.type === 'submit' ? 'Submit' : '') :
      one.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(one.tagName) ? '' : one.innerText) || attr(one, 'title') || inner, 200);
  };
  const kind = one => {
    const type = String(one.type || '').toLowerCase(), auto = attr(one, 'autocomplete').toLowerCase();
    const label = [attr(one, 'name'), one.id, auto, attr(one, 'aria-label'), attr(one, 'placeholder'), ...Array.from(one.labels || []).map(it => it.textContent)].join(' ');
    if (/^(hidden|submit|button|reset|image|checkbox|radio|range|color)$/.test(type)) return '';
    if (/\bcc-(number|csc|exp)/.test(auto) || /card.?(num|no\b)|\bcvv|\bcvc|security.?code|cc.?(num|exp|csc)/i.test(label)) return 'card';
    if (type === 'password') return /current|old|existing/i.test(label) ? 'current-password' : /new|confirm|repeat|again|retype/i.test(label) ? 'new-password' : 'password';
    if (/one-time-code/.test(auto) || /\botp\b|verification.?code|\b2fa\b/i.test(label)) return 'code';
    if (type === 'file') return 'file';
    if (type === 'search' || attr(one, 'role') === 'searchbox' || one.closest('[role=search],search') || /search|^q /i.test(label)) return 'search';
    if (one.tagName === 'TEXTAREA' || one.isContentEditable) return 'message';
    return type === 'email' || /e-?mail|user.?name|\blogin\b/i.test(label) ? 'username' : 'text';
  };
  const boxes = '[contenteditable=""],[contenteditable=true],[contenteditable=plaintext-only]';
  const form = el.form || el.closest('form'), dialog = near(el, 'dialog,[role=dialog],[role=alertdialog],[aria-modal=true]');
  const scope = form || dialog;
  let around = dialog ? words(dialog.innerText, 400) : '';
  for (let up = over(el); !around && up && up !== doc.body; up = over(up)) {
    const heading = all(up, 'h1,h2,h3,h4,legend,[role=heading]').find(seen);
    if (heading) around = words(heading.textContent, 200);
  }
  const hint = ['data-testid', 'data-test', 'data-action', 'name', 'id'].map(one => attr(el, one)).find(Boolean) || '';
  const plain = (text, most) => words(text.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[-_:.#/]+/g, ' ').replace(/\b(btn|button|icon|js|link|ui|cta)\b/gi, ' '), most);
  const looks = [el, ...all(el, 'svg,i,span,use')].slice(0, 8).map(one => ['class', 'data-icon', 'href'].map(name => one === el && name === 'href' ? '' : attr(one, name)).join(' ')).join(' ');
  // A button outside the form can belong to it, and Enter uses the first one even if it cannot be seen.
  const parts = form ? Array.from(Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'elements').get.call(form)) : [];
  const buttons = [...parts, ...(form ? all(form, 'input[type=image]') : [])].filter(one => /^(submit|image)$/.test(one.type));
  const send = buttons.find(one => seen(one) && name(one)) || buttons[0];
  // Every place this control can lead to on its own, without the page's scripts. Enter uses the form's button.
  const home = el.ownerDocument, anchor = near(el, 'a,area');
  const leads = [...(form ? [attr(form, 'action') || home.location.href, ...buttons.map(one => attr(one, 'formaction'))] : []),
    ...(anchor ? [attr(anchor, 'href') || attr(anchor, 'xlink:href')] : [])].filter(Boolean)
    .map(address => { try { return String(new URL(address, home.baseURI)); } catch (error) { return address; } });
  const bare = address => String(address).split('#')[0];
  const PAY = /(stripe|braintree|adyen|paypal|squareup|squarecdn|checkout|recurly|chargebee|spreedly|cybersource|worldpay|klarna|shopifycs)/i;
  const frame = one => { try { return seen(one) && one.offsetHeight > 20 && PAY.test(new URL(one.src).hostname); } catch (error) { return false; } };
  // What Owner is asked about: shown to him, and compared when he answers. Of a secret field only the length.
  const field = 'input,textarea,select,' + boxes, secret = one => /password|card|code/.test(kind(one));
  const value = one => one.isContentEditable ? one.innerText : one.tagName === 'SELECT' ? Array.from(one.selectedOptions).map(it => it.text).join(', ') :
    one.type === 'file' ? Array.from(one.files).map(it => [it.name, it.size, it.lastModified].join(' ')).join(', ') :
    /^(checkbox|radio)$/.test(one.type) ? one.checked + ' ' + one.value : String(one.value);
  const called = one => words(attr(one, 'aria-label') || Array.from(one.labels || []).map(it => it.innerText).join(' ') || attr(one, 'placeholder') || attr(one, 'name'), 40);
  // Clocks, "is typing" and "Saved just now" change by themselves, and so do the keys that forms carry.
  const still = text => words(String(text || '').replace(/^.{0,60}\b(?:is|are) typing\b.*$/gim, '').replace(/\b\d{1,2}(?::\d\d){1,2}\b/g, '')
    .replace(/^\s*(?:all )?(?:drafts? |changes )?(?:auto.?)?sav(?:ed|ing)(?:[.…]*| just now| to drafts?| at\b.{0,20}| .{0,20}\bago)\s*$/gim, '')
    .replace(/\bjust now\b|\ba few seconds ago\b|\b\d+ ?(?:s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?)\b(?: ago| left| remaining)?/gi, ''), Infinity);
  const carried = /captcha|turnstile|csrf|xsrf|token|nonce|timestamp/i;
  let part = scope;
  for (let up = over(el); !part && up && up !== doc.body; up = over(up)) if (all(up, 'h1,h2,h3,h4,legend,[role=heading],' + field).some(seen)) part = up;
  const filled = [...new Set([...every(field).filter(seen), ...parts.filter(one => seen(one) || !carried.test(attr(one, 'name')))])]
    .filter(one => one.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(one.tagName) && !/^(submit|button|reset|image)$/.test(one.type));
  const texts = filled.filter(one => seen(one) && (scope ? scope.contains(one) || parts.includes(one) : true) && /^(username|text|message)$/.test(kind(one)) && words(value(one), 1));
  return JSON.stringify({
    holds: texts.slice(0, 20).map(one => [called(one), value(one), one === el]),
    state: JSON.stringify([location.href, form && ['action', 'method', 'target'].map(one => attr(form, one)), still(around), still((part || el).innerText),
      filled.map(one => [one.tagName, attr(one, 'name'), secret(one) ? value(one).length : value(one)])]),
    sums: JSON.stringify([every('h1').filter(seen).map(one => still(one.innerText)), roots.map(one => (still(one.body ? one.body.innerText : one.textContent)
      .match(/(?:[$€£¥]|USD|EUR|GBP) ?\d[\d.,]*|\d[\d.,]* ?(?:[€£¥]|USD|EUR|GBP)/g)))]),
    tag: el.tagName, type: attr(el, 'type'), kind: el.isContentEditable ? 'editable' : '', aria: attr(el, 'role'), name: name(el),
    hint: plain(hint, 100), looks: plain(looks, 400),
    to: leads,
    link: el.tagName === 'A' && /^https?:/.test(el.href) && bare(el.href) !== bare(location.href) && !attr(el, 'role') && !attr(el, 'data-method') && !attr(el, 'data-turbo-method'),
    form: !!form, submits: !!form && /^(BUTTON|INPUT)$/.test(el.tagName) && /^(submit|image)$/.test(el.type), button: name(send),
    fields: scope ? [...new Set([...all(scope, 'input,textarea,' + boxes), ...parts.filter(one => /^(INPUT|TEXTAREA)$/.test(one.tagName))])].filter(seen).map(kind).filter(Boolean) : [],
    written: every('textarea,' + boxes).some(one => seen(one) && kind(one) === 'message' && words(one.isContentEditable ? one.innerText : one.value, 1)) ||
      every('input[type=file]').some(one => one.files.length) || roots.some(one => one.designMode === 'on' && words(one.body.innerText, 1)),
    multiline: (el.tagName === 'TEXTAREA' || el.isContentEditable) && kind(el) !== 'search', around,
    card: every('input').some(one => seen(one) && kind(one) === 'card') || every('iframe').some(frame),
  });
}"""
