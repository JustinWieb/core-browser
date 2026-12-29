"""Which sites are protected, and which actions ask Owner and which must not."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sites  # noqa: E402

SHOP = "https://shop.example/products/7"


def ask(name, action="click", url=SHOP, card=False, key="Enter", submit=True, accept=True, **element):
    args = {"press": {"key": key}, "type": {"submit": submit}, "dialog": {"accept": accept}}.get(action, {})
    return sites.risk(action, {"url": url, "card": card}, {"role": "button", "name": name, **element}, args)


class Protected(unittest.TestCase):
    def test_protected(self):
        for origin, why in {
            "https://chase.com": "a bank", "https://secure05c.chase.com": "a bank", "https://WWW.PayPal.com": "a payment company",
            "https://dashboard.stripe.com": "a payment company", "https://digital.fidelity.com": "a broker",
            "https://app.gusto.com": "a payroll service", "https://qbo.intuit.com": "a tax site", "https://www.irs.gov": "a tax site",
            "https://www.tax.ny.gov": "a tax site", "https://revenue.state.mn.us": "a tax site", "https://mytax.illinois.gov": "a tax site",
            "https://accounts.google.com": "Owner's Google account", "https://appleid.apple.com": "Owner's Apple account",
            "https://secure.barclays.co.uk": "a bank", "https://chase.com.": "a bank", "https://secure.chase.com/path?x=1": "a bank",
            "chase.com": "a bank", "https://secure.login.gov": "a government sign-in",
        }.items():
            self.assertEqual(sites.protected(origin), why, origin)

    def test_not_protected(self):
        for origin in ("https://notpaypal.com", "https://paypal.com.evil.com", "https://paypal-login.com", "https://chase.com.example.net",
                       "https://purchase.com", "https://mychase.company", "https://google.com", "https://mail.google.com", "https://docs.google.com",
                       "https://apple.com", "https://www.apple.com", "https://developer.apple.com", "https://github.com", "https://amazon.com",
                       "https://example.com/?next=https://chase.com", "https://example.com/chase.com", "https://chase.com@example.com",
                       "https://taxi.gov", "https://tax.example.com", "https://co.uk", "", "about:blank", "https://", "not a site"):
            self.assertIsNone(sites.protected(origin), origin)


class Asks(unittest.TestCase):
    def test_what_counts_as_one_site(self):
        for address, wanted in (("https://www.shop.example.com/x", "example.com"), ("https://grok.x.ai", "x.ai"), ("https://x.ai", "x.ai"),
                                ("https://pay.hp.co", "hp.co"), ("https://www.shop.example.co.uk", "example.co.uk"), ("https://example.com.au", "example.com.au"),
                                ("https://co.uk", "co.uk"), ("http://192.168.20.50:4300", "192.168.20.50"), ("http://localhost", "localhost"), ("", "")):
            self.assertEqual(sites.family(address), wanted, address)

    def test_labels_that_ask(self):
        for why, names in {
            sites.PAYS: ("Place order", "Place your order", "PLACE ORDER", "Buy now", "Buy Now with 1-Click", "Buy it now", "Pay", "Pay now",
                         "Pay $24.99", "Pay €10", "Confirm and pay", "Agree & pay", "Complete purchase", "Complete booking", "Submit order",
                         "Order now", "Purchase", "Donate", "Donate $20", "Make a payment", "Confirm your order", "→ Place order", "Pay with card",
                         "Pay invoice", "Place bid"),
            "This may send money.": ("Send money", "Transfer funds", "Send $50", "Withdraw", "Transfer", "Cash out", "Add funds"),
            "This may start, change or end a paid plan or a subscription.":
                ("Subscribe", "Subscribe now", "Start free trial", "Start your 14-day trial", "Upgrade", "Upgrade to Pro", "Renew", "Get Premium",
                 "Become a member", "Agree and subscribe", "Cancel subscription", "Cancel my membership"),
            "This may delete or close an account.":
                ("Delete account", "Delete my account", "Yes, delete my account", "Close account", "Deactivate your account", "Permanently delete",
                 "Close my bank account", "Delete workspace", "Delete forever"),
            sites.TWO_STEP.ask: ("Turn off two-step verification", "Disable 2FA", "Remove passkey", "Add a passkey", "Enable two-factor authentication",
                                 "Set up authenticator app"),
            sites.ACCESS: ("Authorize", "Authorize Codex", "Grant access", "Allow access", "Install app", "Add to Slack"),
            sites.SENDS: ("Publish", "Send", "Send message", "Send email", "Post all", "Post comment", "Add comment", "Leave a review", "Submit review",
                          "Tweet", "Repost", "Reply all", "Schedule post", "Share now", "Send invite", "Go live"),
        }.items():
            for name in names:
                self.assertEqual(ask(name), why, name)

    def test_ordinary_buttons_do_not_ask(self):
        for name in ("Search", "Filter", "Apply filters", "Sort by price", "Next", "Back", "Cancel", "Close", "Menu", "Show more", "Load more",
                     "Add to cart", "Add to bag", "Proceed to checkout", "Checkout", "Check out", "View cart", "Remove item", "Remove from cart",
                     "Accept all", "Accept all cookies", "Reject all", "Only necessary cookies", "Save", "Save draft", "Save as draft", "Discard draft",
                     "Edit", "Preview", "Reply", "Comment", "Post", "Share", "Order history", "Purchase history", "Payment methods", "Buying guide",
                     "Posts", "Sender details", "Subscriptions", "Unsubscribe", "Account", "Delete", "Delete email", "Remove profile photo", "Download",
                     "Export CSV", "Sign in", "Log in", "Continue with Google", "Create account", "Send code", "Send me a link", "Resend code",
                     "Send verification code", "Transfer guide", "Copy link", "Change password", "Update email", "Play", "Expand", "OK", "Got it",
                     "Payouts report", "Address book", "Book a table", "Following", ""):
            self.assertIsNone(ask(name), name)
        for name in ("Book now", "Buy tickets", "Reserve", "Rent now", "Pre-order"):
            self.assertEqual(ask(name), sites.PAYS, name)

    def test_links_only_navigate(self):
        for name in ("Buy now", "Subscribe", "Upgrade", "Pay now", "Post", "Publish", "Send", "Change password", "Pricing", "Donate"):
            self.assertIsNone(ask(name, role="link", link=True), name)
        for name in ("Place order", "Delete account", "Yes, close my account", "Confirm purchase"):
            self.assertIsNotNone(ask(name, role="link", link=True), name)
        self.assertEqual(ask("Buy now", role="link", link=False), sites.PAYS)  # An <a> that runs a script is a button.

    def test_vague_buttons_use_their_dialog(self):
        for name, around, why in (
            ("Confirm", "Delete your account? This cannot be undone.", "This may delete or close an account."),
            ("Delete", "Delete your account?", "This may delete or close an account."),
            ("Yes", "Your card will be charged $49.00 today", sites.PAYS),
            ("Continue", "Codex would like to access your files", sites.ACCESS),
            ("Turn off", "Turn off two-step verification?", sites.TWO_STEP.ask), ("Disable", "Disable two-factor authentication", sites.TWO_STEP.ask),
            ("Submit", "Leave a comment", sites.SENDS), ("OK", "Publish this post?", sites.SENDS),
            ("Yes", "Cancel your subscription?", "This may start, change or end a paid plan or a subscription."),
            ("Delete", "Delete this comment?", None), ("Delete", "Delete 3 emails?", None), ("OK", "Sort by", None),
            ("Accept", "We use cookies. You will be charged nothing.", None), ("Agree", "We and our partners use tracking technologies", None),
            ("Continue", "Shipping address", None),
        ):
            self.assertEqual(ask(name, around=around), why, (name, around))

    def test_what_a_form_sends(self):
        self.assertEqual(ask("Continue", submits=True, fields=["text", "card"]), "This sends card details.")
        self.assertEqual(ask("Save", submits=True, fields=["current-password", "new-password", "new-password"]), sites.SECRET)
        self.assertEqual(ask("Continue", submits=True, fields=["new-password", "new-password"]), sites.SECRET)
        self.assertEqual(ask("Change password", submits=True, fields=["password"]), sites.SECRET)
        self.assertEqual(ask("Update email", submits=True, fields=["username"]), sites.SECRET)
        self.assertEqual(ask("Submit", submits=True, written=True, method="post", fields=["text", "message"]), sites.SENDS)
        self.assertEqual(ask("Go", submits=True, written=True, method="post", fields=["message"]), sites.SENDS)
        self.assertEqual(ask("Absenden", submits=True, written=True, method="post", fields=["message"]), sites.SENDS)
        self.assertIsNone(ask("Sign up", submits=True, fields=["username", "new-password", "new-password"]))
        self.assertIsNone(ask("Sign in", submits=True, fields=["username", "password"]))
        self.assertIsNone(ask("Next", submits=True, fields=["username"]))
        self.assertIsNone(ask("Save", submits=True, written=True, method="post", fields=["message"]))
        self.assertIsNone(ask("Search", submits=True, written=True, method="get", fields=["search"]))
        self.assertIsNone(ask("Go", submits=True, method="get", fields=["search"]))

    def test_openers_ask_once_something_is_written(self):
        for name in ("Post", "Reply", "Comment", "Share", "Submit"):
            self.assertIsNone(ask(name), name)
            self.assertEqual(ask(name, written=True), sites.SENDS, name)
        self.assertIsNone(ask("Save draft", written=True))
        self.assertIsNone(ask("Discard", written=True))

    def test_checkout_and_protected_pages(self):
        checkout, bank = "https://shop.example/checkout/review", "https://secure.chase.com/transfer"
        self.assertEqual(ask("", url=checkout), "This button has no name. The page is a checkout.")
        self.assertEqual(ask("", card=True), "This button has no name. The page is a checkout.")
        self.assertEqual(ask("", url=bank), "This button has no name. The site is a bank.")
        self.assertEqual(ask("Confirm", url=checkout), sites.PAYS)
        for name in ("Book now", "Get tickets", "Buy tickets", "Reserve", "Reserve now", "Continue to payment", "Proceed to checkout", "Check out now",
                     "Rent now", "Pre-order", "Join now"):  # With a saved card, each of these can be the last step.
            self.assertEqual(ask(name, url=checkout), sites.PAYS, name)
            self.assertEqual(ask(name, card=True), sites.PAYS, name)
        self.assertEqual(ask("Bezahlen", url=checkout, submits=True, method="post", fields=["text"]), sites.PAYS)
        self.assertEqual(ask("Submit", url=checkout, submits=True, method="post", fields=["username", "text"]), sites.PAYS)
        for name in ("Continue", "Continue to shipping", "Apply", "Change address", "Use this address"):
            self.assertIsNone(ask(name, url=checkout, submits=True, method="post", fields=["username", "text"]), name)
        self.assertEqual(ask("Confirm", url=bank), "This confirms something. The site is a bank.")
        self.assertEqual(ask("Continue", url=bank, submits=True, fields=["text"]), "This confirms something. The site is a bank.")
        self.assertIsNone(ask("Continue", url=checkout))
        self.assertIsNone(ask("Edit address", url=checkout))
        self.assertIsNone(ask("Accounts overview", url=bank))
        self.assertIsNone(ask("Sign in", url="https://secure.chase.com/", submits=True, fields=["username", "password"]))
        self.assertIsNone(ask("Confirm", url="https://shop.example/buying-guide"))

    def test_a_harmless_word_does_not_hide_what_follows(self):
        for name, why in {"Skip trial and pay $49 now": sites.PAYS, "Discard draft & publish": sites.SENDS, "Not now, buy it now": sites.PAYS,
                          "No thanks - delete my account": "This may delete or close an account.", "Preview, then send": sites.SENDS}.items():
            self.assertEqual(ask(name), why, name)
        for name in ("Skip", "Skip to main content", "Not now", "No thanks, maybe later", "Preview post", "Dismiss and close", "Save draft and exit",
                     "Send code to my phone", "Unsubscribe from all"):
            self.assertIsNone(ask(name), name)
        self.assertEqual(ask("Skip", submits=True, method="post", fields=["card"]), "This sends card details.")
        self.assertEqual(ask("Skip", url="https://secure.chase.com/", submits=True, method="post", fields=["text"]), "This confirms something. The site is a bank.")
        self.assertIsNone(ask("Skip", url="https://secure.chase.com/"))

    def test_forms_that_a_script_sends(self):
        self.assertEqual(ask("Go", submits=True, written=True, method="get", fields=["message"]), sites.SENDS)
        self.assertEqual(ask("Notes", "press", role="textbox", form=True, method="get", multiline=True, button=""), sites.SENDS)
        self.assertEqual(ask("Write a comment", "press", role="textbox", form=True, method="get", button="Search"), sites.SENDS)
        self.assertEqual(ask("Amount", "press", role="textbox", form=True, method="post", fields=["text"], button=""),
                         "This sends a form, and its button has no name.")
        self.assertIsNone(ask("Find", "press", role="textbox", form=True, method="post", fields=["search"], button=""))
        self.assertIsNone(ask("City", "press", role="textbox", form=True, method="get", fields=["text"], button=""))

    def test_an_unlabeled_button_is_judged_by_its_id(self):
        self.assertEqual(ask("", hint="send button"), sites.SENDS)
        self.assertEqual(ask("", hint="place order"), sites.PAYS)
        self.assertIsNone(ask("", hint="menu toggle"))

    def test_a_button_without_a_name(self):
        nameless = "This button has no name. It may send or publish something."
        self.assertEqual(ask("", looks="x1 y2", written=True), nameless)
        self.assertEqual(ask("", looks="x1 y2", gave=True), nameless)
        self.assertEqual(ask("", looks="composer send"), nameless)
        self.assertIsNone(ask("", looks="x1 y2"))
        self.assertIsNone(ask("", looks="composer emoji", written=True))
        self.assertIsNone(ask("", looks="x1", hint="menu toggle", written=True))
        self.assertIsNone(ask("Bold", looks="send", written=True))

    def test_what_a_page_made_itself(self):
        self.assertEqual(ask("Place order", "press", role="text", tag="DIV"), sites.PAYS)
        self.assertEqual(ask("Place order", "press", key="Space", role="text", tag="SHOP-BUY"), sites.PAYS)
        self.assertEqual(ask("", "press", role="text", tag="SHOP-BUY"), "This control keeps its content to itself.")
        for more in ({"tag": "BODY"}, {"tag": "HTML"}, {"tag": "DIV", "key": "Tab"}):
            self.assertIsNone(ask("Place order", "press", role="text", **more), more)
        self.assertIsNone(ask("Show sizes", "press", role="text", tag="DIV"))
        self.assertEqual(ask("I agree", "press", role="checkbox", form=True, button="Place order", method="post"), sites.PAYS)
        self.assertIsNone(ask("I agree", "press", key="Space", role="checkbox", form=True, button="Place order", method="post"))
        self.assertIsNone(ask("Message me about news", "press", role="checkbox"))

    def test_app_access(self):
        for url in ("https://github.com/login/oauth/authorize?client_id=1", "https://example.com/oauth2/consent", "https://id.example/start?client_id=a&scope=b"):
            for name in ("Allow", "Continue", "Accept", "Yes"):
                self.assertEqual(ask(name, url=url), sites.ACCESS, (name, url))
            self.assertIsNone(ask("Cancel", url=url))
            self.assertIsNone(ask("Continue", url=url, submits=True, fields=["username"]))
        self.assertIsNone(ask("Allow", url="https://example.com/authorship"))

    def test_enter_counts_as_the_submit_button(self):
        form = {"role": "textbox", "form": True, "method": "post"}
        self.assertEqual(ask("Quantity", "press", button="Place order", **form), sites.PAYS)
        self.assertEqual(ask("Quantity", "type", button="Place order", **form), sites.PAYS)
        self.assertEqual(ask("Name", "type", button="Continue", fields=["text", "card"], **form), "This sends card details.")
        self.assertEqual(ask("Email", "type", button="Subscribe", fields=["username"], **form),
                         "This may start, change or end a paid plan or a subscription.")
        self.assertEqual(ask("Amount", "press", url="https://shop.example/checkout", button="", **form), "This button has no name. The page is a checkout.")
        self.assertIsNone(ask("Quantity", "type", submit=False, button="Place order", **form))
        self.assertIsNone(ask("Quantity", "press", key="Tab", button="Place order", **form))
        self.assertIsNone(ask("Quantity", "press", key="Space", button="Place order", **form))
        self.assertIsNone(ask("Search", "type", role="textbox", form=True, method="get", button="Search"))
        self.assertIsNone(ask("Search", "press", role="searchbox", form=True, method="post", button="Publish"))
        self.assertIsNone(ask("City", "press", role="textbox"))

    def test_enter_in_a_message_box_sends(self):
        self.assertEqual(ask("", "press", role="textbox", multiline=True), sites.SENDS)
        self.assertEqual(ask("Message #general", "type", role="textbox"), sites.SENDS)
        self.assertEqual(ask("Write a comment", "press", role="textbox"), sites.SENDS)

    def test_enter_and_space_press_a_focused_button(self):
        self.assertEqual(ask("Buy now", "press"), sites.PAYS)
        self.assertEqual(ask("Buy now", "press", key="Space"), sites.PAYS)
        self.assertIsNone(ask("Buy now", "press", key="Tab"))
        self.assertIsNone(ask("Buy now", "press", role="link", link=True))

    def test_other_controls(self):
        self.assertIsNone(ask("Subscribe to our newsletter", role="checkbox"))
        self.assertEqual(ask("Two-step verification", role="checkbox"), sites.TWO_STEP.ask)
        self.assertIsNone(ask("Post", role="tab", written=True))
        self.assertIsNone(ask("Send", "hover"))
        self.assertIsNone(ask("Delete account", "select", role="select"))
        self.assertEqual(ask("Delete account", role="menuitem"), "This may delete or close an account.")

    def test_dialogs_and_uploads(self):
        for kind in ("confirm", "prompt", "beforeunload"):
            self.assertIsNotNone(ask("", "dialog", type=kind))
            self.assertIsNone(ask("", "dialog", type=kind, accept=False))
        self.assertIsNone(ask("", "dialog", type="alert"))
        self.assertIsNone(ask("Resume", "upload", role="file"))
        self.assertEqual(ask("Statement", "upload", role="file", url="https://chase.com/docs"), "This gives a file to a bank.")

    def test_robot_checks(self):
        for element in ({"name": "I'm not a robot"}, {"name": "Verify you are human"}, {"name": "Press & Hold"}, {"name": "", "challenge": "px"}):
            self.assertTrue(sites.robot(element), element)
        for element in ({"name": "Human resources"}, {"name": "Verify"}, {"name": "Robots"}, {}, None):
            self.assertFalse(sites.robot(element), element)

    def test_missing_facts_do_not_break_it(self):
        self.assertIsNone(sites.risk("click", {}, None, {}))
        self.assertIsNone(sites.risk("press", {}, None, {"key": "Enter"}))
        self.assertIsNone(sites.risk("scroll", {}, {}, {}))


if __name__ == "__main__":
    unittest.main()
