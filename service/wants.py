"""Logins and API keys that an agent asks Owner for, without a page to sign in on.

The request is the form. What Owner types goes from his screen straight into the store (logins.py), and the agent is only
told what is there now. Such a request belongs to no session, holds nothing secret, waits for days and outlives a restart.

In a chat's card it takes no PIN, because an agent can add a login or a key by itself (save_login, save_key), so a card that
an agent opened gains nothing. What an agent may not do takes the PIN there too: replacing what is saved, and letting
agents use it without asking.
"""
from __future__ import annotations

from urllib.parse import urlsplit

import logins
import sites
from tools import CHATS, NO, Refusal, failed, said

MOST_OPEN = 10              # Of these requests, for one program.
PARTS = {"site": str, "username": str, "codes": bool, "key": str, "sites": (str, list), "header": str, "prefix": str, "page": str, "replace": bool}
KEY_ONLY = ("sites", "header", "prefix", "page")


def label(item: dict) -> str:
    if item["kind"] == "key":
        return f"API key for {item['name']}"
    host = item["site"].removeprefix("https://")
    return (f"Sign-in codes for {host}" if not item["password"] else f"New password for {host}" if item["replace"] else f"Login for {host}")


def title(items: list[dict]) -> str:
    if len(items) == 1:
        return label(items[0])
    keys = sum(item["kind"] == "key" for item in items)
    counted = [(len(items) - keys, "login"), (keys, "API key")]
    return " and ".join(f"{count} {what}{'s' if count > 1 else ''}" for count, what in counted if count)


def address(text: str) -> str:
    """Where Owner finds a key. It is shown with its site, so a name in front of an @ may not stand in for one."""
    try:
        url = urlsplit(text.strip())
        if url.scheme == "https" and url.hostname and not (url.username or url.password) and len(text) <= 500 and text.isprintable():
            return url.geturl()
    except ValueError:
        pass
    raise Refusal("page must be an https address.")


class Wants:
    def _want(self, profile: str, need: object) -> dict:
        """One thing to ask for, checked: a login of this profile, or an API key."""
        if not isinstance(need, dict) or (("site" in need) == ("key" in need)):
            raise Refusal("Each one in need is an object with either site, for a login, or key, for an API key.")
        for name, value in need.items():
            if name not in PARTS or not isinstance(value, PARTS[name]):
                raise Refusal(f"One in need takes: {', '.join(PARTS)}. Check {str(name)[:40]}.")
        replace = need.get("replace") is True
        if "key" in need:
            if "username" in need or "codes" in need:
                raise Refusal("An API key has no username or codes.")
            return self._want_key(need, replace)
        if wrong := [name for name in KEY_ONLY if name in need]:
            raise Refusal(f"A login has no {wrong[0]}. Those are for an API key.")
        store, origin, username, codes = self.core.logins, logins._origin(self._https(need["site"])), need.get("username", "").strip(), need.get("codes") is True
        logins._text(username, "user name", limit=320)
        host = origin.removeprefix("https://")
        saved = [one for one in store.for_site(profile, origin) if one["kind"] == "login"]
        have = self._account(profile, origin, username) if username else None
        if not username and saved:
            if len(saved) > 1 and (replace or codes):
                raise Refusal(f"{len(saved)} logins for {host} are saved. Pass the username of the one you mean.")
            have = saved[0]
        item = {"kind": "login", "site": origin, "login": "", "name": username, "password": True, "code": codes, "replace": False, "guarded": bool(sites.protected(origin)), "allow": "ask"}
        if not have:
            return item
        item |= {"login": have["id"], "name": have["name"], "allow": have["allow"], "replace": replace and (have["hasPassword"] or codes and have["hasCode"]),
                 "password": not have["hasPassword"] or replace, "code": codes and (replace or not have["hasCode"])}
        if not (item["password"] or item["code"]):
            raise Refusal(f"A login for {host} is already saved ({have['id']}). Use sign_in. If the site refuses it, ask with replace. For another account, pass its username.")
        return item

    def _want_key(self, need: dict, replace: bool) -> dict:
        name = logins._text(need["key"], "name", needed=True, limit=80).strip()
        found = next((one for one in self.core.logins.entries() if one["kind"] == "key" and one["name"].strip().casefold() == name.casefold()), None)
        if found and not replace:
            raise Refusal(f"A key with that name is already saved ({found['id']}). Use request. If the site refuses it, ask with replace.")
        page = address(need["page"]) if need.get("page") else ""
        if found:  # The new key goes where the old one did, and nowhere else.
            return {"kind": "key", "name": found["name"], "sites": found["sites"], "header": "", "prefix": "", "page": page, "login": found["id"], "replace": True, "guarded": found["protected"], "allow": found["allow"]}
        asked = need.get("sites") or ""
        hosts = logins._hosts([self._https(one).removeprefix("https://") for one in (asked.replace(",", " ").split() if isinstance(asked, str) else asked)])
        header, prefix = logins.key_header(need.get("header"), need.get("prefix"))
        return {"kind": "key", "name": name, "sites": hosts, "header": header, "prefix": prefix, "page": page, "login": "", "replace": False,
                "guarded": any(sites.protected("https://" + host) for host in hosts), "allow": "ask"}

    def _account(self, profile: str, origin: str, username: str) -> dict | None:
        """The saved login with this user name, also when it was saved for www.example.com and this is example.com."""
        store = self.core.logins
        return next((found for site in (origin, *(one["site"] for one in store.for_site(profile, origin) if one["kind"] == "login"))
                     if (found := store.account(profile, site, username))), None)

    @staticmethod
    def _https(site: object) -> str:
        from ct_credentials import https_origin
        try:
            return https_origin("https://" + str(site).strip().split("://", 1)[-1])
        except ValueError:
            raise Refusal(f"{str(site)[:60] or 'That'} is not a site.") from None

    async def do_ask_login(self, client, args):
        needs, why, desk = args["need"], " ".join(args["why"].split())[:300], self.core.desk
        profile = self._profile(args.get("profile"))
        items = [self._want(profile, need) for need in needs]
        if len({(item["kind"], item.get("site"), item["name"].casefold(), item["login"]) for item in items}) < len(items):
            raise Refusal("The same thing is in need twice.")
        desk.sweep()
        mine = [ask for ask in desk.asks.values() if ask.client == client and not ask.session and ask.state == "open"]
        ask = next((one for one in mine if one.form["items"] == items and one.form["profile"] == profile), None)
        if ask is None:
            if len(mine) >= MOST_OPEN:
                raise Refusal(f"{MOST_OPEN} of your requests for logins already wait for Owner. Nothing was asked. Wait for those first.")
            keys = all(item["kind"] == "key" for item in items)
            first = items[0]
            ask = desk.add("key" if keys else "login", client=client, profile="" if keys else profile, title=title(items), detail=why,
                           site=first["sites"][0] if first["kind"] == "key" else first["site"].removeprefix("https://"), choices=("save", "no"),
                           form={"items": items, "profile": profile, "pin": any(item["replace"] for item in items)})
        here = "Call the MCP tool show with this id once, so he can type it in this chat. " if client in CHATS else ""
        return said(f"Waiting for Owner (request {ask.id}): {ask.title}. He types it where you cannot see it.\n"
                    f"Owner answers at {self.core.config.origin}/app/#{ask.id}. {here}Call waiting with this id for the result. It stays open for 3 days, "
                    "so go on with other work meanwhile, and do not ask him in another way.", structuredContent={"waiting": ask.id})

    async def do_save_key(self, client, args):
        header, prefix = logins.key_header(args.get("header"), args.get("prefix"))
        hosts = [self._https(one).removeprefix("https://") for one in args["sites"].replace(",", " ").split()]
        self.core.logins.save_key(args["name"].strip(), hosts, args["key"], header=header, prefix=prefix, by=client)
        return "Saved. Use it with request. Owner is asked before it is used."

    # -- his answer --

    @staticmethod
    def _goes(one: dict) -> tuple:
        """Where a login or a key is used, for a thing asked for and for one that is saved."""
        return ("key", *sorted(one["sites"])) if one["kind"] == "key" else ("login", logins._bare(one["site"]), one["name"])

    def take_in(self, id: str, data: object, *, by: str, sure: bool) -> list[dict]:
        """Saves what Owner typed, all of it or nothing. A mistake is told to him, and the request stays open. `sure` is
        whether this is certainly him: his own screen, or a card after the PIN."""
        ask, store = self.core.desk.asks[id], self.core.logins
        items, given = ask.form["items"], data.get("items") if isinstance(data, dict) else None
        if not isinstance(given, list) or len(given) != len(items):
            raise ValueError("That did not work.")
        entries, todo, new = {one["id"]: one for one in store.entries()}, [], set()
        for n, (item, one) in enumerate(zip(items, given)):
            one = {name: text.strip() if name != "password" else text for name, text in one.items() if isinstance(text, str) and text.strip()} if isinstance(one, dict) else {}
            typed = {name: one[name] for name, wanted in (("password", item.get("password")), ("code_secret", item.get("code")), ("value", item["kind"] == "key")) if wanted and name in one}
            if not typed:
                continue
            store.check(**typed)
            what, username = label(item), ""
            if item["login"]:
                if not (have := entries.get(item["login"])):
                    raise ValueError(f"{what}: what was saved before is no longer here. Choose No.")
                if self._goes(have) != self._goes(item):
                    raise ValueError(f"{what}: what was saved before has changed. Choose No.")
            elif item["kind"] == "key":
                # An agent may have saved a key with this name since. He agreed to the sites on his form, not to that key's.
                have = next((old for old in entries.values() if old["kind"] == "key" and old["name"].strip().casefold() == item["name"].casefold()), None)
                if have and (self._goes(have), store.sent(have["id"])) != (self._goes(item), (item["header"], item["prefix"])):
                    raise ValueError(f"{what}: another key with this name was saved since, for {', '.join(have['sites'])}. Choose No.")
            else:
                if ask.profile not in self._profiles():
                    raise ValueError("That profile is no longer here. Choose No.")
                if not (username := one.get("username", "")):
                    raise ValueError(f"{what}: enter the user name.")
                if "password" not in typed:
                    raise ValueError(f"{what}: enter the password.")
                logins._text(username, "user name")
                have = self._account(ask.profile, item["site"], username)
                if (twin := (logins._bare(item["site"]), username.strip().casefold())) in new:
                    raise ValueError(f"{what}: that user name is in here twice.")
                new.add(twin)
            if have and not sure and ("value" in typed or "password" in typed and have["hasPassword"] or "code_secret" in typed and have["hasCode"]):
                raise ValueError(f"{what}: this is already saved. Open Core Browser to replace it.")
            todo.append((n, item, have, username, typed, one.get("allow")))
        if not todo:
            raise ValueError("Nothing is filled in yet.")
        saved = []
        for n, item, have, username, typed, allow in todo:
            if have:
                store.update(ident := have["id"], by=by, **typed)
            elif item["kind"] == "key":
                ident = store.save_key(item["name"], item["sites"], typed["value"], header=item["header"], prefix=item["prefix"], by=by)
            else:
                ident = store.save_login(ask.profile, item["site"], username, typed["password"], typed.get("code_secret"), by=by, replace=False)
            now = next(one for one in store.entries() if one["id"] == ident)
            # As he chose it, either way. An "always" that the form began with is not a choice: he may have taken it back since.
            chosen = allow == "ask" or allow == "always" != item["allow"]
            if sure and chosen and allow != now["allow"] and not now["protected"]:
                store.allow(ident, allow, by=by)
                now["allow"] = allow
            saved.append({"n": n, "id": ident, "free": now["allow"] == "always" and not now["protected"]})
        return saved


async def told(ask, choice: str, saved: list[dict] | None) -> str | dict:
    """What the agent hears. Never a value, and no user name that Owner changed."""
    if choice != "save":
        return failed(NO)
    items, done = ask.form["items"], {one["n"]: one for one in saved}
    lines = [f"{label(items[n])}: saved as {one['id']}, " + ("used without asking." if one["free"] else "Owner is asked each time it is used.") for n, one in done.items()]
    lines += [f"{label(item)}: Owner left this out." for n, item in enumerate(items) if n not in done]
    return "\n".join([*lines, "Use sign_in for a login, code for its sign-in codes and request for a key."])
