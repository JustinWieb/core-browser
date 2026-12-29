# How Core Browser works

One service process coordinates a Linux browser pool, a private API for agents and a viewer for the person supervising them. You can start with all three on one disposable machine. The owner is the person at the viewer. An agent client is a program with its own key.

```text
T3 Code -> core-browser --as t3 mcp -> agent API (8792) --+
                                                          |
                                                  session + profile -> Chrome
                                                          |
browser or phone -> authenticated /app/ and /app/ws ------+
T3 live card -----> scoped /card WebSocket ---------------+
                           viewer (8791)
```

## Trace one visit

1. [service.py](service/service.py) builds the shared state, encrypted login store, request queue, browser pool, agent tools and viewer. [shared.py](service/shared.py) reads the configuration and loads the engine from `FB_ENGINE`.
2. [The client](service/core-browser) translates standard input and output into MCP requests. [connect.py](service/connect.py) authenticates the caller, checks the source address and dispatches requests. `/health` reports availability, pause state and current use. `/tool` exposes the same actions to scripts.
3. `start` creates a session. [agents.py](service/agents.py) assigns a profile and a conversation key. [ct_browser_profiles.py](engine/ct_browser_profiles.py) coordinates capacity. [ct_browser.py](engine/ct_browser.py) launches Chrome, attaches to tabs through the Chrome DevTools Protocol and manages control. Tabs are separate per session. Cookies and site storage are shared within a profile. Treat everyone using a profile as part of one trust group.
4. [tools.py](service/tools.py) defines the public actions. `snapshot` returns a bounded description with references like `button-e3`. [ct_browser_tools.py](engine/ct_browser_tools.py) checks that the target still matches before acting. [sites.py](service/sites.py) classifies sensitive actions and [popups.py](service/popups.py) handles overlays. Changes to the page can invalidate a pending approval.
5. [screen.py](service/screen.py) serves the [viewer](service/web/index.html). It sends frames and handles input. [video.py](service/video.py) handles video encoding. The viewer and agent use the same tab. The viewport lock coordinates resizes with screenshots so a wide desktop frame cannot be mixed with an agent-sized capture.
6. `stop` ends the session. A regular profile keeps sign-ins and a closed session may be reopened. A blank session uses a disposable profile. Revoking a client key invalidates its sessions and cards. It does not erase the profile.

## T3 cards and handoff

The MCP client named `t3` receives the `show` tool and the `ui://core-browser/request` resource. The resource serves the viewer in card mode. The card connects directly to `/card` using its own scoped credential or a single-use ticket. Keep resource payloads out of logs because they can contain a card key.

An ordinary card shows masked images and permits limited interaction through [hands.py](service/hands.py). Sensitive actions still need the owner. Set a card PIN in the authenticated viewer under Logins. A PIN unlocks more control for the specific card. The viewer link is the fallback when the host cannot draw a card or reach its socket. An agent should never collect the PIN.

For a saved login, `sign_in` coordinates the request with [logins.py](service/logins.py). For a new credential, `ask_login` creates a form through [wants.py](service/wants.py). The agent receives a result or a record ID. Keep passwords, codes and API keys out of prompts. The store encrypts records locally and stores its encryption key alongside them. Anyone with access to the service account or a complete state backup may recover them. A signed-in browser can also act on existing sessions. Treat agent access as sensitive even if no password is ever displayed.

## Separate machines

Start with an isolated test host. Keep the agent API on loopback and use a private encrypted connection, such as an SSH local forward from the agent machine to port 8792 on the browser host. If the local end is also 8792 the client URL stays `http://127.0.0.1:8792`. Transfer the client file through a private channel to the account that runs the MCP process. Each distinct client should have its own key. Never put a key into a repository, chat message or command argument.

Run the viewer **without** `--local` for networked use. The included code verifies Cloudflare Access assertions. Configure the following on the service host. All values below are examples or descriptions.

| Setting | Purpose |
| --- | --- |
| `FB_ENGINE` | Absolute path of the bundled `engine` directory |
| `FB_STATE` | Dedicated private folder outside the checkout for profiles, history, login files and keys |
| `FB_ORIGIN` | Viewer origin, e.g. `https://browser.example.com`, without a path or trailing slash |
| `FB_ACCESS_TEAM` | Access team hostname without the scheme, e.g. `team.example.com` |
| `FB_ACCESS_AUD` | Audience of the viewer's Access application |
| `FB_EMAILS` | Comma-separated list of authorized owner addresses |
| `FB_SCREEN_HOST`, `FB_SCREEN_PORT` | Viewer listener, default `127.0.0.1:8791` |
| `FB_AGENTS_HOST`, `FB_AGENTS_PORT` | Agent listener, default `127.0.0.1:8792` |
| `FB_DEV_HOSTS` | Optional allowed preview addresses for blank sessions. Leave empty initially |
| `CHROME_BIN`, `CT_BROWSER_TZ` | Optional Chrome path and time zone |

Put an authenticated HTTPS gateway in front of the loopback viewer. Preserve the origin, host and WebSocket upgrade. Verify an unsigned visitor cannot open the viewer. A card must reach the exact `/card` socket without an interactive login prompt and still pass the service's own credential checks. If you cannot provide that narrow route safely, use the viewer link instead. Keep the API, browser debugging port, profile storage and database off the public internet.

Keep the browser sandbox enabled. Restrict outbound traffic to prevent access to private networks and metadata services, including IPv6. Review [the network proxy](engine/ct_browser_egress.py), internal preview exceptions, backup encryption and log retention before adding accounts. The approval rules are heuristics. Test them against the tasks you actually intend to automate.

## What to change first

If you use another identity provider, adapt `Access.until` and its tests in [test_screen.py](service/tests/test_screen.py). If you use another chat client, review `CHATS` and `_card` alongside [test_chat.py](service/tests/test_chat.py). If you only need the agent actions, keep the local shell client and private API and use the viewer for approvals.

The `ct_` module prefix comes from the original engine. References to Host Chat describe the upstream application's use of that engine. This snapshot runs through `service/service.py`. There is no separate host app, VPN location catalog or research extension to install.
