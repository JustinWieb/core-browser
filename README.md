# Core Browser

Core Browser lets you watch an AI agent use Chrome, take the mouse and keyboard, and hand the same page back. The browser can run on a separate Linux machine. T3 Code connects through the Model Context Protocol (MCP), a standard interface for agent tools.

**Start here if you're adapting this with an AI.** Give it [AGENTS.md](AGENTS.md) and the [architecture guide](ARCHITECTURE.md). A useful first request is

> Read this repo and describe how to run Core on my machines. Identify where T3 runs its tools and where I will watch the browser. Prove one blank session works on a local test page, including taking control and giving it back. Keep everything private and use fake credentials.

This is a standalone reference snapshot. It includes the browser engine, web viewer, agent service, command-line client, MCP server, T3 chat card and tests. It has its own history and no connection to an existing installation. It omits fleet deployment, personal settings, notification delivery, imported profiles, third-party icon files, and integrations specific to a separate host application. The viewer can use icons cached by Chrome.

## What you can try

- Give two sessions separate tabs while sharing a signed-in profile. Use a blank session for disposable work.
- Inspect a page as text, get references to its controls and run a short sequence of actions with `steps`.
- Watch from a phone or desktop. Use **Take control** to handle a sign-in, then **Give back** to resume the agent.
- Have the owner enter credentials through a separate form. Review the approval flow before trusting it with any account.

## Local trial

Use a dedicated, single-user Linux test machine, a non-root account, Python 3.12 with venv, and a sandboxed Chrome or Chromium installation. Run these commands from the repository root. The first trial needs no T3 account, cloud service or model subscription.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r engine/requirements.txt -r service/requirements.txt
source examples/local.sh
./examples/t3-key.sh
python service/service.py --local
```

Open [the local viewer](http://127.0.0.1:8791/app/) on the same machine. **Local mode skips viewer authentication.** Use disposable data and keep both ports on loopback. Never publish or forward this mode to a shared network. The sample creates a fresh demo state folder under `~/.local/share/core-browser-demo` on first use, then reuses it. Run the key script just once. It writes a private client file and refuses to overwrite an existing one.

In another terminal at the repo root, try the client. A blank session can start without visiting a site.

```bash
./service/core-browser --as t3 profiles
./service/core-browser --as t3 start --blank --purpose "Check the viewer"
```

Open the returned session link. To try a public test page, replace `SESSION_ID` below with the full ID from the previous step, including `blank-`.

```bash
./service/core-browser --as t3 open SESSION_ID https://example.com
./service/core-browser --as t3 snapshot SESSION_ID
./service/core-browser --as t3 stop SESSION_ID
```

Use Ctrl+C in the server terminal to stop the service. To restart, activate the environment, source `examples/local.sh` again and run the server command. To revoke the client key, use `python service/service.py key --remove t3` with the same environment. Handle the old client file separately.

## Connect T3 Code

Register a command-based MCP server on the machine that actually runs the agent tools. Name it `browsers` or choose an unused name. Set the command to the absolute path of `service/core-browser`, and the arguments to `["--as", "t3", "mcp"]`. The executable uses Python 3 and the standard library. Keep keys out of MCP settings.

The client reads `~/.config/core-browser/core-browser-t3.env` for the OS account that runs the command. The server recognizes the client name `t3` and offers `show` for live cards. Run `start`, then `show` with the returned session ID. If the chat client cannot render MCP Apps, open the session link in the authenticated viewer. See the [agent skill](skills/core-browser/SKILL.md) for handoff rules.

**Separate machines** need two working connections. The agent host must reach the private API and the device displaying T3 must reach the viewer address, including its WebSocket. On a remote host, `127.0.0.1` refers to that host. See [network setup and trust boundaries](ARCHITECTURE.md#separate-machines) before connecting real devices.

## Check the implementation

These tests use temporary state and synthetic credentials. The first group needs no browser window. The second uses installed Chrome at `/usr/bin/google-chrome` and WebKit for mobile UI tests. Install the matching WebKit runtime with `python -m playwright install webkit` and its system dependencies, or set `FB_WEBKIT` to a compatible executable.

```bash
source .venv/bin/activate
export FB_ENGINE="$PWD/engine"
(
  cd service/tests
  python -m unittest test_sites test_logins test_screen.SignIn
  python -m unittest test_command test_chat.Tickets.test_a_chat_picture_and_the_agent_resuming_on_a_wide_screen test_screen_pages.Phone.test_lists test_screen_pages.Computer.test_lists
)
```

For the whole service suite use `python -m unittest discover -s service/tests` with the same `FB_ENGINE`. The optional `go` subcommand needs a separately configured Claude CLI and model access. Normal MCP and shell actions do not use it.

## Scope

This snapshot is for study and adaptation. No hosted service, production security audit, ongoing synchronization, or software license is included. Ask the repository owner about reuse terms before redistributing.
