# Adapting Core Browser

This repository is a self-contained reference for a private browser shared by one owner and their trusted agents. Start with [README.md](README.md) and [ARCHITECTURE.md](ARCHITECTURE.md). Read [the operating skill](skills/core-browser/SKILL.md) when using a running instance.

## First implementation

1. Identify three locations. Where can sandboxed Chrome run? Which machine launches the T3 MCP command? Which device will show the page? These can be the same machine.
2. Use the local example with a fresh unprivileged account and no real logins. Run the focused tests in the README. Check that the API rejects a missing client key and the viewer serves the expected origin.
3. Trace `start` through `service/connect.py`, `service/agents.py` and `service/tools.py`. Check the same session ID appears in the viewer. Test `snapshot`, a harmless click on a fixture, `Take control` and `Give back`.
4. Add the command-based MCP client. Verify `tools/list` contains `show` for the `t3` client, and that the viewer device can connect to the card socket. Use `service/tests/test_chat.py` as a working example of the host protocol.
5. Before connecting machines, agree with the owner on authentication, network access, state storage and backup. Keep local mode confined to disposable trials. Use `service/tests/test_together.py` for end-to-end examples with fake sites and logins.
6. Report what worked, what you simulated, and what still needs a real client or owner decision.

## Change boundaries

- Keep API authentication, viewer identity checks and card permissions separate. Never let an agent approve its own request. Recheck the live page before replaying an approved action.
- Keep `FB_STATE`, client settings, browser profiles, downloads, keys, logs and captures outside the repository. Do not use a personal browser profile for tests. Do not inspect the owner's saved secrets.
- Never disable the Chrome sandbox to get a test running. Use an unprivileged account and supported host instead. Test denied network access as well as successful navigation.
- The service loads engine modules from `FB_ENGINE`. Keep the entry point and the two requirements files together when moving the code. There is no external parent checkout.
- Change the public tool schema in `service/tools.py` and test via the API. Keep browser mechanics in `engine/`, approval logic in `service/` and rendering in `service/web/`.
- Use the smallest relevant fixture first. Test credential changes with `test_logins`, `test_passkeys` and `test_wants`. Test viewer changes with `test_screen_pages` and `test_chat` at phone and desktop sizes.
- Get explicit authorization before publishing an instance, sending anything, making a purchase, or using real credentials.
