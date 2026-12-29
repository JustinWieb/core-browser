#!/usr/bin/env python3
"""Every agent's browsers and logins, in one place. README.md has the design and the rules."""
from __future__ import annotations

import asyncio
import logging
import signal
import sys

from aiohttp import web

import agents
import connect
import logins
import screen
from shared import Config, make_core


async def serve(core) -> None:
    config = core.config
    if config.local and config.screen_host not in ("127.0.0.1", "::1"):
        raise SystemExit("--local requires a loopback screen address.")
    runners = []

    async def listen(app, host, port, name):
        runner = web.AppRunner(app, access_log=None)
        await runner.setup()
        runners.append(runner)
        await web.TCPSite(runner, host, port).start()
        logging.info("%s on %s:%s", name, host, port)

    stopping = asyncio.Event()
    for name in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(name, stopping.set)
    await listen(core.agents.app(), config.agents_host, config.agents_port, "agents")
    await listen(core.screen.app(), config.screen_host, config.screen_port, "screen")
    try:
        await stopping.wait()
    finally:
        await core.screen.close()
        await core.agents.close()
        await core.pool.stop()
        for runner in runners:
            await runner.cleanup()


def build(config: Config):
    core = make_core(config)
    core.logins = logins.Logins(config.state / "logins", core.history, core.changed)
    core.desk = agents.Desk(core)
    core.pool = agents.make_pool(core)
    core.agents = agents.Agents(core)
    core.screen = screen.Screen(core)
    return core


def keys(words: list[str]) -> str:
    """service.py key <name> makes an agent program's key and shows it once; key --remove <name> ends it.
    Safe beside the running service, which reads its keys from the same database."""
    core = make_core(Config.from_env())
    known = connect.Keys(core.db, core.history)
    if len(words) == 2 and words[0] == "--remove":
        known.remove(words[1])
        return f"Removed the key of {words[1]}."
    if len(words) == 1:
        return known.add(words[0])
    return "The keys are for: " + (", ".join(known.names()) or "nobody yet")


if __name__ == "__main__":
    if sys.argv[1:2] == ["key"]:
        try:
            print(keys(sys.argv[2:]))
        except ValueError as problem:
            sys.exit(str(problem))
        sys.exit()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    asyncio.run(serve(build(Config.from_env(local="--local" in sys.argv))))
