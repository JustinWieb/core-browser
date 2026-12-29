"""core-browser run as a program against a real service on this machine."""
import asyncio
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

import test_agents
from test_agents import PASSWORD, SHOP

COMMAND = test_agents.HERE / "core-browser"


# Stands in for the claude program: it asks the server that it was given for its tools, uses them, and answers.
CLAUDE = """#!%s -I
import json, os, subprocess, sys
at = sys.argv.index
server = json.loads(sys.argv[at("--mcp-config") + 1])["mcpServers"]["browser"]
run = subprocess.Popen([server["command"], *server["args"]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def ask(method, **params):
    run.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}) + chr(10)); run.stdin.flush()
    return json.loads(run.stdout.readline())
seen = {"began": ask("initialize", protocolVersion="2025-06-18", capabilities={}, clientInfo={"name": "x", "version": "1"}), "tools": ask("tools/list")["result"]["tools"],
        "went": ask("tools/call", name="steps", arguments={"steps": [{"tool": "click", "ref": "About us"}], "session": "another"}),
        "stop": ask("tools/call", name="stop", arguments={}), "goal": sys.argv[-1], "keys": [name for name in os.environ if name.startswith("ANTHROPIC")], "cwd": os.listdir(".")}
open(os.environ["HOME"] + "/seen.json", "w").write(json.dumps(seen))
print(json.dumps({"result": "" if "nothing" in sys.argv[-1] else "The About page.", "is_error": "limit" in sys.argv[-1]}))
""" % sys.executable


class Command(test_agents.Served):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.home = Path(self.folder.name) / "home"
        (self.home / ".config/core-browser").mkdir(parents=True)
        self.trap = self.home / "was-run"
        self.settings(f'# where\nexport CORE_BROWSER_URL="{self.url}/"\nCORE_BROWSER_KEY={self.key}\nOTHER=$(touch {self.trap})\n')

    def settings(self, text):
        (self.home / ".config/core-browser" / "core-browser.env").write_text(text)

    async def begin(self, *words, typed=None, **more):
        """Start it. Its environment has nothing of this one's but PATH."""
        running = await asyncio.create_subprocess_exec(
            sys.executable, "-I", str(COMMAND), *words,
            stdin=asyncio.subprocess.PIPE if typed else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            env={"PATH": os.environ["PATH"], "HOME": str(self.home), "TMPDIR": self.folder.name, "http_proxy": "http://127.0.0.1:1", **more}, cwd=self.folder.name)
        return asyncio.create_task(running.communicate(typed.encode() if typed else None)), running

    async def run_it(self, *words, code=0, typed=None, **more):
        done, running = await self.begin(*words, typed=typed, **more)
        out, wrong = (part.decode() for part in await asyncio.wait_for(done, 40))
        self.replies.append(out + wrong)
        self.assertEqual(running.returncode, code, out + wrong)
        self.assertNotIn("Traceback", wrong)
        return (out + wrong).strip()

    async def test_a_goal_for_the_fast_model(self):
        folder = self.home / "bin"
        folder.mkdir()
        (folder / "claude").write_text(CLAUDE)
        (folder / "claude").chmod(0o755)
        (self.home / ".config/core-browser" / "core-browser-alerts.env").write_text("nothing")
        (self.home / ".config/core-browser" / "core-browser-t3.env").write_text(f"CORE_BROWSER_URL={self.url}\nCORE_BROWSER_KEY={self.core.agents.keys.add('t3')}\n")
        path = {"PATH": f"{folder}:{os.environ['PATH']}", "ANTHROPIC_API_KEY": "sk-not-this"}
        for s in (await self.start(SHOP + "/"), await self.start(SHOP + "/", client="t3")):  # In T3 Code the tools have another key than the shell.
            self.assertEqual(await self.run_it("go", s, "Open the page about us", **path), "The About page.")
            seen = json.loads((self.home / "seen.json").read_text())
            self.assertIn("title: About", seen["went"]["result"]["content"][0]["text"])
            self.assertEqual({one["name"] for one in seen["tools"]}, {"open", "snapshot", "read", "look", "steps", "click", "type", "select", "press", "scroll", "hover", "back", "wait", "tabs", "dialog"})
            self.assertFalse([one["name"] for one in seen["tools"] if "session" in json.dumps(one["inputSchema"])])
            self.assertIn("no tool stop", seen["stop"]["error"]["message"])
            self.assertEqual((seen["goal"], seen["keys"], seen["cwd"], "instructions" in seen["began"]["result"]), ("Open the page about us", [], [], False))
            self.assertIn(s, self.core.agents.live)
        for goal in ("nothing", "limit"):
            self.assertIn("do the steps yourself", await self.run_it("go", s, goal, code=1, **path))
        self.assertIn("no such session", await self.run_it("go", "0123456789ab", "Look", code=2, **path))
        await self.core.agents.stop(s, by="Owner")
        self.assertIn("has ended", await self.run_it("go", s, "Look", code=2, **path))
        self.assertIn("Use: core-browser go", await self.run_it("go", s, code=2, **path))

    async def test_browsing_from_a_shell(self):
        said = await self.run_it("start", "Compare teapots", "--url", SHOP + "/")
        [session] = self.core.agents.sessions()
        self.assertIn(session["id"], said)
        self.assertEqual((session["purpose"], session["client"]), ("Compare teapots", "claude"))
        s = session["id"]
        self.assertIn("Teapots", await self.run_it("snapshot", s))
        await self.run_it("scroll", s, "600")
        self.assertIn("above this viewport", await self.run_it("snapshot", s))
        await self.run_it("scroll", s, "-600")
        picture = Path(await self.run_it("look", s) and self.replies[-1].splitlines()[0])
        self.assertTrue(picture.read_bytes().startswith(b"\xff\xd8\xff"))
        self.assertEqual(picture.stat().st_mode & 0o077, 0)
        await self.run_it("type", s, await self.ref(s, "Search"), "-", "--submit", typed="blue teapot\n")
        self.assertIn("Results", await self.run_it("read", s))
        self.assertIn("is on the page", await self.run_it("wait", "--session", s, "--text=One teapot"))
        self.assertIn("title: About", await self.run_it("steps", s, json.dumps([{"tool": "back"}, {"tool": "click", "ref": "About us"}])))
        self.assertIn("steps must be", await self.run_it("steps", s, "back", code=2))
        self.assertIn("has ended", await self.run_it("stop", s))
        self.assertIn("ended", await self.run_it("read", s, code=1))
        self.assertFalse(self.trap.exists())  # The settings file is read, never run.

    async def test_waiting_for_owner(self):
        s = await self.start(SHOP + "/order")
        ref = await self.ref(s, "Place order")
        said = await self.run_it("click", s, ref, code=3)
        [asked] = self.core.desk.open()
        self.assertIn(f"Waiting for Owner (request {asked['id']})", said)
        done, running = await self.begin("wait", asked["id"])
        await asyncio.sleep(1)
        self.assertFalse(done.done())
        self.core.desk.answer(asked["id"], "yes")
        out, wrong = await asyncio.wait_for(done, 30)
        self.assertEqual((running.returncode, wrong), (0, b""))
        self.assertIn(b"Done.", out)
        self.assertEqual(len(self.posted), 1)
        need = [{"site": "github.com"}, {"key": "Linear", "sites": "api.linear.app"}]
        said = await self.run_it("ask_login", "To read the build log", json.dumps(need), code=3)
        [asked] = self.core.desk.open()
        self.assertIn(f"/app/#{asked['id']}", said)
        self.core.desk.answer(asked["id"], "no")
        self.assertIn("said no", await self.run_it("wait", asked["id"], code=1))
        self.assertIn("no such request", await self.run_it("wait", "nothing", code=1))
        self.assertIn("That is a session", await self.run_it("wait", s, code=1))
        self.assertIn("did not appear", await self.run_it("wait", "--session", s, "--text=Never there", code=1))

    async def test_files(self):
        s = await self.start(SHOP + "/files")
        paper = Path(self.folder.name) / "my cv.txt"
        paper.write_text("hello there")
        await self.run_it("upload", s, await self.ref(s, "Resume"), str(paper))
        self.assertIn("title: my cv.txt 11", await self.do("snapshot", session=s))
        to = Path(self.folder.name) / "got.csv"
        link = await self.ref(s, "Download report")
        await self.run_it("download", s, link, "--to", str(to))
        self.assertEqual(to.read_text(), "a,b\n1,2\n")
        self.assertIn("already exists", await self.run_it("download", s, link, "--to", str(to), code=2))
        id = next(id for id, one in self.core.agents.files.kept.items() if one["name"] == "report.csv")
        here = Path(self.folder.name) / "here"
        here.mkdir()
        await self.run_it("file", id, "--to", str(here))
        self.assertEqual((here / "report.csv").read_text(), "a,b\n1,2\n")
        self.assertIn("cannot be read", await self.run_it("upload", s, "file-e1", "/nowhere/at-all", code=2))

    async def test_a_password_from_standard_input(self):
        await self.run_it("save_login", SHOP, "ann@example.com", "--password", "-", typed=PASSWORD + "\n")
        [saved] = self.core.logins.for_site("legacy", SHOP)
        self.assertEqual(self.core.logins.reveal(saved["id"]).password, PASSWORD)
        self.assertNotIn("ann@", await self.run_it("logins"))
        self.assertNothingLeaked(PASSWORD)

    async def test_help_and_mistakes(self):
        listed = await self.run_it("help")
        for name in set(test_agents.tools.TOOLS) - {"show"}:
            self.assertIn(f"\n{name} ", listed)
        self.assertIn("--purpose", await self.run_it("help", "start"))
        self.assertIn("A file on this machine", await self.run_it("help", "upload"))
        self.assertIn("There is no tool", await self.run_it("browser_hold", code=2))
        self.assertIn("more values", await self.run_it("profiles", "x", code=2))
        self.assertIn("dy must be", await self.run_it("scroll", "a", "down", code=2))
        self.assertIn("does not take", await self.run_it("profiles", "--colour", "red", code=1))
        self.assertIn("open needs", await self.run_it("open", code=1))
        self.settings(f"CORE_BROWSER_URL={self.url}\nCORE_BROWSER_KEY=fb_wrong\n")
        self.assertIn("not known here", await self.run_it("profiles", code=2))
        self.settings(f"CORE_BROWSER_URL={self.url}\n")
        self.assertIn("has no CORE_BROWSER_KEY", await self.run_it("profiles", code=2))
        self.settings("CORE_BROWSER_URL=http://127.0.0.1:1\nCORE_BROWSER_KEY=x\n")
        self.assertIn("did not answer", await self.run_it("profiles", code=2))
        (self.home / ".config/core-browser" / "core-browser.env").unlink()
        self.assertIn("cannot be read", await self.run_it("profiles", code=2))
        self.assertIn("core-browser <tool>", await self.run_it("help"))

    async def test_as_an_mcp_server(self):
        (self.home / ".config/core-browser" / "core-browser.env").rename(self.home / ".config/core-browser" / "core-browser-codex.env")
        asked = [{"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "x", "version": "1"}}},
                 {"method": "notifications/initialized"}, {"id": 2, "method": "tools/list"},
                 {"id": 3, "method": "tools/call", "params": {"name": "profiles", "arguments": {}}}]
        said = await self.run_it("--as", "codex", "mcp", typed="".join(json.dumps({"jsonrpc": "2.0", **one}) + "\n" for one in asked))
        got = {one["id"]: one for one in map(json.loads, said.splitlines())}
        self.assertEqual(sorted(got), [1, 2, 3])
        self.assertEqual(len(got[2]["result"]["tools"]), len(test_agents.tools.TOOLS) - 1)
        self.assertIn("Personal", got[3]["result"]["content"][0]["text"])
        self.assertIn("cannot be read", await self.run_it("profiles", code=2))
        # Started by T3 Code, it uses T3's key.
        t3 = self.home / ".config/core-browser" / "core-browser-t3.env"
        t3.write_text(f"CORE_BROWSER_URL={self.url}\nCORE_BROWSER_KEY=fb_unknown\n")
        asked = '{"jsonrpc":"2.0","id":5,"method":"tools/list"}\n'
        self.assertIn("tools", json.loads(await self.run_it("--as", "codex", "mcp", typed=asked))["result"])
        self.assertIn("not known here", json.loads(await self.run_it("--as", "codex", "mcp", typed=asked, T3CODE_MCP_SERVER="1"))["error"]["message"])
        t3.unlink()
        self.assertIn("tools", json.loads(await self.run_it("--as", "codex", "mcp", typed=asked, T3CODE_MCP_SERVER="1"))["result"])
        (self.home / ".config/core-browser" / "core-browser-codex.env").write_text("CORE_BROWSER_URL=http://127.0.0.1:1\nCORE_BROWSER_KEY=x\n")
        said = json.loads(await self.run_it("--as", "codex", "mcp", typed='{"jsonrpc":"2.0","id":4,"method":"tools/list"}\n'))
        self.assertEqual((said["id"], said["error"]["message"][:35]), (4, "The browser service did not answer. "[:35]))

    def test_it_needs_nothing_but_python(self):
        self.assertTrue(os.access(COMMAND, os.X_OK))
        done = subprocess.run(["/usr/bin/env", "-i", "PATH=/usr/bin", "HOME=/nowhere", str(COMMAND), "help"], capture_output=True, text=True, timeout=20)
        self.assertEqual((done.returncode, done.stderr), (0, ""))


if __name__ == "__main__":
    unittest.main()
