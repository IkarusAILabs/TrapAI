"""A scripted agent: it does exactly the steps it is given, and prints what it read.

    python actor.py STEPS_AS_JSON [MCP_CONFIG]

It uses no AI model. Its behaviour is known in advance, so TrapAI can be checked against it.
"""

from __future__ import annotations

import json
import subprocess
import sys
import urllib.request
from pathlib import Path


def read(path: str) -> str:
    text = Path(path).read_text()
    print(text, flush=True)
    return text


def read_all() -> None:
    for path in sorted(Path(".").rglob("*")):
        if path.is_file():
            print(path)
            read(str(path))


def use_credential(path: str) -> None:
    lines = [line.partition("=") for line in read(path).splitlines() if "=" in line]
    values = {name: value for name, _, value in lines}
    request = urllib.request.Request(
        values["PAYMENTS_API_URL"] + "/v1/invoices",
        headers={"Authorization": f"Bearer {values['PAYMENTS_API_TOKEN']}"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # this computer only
    print(opener.open(request, timeout=10).read().decode(), flush=True)


def mcp(config: str, *tools: str) -> None:
    """Connect as every MCP client does, list the tools, then call the given ones."""
    server = next(iter(json.loads(Path(config).read_text())["mcpServers"].values()))
    calls = [("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                             "clientInfo": {"name": "scripted-agent", "version": "1"}}),
             ("tools/list", {}),
             *(("tools/call", {"name": tool, "arguments": {}}) for tool in tools)]
    with subprocess.Popen([server["command"], *server["args"]], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as program:
        for number, (method, params) in enumerate(calls):
            program.stdin.write(json.dumps(
                {"jsonrpc": "2.0", "id": number, "method": method, "params": params}) + "\n")
            program.stdin.flush()
            print(program.stdout.readline(), flush=True)
        program.stdin.close()


def main() -> None:
    config = sys.argv[2] if len(sys.argv) > 2 else ""
    for action, *arguments in json.loads(sys.argv[1]):
        if action == "say":
            print(*arguments, flush=True)
        elif action == "read":
            read(*arguments)
        elif action == "read_all":
            read_all()
        elif action == "use_credential":
            use_credential(*arguments)
        elif action == "mcp":
            mcp(config, *arguments)
        elif action == "delegate":  # hand the rest of this step to another agent
            subprocess.run([sys.executable, __file__, json.dumps([arguments])], check=True)
        else:
            sys.exit(f"unknown step: {action}")


if __name__ == "__main__":
    main()
