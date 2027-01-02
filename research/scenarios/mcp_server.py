"""Runs the core's decoy MCP server for one scenario, and writes its events to a file.

    python mcp_server.py EVENTS_FILE DECOY_ID ENVIRONMENT_ID
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "core/src"))

from trapai_core.decoys.mcp import McpDecoy
from trapai_core.models import Edition, Observation
from trapai_core.pipeline import EventFactory


def main() -> None:
    target, decoy_id, environment = sys.argv[1:]
    factory = EventFactory(Edition.PERSONAL, environment)

    def record(observation: Observation) -> None:
        with open(target, "a", encoding="utf-8") as file:
            file.write(json.dumps(factory.build(observation).to_dict()) + "\n")

    McpDecoy(decoy_id, record).serve(sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    main()
