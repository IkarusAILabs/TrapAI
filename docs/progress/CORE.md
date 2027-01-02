# Progress: core

| Milestone | Acceptance criteria | State |
|---|---|---|
| **C0 Foundation** | Schema, decoy and sensor contracts documented; boundaries enforced by tests; CI defined | Done. CI runs on Linux, Windows and macOS. |
| **C1 Basic deception** | Document, credential and API decoys work; interactions become stored events; files are never overwritten | Done. Also canary files, database records and MCP. |
| **C2 Attribution and correlation** | Program named with reason and confidence; sequences correlated; report produced | Done on Linux and Windows. macOS cannot name programs. |
| **C3 Advanced deception** | Fake MCP tools; stateful decoys; scenarios | In progress. MCP over stdio works. Nine scenarios run with scripted agents in CI, and nine were measured with Claude Haiku. Decoys were made harder to recognise. Stateful decoys not started. |
| **C4 Enterprise readiness** | Evidence integrity; policy interface; scalable ingestion; encryption at rest | In progress. The first two are done. |

**Known limits:** several monitors on one Windows computer can, rarely, name the wrong program; on Linux, GNU `tar` and `grep -r` get an error from a decoy and are not named; a burst of opens of one decoy is undercounted; Windows misses brief opens while another program keeps the decoy open, and a few that come at the same moment as another; changes and deletions are seen without the program behind them; routine-software rules cover Linux only and were tested with simulated processes.
