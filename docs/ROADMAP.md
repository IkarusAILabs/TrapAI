# Roadmap

Updated 2027-01-01. Trackers: [core](progress/CORE.md), [personal](progress/PERSONAL.md), [corporate](progress/CORPORATE.md).

**First milestone (directive section 13): done on Linux and Windows, through both products.** Run `python3 scripts/demo.py`.

| Milestone | Core | Personal | Corporate |
|---|---|---|---|
| 0 Foundation | Done | In progress | Done |
| 1 | Done | In progress | In progress |
| 2 | Done on Linux and Windows | In progress | In progress |
| 3 | In progress | In progress | In progress |
| 4 | In progress | Not started | In progress |
| 5, 6 | | Not started | Not started |

"Done" means implemented, tested and documented. Core uses C0 to C4, Personal P0 to P6, Corporate C0 to C5.

## Dependencies between workstreams

- Both products need: event schema 1.0, `FileSensor`, `DecoyManager`, `Analyst` (stable).
- Personal P2 on macOS needs a privileged core sensor.
- Corporate MCP decoys need a network transport in the core MCP decoy.
- Encryption at rest is one core change for both products.

## Next, in order

1. Try the Windows sensor on everyday Windows 10 and 11 PCs, with other antivirus software, OneDrive and sleep, using [this check](WINDOWS_CHECK.md). It passes on GitHub's Windows 11 machine.
2. A macOS sensor that names programs (Endpoint Security).
3. A scenario runner with real agents, to measure detection, false positives and decoy recognition.
4. Windows notifications, then a Personal dashboard.
5. MCP decoys on Corporate nodes, over HTTP.

## Risks and open decisions

| Risk or decision | Effect | Plan |
|---|---|---|
| Windows sensor is only tested on GitHub's machines | It may behave differently on everyday PCs | Item 1 |
| Windows shows no notifications yet | Alerts from the background are only seen with `trapai alerts` | Item 4 |
| A Corporate node does not restart by itself | A gap after a crash or freeze | Run it as a system service; document how |
| Naming programs on macOS needs an Apple entitlement | Personal is weak on a main platform until granted | Apply early; it can take weeks |
| Agents may learn to recognise decoys | Lower detection | Measure it (item 3) |
| Weights are not calibrated | Wrong priorities | Calibrate with item 3 |
| Same-user tampering with Personal | Evidence can be destroyed | Privileged service, designed with item 2 |
