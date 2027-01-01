# Roadmap

Updated 2027-01-01. Trackers: [core](progress/CORE.md), [personal](progress/PERSONAL.md), [corporate](progress/CORPORATE.md).

**First milestone (directive section 13): done on Linux, through both products.** Run `python3 scripts/demo.py`.

| Milestone | Core | Personal | Corporate |
|---|---|---|---|
| 0 Foundation | Done | In progress | Done |
| 1 | Done | In progress | In progress |
| 2 | Done on Linux | In progress | In progress |
| 3 | In progress | In progress | In progress |
| 4 | In progress | Not started | In progress |
| 5, 6 | | Not started | Not started |

"Done" means implemented, tested and documented. Core uses C0 to C4, Personal P0 to P6, Corporate C0 to C5.

## Dependencies between workstreams

- Both products need: event schema 1.0, `FileSensor`, `DecoyManager`, `Analyst` (stable).
- Personal P2 on macOS and Windows needs a privileged core sensor per platform.
- Corporate MCP decoys need a network transport in the core MCP decoy.
- Encryption at rest is one core change for both products.

## Next, in order

1. A Windows sensor that notices reads. Try opportunistic locks first, because they may also name the program without administrator rights.
2. A macOS sensor that names programs (Endpoint Security).
3. A scenario runner with real agents, to measure detection, false positives and decoy recognition.
4. Personal dashboard and start at login.
5. MCP decoys on Corporate nodes, over HTTP.

## Risks and open decisions

| Risk or decision | Effect | Plan |
|---|---|---|
| Reading a decoy file is not noticed on typical Windows systems | Personal misses the most common event on a main platform | Item 1 |
| Naming programs on macOS needs an Apple entitlement | Personal is weak on a main platform until granted | Apply early; it can take weeks |
| Agents may learn to recognise decoys | Lower detection | Measure it (item 3) |
| Weights are not calibrated | Wrong priorities | Calibrate with item 3 |
| Licence (D-12) | Blocks publishing | Owner decides |
| Same-user tampering with Personal | Evidence can be destroyed | Privileged service with items 1 and 2 |
