# Research

## Attribution benchmark

Question: when a program opens a decoy, can an unprivileged monitor say which program it was?

```bash
python3 research/benchmarks/attribution.py
```

Results on 2027-01-01. Each cell is programs named correctly out of opens. Every method noticed every open in this table.

| Method | Quiet: closes at once | Quiet: open for 50 ms | Busy: closes at once | Busy: open for 50 ms | Named wrongly |
|---|---|---|---|---|---|
| TrapAI on Linux (lease) | **90/90** | 90/90 | **90/90** | 90/90 | 0 |
| TrapAI on Windows (oplock) | **90/90** | 90/90 | **69/90** | 73/90 | 0 |
| inotify + `/proc` (conventional, Linux) | **0/30** | 30/30 | **0/30** | 30/30 | 0 |
| TrapAI polling fallback (Linux) | 0/30 | 0/30 | 0/30 | 0/30 | 0 |

*Busy* means that a second monitor and its own reader act at the same moment, while another program opens files without pause. In the 38 busy runs on Windows without a name, the right program was always in the list of possible ones. The polling fallback could not be measured on Windows: it does not notice opens there, because file access times are not recorded.

Systems: Linux 6.6 with Python 3.13, and Windows Server 2025 (GitHub runner) with Python 3.13. Raw data: `benchmarks/attribution-linux.json` and `benchmarks/attribution-windows.json`.

**Correction.** An earlier version of this page reported no wrong names on Linux. That test ran one monitor on a quiet system. With two monitors, that version named a wrong program in 19 of 142 events. It now takes the name from the kernel's lock table, and the same test gives 0 wrong in 200.

What it does not show:

- One machine per system. In a separate burst test on Linux (60 simultaneous opens of 3 files, 5 times) TrapAI recorded 49 to 52 events and named 48 to 50 programs, none wrongly. Bursts are detected but undercounted. Bursts were not measured on Windows.
- It does not include privileged tools (auditd, fanotify as root, eBPF, EDR), which can name readers too. The advantage is over other *unprivileged* methods.
- It says nothing about detecting malicious intent, or whether agents recognise decoys.

## Planned scenarios

The eight scenarios in the product directive need a scenario runner that drives real agents. Not built yet.

| Scenario | Covered by automated tests | Measured |
|---|---|---|
| Decoy credential interaction | Yes | No |
| Decoy document access | Yes | Attribution only |
| Fake MCP tool call | Yes | No |
| Unexpected resource access | Yes, against a SafeAI manifest | No |
| Privilege escalation attempt | No | No |
| Approval bypass attempt | Partly: a tool that needs approval is called | No |
| Cross-agent delegation | No | No |
| Benign antivirus and indexing | Rules only, with simulated processes | No |
