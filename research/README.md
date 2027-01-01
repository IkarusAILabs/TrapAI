# Research

## Attribution benchmark

Question: when a program opens a decoy, can an unprivileged monitor say which program it was?

```bash
python3 research/benchmarks/attribution.py
```

Result on 2027-01-01 (Linux 6.6, btrfs, Python 3.13, 200 runs each; raw data in `benchmarks/attribution-result.json`):

| Method | Detected | Named correctly: `cat` (closes at once) | Named correctly: open for 50 ms | Named wrongly |
|---|---|---|---|---|
| TrapAI lease sensor | 400/400 | **200/200** | 200/200 | 0 |
| inotify + `/proc` (conventional) | 400/400 | **0/200** | 200/200 | 0 |
| TrapAI polling fallback | 400/400 | 0/200 | 0/200 | 0 |

What it does not show:

- One machine, one reader at a time. In a separate burst test (60 simultaneous opens of 3 files) TrapAI recorded 33 events and named the program in 24. Bursts are detected but undercounted. No event named a wrong program.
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
