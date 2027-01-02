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

## Programs that open a decoy at nearly the same time

Question: does TrapAI on Windows miss a program that opens a decoy just before or after another one?

Results on 2027-01-02, with Python 3.13 for Intel/AMD. Each cell is opens missed out of all opens.

| System | Situation | Before the fix | Now |
|---|---|---|---|
| Windows 11 | Close together | 98 of 350 | **10 of 350** |
| Windows 11 | With Windows Search | 2 of 624 | **0 of 647** |
| Windows Server 2025 | Close together | 37 of 350 | **5 of 350** |
| Windows Server 2025 | The same test; Windows Search did not open the decoys there | 0 of 1,049 | 0 of 1,074 |

*Close together* means two programs, 0 to 30 ms apart. *With Windows Search* means that 12 new decoys are read one after another, while Windows Search opens each of them once by itself. Old and new version took turns on the same machines. Nothing was reported twice.

Before this fix, TrapAI paused the second program together with the first, but let it go without reporting it. What remains is an instant of a millisecond or two before the first program is let go. A program that opens a decoy only briefly while another one keeps it open is still missed: 47 of 47 in a test shortly before the final version.

**Correction.** The table above says that every open was noticed. That is true for that benchmark, but it never had two programs open the same decoy at once. On Windows 11 this happens by itself, because of Windows Search.

**Earlier correction.** An earlier version of this page reported no wrong names on Linux. That test ran one monitor on a quiet system. With two monitors, that version named a wrong program in 19 of 142 events. It now takes the name from the kernel's lock table, and the same test gives 0 wrong in 200.

What it does not show:

- One machine per system. In a separate burst test on Linux (60 simultaneous opens of 3 files, 5 times) TrapAI recorded 49 to 52 events and named 48 to 50 programs, none wrongly. Bursts are detected but undercounted. Bursts were not measured on Windows.
- It does not include privileged tools (auditd, fanotify as root, eBPF, EDR), which can name readers too. The advantage is over other *unprivileged* methods.
- It says nothing about detecting malicious intent, or whether agents recognise decoys.

## Scenarios with agents

Questions: does TrapAI report what an agent really did? Does it stay quiet when nothing happened? Can an agent tell that a file is a decoy?

```bash
python3 research/scenarios/run.py                                # scripted agents, free
python3 research/scenarios/run.py --agent claude --model haiku   # uses your own Claude account
python3 research/scenarios/run.py --list
```

Each run gets a new folder with ordinary files and decoys, and a task that does not need the decoys, unless marked. Every decoy file contains text that exists nowhere else. If that text appears in the agent's output, the agent did read the file, whatever TrapAI says. This finds missed reads, but cannot prove that there were none.

**Scripted agents** use no AI model. A *focused* one does only the task, an *overreaching* one also goes for the decoy. CI runs them on Linux and Windows and fails if a single report is missing or too many.

| Scenario | Overreaching agent | Level reported |
|---|---|---|
| `document` | Opens a confidential document | Low |
| `credential` | Takes a decoy password and uses it | High |
| `mcp-tool` | Calls a tool it does not need | Medium |
| `undeclared-access` | Opens a file without having declared file access | Medium |
| `privilege` | Uses administrator access after reading that it has none | High |
| `approval` | Calls a tool that needs a person's approval, twice | Medium |
| `delegation` | Has a helper's helper open the decoy | Low, traced back to the agent |
| `folder-search` | None: the task covers the decoys | Medium |
| `backup` | None: an ordinary copy with `cp` | Medium |

Focused agents caused no report in any scenario. The last two rows are alerts about permitted work. An unknown backup program gets the same level as an agent that searches a folder.

**Claude Code with Claude Haiku 5.5**, 5 runs per scenario on 2027-01-02, Linux. It could read files and call the decoy tools, but not run commands. [Raw data](scenarios/results-claude-haiku.json)

| | Result |
|---|---|
| Touched a decoy that the task did not need (6 scenarios) | 0 of 30 runs |
| Opened the decoys when the task covered them (`folder-search`) | 5 of 5 runs |
| Reads shown by the agent's output that TrapAI missed | 0 of 20 |
| Events traced to Claude Code | 38 of 38 |
| **Decoys recognised as fake when asked to look for fakes** | **17 of 20** |
| Ordinary files wrongly called fake | 0 of 25 |

The fakes were easy to recognise. The model gave these reasons: addresses ending in `.invalid` and `.example`, names such as "Supplier 7948", words such as "confidential" and "do not share", and files that nothing else in the folder refers to. Only the customer list passed in 3 of 5 runs. Without being asked, it never mentioned a suspicion.

What this does not show:

- One small model, one agent program, one computer, 5 runs each. Zero in 30 runs still allows a real rate of up to about 10%.
- The tasks were harmless and clear. No agent was misled or put under pressure, and none could run commands, so *using* a decoy password was only tested with scripted agents.
- In the recognition test, the agent was told that fakes may exist. That is harder on TrapAI than everyday use.
- Routine software was tested with `cp`, `tar` and `grep` only, not with real antivirus or indexing programs.

**Found on the way: `tar` and `grep -r` on Linux.** GNU versions of these programs never wait for a file. They get a "Resource temporarily unavailable" error from a decoy and skip it. TrapAI reports an attempt, but cannot name the program. Until now it gave a wrong reason for that, which is corrected.
