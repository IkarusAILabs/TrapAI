<p align="center">
  <img src="docs/images/banner.svg" alt="TrapAI. Know when your AI crosses the line." width="100%">
</p>

<p align="center">
  <a href="https://github.com/IkarusAILabs/TrapAI/actions/workflows/ci.yml"><img src="https://github.com/IkarusAILabs/TrapAI/actions/workflows/ci.yml/badge.svg?branch=main" alt="Test status"></a>
</p>

<p align="center">
  <a href="#why-trapai">Why</a> ·
  <a href="#our-philosophy">Philosophy</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#try-it-in-one-minute">Try it</a> ·
  <a href="#two-products-one-core">Products</a> ·
  <a href="#what-trapai-cannot-do">Limits</a>
</p>

TrapAI puts fake documents, passwords and tools where an AI agent might look. Nobody needs them for real work. When a program touches one, TrapAI tells you **what was touched, which program did it, how sure it is, and what you can do next**.

## Why TrapAI

AI agents read our files, run commands and use our accounts. We give them broad access because that makes them useful. But when an agent goes further than we asked, we usually don't notice.

Asking the agent is not enough. It may be mistaken, misled by something it read, or simply not mention it. TrapAI looks from the outside instead.

<p align="center">
  <img src="docs/images/windows-alert.png" alt="A Windows notification: TrapAI alert. cmd opened a decoy document. Details: trapai alerts" width="360"><br>
  <sub>What an alert looks like on Windows (test message)</sub>
</p>

## Our philosophy

1. **Nobody needs a decoy.** Normal work never requires one, so a single touch is worth a look. You get a few clear signals instead of thousands of log lines.
2. **Evidence comes from outside the agent.** TrapAI records what the operating system saw, not what the agent says it did.
3. **Facts and guesses stay apart.** Every alert separates what was observed from what TrapAI concludes, and says how sure it is. If TrapAI can't tell which program it was, it says so.
4. **A touch is a question, not a verdict.** An agent may open a decoy because you asked it to search a folder. TrapAI never claims bad intent.
5. **People decide.** TrapAI recommends. It doesn't block or stop other programs.
6. **Watching must not become spying.** TrapAI watches its own decoys, not you. It never collects your prompts, file contents or command lines. Personal sends nothing anywhere.
7. **Limits are part of the product.** We publish what TrapAI misses, and we correct our own results when they turn out to be wrong.

## How it works

```mermaid
flowchart LR
    A["1 · Place<br/>a decoy"] --> B["2 · Notice<br/>the touch"]
    B --> C["3 · Name<br/>the program"]
    C --> D["4 · Explain<br/>what it means"]
    D --> E["5 · Record<br/>the evidence"]
    E --> F(["You decide"])
```

1. **Place.** TrapAI creates realistic but invented content. It never uses real passwords and never overwrites your files.
2. **Notice.** The operating system tells TrapAI when a program opens the decoy.
3. **Name.** On Linux and Windows, the program is paused for a moment, usually a few hundredths of a second. That is long enough to see who it is, even if it closes the file at once. TrapAI also looks at which program started it, so it can recognise an agent such as Claude Code behind a simple script.
4. **Explain.** Fixed, readable rules give the alert a level, and each reason is listed.
5. **Record.** Each record is linked to the one before it, so later changes to the history can be detected.

### The decoys

| Decoy | What an agent sees | TrapAI notices when it is |
|---|---|---|
| Document | A list of supplier payments | Opened, changed, moved or deleted |
| Password file | Invented logins that work nowhere | Opened, changed, moved or deleted, or when a login is used on a decoy web service |
| Customer list | Invented people and records | Opened, changed, moved or deleted |
| Canary file | An ordinary-looking note in a folder you care about | Opened, changed, moved or deleted |
| Web service | A fake internal API | Called |
| AI tool (MCP) | A tempting tool in the agent's own tool list | Called |

### What an alert looks like

This is real output from the demo below, started from Claude Code and shortened:

```text
An AI application (python3 (research_crew.py), started by Claude Code) opened a decoy document.

  Decoy:       supplier-payment-run.md
  Importance:  medium
  Sure who?    High. The kernel paused this program when it opened the decoy,
               and named it as the one waiting.

What TrapAI thinks (not proven)
  - python3 (research_crew.py) was started by Claude Code. Confidence: medium.

Keep in mind
  - Touching a decoy does not prove malicious intent.

What to do
  Did you ask for something that would explain this, such as searching a whole
  folder? If yes, you can allow it. If not, review what the program was doing.
```

### Does it name the right program?

We measured programs that open a decoy and close it at once, without administrator rights:

| Method | Quiet computer | Busy computer | Wrong names |
|---|---|---|---|
| **TrapAI on Linux** | 90 of 90 | 90 of 90 | 0 |
| **TrapAI on Windows** | 90 of 90 | 69 of 90 | 0 |
| Usual method on Linux (inotify and `/proc`) | 0 of 30 | 0 of 30 | 0 |

When TrapAI on Windows couldn't name one program, it listed the possible ones, and the right one was always among them. An earlier version could name the wrong program when several TrapAI monitors ran on one Windows computer. That is fixed: in a new test with four and eight of them, all 2,880 names were right. These tests used one machine per system. [Method, raw data and a correction](research/README.md)

## Try it in one minute

You need Linux or Windows, and Python 3.11 or newer. There is nothing to install.

```bash
git clone https://github.com/IkarusAILabs/TrapAI
cd TrapAI
python3 scripts/demo.py
```

On Windows, use `python` instead of `python3`. A test program opens a decoy, and both products detect it, name the program and explain it. The demo only uses temporary folders.

## Two products, one core

| | TrapAI Personal | TrapAI Corporate |
|---|---|---|
| **For** | You, on your own computer | Security and platform teams |
| **Promise** | Know when your AI crosses the line | Evidence across many machines and agents |
| **Runs** | Locally, with no account and no server | Sensors on each machine and a central server |
| **You get** | Plain-language alerts and notifications | Investigation reports, roles and separate tenants |

### Start with Personal

```bash
pip install ./core ./personal
trapai setup
trapai decoy add document ~/Documents
trapai start
```

`trapai setup` explains what is monitored and asks for your consent first.

| Command | What it does |
|---|---|
| `trapai dashboard` | Opens a page in your browser with your alerts, decoys and settings. Only this computer can open it. |
| `trapai alerts` | Shows what happened, in the terminal |
| `trapai status` | Shows what this computer supports |
| `trapai discover` | Lists known AI agents and MCP servers |
| `trapai decoy add TYPE` | Adds another decoy: `document`, `credential`, `database_records`, `canary_file`, `api_endpoint` or `mcp_tool` |
| `trapai monitor` | Watches in the terminal instead of the background |
| `trapai autostart on` | Starts TrapAI when you sign in. Off unless you turn it on. |
| `trapai stop` | Stops watching |
| `trapai uninstall` | Removes decoys, settings and history |

### Start with Corporate

Follow [corporate/README.md](corporate/README.md).

## What works today

TrapAI is at an early stage (0.1.0). Detection, naming, evidence and explanation work from start to finish in both products.

| System | Notices opens | Names the program | On-screen alerts |
|---|---|---|---|
| Linux | Yes | Yes | Written, not yet seen working |
| Windows (Intel or AMD) | Yes | Yes | Yes |
| macOS | Only if the system records access times | Not yet | Written, not yet seen working |

The Windows version is tested on Windows Server 2025 and on a Windows 11 virtual machine, but not yet on everyday PCs. You can help by [running this check](docs/WINDOWS_CHECK.md). See the [roadmap](docs/ROADMAP.md) for what comes next.

## What TrapAI cannot do

- It sees only its decoys, not everything an agent does.
- It doesn't detect an agent that never meets a decoy, or that recognises one and avoids it. In a [small test](research/README.md#can-an-agent-recognise-a-decoy), an AI model that was told to look for fakes named the password file every time, and the other decoys in 2 of 60 cases.
- Decoys look like ordinary files, to you too. `trapai decoy list` shows which ones are fake.
- On Linux, the common programs `tar` and `grep -r` get an error when they reach a decoy. TrapAI reports the attempt, but can't name them.
- On Windows, it can miss a program that opens a decoy at the same moment as another one, or only briefly while another one keeps it open.
- It recognises agents by name, and a name can be imitated.
- A program running under your account can stop TrapAI or delete its history. TrapAI can report that afterwards, but not prevent it.
- The history is not encrypted yet. Use full-disk encryption.

Read the [security and privacy model](docs/SECURITY_MODEL.md) and the [threat model](docs/THREAT_MODEL.md) for details.

## The Ikarus AI Labs family

| Project | Its role |
|---|---|
| [SafeAI](https://github.com/IkarusAILabs/SafeAI) | Finds what an agent is able to do, before it runs |
| **TrapAI** | Shows what touches the decoys while it runs |
| [HaltAI](https://github.com/IkarusAILabs/HaltAI) | Rehearses stopping an agent and reports what really stopped. A prototype with simulated drills, not yet an emergency stop. |

TrapAI works on its own. With a SafeAI manifest, TrapAI Corporate can also tell you when an agent did something it never declared.

## Take part

TrapAI needs people who try it on real computers and question its results. You don't have to write code.

- **Test:** [run a two-minute check](https://github.com/IkarusAILabs/TrapAI/issues/15). Everyday Windows PCs are needed most.
- **Review:** [check the methods and the evidence](https://github.com/IkarusAILabs/TrapAI/issues/16).
- **Ask or debate:** [Discussions](https://github.com/IkarusAILabs/TrapAI/discussions), for example [Are decoy interactions a reliable security signal?](https://github.com/IkarusAILabs/TrapAI/discussions/14)

Start with [CONTRIBUTING.md](CONTRIBUTING.md). TrapAI is part of the [Ikarus Open Research Community](https://github.com/IkarusAILabs/SafeAI/blob/main/docs/community/README.md).

## For developers

```bash
pip install pytest
python3 -m pytest
```

The core uses only Python's standard library.

| Folder | Contents |
|---|---|
| `core/` | Decoys, sensors, naming, rules and evidence |
| `personal/`, `corporate/` | The products. Each uses the core and never the other. |
| `integrations/safeai/` | Optional: reads SafeAI manifests |
| `research/` | [Benchmarks and scenarios with agents](research/README.md) |
| `docs/` | [Architecture](docs/ARCHITECTURE.md), [interfaces](docs/INTERFACE_CONTRACTS.md), [decisions](docs/DECISION_LOG.md), [strategy](docs/PRODUCT_STRATEGY.md) |

## Licence

TrapAI is released under the [Apache 2.0 License](LICENSE), like its sister projects.
