# TrapAI

Deception and evidence for AI agents. TrapAI places fake resources that no legitimate work needs, notices when something uses them, names the program where the evidence allows, and explains what happened.

One shared core, two products:

- **TrapAI Personal**: *Know when your AI crosses the line.* Local only, no account, no server.
- **TrapAI Corporate**: *Deception, behavioural intelligence and evidence for enterprise AI security.* Sensor nodes and a central control plane.

**Status: early (0.1.0).** The first milestone works on Linux and Windows through both products. Windows is tested on Windows Server only, not yet on a Windows 10 or 11 desktop. On macOS, TrapAI runs but cannot name the program. Run `trapai status` to see what your computer supports, and see [what works today](docs/ROADMAP.md).

## See it work

Needs Linux or Windows, and Python 3.11 or newer. Nothing to install.

```bash
python3 scripts/demo.py
```

A test program opens a decoy document. Both products detect it, name the program, record evidence and explain it. Only temporary folders are used.

## Use Personal

```bash
pip install ./core ./personal
```

| Command | What it does |
|---|---|
| `trapai setup` | Explains what is monitored, then asks for consent |
| `trapai decoy add document ~/Documents` | Adds a decoy (also `credential`, `database_records`, `canary_file`, `api_endpoint`, `mcp_tool`) |
| `trapai monitor` | Watches the decoys and shows alerts in the terminal |
| `trapai start`, `trapai stop` | Watches in the background instead |
| `trapai autostart on` | Starts TrapAI when you sign in. Off unless you turn it on. |
| `trapai status` | Shows what this computer supports |
| `trapai discover` | Lists known AI agents and MCP servers |
| `trapai uninstall` | Removes decoys, settings and history |

## Use Corporate

See [corporate/README.md](corporate/README.md).

## Develop

```bash
python3 -m pytest
```

| Folder | Contents |
|---|---|
| `core/` | Events, decoys, sensors, attribution, policy, correlation, evidence. No dependencies. |
| `personal/`, `corporate/` | The products. Each depends on core and never on the other. |
| `integrations/safeai/` | Optional: reads SafeAI capability manifests. |
| `research/` | [Benchmarks](research/README.md) |
| `docs/` | [Architecture](docs/ARCHITECTURE.md), [interfaces](docs/INTERFACE_CONTRACTS.md), [security](docs/SECURITY_MODEL.md), [threats](docs/THREAT_MODEL.md), [decisions](docs/DECISION_LOG.md), [strategy](docs/PRODUCT_STRATEGY.md) |

## Licence

Not decided yet. Until a licence is added, the code is public to read but all rights are reserved.
