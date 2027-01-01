# Architecture

```mermaid
flowchart LR
  subgraph Core
    D[Decoys] --> O[Observation]
    S[File sensor] --> O
    O --> F[EventFactory] --> E[Event]
    E --> A[Analyst: policy + correlation] --> V[(Evidence store)]
  end
  subgraph Personal
    M[Monitor] --> N[Alerts and notifications]
  end
  subgraph Corporate
    SN[Sensor node] -- signed HTTPS --> CP[Control plane] --> R[Alerts and reports]
  end
```

Personal runs the whole pipeline in one process. Corporate builds events on the node and runs `Analyst` centrally, per tenant. Both use the same core classes, unchanged.

## Core modules (`core/src/trapai_core`)

| Module | Responsibility |
|---|---|
| `models` | Versioned event schema; strict parsing of untrusted events |
| `decoys/` | Synthetic content, lifecycle, fake API, fake MCP server |
| `sensors/` | File sensors; `best_sensor` picks one by testing it |
| `processes`, `identity` | Process facts from procfs; recognising agents by ancestry |
| `policy` | Declared capabilities; software with a routine reason to open everything |
| `correlation` | Explainable indicators over a session's last hour |
| `evidence` | HMAC-chained store, retention, purge, export |
| `pipeline` | Observation to event to stored assessment |
| `security` | Private files, keys, path confinement |

Rules enforced by `tests/core/test_boundaries.py`: core imports no product and no integration; the products never import each other; core cannot start programs or make outgoing connections; Personal makes no outgoing connections.

## Naming the program behind a file open

Ordinary file notifications do not say who acted, and looking afterwards fails for short-lived programs. On Linux, TrapAI holds a *write lease* on each decoy. The kernel then pauses any program that opens it and tells TrapAI, which finds the paused program, lets it continue, and confirms that it was the one that resumed. The pause was typically 10 to 20 ms in tests.

If TrapAI crashes, the kernel drops the lease immediately. If it hangs, the kernel breaks the lease after 45 seconds (the system default), so a reader could wait that long.

| Platform | Opens detected | Changes detected | Names program | Status |
|---|---|---|---|---|
| Linux, local file system | Yes | Yes | Yes, same user | Tested |
| Linux without lease support | If access times work | Yes | No | Fallback tested on Linux |
| macOS, Windows | If access times work | Yes | No | Not run yet |

To name programs on macOS and Windows, a privileged component is needed: Endpoint Security (needs an Apple entitlement) and ETW or object-access auditing (needs administrator rights). See milestone P2.

## Sessions

Events are grouped by the recognised agent process, else the acting process, else the remote address. Unknown actors are never merged.
