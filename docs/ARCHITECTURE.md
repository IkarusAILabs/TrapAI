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
| `processes/`, `identity` | Process facts, one implementation per system; recognising agents by ancestry |
| `policy` | Declared capabilities; software with a routine reason to open everything |
| `correlation` | Explainable indicators over a session's last hour |
| `evidence` | HMAC-chained store, retention, purge, export |
| `pipeline` | Observation to event to stored assessment |
| `security` | Private files, keys, path confinement |

Rules enforced by `tests/core/test_boundaries.py`: core imports no product and no integration; the products never import each other; core cannot start programs or make outgoing connections; Personal makes no outgoing connections.

## Naming the program behind a file open

Ordinary file notifications do not say who acted, and looking afterwards fails for short-lived programs. TrapAI instead asks the system to pause whoever opens a decoy, finds that program, and lets it continue. No root or administrator rights are needed.

**Linux: write lease.** The kernel pauses the opener and lists it in `/proc/locks` as waiting for TrapAI's lease, so the name comes from the kernel. TrapAI waits 10 ms for others that open the decoy at the same time. If TrapAI crashes, the lease is dropped at once. If it hangs, the kernel breaks the lease after 45 seconds (the system default).

**Windows: batch opportunistic lock.** Windows pauses the opener but does not say who it is. TrapAI looks for a thread waiting inside a call that opens a file, releases the lock, and checks that this thread continued. This is an inference, so:

- one suspect that continues: named, high confidence;
- several suspects but only one continues: named, medium confidence;
- several continue: all listed as possible, none named.

Several programs can open a decoy at nearly the same time. This is common on Windows 11, where Windows Search opens every new decoy once. All of them are paused and continue together, so TrapAI looks once more just before it lets them go, and takes the lock again as soon as the file is free. One that arrives in the millisecond or two between that last look and the release is missed. While a program keeps the decoy open, the lock cannot be taken. TrapAI then asks Windows every few milliseconds which programs have the file open, and misses those that open it only briefly.

If TrapAI crashes, the lock is dropped at once. If it freezes, Windows sets no time limit, so TrapAI brings its own: a **watchdog** in a separate process.

- The sensor sends a heartbeat. After about 10 missed ones, one per second, the watchdog closes TrapAI, and Windows releases the locks.
- It holds a handle to that one process and never looks for others. It ends when TrapAI does.
- It counts its own checks, not the time, so waking a sleeping computer should not look like a freeze.
- Core may not start programs, so each product passes in a function that starts it (`helper.py`). If it stops, the sensor starts it again.
- Monitoring stays off after such a stop. Personal says at the next start that TrapAI did not shut down normally.

The Windows method reads process and thread details through `NtQuerySystemInformation` and `NtQueryInformationThread`. Microsoft does not promise to keep these stable. If they or the lock are not available, TrapAI falls back to polling and says so in `trapai status`.

| Platform | Opens detected | Changes detected | Names program | Status |
|---|---|---|---|---|
| Linux, local file system | Yes | Yes | Yes | Tested |
| Linux without lease support | If access times work | Yes | No | Fallback tested on Linux |
| Windows, 64-bit Intel or AMD | Yes, except some that open it at nearly the same time as another program, or briefly while another keeps it open | Yes | Yes, same user | Tested in CI on Windows Server 2025 and Windows 11, also as a basic user. The Windows 11 machine has an ARM processor and runs the Intel/AMD version of Python. Not tested on Windows 10, on an Intel or AMD desktop, or with antivirus products other than Windows Defender. |
| Windows on ARM, with Python for ARM | Expected | Expected | No | Tests pass in CI on Windows 11, without those that need naming. With Python for Intel/AMD, the row above applies. |
| macOS | If access times work | Yes | No | Tests pass in CI |

The decoy API and decoy MCP server do not depend on the file sensor, so they detect use on every platform.

On macOS, naming programs needs Endpoint Security, which requires an entitlement from Apple. See milestone P2.

## Running Personal in the background

`trapai start`, and the login entry if the user turned it on, run `trapai background`. It runs the monitor as a child process.

- If the monitor ends unexpectedly, it starts again after 5 seconds. Each further failure doubles the wait, up to 5 minutes. Ten minutes of normal running resets it.
- The restart is recorded in the history, and the user is notified where notifications work.
- `trapai stop` writes a file named `stop` in the data folder. Both processes look for it, so they end normally and leave no false warning.
- A frozen monitor is restarted on Windows only, because only Windows has the watchdog. Elsewhere the monitor restarts after a crash, but not after a freeze.

The login entry is for the current user only and needs no administrator rights: a value in the registry's `Run` key on Windows, an autostart file on Linux (graphical sessions only), and a LaunchAgent on macOS. TrapAI first checks that it can start without the settings of the current terminal. One entry exists per user.

After a shutdown, TrapAI cannot tell a normal shutdown from being stopped by another program. At login it therefore says both are possible.

## Notifications

Personal stores an event first and notifies second, so a failed notification loses nothing. The text is the headline of the alert: which program, and what kind of decoy. It contains no file path.

- **Windows:** through the Windows Runtime. Notifications stay in the notification list until the user removes them, also when they arrive during Do Not Disturb. Windows needs the name "TrapAI" stored in the user's registry. `trapai uninstall` removes the name and the notifications.
- **Linux:** through `notify-send`, if it is installed. **macOS:** through `osascript`.

## Sessions

Events are grouped by the recognised agent process, else the acting process, else the remote address. Unknown actors are never merged.
