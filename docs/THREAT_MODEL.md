# Threat model

**Protects:** the truth of the evidence, users' privacy, and tenants' separation.

| Actor | Can | TrapAI's answer | What remains |
|---|---|---|---|
| Over-reaching agent (not hostile) | Open, use or change decoys | Detect, name, explain | Never meets a decoy |
| Hostile agent, same user | Recognise decoys; stop the monitor; read the evidence key and rewrite history | Unique content; gap and damage reports; Corporate copies events off the machine | Strong local tampering is possible |
| Agent imitating another program | Use a trusted or agent name | Trusted tools are matched by full path in a root-only folder; agent names are never above medium confidence | A hostile program can look like a known agent |
| Agent using a trusted tool | Start `clamscan` or a backup tool to read files | Not treated as routine when an agent started it | Missed if the agent is not recognised |
| Compromised node | Forge events for its own decoys | Cannot name other nodes, tenants or decoys | False events from that node |
| Compromised control plane | Assign decoys | Files only inside the folder the node's operator chose; nothing is overwritten | Decoy clutter; loss of central evidence |
| Another tenant | Call the API | Separate stores; tenant from the credential | Host compromise exposes all tenants |
| Network attacker | Read, replay or change traffic | HTTPS, signatures, nonces | Depends on the TLS proxy's setup |
| Hostile client of the fake API | Flood or send broken requests | 32 connections, 10-second timeouts, bodies never read | Evidence can grow until retention |
| Web page or other user, while the dashboard is open | Send requests to it | One-time link, key for every request, host and origin checks, other users refused on Linux | On a shared Mac, another user could use the link first |

**Windows links.** TrapAI checks for a link before creating a decoy. Someone who can already write to that folder could swap one in at that instant. Only invented content could be misplaced.

**Blind spot on Windows.** While one program keeps a decoy open, others that open it briefly are usually not noticed. The same goes for a program that opens it within a millisecond or two of another being released. A hostile agent could use this to hide later opens, but its own first open is recorded.

**Several monitors on Windows.** They take turns, because programs paused by different monitors cannot be told apart otherwise ([measured](../research/README.md#several-trapai-monitors-on-one-windows-computer)). Every program on the computer can take the turn, and a hostile one can keep it. TrapAI then waits one second for each opening, lets the program go, and only lists the possible programs instead of naming one. So an attacker can hide their name this way. A hostile program that pauses others with file locks of its own, without taking turns, could still cause a wrong name.

**Side effect.** A program that opens a decoy waits about 10 to 50 milliseconds. On Linux, a program that opens it in non-blocking mode gets a "try again" error, and TrapAI reports the attempt without a name. GNU `tar` and `grep -r` do this, so a backup with `tar` reports errors, and an agent can use it to stay unnamed. If TrapAI hangs, a reader can wait up to 45 seconds on Linux, and about 10 seconds on Windows, where a watchdog then closes TrapAI. A program running as the same user could stop both the watchdog and TrapAI. Do not place decoys where production software reads every file under time pressure.

**Out of scope:** kernel or root attackers, and watching anything other than decoys.
