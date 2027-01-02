# Security and privacy model

## What is monitored

| Capability | How | Permission | Collected | Limits |
|---|---|---|---|---|
| Decoy files | Linux: lease and inotify. Windows: opportunistic lock. Otherwise: polling | Ordinary user | Time, action, program name, path, script path, parent programs | Only files TrapAI created. Listing a folder is not seen. To find the program, TrapAI looks briefly at all running programs and stores only the ones it reports. |
| Decoy API | Local web server | Ordinary user | Method, path, parameter names, body size, user agent, whether a decoy credential was used | Loopback only by default |
| Decoy MCP server | Started by the AI application | User adds it to the configuration | Tool name, argument names and types, self-reported client | Only agents configured with it |
| Agent discovery | Process list, known configuration files | Ordinary user | Shown on screen, not stored: agent names, server names | Known names only. No process list on macOS. |
| Dashboard | Local web server, only while `trapai dashboard` runs | Ordinary user | Nothing new. It shows what is already stored, and the agent discovery above | Loopback only. Ends by itself after 10 minutes without an open page. |

**Never collected:** command lines, environment variables, file contents, argument values, query values, request bodies, unknown credentials, prompts or model reasoning.

**Stored:** in one private folder per user, or per tenant. A notification names the program and the kind of decoy. Windows keeps it in its own list until the user removes it, and may show it on the lock screen. **Sent:** Personal sends nothing. A Corporate node sends events only to its control plane.

## Controls

| Requirement | Control | Tested |
|---|---|---|
| Decoys separate from real resources | Generated content only; never overwrites; removes only its own unchanged files | Yes |
| No real credentials | Invented `tk_` format; only a hash is kept. Addresses are invented names below `.internal`, which never exists on the public internet | Yes |
| No outgoing access from decoys | Core has no outgoing network code. **Not** enforced by the operating system. | By import rule |
| No offensive behaviour | TrapAI cannot stop or block other programs. Personal starts only its own monitor, its watchdog and, on Linux and macOS, the system's notification tool. On Windows the watchdog can close TrapAI itself, and nothing else. | Yes |
| Evidence integrity | HMAC chain, head record, recorded purges | Yes |
| Node authentication | Signed requests, 5-minute window, no nonce reuse | Yes |
| Authorisation | Three roles, checked per route | Yes |
| Tenant isolation | Separate database and key per tenant; tenant taken from the credential | Yes |
| Input validation | Strict event parser, size limits, path confinement on both sides | Yes |
| Hostile names | Terminal control codes removed; Markdown escaped in reports | Yes |
| Dashboard access | A link that works once gives the page a random key, needed for every request. Requests for another host name or from another page are refused; on Linux, also those from other users. The page runs only its own script, loads nothing from elsewhere, and shows names as text | Yes |
| Consent and removal | Setup explains and asks; start at login is off by default and asks; uninstall removes everything it made | Yes |
| Encryption in transit | Nodes refuse plain HTTP except on loopback; TLS comes from your proxy | Partly |

## Known gaps

- **No encryption at rest.** Files are readable only by the owner. Use full-disk encryption. Python's standard library has no suitable cipher, so this needs a dependency decision.
- **A program running as the same user can stop or tamper with Personal.** TrapAI reports unclean stops and damaged evidence, but cannot prevent this without a privileged service.
- **Node secrets are stored in readable form** in the control plane's private database, because HMAC needs them. Moving to public-key signatures fixes this.
- **On a shared Mac, another user could use the dashboard's link first.** The link is part of the browser's command line, which other users can read there. The owner would then see that the link was already used.
- **Updates are not signed**, because there is no release process yet.
- **No login rate limiting.** Tokens have 256 random bits; put rate limits in the proxy.
- **Nonces are kept in memory**, so a restart allows a replay within 5 minutes. Repeated events are ignored, so the effect is nil.
