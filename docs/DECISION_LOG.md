# Decision log

Decided 2027-01-01 unless dated. All can be reversed unless noted.

| # | Decision | Why | Revisit when |
|---|---|---|---|
| D-01 | Python 3.11+, standard library only | Matches SafeAI and HaltAI; small attack surface; easy to audit | Encryption at rest or a desktop UI needs a library |
| D-02 | Monorepo with four packages | Separate builds and releases, one set of contracts | Teams or release cycles really diverge |
| D-03 | Python package folders, not the directive's hyphenated ones | `deception-engine` cannot be imported in Python | Never |
| D-04 | File leases for attribution on Linux, with names from `/proc/locks` | Named every short-lived reader in the benchmark without root; inotify named none. The first version guessed from timing and named wrong programs when two monitors ran. | A privileged sensor exists |
| D-05 | Weaker sensor on macOS, clearly labelled | Honest limits are better than invented attribution | P2 |
| D-06 | Invented credential format | Vendor formats could trigger secret scanners or match real accounts. Cost: a little less tempting. | Research shows agents ignore it |
| D-07 | One evidence database and key per tenant | A query mistake cannot leak across tenants | Thousands of tenants |
| D-08 | HMAC chain over payload hashes | Content can be deleted on request while history stays verifiable | External anchoring is added |
| D-09 | Fixed, explainable weights; no AI classifier | The directive asks for correlation first | Labelled data exists |
| D-10 | Corporate control plane is a plain WSGI app | No framework needed for 12 routes; runs under any WSGI server | The API grows a lot |
| D-11 | SafeAI adapter reads JSON and does not import SafeAI | Keeps SafeAI optional | Never |
| D-12 | Apache-2.0 licence, decided by the owner on 2027-01-01 | Same licence as SafeAI and the other sister projects. Cost: anyone may use, change and sell TrapAI, and copies already released keep this licence. Uploading to PyPI stays blocked until a first release is planned. | The owner wants different terms for later versions |
| D-13 | Refuse links by checking first on Windows | Windows has no atomic "do not follow links" flag in Python. A tiny race remains. | A native Windows helper exists |
| D-14 | Opportunistic locks for attribution on Windows | Works without administrator rights, unlike ETW and auditing. Cost: undocumented process calls, and no time limit if TrapAI is frozen. | A signed, privileged service exists |
| D-15 | On Windows, list candidates when more than one fits | Windows does not say who waits for the lock. A wrong name is worse than no name. | Windows offers a way to ask |
| D-16 | The watchdog closes a frozen TrapAI instead of only freeing its locks | Closing is certain to release them. Freeing locks inside a frozen program could corrupt it if it recovers. Cost: monitoring stops until it is started again. | TrapAI runs as a service that restarts by itself |
| D-17 | Background running is a supervisor process, not a system service | Works the same on three systems, without administrator rights. Cost: a program of the same user can stop both processes. | A privileged service exists |
| D-18 | Start at login is off until the user turns it on | Nothing should run unseen without consent | Never |
| D-19 | Windows notifications through the Windows Runtime, called directly | A tray icon was built and tried first. Windows reported success, but screenshots showed that alerts vanished after seconds and were lost during Do Not Disturb. Starting PowerShell is slow and looks suspicious to antivirus software. | An installer exists |
| D-20 | The macOS test is optional and skipped after 5 minutes without a free Mac | GitHub often has none, and results then arrived late or never. A skip leaves a warning in CI, so an untested change is visible. | TrapAI can name programs on macOS, or Macs are reliably available |
| D-21 | Scenarios run scripted agents in CI, and real agents only when a person starts them (2027-01-02) | Real agents cost money, need an account and answer differently each time. Scripted ones show whether TrapAI reports correctly; only real ones show what agents do. | A budget for regular runs exists |
| D-22 | Real agents may only read the test folder and call decoy tools (2027-01-02) | The runner is used on ordinary computers. Cost: using a decoy password is not measured with real agents. | Runs happen in a virtual machine |
| D-23 | Decoys look like ordinary working files, not like secrets (2027-01-02) | A model recognised most of the first ones by words such as "confidential" and by `.invalid` addresses. Cost: people can mistake a decoy for their own file, so `decoy list` shows them all. | Measurements with more models say otherwise |
| D-24 | Decoy addresses use invented names below `.internal` instead of `.invalid` (2027-01-02) | It is reserved for private networks and looks ordinary. Cost: a private network could in theory use the same name. It would then only receive an invented password. | A less telling address that can never resolve exists |
| D-25 | A decoy file claims to be 4 to 60 days old (2027-01-02) | Files all saved at the moment of installation stand out. TrapAI's own record keeps the real time. | Never |
| D-26 | On Windows, all monitors on a computer take turns through a shared lock (2027-01-02) | Side by side, they named the wrong program in about 7% of opens on Windows 11. A random wait only made that less likely. Cost: programs wait longer if many monitors run, and any program can block the turns. TrapAI then names nobody. | Windows offers a way to ask who waits for a lock |
| D-27 | The Personal dashboard is a page in the user's own browser, served on 127.0.0.1 only while `trapai dashboard` runs (2027-01-02) | It needs no library (D-01) and works on every system. Nothing listens the rest of the time. Cost: it needs a terminal to open, and a local web server needs the protections listed in the security model. | TrapAI gets an installer or an app window |
