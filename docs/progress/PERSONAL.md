# Progress: Personal

| Milestone | Acceptance criteria | State |
|---|---|---|
| **P0 Desktop foundation** | Monitor runs without a UI on Windows and macOS; consent and removal work; private storage | In progress. Works on Linux and Windows Server. Tests pass on macOS with the weaker sensor. No installer. `trapai dashboard` opens a page in the browser; there is no app window or tray icon. |
| **P1 Agent discovery** | Known agents and MCP configurations listed without secrets; configuration changes noticed | In progress. Listing works. Change monitoring not started. Running agents: Linux and Windows. |
| **P2 Personal deception** | Decoys deployed and watched; program named where possible | In progress. Done on Linux and Windows. macOS cannot name programs. |
| **P3 User alerts** | Notification, timeline, plain explanation, allow rule | In progress. Works in the terminal and in the dashboard, which was tried by hand in one Chromium-based browser on Linux. Automatic tests cover its server, not its script. Notifications do not open it yet. Windows notifications work, checked with screenshots on Windows Server 2025. Linux and macOS notifications are written but were not seen working. |
| **P4 Behavioural intelligence** | User policies; incident summaries | Not started. Core correlation is already used. |
| **P5 Mobile companion** | | Not started |
| **P6 Premium** | | Not started |
