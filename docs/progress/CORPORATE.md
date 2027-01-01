# Progress: Corporate

| Milestone | Acceptance criteria | State |
|---|---|---|
| **C0 Enterprise foundation** | Nodes authenticate; decoys assigned centrally; events arrive, also after an outage | Done. Tested on one machine. |
| **C1 Enterprise deception** | File, API, MCP and cloud decoys on nodes | In progress. File and API work. MCP and cloud not started. |
| **C2 Behavioural intelligence** | Session evidence, authority comparison, investigation report | In progress. Works per session. Linking sessions across nodes not started. |
| **C3 SafeAI integration** | Real manifest imported; mismatch explained and recorded | In progress. Works with a manifest made by SafeAI 2.22. Matching is by file name only. |
| **C4 Enterprise operations** | Dashboard; users and roles; tenant isolation; retention; audit | In progress. Roles, isolation and audit are done. No dashboard, no single sign-on, and retention is not scheduled centrally. |
| **C5 Response and ecosystem** | SIEM, HaltAI, response policies, MSSP | Not started. Reports mention HaltAI as a recommendation only. |

**Not done:** container image, Kubernetes deployment, load testing, detection of decoy changes made while a node was stopped.
