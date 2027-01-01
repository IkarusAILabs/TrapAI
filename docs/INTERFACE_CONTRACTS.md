# Interface contracts

Products and integrations may rely on what is listed here. Anything else can change.

## Event schema 1.0 (`trapai_core.models.Event`)

| Field | Meaning |
|---|---|
| `schema_version` | `major.minor`. Readers ignore unknown fields and refuse a new major. |
| `event_id`, `timestamp` | Unique id; ISO-8601 with timezone |
| `edition`, `environment_id` | `personal` or `corporate`; device or node id |
| `decoy_id`, `decoy_type`, `resource_id` | What was touched |
| `interaction`, `operation`, `outcome` | What happened |
| `evidence_source` | Which sensor or decoy saw it |
| `attribution` | `status`, `method`, `reason`, `confidence`, and `process` only when `attributed` |
| `agent` | Recognised agent, with the source of the claim |
| `self_reported_client` | What the client calls itself. Never trusted. |
| `session_id` | Correlation key |
| `details` | Observed facts specific to the decoy |
| `inferences` | Statement, basis and confidence |
| `confidence` | Confidence in *who* acted. That it happened is a fact. |

Minor versions only add optional fields. Policy results and scores are in the separate `assessment` record, and analyst conclusions in `annotation` records. An event never changes.

## Extension points

| Contract | Implement | Used by |
|---|---|---|
| `FileSensor` | `watch`, `unwatch`, `poll`, `close`, `capabilities` | Monitor, sensor node |
| `Observation` | Produce it from any new decoy or sensor | `EventFactory` |
| `AgentPolicy` | Build it from any source of declared capabilities | `PolicyEngine` |
| `Sink` | `(Event, Assessment) -> None`, called after storage | `Analyst` |

Capabilities: `filesystem.read`, `filesystem.write`, `network.http`, `credentials.use`, `mcp.tool` (or `mcp.tool:<name>`).

## SafeAI manifest (contract v1)

Read by `trapai_safeai.load_manifest`. An edited manifest or a new major version is refused. Agents are matched to running programs by source file name. Capabilities with no equivalent are reported, not guessed.

## Control plane API v1

The tenant always comes from the credential. Errors are `{"error": "..."}`.

| Call | Who | Purpose |
|---|---|---|
| `GET /v1/node/decoys` | Node | Assigned decoys |
| `POST /v1/node/events` | Node | Store one event. Safe to repeat. |
| `GET /v1/alerts` | Viewer | Recent alerts |
| `GET /v1/events/{id}` | Viewer | Observed, assessed and concluded, kept apart |
| `GET /v1/sessions/{id}/report` | Viewer | Investigation report (Markdown) |
| `GET /v1/decoys` | Viewer | All assignments |
| `POST /v1/events/{id}/conclusions` | Analyst | Add a conclusion |
| `GET /v1/evidence/verification` | Analyst | Check the evidence chain |
| `POST /v1/decoys`, `DELETE /v1/decoys/{id}` | Admin | Assign, remove |
| `POST /v1/policies` | Admin | Store declared capabilities |
| `GET /v1/audit` | Admin | Audit trail |

Users send `Authorization: Bearer <token>`. Nodes send `X-TrapAI-Node`, `-Timestamp`, `-Nonce` and `-Signature`: HMAC-SHA256 over method, path, timestamp, nonce and body hash, joined by newlines.
