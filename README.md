# Detection & Knowledge Engine

[![CI](https://github.com/romo9889/detection-knowledge-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/romo9889/detection-knowledge-engine/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
![Tests](https://img.shields.io/badge/tests-238-brightgreen.svg)
![Coverage](https://img.shields.io/badge/coverage-96%25-brightgreen.svg)
![mypy](https://img.shields.io/badge/mypy-strict-blue.svg)

A local security detection platform that pairs a **deterministic** rule engine
with a **local LLM**, built on one rule:

> **Deterministic logic decides. AI explains. A human acts.**

It streams AWS CloudTrail and Kubernetes audit logs, matches them against
Sigma-inspired YAML rules (including stateful cross-event correlation), maps
every alert onto a structured incident-response process, and uses a local LLM
to explain the alert to a junior on-call engineer — without ever letting that
model decide whether something is malicious or execute a response.

```sh
docker compose up --build     # → http://localhost:8000
```

![Triage dashboard](docs/images/triage-dashboard.png)

---

## Why this project exists

Plenty of "AI for security" demos let a language model decide what is
malicious. That is the wrong place for a model: the verdict needs to be
reproducible, auditable and testable, and a model is none of those things.

This project puts the model where it genuinely helps — **compressing the gap
between an alert firing and a junior engineer understanding it** — while the
decision and the execution stay deterministic and human-owned.

The interesting engineering is in the *boundaries*, so that is what the tests
assert most heavily.

---

## The four layers

| Layer | What it does | The constraint |
|---|---|---|
| **1 · Detection** | YAML rules over normalized log events | 100% deterministic — no model involved |
| **1b · API** | 28 REST endpoints + role-based access | Every capability is scriptable |
| **2 · Knowledge** | Playbooks, incident phases, contacts, wiki | Each alert joins to its playbook by `rule_id` |
| **3 · AI (RAG)** | Summarises an alert from retrieved documents | Read-only; cannot decide or execute |
| **4 · Frontend** | Triage dashboard, knowledge hub, action panel | Remediation needs a human click |

The AI boundary is enforced by the **import graph**, not by policy: the `ai`
package imports neither `actions` nor `subprocess`, and
[`tests/unit/test_ai_boundary.py`](tests/unit/test_ai_boundary.py) walks the
AST on every test run to prove it. A prompt instruction can be ignored by a
model; a missing import cannot.

### The AI assistant: grounded, cited, and optional

![AI assistant panel](docs/images/ai-assistant.png)

Every summary lists the documents it was built from, and
`GET /api/assistant/prompt/{id}` returns the **exact prompt** the model
received — so "what was the AI allowed to see?" is answerable without reading
Python.

If no model is running, the assistant falls back to a deterministic summary
assembled from the same retrieved documents. **The AI is an accelerant, not a
dependency** — any design where a model outage blocks incident response has
put the model in the wrong place. It also means the test suite needs no model.

### Remediation stays with the human

![Playbook with action buttons](docs/images/playbook-actions.png)

Playbook steps that map to an action render a button. Clicking one opens a
confirmation dialog; the command is built as an **argv list run without a
shell**, so a parameter containing `; rm -rf /` stays one literal argument.
Dry-run is the default, destructive actions require a senior role, and every
execution is attributed in an append-only log.

> **Full architecture documentation, with diagrams, is in
> [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)** — that is the document to
> read (or present) first. The sections below cover the detection core in
> depth.

## If you're reviewing this code

Start here — these are the files where the actual decisions live:

| Read this | Because |
|---|---|
| [`rules/condition.py`](src/detection_engine/rules/condition.py) | A recursive-descent parser for the rule `condition:` grammar. Rule content is untrusted input, so there is no `eval()` — the matcher can only ever do what the grammar allows. |
| [`state/window.py`](src/detection_engine/state/window.py) | Correlation that tolerates out-of-order events via a per-key watermark. The naive deque version worked only while events arrived sorted, which stopped being true once two sources were merged. |
| [`ai/retriever.py`](src/detection_engine/ai/retriever.py) | Two-tier retrieval: an **exact** `rule_id` join for the playbook, fuzzy search only for supporting material. The comments explain why exactly one of those tiers is allowed to be fuzzy. |
| [`actions/registry.py`](src/detection_engine/actions/registry.py) | A closed allow-list. Commands are argv lists, never strings; parameters are declared and validated; dry-run is the default. |
| [`tests/unit/test_ai_boundary.py`](tests/unit/test_ai_boundary.py) | Tests that assert a capability is **absent** — the kind most likely to rot silently. |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | The whole system in diagrams, including what is deliberately *not* built. |

Two habits visible throughout, which matter more to me than any single feature:

- **Trade-offs are written down where the code makes them**, not summarised
  afterwards. Where a cheaper design was rejected, the comment says what was
  rejected and why.
- **Limitations are stated rather than discovered.** The header-based roles
  are not authentication, FTS5 is not semantic search, and correlation state
  does not survive a restart — all of that is in
  [§12 of the architecture doc](docs/ARCHITECTURE.md#12-known-limitations)
  rather than left for a reviewer to find.

---

## Detection core

```mermaid
flowchart LR
    subgraph gen["log-generator container"]
        GEN[generate_synthetic_logs.py --live]
    end

    subgraph vol["shared volume: data/samples/"]
        CT[(cloudtrail.ndjson)]
        K8S[(k8s_audit.ndjson)]
    end

    subgraph eng["engine container"]
        direction TB
        FOLLOW["follow_ndjson x2\n(tail -f semantics)"]
        MERGE["merge_streams\nasyncio.Queue fan-in"]
        NORM["CloudTrailEvent / K8sAuditEvent\n.to_normalized()"]
        RULES["rules/*.yml\n(load_rules, yaml.safe_load)"]
        ENGINE["RuleEngine.evaluate()\ncondition AST + field-path DSL"]
        WINDOW["SlidingWindowStore\nwatermark + max_lateness"]
        SINK["console_sink\n(stdout JSON)"]

        FOLLOW --> MERGE --> NORM --> ENGINE
        RULES -.compiled at startup.-> ENGINE
        ENGINE <-->|correlation rules only| WINDOW
        ENGINE --> SINK
    end

    GEN -->|append| CT
    GEN -->|append| K8S
    CT --> FOLLOW
    K8S --> FOLLOW
```

Each box maps to a real module: `ingestion/readers.py` (`follow_ndjson`),
`ingestion/pipeline.py` (`merge_streams`, `run_pipeline`), `models/`
(schemas + normalization), `rules/` (loader, condition parser, field-path
matcher, `RuleEngine`), `state/window.py` (`SlidingWindowStore`),
`sinks/` (console + database).

Alerts are written to a SQLite knowledge database, which the API process
reads — that is how a live detection appears on the dashboard without the
two processes talking to each other directly.

## Repository layout

```
.
├── Dockerfile                  # multi-stage: builder (venv+deps) -> runtime (non-root)
├── docker-compose.yml          # log-generator + engine, sharing a volume
├── pyproject.toml
├── src/detection_engine/
│   ├── __main__.py             # streaming engine entrypoint (env-var configured)
│   ├── server.py               # API + web UI entrypoint
│   ├── models/                 # Pydantic v2: CloudTrailEvent, K8sAuditEvent,
│   │                           # NormalizedEvent, Alert
│   ├── rules/                  # schema.py, condition.py (recursive-descent
│   │                           # parser, no eval()), fields.py (path DSL +
│   │                           # modifiers), loader.py (yaml.safe_load,
│   │                           # per-file error isolation), matcher.py
│   │                           # (RuleEngine + CorrelationTracker)
│   ├── state/window.py         # SlidingWindowStore (lateness-tolerant)
│   ├── ingestion/               # readers.py (batch + tail -f), pipeline.py
│   │                           # (async multi-source fan-in)
│   ├── sinks/                  # console.py, database.py
│   ├── knowledge/              # Layer 2: phases.py (IR lifecycle), models.py,
│   │                           # db.py (SQLite + FTS5), repository.py, seed.py
│   ├── ai/                     # Layer 3: retriever.py (RAG), llm.py (Ollama +
│   │                           # model-free fallback), assistant.py
│   ├── actions/registry.py     # closed allow-list of remediation commands
│   ├── api/                    # Layer 1b: app.py, deps.py, security.py (RBAC),
│   │                           # routers/{alerts,rules,knowledge,assistant,actions}
│   └── web/                    # Layer 4: index.html, app.js, styles.css
├── rules/                      # the actual detection content (YAML, not code)
│   ├── aws/aws_sts_assume_role_chaining.yml
│   ├── k8s/k8s_privileged_pod_creation.yml
│   └── network/anomalous_outbound_egress.yml
├── scripts/generate_synthetic_logs.py   # seeded benign + injectable-attack data
├── docs/ARCHITECTURE.md        # the living architecture document
├── tests/                      # 238 tests, 96% coverage of detection_engine
└── data/                       # generated ndjson + knowledge.db (gitignored)
```

## Quickstart

### Docker Compose (recommended — the whole system)

```sh
docker compose up --build
```

Three containers: `log-generator` writes a continuous stream of benign
CloudTrail/K8s audit records and, every 45s, cycles through one injected
attack scenario per rule; `engine` tails both files and persists each match;
`api` serves the REST control plane and the web UI.

- **Dashboard:** http://localhost:8000
- **API docs:** http://localhost:8000/docs

```sh
docker compose logs -f engine     # watch detections as they happen
```

The AI assistant runs in model-free mode by default and still produces a
useful (deterministic) summary. To use a real LLM, run `ollama serve` on the
host and set `AI_ENABLED=true` plus
`OLLAMA_HOST=http://host.docker.internal:11434` on the `api` service.
Remediation actions are **dry-run by default** — they print the command they
would run.

Tear down (including the shared volume, so the next run starts clean):

```sh
docker compose down -v
```

### Local development

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest                       # 238 tests
ruff check src tests scripts
mypy --strict src/detection_engine
```

### Run locally, without Docker

```sh
python scripts/generate_synthetic_logs.py --out-dir data/samples --inject all

# the API + dashboard (http://localhost:8000)
RULES_DIR=rules DATA_DIR=data/samples python -m detection_engine.server

# and/or the streaming engine, in another terminal
RULES_DIR=rules DATA_DIR=data/samples POLL_INTERVAL_SECONDS=1 python -m detection_engine
```

(or, after `pip install -e .`, the console scripts `detection-api` and
`detection-engine`.) Re-run the generator with `--live` to keep appending
instead of writing one static batch. Press **Scan log files** in the
dashboard to replay a static batch through the engine.

### Configuration

| Variable | Default | Meaning |
|---|---|---|
| `RULES_DIR` | `rules` | Directory of detection-rule YAML |
| `DATA_DIR` | `data/samples` | Directory holding the ndjson log files |
| `KB_PATH` | `data/knowledge.db` | Knowledge database; empty = stdout-only engine |
| `API_HOST` / `API_PORT` | `127.0.0.1` / `8000` | API bind address |
| `AI_ENABLED` | `true` | `false` forces the model-free summariser |
| `OLLAMA_HOST` / `OLLAMA_MODEL` | `localhost:11434` / `llama3.2` | Local LLM |
| `ACTIONS_DRY_RUN` | `true` | `false` really executes remediation commands |

## Threat model

**In scope** — the three shipped rules target early/precursor stages of a
cloud intrusion, not the initial foothold itself:

- **Identity misuse**: an attacker (or an over-permissioned automation) with
  low-privilege AWS credentials chains STS `AssumeRole` calls across
  distinct roles to escalate privilege or obscure which identity performed
  an action (`aws_sts_assume_role_chaining`).
- **Container/K8s privilege escalation**: a compromised or malicious
  workload requests privileged mode, a `hostPath` mount, host PID
  namespace access, or a `cluster-admin` binding — all standard
  container-escape primitives (`k8s_privileged_pod_creation`).
- **Network boundary tampering as a lateral-movement/exfiltration
  precursor**: an unrestricted (`0.0.0.0/0`) security group egress rule, or
  deletion of VPC Flow Logs (removing the telemetry that would otherwise
  catch the exfiltration) (`anomalous_outbound_egress`).

**Explicit assumptions** — the engine trusts the ndjson it's given. It does
not verify CloudTrail log file digital signatures, does not verify K8s
audit log authenticity, and assumes the transport delivering these logs is
itself trustworthy. Log integrity is out of scope by design; this is a
detection engine, not a log-integrity/chain-of-custody system.

**Explicitly out of scope**: packet-level network telemetry, host-based
EDR signals, ML-driven anomaly scoring (GuardDuty-style baselining),
multi-tenant isolation of correlation state, and horizontal scaling of
that state across engine replicas (see Known Limitations).

## Detection engineering: design trade-offs

- **Sigma-inspired YAML rules, hand-rolled matcher, no `eval()`.** Rule
  files are data contributed by (semi-)trusted humans, which makes the
  `condition:` string untrusted input from the engine's point of view.
  `condition.py` is a small recursive-descent parser producing an AST
  (`And`/`Or`/`Not`/`Ref`/`WildcardOf`) instead of evaluating the string
  directly — the matcher can only ever do the five things the grammar
  allows. Same reasoning is why `loader.py` uses `yaml.safe_load`, never
  `yaml.load`.
- **A field-path DSL over raw JSON, not a schema per vendor object.**
  `fields.py` implements dot traversal plus one `[]` flatten operator —
  intentionally a small fraction of JMESPath/JSONPath's power, chosen so
  every step of a rule's field resolution stays easy to explain and audit,
  at the cost of not handling more exotic query shapes.
- **A normalization boundary (`NormalizedEvent`), with a deliberate escape
  hatch.** Rules match against a small, source-agnostic projection
  (actor, action, resource, timestamps) so a single rule engine and a
  single condition grammar serve both log sources — but normalization is
  lossy by construction, so every event also carries `raw`, the full typed
  event as a dict, for rules that need source-specific fields (e.g. K8s
  `hostPath` volumes).
- **Correlation is watermark-tolerant, not order-dependent.** The initial
  `CorrelationTracker` (evict-from-front-of-a-deque) only worked if events
  arrived in non-decreasing timestamp order — false once events are
  fanned in from multiple independently-polled sources. `SlidingWindowStore`
  tracks a per-key watermark and a `max_lateness_seconds` tolerance: events
  behind the watermark by less than that tolerance are still counted; events
  further behind are rejected and counted (`late_event_count`) rather than
  silently corrupting the window. This bounds the problem; it does not
  claim to solve unbounded reordering.
- **Tuning is a first-class part of the rule schema, not bolted on.**
  Every rule declares `falsepositives:` (documented tuning guidance for a
  human analyst) and the condition grammar already supports Sigma's
  standard `selection and not filter` pattern for suppressing known-benign
  matches — see below.

## Tuning guidance / reducing false positives

The `aws_sts_assume_role_chaining` rule will legitimately fire on CI/CD
systems that assume several roles in a pipeline run (see its
`falsepositives:` block). To suppress a known-benign actor without weakening
the rule for everyone else, add a `filter_*` selection and exclude it in the
condition — no schema change needed, this is exactly what the `and not`
grammar in `condition.py` is for:

```yaml
detection:
  selection:
    action: "sts:AssumeRole"
  filter_ci_deploy:
    actor|startswith: "arn:aws:sts::123456789012:assumed-role/CI-Deploy/"
condition: selection and not filter_ci_deploy
```

Other tuning knobs, all on the `correlation:` block:

| Field | Effect |
|---|---|
| `gte` | How many distinct (or total) values trigger the alert — raise to reduce noise, lower to catch faster/smaller chains. |
| `window_seconds` | How far back correlation looks. Shrinking it reduces false positives from unrelated, spaced-out activity but also narrows true-positive detection to faster attacks. |
| `max_lateness_seconds` | How far behind a key's watermark an event may be and still count. Too low and legitimate but slightly-delayed events get dropped as "late" (undercounting real chains); too high and the window stays open longer than intended. |
| `distinct` | `true` counts unique values (e.g. distinct roles); `false` counts total occurrences (e.g. repeated calls to the same role). |

## Rule authoring reference

```yaml
id: rule_slug                # stable identifier
title: Human-readable title
level: high                  # informational | low | medium | high | critical
logsource:
  source: aws_cloudtrail      # or k8s_audit — which NormalizedEvent.source this rule considers
detection:
  selection_name:             # any number of named selection blocks
    field.path: value                    # equality
    field.path|contains: value           # also: startswith, endswith, re, gte, lte, exists
    field.path: [value1, value2]         # list = OR
    nested.list[].field: value           # "[]" flattens a list at that point
condition: selection_name                # or: "a and not b", "1 of selection_*", "all of them"
correlation:                              # optional; omit for stateless rules
  type: value_count
  group_by: actor
  field: resource
  distinct: true
  gte: 3
  window_seconds: 300
  max_lateness_seconds: 30    # default 30
falsepositives:
  - Describe known benign triggers here (documentation, not enforced).
tags: [privilege_escalation]
mitre: [T1548.005]
```

Field paths with no raw-JSON prefix resolve directly against
`NormalizedEvent` (`action`, `actor`, `resource`, `source_ip`, `source`,
`event_id`, `timestamp`); any other path traverses the original event's
`raw` dict from the top, using the field names exactly as they appear in
the source JSON (e.g. `objectRef.resource`, `requestParameters.roleArn`).

## Known limitations

Stated explicitly rather than discovered by a user:

- **No log-rotation handling.** `follow_ndjson` uses a stable file handle;
  a truncated/replaced file goes silently idle instead of reopening.
- **`SlidingWindowStore` insertion is O(n) per key** (`bisect.insort` on a
  plain list). Fine at this project's event volumes; would need a balanced
  structure (e.g. `sortedcontainers.SortedList`) at high per-key throughput.
- **Correlation state is single-process and in-memory.** It doesn't
  survive a restart and doesn't scale across multiple engine replicas — a
  real deployment would centralize this state (Redis, Flink/Beam, a
  stream-processing state backend).
- **No ReDoS protection on the `|re` selection modifier.** A pathological
  rule-supplied regex can still cause catastrophic backtracking; rule
  content is treated as semi-trusted, not fully untrusted.
- **The shared-Docker-volume transport between `log-generator` and
  `engine` is a local-demo simplification.** A real deployment would use
  an actual event source (SQS, Kafka, S3 event notifications) rather than
  two containers writing to and tailing a shared filesystem path.
- **`anomalous_outbound_egress` is AWS-only**, not because K8s
  `NetworkPolicy` tampering is out of scope conceptually, but because a
  genuinely cross-source rule needs `logsource.source` to accept a list
  and each selection block to carry its own source scope — a schema
  extension deliberately not built until a rule actually needs it.

## Testing

```sh
pytest                                          # 238 tests
pytest --cov=detection_engine --cov-report=term-missing   # 96% coverage
```

The suite runs fully offline: in-memory SQLite, no server, no model.

Detection-core coverage: schema validation edge cases, condition-parser
syntax errors and precedence, field-path resolution including nested `[]`
flattening, sliding-window eviction and out-of-order/lateness handling,
per-file rule load isolation (a malformed rule or a YAML deserialization
attack must not take down the others), and a high-volume (5,000-event) batch
integration test asserting exactly the expected true positives with zero
false positives.

The upper layers add tests that assert **capabilities are absent**, which is
the part most likely to rot silently:

- [`test_ai_boundary.py`](tests/unit/test_ai_boundary.py) — walks the import
  graph to prove the `ai` package cannot reach `actions` or `subprocess`;
  checks that `AssistantResponse` has nowhere to put a verdict; checks that
  `execute_action` has exactly one caller.
- [`test_actions.py`](tests/unit/test_actions.py) — shell metacharacters in
  a parameter stay one literal argv element; unknown actions and unknown
  parameters are rejected; dry-run is the default.
- [`test_api.py`](tests/integration/test_api.py) — RBAC in both directions, a
  rule that fails validation is never written to disk, and one full pass
  through detect → triage → contain → document → retrieve.
