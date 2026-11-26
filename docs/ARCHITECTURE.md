# Architecture — Detection & Knowledge Engine

> **Living document.** Every component is labelled ✅ Built or 🔲 Planned, and
> that labelling is kept accurate — this file is used for presentations.
> Last updated: 2026-11-26 · all four layers built and running

---

## 1. The one big idea

Three jobs, three different kinds of component, deliberately kept apart:

| Job | Who does it | Why |
|---|---|---|
| **Decide if something is malicious** | Deterministic rule engine (YAML rules) | Reproducible, auditable, testable. The same log always produces the same verdict. |
| **Explain what it means** | AI (RAG over the knowledge base) | Fast, readable context for a junior on-call engineer. |
| **Execute a response** | A human, clicking a button | Irreversible actions need a person who is accountable. |

**The rule that holds the whole design together:**

> AI never decides. AI never executes. AI only explains.

This is the point to make when presenting. The AI sits *beside* the pipeline,
reading from it, never inside it.

**And it is enforced by code, not by policy.** The `detection_engine.ai`
package does not import `detection_engine.actions` or `subprocess`, and
[`tests/unit/test_ai_boundary.py`](../tests/unit/test_ai_boundary.py) walks
the import graph on every test run to prove it. A future refactor that
breaks the boundary fails the build.

---

## 2. The big picture

```mermaid
flowchart TB
    subgraph L1["LAYER 1 · Detection Core  ✅"]
        LOGS[("AWS CloudTrail<br/>K8s Audit logs")]
        PARSE["Parse & normalize<br/>(Pydantic schemas)"]
        RULES["Sigma-style rules<br/>(YAML)"]
        ENGINE["Rule Engine<br/>DETERMINISTIC"]
        LOGS --> PARSE --> ENGINE
        RULES -.loaded at startup.-> ENGINE
    end

    subgraph L1b["LAYER 1b · API Control Plane  ✅"]
        API["FastAPI<br/>28 REST endpoints"]
    end

    subgraph L2["LAYER 2 · Knowledge Management  ✅"]
        DB[("SQLite + FTS5<br/>playbooks · incidents<br/>articles · contacts")]
        PHASE["Incident-phase mapping"]
    end

    subgraph L3["LAYER 3 · AI Assistant  ✅"]
        RAG["RAG retrieval"]
        LLM["Local LLM (Ollama)<br/>READ-ONLY"]
    end

    subgraph L4["LAYER 4 · Frontend  ✅"]
        TRIAGE["Triage Dashboard"]
        HUB["Knowledge Hub"]
        ACTION["Action Panel<br/>human clicks"]
    end

    ENGINE -->|Alert| API
    API --> DB
    DB --> PHASE
    API --> RAG
    DB --> RAG --> LLM
    API --> TRIAGE
    LLM -->|summary + citations| TRIAGE
    PHASE --> TRIAGE
    TRIAGE --> HUB
    TRIAGE --> ACTION
    ACTION -->|human-confirmed only| API

    style ENGINE fill:#1b5e20,color:#fff
    style LLM fill:#4a148c,color:#fff
    style ACTION fill:#b71c1c,color:#fff
```

**One sentence:** logs go in on the left, a deterministic engine decides, the
knowledge base supplies the playbook, the AI writes the explanation, and a
human presses the button.

---

## 3. Build status

| # | Component | Status | Where it lives |
|---|---|---|---|
| 1 | Streaming ndjson ingestion | ✅ | [`ingestion/`](../src/detection_engine/ingestion/) |
| 1 | Typed log schemas | ✅ | [`models/`](../src/detection_engine/models/) |
| 1 | Sigma-style YAML rule engine | ✅ | [`rules/`](../src/detection_engine/rules/) |
| 1 | Stateful correlation | ✅ | [`state/window.py`](../src/detection_engine/state/window.py) |
| 1 | Detection rules (3) | ✅ | [`rules/`](../rules/) |
| 1b | Alert persistence | ✅ | [`sinks/database.py`](../src/detection_engine/sinks/database.py) |
| 1b | FastAPI control plane | ✅ | [`api/`](../src/detection_engine/api/) |
| 1b | Role-based access | ✅ | [`api/security.py`](../src/detection_engine/api/security.py) |
| 2 | Knowledge DB + FTS5 search | ✅ | [`knowledge/`](../src/detection_engine/knowledge/) |
| 2 | Incident phases | ✅ | [`knowledge/phases.py`](../src/detection_engine/knowledge/phases.py) |
| 2 | Playbooks, contacts, articles | ✅ | [`knowledge/seed.py`](../src/detection_engine/knowledge/seed.py) |
| 3 | RAG retrieval | ✅ | [`ai/retriever.py`](../src/detection_engine/ai/retriever.py) |
| 3 | Local LLM + fallback | ✅ | [`ai/llm.py`](../src/detection_engine/ai/llm.py) |
| 3 | Assistant orchestration | ✅ | [`ai/assistant.py`](../src/detection_engine/ai/assistant.py) |
| 4 | Web UI (3 views) | ✅ | [`web/`](../src/detection_engine/web/) |
| — | Action registry | ✅ | [`actions/registry.py`](../src/detection_engine/actions/registry.py) |
| — | Tests: 238, 96% coverage | ✅ | [`tests/`](../tests/) |
| — | Docker: 3-service stack | ✅ | [`docker-compose.yml`](../docker-compose.yml) |

---

## 4. Layer 1 — The Detection Core

```mermaid
flowchart LR
    CT[(cloudtrail.ndjson)] --> F1["follow_ndjson"]
    K8[(k8s_audit.ndjson)] --> F2["follow_ndjson"]
    F1 --> MERGE["merge_streams<br/>async fan-in"]
    F2 --> MERGE
    MERGE --> NORM["NormalizedEvent"]
    NORM --> ENG["RuleEngine.evaluate()"]
    YML["rules/*.yml"] -.-> ENG
    ENG <-->|correlation rules| WIN["SlidingWindowStore"]
    ENG --> SINK["DatabaseSink"]
    SINK --> DB[(knowledge.db)]
    style ENG fill:#1b5e20,color:#fff
```

**Ingestion** tails both log files at once and merges them into one async
stream. **Normalization** projects every raw event into a small
source-agnostic `NormalizedEvent` (actor, action, resource, timestamp) plus
`raw` as an escape hatch — so one rule language serves both AWS and
Kubernetes.

**Rules are YAML data, not code:**

```yaml
id: k8s_privileged_pod_creation
level: high
logsource: { source: k8s_audit }
detection:
  selection:
    verb: create
    objectRef.resource: pods
    requestObject.spec.containers[].securityContext.privileged: true
condition: selection
mitre: [T1611]
```

Two security decisions worth saying out loud:

- The `condition:` string is parsed by a hand-written parser into a tree —
  **never `eval()`**. The engine can only do what the grammar allows.
- Rules load with `yaml.safe_load`, and each file is isolated: one broken
  rule does not take the others down, and a rule that fails to load is
  *reported* in the API rather than silently missing.

**Correlation** (`SlidingWindowStore`) catches attacks only visible across
several events — "3 distinct roles assumed by one identity in 5 minutes" —
and tolerates slightly out-of-order arrival instead of miscounting.

### What it detects today

| Rule | Attack idea |
|---|---|
| `aws_sts_assume_role_chaining` | Privilege escalation by hopping through IAM roles |
| `k8s_privileged_pod_creation` | Container escape: privileged pod, hostPath, hostPID, cluster-admin |
| `anomalous_outbound_egress` | Exfiltration prep: `0.0.0.0/0` egress, or deleting VPC Flow Logs |

Measured: **405 synthetic events → exactly 3 alerts, one per rule, zero
false positives.**

---

## 5. Layer 1b — The API Control Plane

28 REST endpoints. Interactive docs at `/docs`.

| Endpoint | Purpose |
|---|---|
| `GET /api/alerts` · `/stats` · `/{id}` | Triage dashboard data |
| `GET /api/alerts/{id}/context` | Playbook + contacts + history, **no AI** |
| `PATCH /api/alerts/{id}/triage` | Move status / phase |
| `PUT /api/alerts/{id}/incident` | Save the human write-up |
| `GET/POST /api/rules` · `/validate` · `/reload` · `/scan` | Rule management |
| `GET/PUT/DELETE /api/knowledge/*` | Playbooks, articles, contacts, search |
| `POST /api/assistant/explain/{id}` | AI summary with citations |
| `GET /api/assistant/prompt/{id}` | **The exact prompt the model receives** |
| `POST /api/actions/{name}` | Execute a predefined remediation |
| `GET /api/architecture` | The system's own guarantees, as data |

### Roles

Sent as headers `X-User-Name` and `X-User-Role`.

| | Knowledge Winner (junior) | Knowledge Giver (senior) |
|---|---|---|
| Read everything | ✅ | ✅ |
| Triage alerts, write reports | ✅ | ✅ |
| Contribute wiki articles | ✅ | ✅ |
| Reversible containment (isolate pod) | ✅ | ✅ |
| Write playbooks / rules / contacts | ❌ | ✅ |
| Destructive actions (disable key) | ❌ | ✅ |

A request with no role header defaults to **Winner** — the lower privilege.
Defaulting the other way would make the distinction decorative.

> **Honest scope:** these headers are not authenticated. That is enough for
> a locally-run single-operator tool and is *not* access control for a
> shared deployment. The authorization **model** is the claim being made;
> putting a real identity provider in front of it means changing one
> function (`current_user`), not redesigning anything.

---

## 6. Layer 2 — Knowledge Management

### Incident phases

```mermaid
flowchart LR
    P["Preparation<br/>Vorbereitung"] --> D["Detection<br/>Erkennung"] --> C["Containment<br/>Eindämmung"] --> E["Eradication<br/>Beseitigung"] --> R["Recovery<br/>Wiederherstellung"] --> PI["Post-Incident<br/>Nachbereitung"]
    PI -.lessons learned.-> P
    style D fill:#1b5e20,color:#fff
```

The engine lives in **Detection**. A new alert always starts there and only
a *human* advances it — the engine detects, it does not contain. The dashed
arrow is the point of the whole model.

### What the database holds

SQLite with FTS5 full-text search — no server, no vector database, and the
whole corpus is inspectable by opening one file.

- **Playbooks** — the documented response per threat, linked to a rule by `rule_id`
- **Report templates** — standardized write-ups, pre-filled in the UI
- **Contact matrix** — who to notify, by threat tag, in escalation order
- **Articles** — the wiki; experience and best practice
- **Incidents** — closed write-ups, which become the retrieval corpus
- **Action log** — append-only record of who executed what

### The learning loop, concretely

1. An alert fires and a junior triages it.
2. They save an incident report.
3. That report is indexed into FTS5.
4. The next time that rule fires, the assistant retrieves it as precedent.

Asserted in
[`test_api.py::test_detect_triage_contain_document_and_learn`](../tests/integration/test_api.py).

---

## 7. Layer 3 — The AI Assistant

### Retrieval is two-tier, and only one tier is fuzzy

1. **Exact join** on `rule_id` → the playbook. No ranking, no similarity, no
   chance of the wrong playbook. This part must not be fuzzy.
2. **Full-text search** → supporting articles and past incidents. Best-effort
   ranking is fine here: a marginal article costs a slightly worse summary,
   not a wrong containment step.

Keyword search is explicitly blocked from adding a *second* playbook once the
exact join found one — showing an analyst two sets of containment steps is a
correctness bug, not a ranking nicety.

### What the AI may touch

```mermaid
flowchart LR
    subgraph ALLOWED["AI can READ"]
        A1["The alert<br/>(already decided)"]
        A2["Knowledge base"]
    end
    subgraph OUT["AI can WRITE"]
        O1["A text summary<br/>on screen"]
    end
    subgraph FORBIDDEN["AI can NEVER"]
        F1["Decide malicious / benign"]
        F2["Create or edit rules"]
        F3["Run any script"]
        F4["Write to the database"]
    end
    A1 --> O1
    A2 --> O1
    style FORBIDDEN fill:#b71c1c,color:#fff
```

### Why this shape is safe

- The LLM runs **after** the decision, so a hallucination cannot create or
  suppress an alert.
- The LLM is **outside** the execution path — its client interface is
  `generate(str) -> str`. No tool calling, no function schema: there is
  nothing a model could invoke.
- Answers are **grounded in cited documents**, and `/api/assistant/prompt/{id}`
  returns the exact prompt so anyone can audit what it saw.
- Worst realistic failure: *a misleading paragraph a human is expected to
  check against the cited playbook.* Not a wrong containment action.

### It works with the AI switched off

If Ollama is not running, the assistant returns a deterministic summary
assembled directly from the retrieved documents, clearly marked as degraded
in the UI. **The AI is an accelerant, not a dependency** — any architecture
where a model outage blocks incident response has put the model in the wrong
place. It also means the test suite needs no model.

Inference is **local** by default: alert payloads contain IAM ARNs, pod names
and internal IPs, and sending those to a hosted API would export incident
data to a third party during an active incident.

---

## 8. Layer 4 — The Frontend

Vanilla JS, no build step, served by FastAPI at `/`.

| Screen | Purpose |
|---|---|
| **Triage Dashboard** | Alert feed → detail → phase stepper → AI panel → playbook → report editor |
| **Knowledge Hub** | Search, playbooks, wiki, contribute an article |
| **Detection Rules** | Loaded rules, load errors, validate/upload YAML |
| **Architecture** | Renders the guarantees from `/api/architecture` |

Two deliberate UI properties:

- **Everything from the API is rendered as text, never as markup.** Alert
  fields carry attacker-influenced data (pod names, user agents) and AI
  output is free text; neither can inject HTML into the analyst's console.
- **Nothing auto-executes.** A request to `/api/actions/*` is only ever sent
  from the click handler of a button a human pressed, after a confirmation
  dialog. The role switcher in the header lets you demo the RBAC live.

---

## 9. Remediation: the human-in-the-loop boundary

Six actions, in a **closed registry** — a module-level dict built at import
time. No plugin discovery, no dynamic import. The set of things this system
can do to your cloud is exactly what fits on one screen.

| Action | Phase | Destructive |
|---|---|---|
| `isolate_pod` | Containment | no |
| `cordon_node` | Containment | no |
| `revoke_iam_sessions` | Containment | no |
| `restore_flow_logs` | Containment | no |
| `disable_access_key` | Containment | **yes** |
| `revoke_security_group_egress` | Containment | **yes** |

Three properties, each tested:

1. **Commands are argv lists, never strings**, run without a shell. A
   parameter containing `; rm -rf /` becomes one literal argument, not a
   second command.
2. **Parameters are declared and validated** — unknown keys are rejected,
   not forwarded.
3. **Dry run is the default.** Actions print the command they would run.
   `ACTIONS_DRY_RUN=false` is opt-in, never opt-out.

Every execution requires `confirmed: true`, is attributed to a named
operator, and is written to an append-only log.

`isolate_pod` labels the pod rather than deleting it — deleting destroys the
process memory, which is the evidence.

---

## 10. One alert, end to end

The story to tell when presenting:

```mermaid
sequenceDiagram
    participant L as Logs
    participant E as Rule Engine
    participant K as Knowledge DB
    participant AI as AI Assistant
    participant H as Human (on-call)

    L->>E: privileged pod created
    Note over E: DETERMINISTIC MATCH<br/>k8s_privileged_pod_creation
    E->>K: persist alert, phase = Detection
    H->>K: opens the alert
    K-->>AI: playbook + similar past incidents
    AI->>H: plain-language summary + citations
    Note over H: HUMAN DECIDES
    H->>K: phase → Containment
    H->>E: clicks "Isolate Pod" (confirmed)
    E->>K: append to action log
    H->>K: writes the report → Post-Incident
    Note over K: report is indexed —<br/>next alert retrieves it
```

The **engine** decided, the **knowledge base** supplied the process, the
**AI** explained, the **human** acted, and the **write-up** fed back in.

---

## 11. How to run it

```sh
docker compose up --build       # then open http://localhost:8000
```

Three containers: `log-generator` (writes synthetic logs, injects one attack
per rule every 45s), `engine` (tails the logs, persists alerts), `api` (REST
+ UI). The engine and API share a SQLite file over a volume — WAL mode is
built for exactly this one-writer / many-reader split, which is why no
message broker is needed.

Locally, without Docker:

```sh
pip install -e ".[dev]"
python scripts/generate_synthetic_logs.py --out-dir data/samples --inject all
python -m detection_engine.server          # http://localhost:8000
```

To enable the real LLM: run `ollama serve`, then `AI_ENABLED=true`.

---

## 12. Known limitations

Stated rather than discovered by a reviewer:

- **Header-based roles are not authentication** (§5). Fine locally, not for
  a shared deployment.
- **FTS5 is keyword search, not semantic embedding search.** Acceptable
  because the primary lookup is an exact `rule_id` join, not a similarity
  query — but a differently-worded question retrieves less well.
- **Correlation state is in-memory and single-process**; it does not survive
  a restart or scale across replicas.
- **Sliding-window insertion is O(n) per key** — fine at this volume.
- **No log-rotation handling**; a replaced file goes idle instead of reopening.
- **No ReDoS protection on the `|re` rule modifier**; rule content is
  semi-trusted.
- **The shared volume between generator and engine** stands in for a real
  event source (Kafka, SQS, S3 notifications).
- **Log integrity is out of scope** — the engine trusts the ndjson it is given.
- **Remediation actions are dry-run by default** and have not been exercised
  against a real cloud account.

---

## 13. Keeping this document current

> **Any change that adds, removes, or re-wires a component updates this file
> in the same commit.**

Update when you:

- add or remove a module under `src/detection_engine/`
- add a log source, sink, rule category, API endpoint, or action
- move something between ✅ Built and 🔲 Planned (update §3 *and* the section)
- change how two layers talk to each other
- discover a new limitation (§12)

Typo fixes, test-only changes and tweaks inside one module need no update.
The checklist lives in [`CLAUDE.md`](../CLAUDE.md).
