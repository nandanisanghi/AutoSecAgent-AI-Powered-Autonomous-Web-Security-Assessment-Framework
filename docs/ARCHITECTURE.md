# Architecture

```mermaid
flowchart LR
  subgraph UI[React frontend]
    D[Dashboard] --- N[New assessment] --- L[Live monitor] --- F[Findings] --- R[Reports] --- X[Experiments] --- S[Settings]
  end
  UI -- REST /api --> API[FastAPI routers]
  UI <-- WebSocket /ws --> WS[Event stream + replay]
  API --> MGR[Assessment manager]
  MGR -->|thread + Proactor loop| RUN[Runner: closed loop]
  subgraph Agent
    RUN --> PER[Perception: KnowledgeBase → MDP state]
    PER --> CAND[Action space A(s)]
    CAND --> SEL{Selector}
    SEL -->|rule_based| RB[Fixed order]
    SEL -->|mdp_adaptive| MDP[Weighted utility ε-greedy]
    SEL -->|llm_assisted| LLM[LLM over MDP shortlist]
    LLM -. fallback .-> MDP
    RB & MDP & LLM --> POL[Deterministic policy engine]
    POL --> EXE[Executor]
    EXE --> BR[Playwright engine]
    EXE --> SC[Security checks + probes]
    SC --> EV[Deviation, confidence, reward]
  end
  BR -- every request --> SCOPE[Scope policy: SSRF / DNS rebinding / redirects]
  BR --> TARGET[(Authorized target)]
  EV --> DB[(SQLite via SQLAlchemy)]
  RUN --> BUS[Event bus] --> DB
  BUS --> WS
  API --> REP[Reports: PDF/HTML/JSON]
  API --> BEN[Benchmark runner]
```

## Backend layout (`backend/app`)

| Package | Responsibility |
|---|---|
| `core/` | config (env), structured logging, error envelope, **scope manager** (Module A), middleware (rate limit, CSRF guard, security headers) |
| `database/` | engine/session, Alembic-driven initialization |
| `models/` | 13 domain tables + app settings |
| `schemas/` | Pydantic request models (strict, `extra=forbid`) |
| `browser/` | **Module C**: Playwright engine (isolation, request interception, redirect validation, budgets, screenshots), DOM extraction script |
| `scanner/` | **Module F**: check catalog (OWASP/CWE/remediation), passive checks, probe analysis, benign probe payloads, **Module B** recon helpers |
| `agent/perception` | (the knowledge base in `decision/state.py` is the perception store) |
| `agent/decision` | **Module E**: state, action space, selectors (rule-based, MDP) |
| `agent/reasoning` | **Module D**: prompts, LLM selector, validation, retries, fallback, token/cost tracking |
| `agent/execution` | deterministic policy engine + executor |
| `agent/evaluation` | **Module G** deviation and information gain, **Module H** confidence, reward |
| `services/` | runner (closed loop), lifecycle manager, findings upsert/dedupe, benchmark, serializers |
| `reporting/` | report collection + Jinja2 HTML + ReportLab PDF |
| `websocket/` | persistent event bus and WebSocket endpoint with replay |
| `api/` | REST routers |

## Concurrency model

The API runs on uvicorn's event loop. Each assessment runs in **its own thread with its own asyncio loop**
(Proactor on Windows, which Playwright needs for subprocesses), so browser work never blocks the API.
Control signals cross threads through `threading.Event`s. Cancel also calls `task.cancel()` on the runner
loop through `call_soon_threadsafe`. Events are written to the DB first, then fanned out to WebSocket
queues on the API loop.

Concurrency limits: `MAX_CONCURRENT_ASSESSMENTS`, and at most one running assessment per target.
On startup, assessments left `running`/`paused` by a crash are marked `failed`, never completed.

## Closed loop (one step)

1. **Perception**: `kb.state()` builds s_t. `generate_candidates()` builds A(s_t).
2. **Policy pre-filter**: unapproved candidates are removed.
3. **Reasoning**: the selector returns a `Decision` (summary, objective, confidence, expected observation,
   top candidates with utilities).
4. **Policy gate**: the final deterministic validation. On rejection the decision is logged and the MDP
   fallback is used.
5. **Action**: the executor runs it with a per-action timeout. Browser crashes trigger a restart (up to 2).
6. **Observation**: page observations, endpoints, forms and blocked requests are persisted.
7. **Evaluation**: findings are deduplicated by key, confidence is re-scored, reward is computed and Q is
   updated.
8. **Events**: `agent.reasoning`, `agent.action_selected`, `browser.navigation`, `page.discovered`,
   `finding.*`, `agent.action_completed` and `assessment.progress` are published.

## Data model

`Assessment` 1–1 `AssessmentScope`, `AssessmentConfiguration`. `Assessment` 1–n `AssessmentEvent`,
`BrowserSession`, `PageObservation`, `DiscoveredEndpoint`, `DiscoveredForm`, `AgentDecision`, `AgentAction`,
`SecurityFinding` (1–n `Evidence`), `LLMUsage`. Unique constraints give deduplication
(`assessment_id + finding_key`, `+ url + method`, `+ form_key`). All children cascade-delete.
Cookie values and form values are never stored.

## Frontend layout (`frontend/src`)

`pages/` (one per route), `layouts/AppLayout`, `components/` (accessible primitives, assessment table, logo),
`hooks/useAssessmentStream` (WebSocket with replay, backoff reconnect and REST polling fallback),
`services/api` (typed Axios client with error mapping), `types/`, `utils/`.
