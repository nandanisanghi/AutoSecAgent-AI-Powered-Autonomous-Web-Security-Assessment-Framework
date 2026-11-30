# AutoSecAgent

**An LLM-driven autonomous web security assessment framework for authorized targets.**

AutoSecAgent observes a web application in an isolated browser, decides what to investigate next, runs only
safe, non-destructive checks, collects evidence, and scores its confidence. It works in a closed loop:

`PERCEPTION → REASONING → POLICY → ACTION → OBSERVATION → EVALUATION → next action`

> ⚠️ Use only against systems you own or are explicitly authorized to test. Every assessment requires an
> authorization confirmation, and targets are restricted to a server-side allowlist (localhost by default).

---

## Problem, motivation and objectives

Manual web assessments spend much of their time on reconnaissance and on routine checks such as headers,
cookies, forms, disclosure and input handling. Classic scanners run fixed rule sets and do not decide *what
to look at next*. AutoSecAgent explores how far a bounded, safety-constrained agent can reduce that manual
effort. The agent combines:

* conventional, explainable security checks;
* a formal **MDP** model of the assessment with a transparent reward;
* an optional **LLM** that reasons over a pre-filtered action shortlist;
* **evidence-based verification** with a confidence model.

Objectives: (1) autonomous, scope-safe exploration; (2) LLM-assisted but deterministically governed action
selection; (3) evidence-backed findings that separate detection from verification; (4) a reproducible
research harness for comparing strategies.

## Key contributions

* **Scope and SSRF guard** applied to *every* browser sub-request and redirect hop, with DNS-rebinding
  re-resolution, metadata blocking and localhost-bypass rejection.
* **MDP formalization** (states, actions, reward R(s,a) with six normalized components) with an adaptive
  weighted-utility ε-greedy policy. It is honestly labelled as a heuristic, *not* trained RL.
* **LLM selector**: the model can only pick from MDP-shortlisted action IDs, and its output is validated by
  schema and by a deterministic policy engine. It falls back to the MDP (labelled `fallback`) on any failure
  or when no key is set.
* **Confidence model** `C = αD + βE + γR` with suspected, likely and verified states. Indicator checks are
  capped at *likely*.
* **Response deviation** scoring and an explainable information-gain approximation.
* **Benchmark and ablation framework** with a bundled vulnerable lab and ground truth; real measured results
  are in [docs/EXPERIMENTS.md](docs/EXPERIMENTS.md).

## Features

| Area | What works |
|---|---|
| Target & scope | URL normalization, environment allowlists, path prefixes and exclusions, port pinning, SSRF/metadata/rebinding protection, out-of-scope redirect blocking, authorization record |
| Recon | Title, status, headers, Set-Cookie and cookie attributes, technologies, forms and inputs, links, buttons, scripts, comments, meta, auth heuristic, robots.txt, screenshots, console and network errors |
| Agent | 15-action space, rule-based / MDP / LLM strategies, policy engine, loop prevention, budgets, timeouts, pause/resume/stop/cancel |
| Checks | Security headers, cookie flags, version and error disclosure, directory listing, secrets and comments in source, internal IPs, plaintext HTTP, mixed content, credential forms over HTTP or GET, autocomplete, CSRF-token indicator, reflected input (non-executing marker), SQL-error disclosure (baseline + deviation), unauthenticated admin-route indicator, role-based access control with authorized test accounts, TLS certificate trust and protocol version, agent-directed prompt-injection text |
| Live UI | WebSocket stream with persisted replay and reconnect; reasoning, action history, discovery timeline, findings, logs, screenshot |
| Reports | PDF, HTML, JSON: executive summary, scope and methodology, statistics, findings with evidence, risk analysis, remediation, limitations, conclusion, disclaimer |
| Research | Benchmark and ablation runner (CLI + UI), JSON/CSV export, charts |

## Technology stack

**Frontend**: React 18, TypeScript, Vite 6, Tailwind CSS, Recharts, Lucide, React Router, TanStack Query, Axios.
**Backend**: Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, WebSockets, ReportLab, Jinja2.
**Automation**: Playwright (Chromium). **LLM**: OpenAI Python SDK (optional; structured JSON outputs).
**Storage**: SQLite (SQLAlchemy URL, so PostgreSQL works too). **DevOps**: Docker, Docker Compose.

> UI components are hand-written, accessible Tailwind components in the shadcn style. The shadcn CLI was
> not used.

## Architecture

```mermaid
flowchart LR
  UI[React UI] -- REST --> API[FastAPI]
  UI <-- WebSocket replay+live --> API
  API --> MGR[Lifecycle manager] --> RUN[Runner thread]
  RUN --> K[Knowledge base → MDP state s_t]
  K --> A[Action space A(s)]
  A --> SEL{Selector}
  SEL --> RB[Rule-based]
  SEL --> MDP[MDP utility ε-greedy]
  SEL --> LLM[LLM over MDP shortlist]
  LLM -. failure / no key .-> MDP
  RB & MDP & LLM --> POL[Deterministic policy engine]
  POL --> EXE[Executor] --> BR[Playwright Chromium]
  BR -- every request & redirect --> SC[Scope / SSRF guard] --> T[(Authorized target)]
  EXE --> CHK[Checks + benign probes] --> EV[Deviation · Confidence · Reward]
  EV --> DB[(SQLite)]
  RUN --> BUS[Event bus] --> DB
```

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## MDP formulation (summary)

M = (S, A, T, R, γ). The state is the page structure plus exploration progress (state hash for visited-state
tracking). There are 15 safe action types. T is the unknown application behaviour, observed by executing
actions.

```
R(s,a) = (w1·Novelty + w2·CoverageGain + w3·InformationGain + w4·VerifiedFinding − w5·Cost − w6·Risk) / (w1+w2+w3+w4)
U(s,a) = (Q(type) + UCB) · φ(s,a) + w1·novelty − w5·cost − w6·risk,   Q ← Q + α(r − Q),   ε-greedy
```

Full definitions: [docs/MDP_FORMALIZATION.md](docs/MDP_FORMALIZATION.md). Methodology and checks:
[docs/METHODOLOGY.md](docs/METHODOLOGY.md).

## Directory structure

```
AutoSecAgent/
├── backend/                 FastAPI app, agent, scanner, browser engine, tests, Alembic migrations
│   ├── app/{api,core,database,models,schemas,services,agent/{decision,reasoning,execution,evaluation},browser,scanner,reporting,websocket}
│   ├── migrations/          Alembic (applied automatically at startup)
│   └── tests/               pytest: unit, API, browser, integration
├── frontend/                React + TS + Vite UI (src/{pages,components,layouts,hooks,services,types,utils,__tests__})
├── lab/vulnerable_demo_app/ intentionally vulnerable local training app + ground_truth.json
├── experiments/             evaluation.py, results/ (JSON+CSV), datasets/, benchmarks/
├── docs/                    ARCHITECTURE, API, METHODOLOGY, MDP_FORMALIZATION, SECURITY, EXPERIMENTS
├── scripts/                 setup.ps1, setup.sh, run-dev.ps1
├── Dockerfile, docker-compose.yml, .env.example, LICENSE
```

## Installation (local)

Prerequisites: Python 3.11+ (3.12 tested), Node.js 20+, and optionally `uv`.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
```

Or manually:

```powershell
uv venv --python 3.12 backend\.venv; uv pip install --python backend\.venv -r backend\requirements-dev.txt
```

```powershell
backend\.venv\Scripts\python.exe -m playwright install chromium
```

```powershell
cd frontend; npm install
```

> **Windows note.** On machines with Windows Application Control or Smart App Control, Rollup's native
> `.node` binary can be blocked. `frontend/package.json` therefore overrides Rollup with `@rollup/wasm-node`.

## Configuration

Copy `.env.example` to `.env`. Important variables:

| Variable | Default | Purpose |
|---|---|---|
| `OPENAI_API_KEY` | empty | Enables LLM decisions. Empty means the labelled MDP fallback |
| `OPENAI_MODEL` | `gpt-4o-mini` | Model name (configurable) |
| `LLM_INPUT_COST_PER_MILLION` / `LLM_OUTPUT_COST_PER_MILLION` | 0.15 / 0.60 | Cost estimate rates. Set them to your model's pricing |
| `LAB_HOSTS` | `localhost,127.0.0.1,::1` | Hosts allowed for the local lab environment (private IPs allowed) |
| `AUTHORIZED_REMOTE_HOSTS` | empty | Explicitly authorized staging/remote hosts (public IPs only) |
| `API_PORT` | 8700 | API port, which is also never a valid target |
| `REQUEST_DELAY_MS`, `MAX_REQUESTS_PER_ASSESSMENT` | 100, 400 | Target protection |
| `MAX_CONCURRENT_ASSESSMENTS` | 2 | Concurrency limit |
| `DATABASE_URL` / `DATA_DIR` | SQLite in `backend/data` | Storage |

## Running locally

Run each in its own terminal (or `powershell -File scripts\run-dev.ps1`):

```powershell
backend\.venv\Scripts\python.exe lab\vulnerable_demo_app\app.py
```

```powershell
backend\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8700
```

```powershell
cd frontend; npm run dev
```

Optional HTTPS lab (self-signed certificate, port 8443), for the HTTPS-only checks:

```powershell
backend\.venv\Scripts\python.exe lab\vulnerable_demo_app\app.py --tls
```

Open the UI at <http://localhost:5173> and the API docs at <http://127.0.0.1:8700/docs>.
After `npm run build`, the API also serves the built UI at <http://127.0.0.1:8700>.

## Running with Docker

```powershell
docker compose up --build
```

Open <http://127.0.0.1:8700>. In compose, the lab is reachable only on the internal network at
**`http://lab:8090/`**; use that as the target URL.

## Testing

```powershell
cd backend; .venv\Scripts\python.exe -m pytest -q
```

```powershell
cd frontend; npm test
```

The backend suite contains unit tests (scope/SSRF, scoring, checks, MDP, policy, LLM validation and
fallback, findings, reports), API tests, Playwright browser tests (navigation, DOM, redirect blocking,
timeout, budget, screenshots) and end-to-end tests against the live lab (full detection, pause/resume/stop,
cancel, WebSocket replay, passive profile, LLM fallback labelling). Results are in the *Test results*
section below.

## Demonstration procedure

1. Start the lab, the API and the UI (see above).
2. **Dashboard** shows an empty state.
3. **New assessment**: name it, keep target `http://127.0.0.1:8090/`, click **Validate scope**, choose
   *MDP adaptive* (or *LLM-assisted* with a key), set max actions to 100, tick the authorization box, then
   **Create and start**.
4. **Live monitor**: watch the reasoning summary, the selected action, rewards, the discovery timeline,
   findings appearing, and the screenshot. Try **Pause**, then **Resume**. Note that the
   `/redirect?next=https://example.org/` link is *blocked* in the logs.
5. **Details**: metadata, scope, MDP decision table with reward components, browser activity, LLM usage.
6. **Role-based access control (optional)**: create another assessment and fill in *Authorized test accounts*
   with the two lab accounts from `lab/vulnerable_demo_app/test_accounts.json` (login URL
   `http://127.0.0.1:8090/login`). The agent signs in once per account and compares the `/manage/*` pages
   across roles. It flags `/manage/reports` (any signed-in user can read it) and reports `/manage/users` and
   `/manage/audit` as enforced.
7. **Findings**: filter and sort, then open a finding to see its evidence, D/E/R confidence and remediation.
8. **Reports**: download the PDF, HTML or JSON report.
9. **HTTPS scenario (optional)**: start the HTTPS lab, enter target `https://127.0.0.1:8443/` and tick
   *Accept a self-signed certificate (local lab only)*. The agent reports missing HSTS, mixed content (an
   image loaded over plain HTTP), the cookie without `Secure` (now medium) and the untrusted certificate. The
   HTTP-only checks (plain HTTP, password form over HTTP) correctly stay silent. Without the option, the run
   fails with a clear TLS certificate error instead of being reported as completed.
10. **Experiments**: start a benchmark or inspect the recorded results.

## API overview

See [docs/API.md](docs/API.md). Main endpoints: `POST/GET /api/assessments`,
`POST /api/assessments/{id}/start|pause|resume|stop|cancel`, `GET /api/assessments/{id}/events|findings|activity`,
`GET /api/findings`, `GET /api/dashboard/metrics|charts`, `GET /api/reports/{id}/pdf|json|html`,
`GET /api/health`, `GET/PUT /api/settings`, `/api/experiments`, `WS /ws/assessments/{id}`.

## Screenshots

The UI was exercised end to end in a browser during development: landing page, empty dashboard,
new-assessment form with scope validation, live monitor during a run (including pause and resume),
assessment details with the MDP decision table, findings explorer with the evidence drawer, settings, and a
populated dashboard. Image files are not committed; capture your own with the demonstration procedure above.

## Research evaluation

The recorded benchmark (7 configurations × 3 seeds, 60-action budget, real runs, no LLM key) is in
[docs/EXPERIMENTS.md](docs/EXPERIMENTS.md), together with its threats to validity. Headline: within the
budget, MDP-adaptive reached recall 0.96 and full page coverage, against 0.88 and 0.44 for the rule-based
baseline. Disabling verification cut verified findings from about 11 to about 3.7. LLM-assisted performance
was **not** measured because no API key was configured; those runs are labelled fallback.

## Test results (2026-11-30)

* Backend: `pytest` **94 passed** (unit, API, browser and integration tests against the live lab, including role-based access checks with test accounts, checks that passwords never reach the database, events or reports, and the HTTPS lab scenario with strict and self-signed TLS).
* Frontend: `vitest` **13 passed**. `tsc` type-check and `vite build` succeed.
* Manual end-to-end check in the browser: create → live stream → pause/resume → completion → details →
  findings → PDF/HTML/JSON report download.
* Docker: the `Dockerfile` and compose file are provided, but the image build was **not verified**. The
  Docker daemon stopped during development.

## Limitations

* The **LLM path is unit-tested with a fake client only.** No live OpenAI calls were made during
  development, because no key was available.
* The MDP policy is a heuristic with online per-action-type value estimates, **not** a trained RL agent.
* Server-rendered responses are analysed. DOM-only (client-side) XSS sinks are not covered.
* Role-based access checks compare one higher- and one lower-privileged account on resources linked for the
  higher role. Unlinked endpoints, horizontal (same-role, other-user) access, and logins that need CSRF tokens,
  JavaScript or MFA are not covered. Test-account passwords are held in memory only, so after a server restart
  the assessment must be re-created to run role checks.
* The lab and its ground truth are small and author-built (see threats to validity).
* The API has no user authentication (authentication-ready, bound to localhost). The rate limiter is in-memory.
* TLS checks report certificate trust and the *negotiated* protocol only; they do not enumerate every
  protocol version or cipher the server would accept.
* The DNS-rebinding defence can race Chromium's own resolver if DNS TTLs are extremely short (see SECURITY.md).

## Future scope

Horizontal (object-level) access checks and browser-driven logins for JavaScript/CSRF-protected forms; client-side taint/DOM-sink analysis; learned value
functions trained across many lab targets; more lab scenarios and public benchmark targets (e.g. OWASP Juice
Shop in an isolated network); PostgreSQL and a job queue for multi-worker deployments; SARIF export.

## Security and ethical disclaimer

AutoSecAgent is for **authorized** security testing and research only. It is designed to be non-destructive,
but you are responsible for having permission for every target you assess. Automated assessment does not
guarantee complete vulnerability detection; absence of findings is not proof of security. See
[docs/SECURITY.md](docs/SECURITY.md). Licensed under MIT ([LICENSE](LICENSE)).
