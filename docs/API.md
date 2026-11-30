# API reference

Interactive OpenAPI docs: `http://127.0.0.1:8700/docs` (Swagger) and `/redoc`.

Conventions:

* JSON everywhere. State-changing requests (`POST`/`PUT`/`DELETE`) **must** send `X-Requested-With: <anything>`
  (CSRF guard) and, if they have a body, `Content-Type: application/json`.
* Errors use one envelope: `{"error": {"code", "message", "details", "request_id"}}`.
  Codes include `invalid_request` (422), `scope_violation` (422), `not_found` (404), `conflict` (409),
  `csrf_header_missing` (403), `rate_limited` (429) and `internal_error` (500, opaque `request_id`).
* List endpoints are paginated (`page`, `page_size`) and return `{items, total, page, page_size}`.

## Health and settings

| Method | Path | Description |
|---|---|---|
| GET | `/api/health` | DB, Chromium installation, LLM configured, active assessments |
| GET | `/api/settings` | LLM status (masked key), defaults, browser, exploration weights, security policy |
| PUT | `/api/settings` | Update assessment defaults (`default_max_depth`, `default_max_actions`, ...) |

## Assessments

| Method | Path | Description |
|---|---|---|
| POST | `/api/scope/validate` | Dry-run scope validation: `{target_url, environment, allowed_hosts}` |
| POST | `/api/assessments` | Create (validates scope; `authorization_confirmed: true` is required). `start_immediately` optional |
| GET | `/api/assessments` | List; filters `status`, `q` |
| GET | `/api/assessments/{id}` | Detail with scope, configuration, stats |
| POST | `/api/assessments/{id}/start` | Start (409 if already active or finished, or at the concurrency limit) |
| POST | `/api/assessments/{id}/pause` | Pause after the current action |
| POST | `/api/assessments/{id}/resume` | Resume |
| POST | `/api/assessments/{id}/stop` | Graceful stop: finish the current action, finalize as `stopped` |
| POST | `/api/assessments/{id}/cancel` | Abort now: cancel the running task, mark `cancelled` |
| DELETE | `/api/assessments/{id}` | Delete (409 while active) |
| GET | `/api/assessments/{id}/events?after=&type=` | Persisted event history |
| GET | `/api/assessments/{id}/findings` | Findings of one assessment |
| GET | `/api/assessments/{id}/activity` | Decisions, actions, pages, endpoints, forms, LLM usage, browser sessions |
| GET | `/api/assessments/{id}/screenshots/{shot_NNNN.jpg}` | Screenshot |

Create body (all fields except name, target and authorization have defaults):

```json
{
  "name": "Lab baseline",
  "target_url": "http://127.0.0.1:8090/",
  "environment": "local_lab",
  "authorization_confirmed": true,
  "authorization_statement": "Ticket SEC-123",
  "allowed_hosts": [], "allowed_path_prefixes": ["/"], "excluded_paths": ["/logout"],
  "max_depth": 3, "max_actions": 60, "timeout_seconds": 300, "request_delay_ms": 100, "max_requests": 400,
  "strategy": "mdp_adaptive", "llm_mode": "auto", "profile": "standard",
  "epsilon": 0.1, "seed": 7,
  "reward_weights": {"novelty": 0.25, "coverage": 0.25, "information": 0.2, "finding": 0.3, "cost": 0.1, "risk": 0.2},
  "confidence_weights": {"alpha": 0.4, "beta": 0.35, "gamma": 0.25},
  "accept_self_signed_tls": false,
  "test_accounts": [
    {"role": "admin", "privilege": "high", "login_url": "http://127.0.0.1:8090/login", "username": "lab_admin", "password": "...",
     "username_field": "username", "password_field": "password"},
    {"role": "user", "privilege": "low", "login_url": "http://127.0.0.1:8090/login", "username": "lab_user", "password": "..."}
  ],
  "ablation": {"disable_novelty": false, "disable_adaptive": false, "disable_verification": false, "disable_deviation": false, "disable_llm": false}
}
```

`accept_self_signed_tls` (local lab only) lets the browser continue past an untrusted certificate; the
certificate is still reported as a finding.

`test_accounts` is optional. It needs at least one `high` and one `low` account, with unique roles and
in-scope login URLs. Responses return roles and usernames only; passwords are never returned or stored.

## Findings

| Method | Path | Description |
|---|---|---|
| GET | `/api/findings` | Search `q`, filters `severity` (repeatable), `category`, `status`, `assessment_id`; `sort` = `severity`, `-severity`, `category`, `-category`, `confidence`, `created` |
| GET | `/api/findings/{id}` | Detail with evidence |

## Dashboard

| Method | Path | Description |
|---|---|---|
| GET | `/api/dashboard/metrics` | Totals, active, high-severity, verified, average duration and coverage, recent assessments |
| GET | `/api/dashboard/charts` | Severity, category, verification distribution; history per day; coverage per assessment; success rate |

## Reports

| Method | Path | Description |
|---|---|---|
| GET | `/api/reports/{id}/pdf` | PDF (attachment) |
| GET | `/api/reports/{id}/html[?download=true]` | Self-contained HTML (strict CSP) |
| GET | `/api/reports/{id}/json[?download=true]` | Machine-readable report |

## Experiments

| Method | Path | Description |
|---|---|---|
| GET | `/api/experiments` | Result sets, available configs, current job state |
| POST | `/api/experiments/run` | Start a background benchmark (local lab only, `authorization_confirmed` required) |
| GET | `/api/experiments/job` | Job progress |
| GET | `/api/experiments/{benchmark_*.json \| .csv}` | Result document / CSV download |

## WebSocket

`ws://127.0.0.1:8700/ws/assessments/{id}?after=<seq>`

1. The server replays persisted events with `seq > after`.
2. It sends `{"type": "stream.ready", "seq": N}`.
3. It streams live events: `{seq, event_id, assessment_id, type, timestamp, payload}`.
4. It sends `{"type": "ping"}` every 20 s when idle.

Event types: `assessment.created|started|progress|paused|resumed|completed|failed|cancelled|stopped`,
`browser.navigation`, `browser.blocked_request`, `page.discovered`, `agent.reasoning`,
`agent.action_selected`, `agent.action_completed`, `finding.discovered`, `finding.updated`, `log`.
Clients reconnect with the last `seq` they saw, so no events are lost.
