# Security model

AutoSecAgent is a security tool, so it is itself a high-value SSRF and abuse target. This document describes
the controls and their limits.

## Ethical use

Use AutoSecAgent only against systems you own or have explicit written permission to test. Every
assessment requires an explicit authorization confirmation, which is stored with a timestamp. The bundled
training lab is the default target.

## Target scope (Module A, `app/core/scope.py`)

| Control | Implementation |
|---|---|
| Server-side allowlist | Targets must be in `LAB_HOSTS` (local lab) or `AUTHORIZED_REMOTE_HOSTS`. The UI and API cannot widen this. Extra hosts must also be on the allowlist. |
| Scheme / syntax | `http`/`https` only. No userinfo (`user@host`), backslashes or control characters. Max 2048 characters. |
| Localhost bypasses | Non-canonical numeric hosts (`127.1`, `2130706433`, `0x7f.0.0.1`, `0177.0.0.1`) are rejected. |
| Metadata / reserved ranges | `169.254.0.0/16` (incl. `169.254.169.254`), `fd00:ec2::254`, `100.100.100.200`, `0.0.0.0/8`, multicast, reserved, link-local are always blocked, even for lab hosts. |
| Private-network pivoting | Loopback and private IPs are allowed only for hosts on `LAB_HOSTS`. An authorized *remote* host that resolves to a private address is blocked. |
| DNS rebinding | Every check re-resolves the host (30 s cache) and re-classifies every IP, so a host that rebinds to loopback after validation is blocked. |
| Self-scan | The AutoSecAgent API port and `BLOCKED_TARGET_PORTS` are never valid targets. |
| Ports / paths | Only the target's port. Path prefixes and exclusions are enforced. |
| Every request | The Playwright context routes **every** request (documents, scripts, images, XHR) through the scope check. Redirect hops are fetched with `max_redirects=0` and their `Location` is validated before the browser follows it. Out-of-scope redirects are replaced with a local "blocked" page and recorded. |
| Probe requests | Direct HTTP probes follow redirects manually, checking scope at every hop, up to 5 hops. |

## Agent safety

* The LLM can only choose an action ID from a shortlist that the system generated. It cannot supply URLs,
  payloads or commands.
* A deterministic policy engine (`app/agent/execution/policy.py`) re-validates every proposal: known type,
  allowed by the profile, risk not high, in scope, within depth and budget, and not a duplicate.
* Probe payloads come only from `app/scanner/probes.py`:
  * Reflection: an alphanumeric marker plus a non-existent custom tag `<asx-TOKEN>`. No script, no event
    handlers, no `javascript:` URLs.
  * SQL error disclosure: a benign word plus a single quote. No boolean, union, time-based or stacked payloads.
* No brute force, no DoS (request budget plus inter-request delay), no shell execution, no file uploads,
  no downloads (`accept_downloads=False`), and only `GET`/`POST`/`HEAD`.
* Each assessment runs in an isolated, non-persistent browser context with service workers blocked.
  Cookie values are never stored; only names and attributes are.

## TLS

* Certificate verification is on by default. `accept_self_signed_tls` is rejected for any environment other
  than `local_lab`, and the untrusted certificate is still reported as a finding.
* The TLS probe is a single handshake per origin. It goes through the same scope check and request budget as
  every other request, and sends no application data.

## Test-account credentials

* Accepted only in the create-assessment request (as a `SecretStr`). The login URL must be inside the
  assessment scope, and the passive profile rejects accounts.
* Stored **only in an in-memory vault** keyed by assessment ID. The database keeps role, privilege, login URL,
  username and field names, never the password. Passwords are never included in events, logs, API
  responses, validation errors, LLM prompts or reports.
* Wiped when the run ends (any outcome) or the assessment is deleted. After a server restart they are gone,
  and role checks are skipped with a warning.
* One login attempt per account (enforced by the policy engine), so there is no guessing or brute force.
  Each account gets its own isolated browser context. Logout and delete-like links found on role pages are
  never queued, and role comparisons use GET only.
* Use dedicated test accounts on test environments only.

## Prompt-injection resistance

* Trusted instructions (system prompt, policy, candidate list) are kept apart from page content, which is
  placed inside `<untrusted_observation>` tags and sanitized: control characters are stripped, delimiter
  tags inside the content are neutralized, and the length is capped.
* The system prompt tells the model to treat that block purely as data. Its output is still validated by
  schema and shortlist membership, and then by the policy engine. A successful injection could at most pick
  a *different safe, in-scope* action.
* Pages containing agent-directed instructions get an informational finding (`prompt_injection_content`).
  The lab's `/about` page tests this.

## Platform hardening

* **Secrets**: `OPENAI_API_KEY` comes only from the environment. The settings API returns only a masked form
  (`sk-…abcd`). No secrets are logged or returned in errors.
* **Errors**: unhandled exceptions return an opaque `request_id`. Details go to structured logs only.
* **CSRF**: state-changing API calls require `X-Requested-With`, which forces a CORS preflight, and JSON
  content type. CORS is restricted to configured origins without credentials. There is no cookie-based
  authentication.
* **Rate limiting**: a per-client fixed window on `/api` (`API_RATE_LIMIT_PER_MINUTE`).
* **Response headers**: CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`.
* **Output encoding**: HTML reports use Jinja2 autoescape and are served with a restrictive CSP. React
  escapes by default and no `dangerouslySetInnerHTML` is used.
* **File access**: screenshot names must match `shot_NNNN.jpg`. Experiment file names are pattern-checked,
  and there is no arbitrary filesystem access.
* **WebSocket**: origin check against the CORS allowlist or same host.
* **Containers**: non-root `pwuser`, `no-new-privileges`, and the lab is reachable only on the internal
  compose network.

## Authentication-ready architecture

The API currently has no user authentication. It is meant to run on `127.0.0.1` (the compose file binds to
`127.0.0.1` only). To expose it on a network, put it behind an authenticating reverse proxy or add a FastAPI
dependency on the routers. All routers are mounted in one place (`app/main.py`).

## Known limitations

* DNS-rebinding protection rests on re-resolution in AutoSecAgent. Chromium resolves DNS independently, so a
  rebinding attack with a sub-second TTL could still race the two lookups. Lab and authorized hosts should be
  trusted infrastructure.
* The rate limiter is in-memory, per process.
