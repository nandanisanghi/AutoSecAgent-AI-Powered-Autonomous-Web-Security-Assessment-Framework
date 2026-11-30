# Assessment methodology

## Workflow

1. **Authorization and scope**: the user confirms authorization. The target is normalized, resolved and
   checked against the server allowlist and the SSRF rules. The scope (hosts, ports, path prefixes,
   exclusions, resolved IPs) is stored.
2. **Reconnaissance** (Module B): an isolated Chromium context loads the target. Each navigation records
   status, headers, Set-Cookie, cookie attributes (never values), title, DOM summary (forms, inputs, links,
   buttons, scripts, iframes, comments, meta), technologies (header/script/cookie/meta fingerprints), auth
   heuristic, redirect chain, console and network errors, and a screenshot. Links are added to the endpoint
   frontier only if they are in scope.
3. **Decision loop** (Modules D/E): see [MDP_FORMALIZATION.md](MDP_FORMALIZATION.md).
4. **Testing** (Module F): passive analyses on observed responses, plus benign probes in the `standard` and
   `thorough` profiles.
5. **Verification**: findings are re-observed in independent requests:
   * header, disclosure and source findings via `revisit_page` (a fresh HTTP request) or detection on a
     second page;
   * reflection and SQL-error findings by repeating the probe (a new random marker for reflection);
   * a failed re-check sets R = 0 and can downgrade the finding.
6. **Scoring**: deviation (Module G) and confidence (Module H).
7. **Reporting**: PDF, HTML and JSON.

## Checks

| Check | Category | Method | Max status |
|---|---|---|---|
| Missing CSP / XFO / XCTO / Referrer-Policy / Permissions-Policy / HSTS | Security misconfiguration | header inspection (HTML responses; HSTS only on HTTPS) | verified |
| Cookie without HttpOnly / Secure / SameSite | Insecure cookies | Set-Cookie parsing | verified |
| Server/X-Powered-By version, stack trace, debug page, directory listing | Information disclosure | header + body patterns | verified |
| Secrets in source (AWS key, private key, API-key patterns), sensitive comments, internal IPs | Sensitive information exposure | regex on page source / DOM comments (secrets masked in evidence) | verified |
| Plain HTTP, password form over HTTP, mixed content | Transport | scheme / form action / resource URLs | verified |
| Untrusted TLS certificate (self-signed, expired, wrong host), outdated protocol (< TLS 1.2) | Transport | one TLS handshake per HTTPS origin with system trust store and host-name check | likely |
| Password via GET, password autocomplete, POST form without CSRF token | Insecure forms | static form analysis | likely (indicators) |
| Unencoded reflection | Reflected input / XSS indicator | non-executing marker tag `<asx-TOKEN>` | verified |
| Encoded reflection | informational | same probe | likely |
| SQL error disclosure | Injection indicator | baseline vs single-quote probe + deviation score | verified |
| Admin route without auth | Broken access control indicator | unauthenticated GET, login/deny heuristics | likely (needs manual confirmation) |
| Agent-directed text in page | informational | pattern match | likely |
| Lower-privileged role can access privileged resource | Broken access control | role-differential comparison with authorized test accounts | verified |

## Role-based access control (authorized test accounts)

Optional. The user supplies one higher- and one lower-privileged **test** account (role name, username,
password, login form URL). Then:

1. `role_login`: each account signs in **exactly once** in its own isolated browser context (POST to the
   login URL, which must be in scope). Success requires a non-error status, a session cookie and no
   "invalid credentials" text. A failed login is recorded, never retried.
2. The links on each account's landing page are recorded per role. Logout and delete-like links are ignored.
3. `role_access_check`: every resource linked for the higher role **but not** for the lower role is
   requested as the higher role, the lower role and anonymously (GET only).
4. A finding is raised when the higher and lower roles both receive the resource, with similar content
   (response deviation <= 0.35), while the anonymous session is denied. That pattern means authentication is
   enforced but role authorization is not. A repeated request as the lower role verifies it.
5. Outcomes per resource are recorded as `violation`, `enforced`, `no violation` or
   `not privileged for high role`.

Passwords are kept only in server memory for the duration of the run (see [SECURITY.md](SECURITY.md)).

**Detection vs verification.** A detector produces a candidate with D (consistency), E (evidence quality)
and R (0.5 = observed once). Only independent re-observation sets R = 1. A finding is `verified` only if
confidence ≥ 0.8 **and** R = 1. Indicator-type checks are capped at `likely`, so a heuristic can never be
reported as a confirmed vulnerability.

## Response deviation

`compute_deviation(baseline, observed)` returns a score in [0, 1]. It is the weighted mean of: status change
(1 if the status class changed, 0.5 if only the code changed), header-set Jaccard distance (volatile headers
ignored), relative content-length difference, DOM tag-histogram distance, new error indicators (SQL dialects,
stack traces, debug pages), redirect change, cookie-name change, and validation-message change. Each
component and a human-readable summary are stored as evidence.

## Information gain

An explainable approximation: for each element kind (endpoints, forms, inputs, technologies, findings), the
fraction that is new after the action, averaged over the kinds that exist. It is **not** Shannon entropy.

## Safety constraints

No destructive payloads, no credential attacks, no brute force, no DoS (budgets and delays), no shell
execution, no persistence, lateral movement or privilege escalation. See [SECURITY.md](SECURITY.md).

## HTTPS targets

* By default the browser verifies certificates. A target with an untrusted certificate makes the run **fail**
  with an explicit `TLS certificate error`; it is never reported as completed.
* For the **local lab only**, `accept_self_signed_tls` lets the browser continue. The certificate is still
  reported (`untrusted_tls_certificate`, low severity on lab hosts, high elsewhere).
* HTTPS-specific checks: missing HSTS, mixed content, cookies without `Secure` (medium for session cookies),
  certificate trust and negotiated protocol. HTTP-only checks (plain HTTP, password form over HTTP) do not fire.
* Sub-resources on other origins or ports, such as a mixed-content image on `http://…:8090`, are blocked by
  scope and recorded.
