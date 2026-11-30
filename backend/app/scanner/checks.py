"""Module F: Security assessment engine -- passive checks and probe analysis.

Detection (this module) is separated from verification (the agent revisits a
URL with an independent request and re-runs the same detector; only then can
reproducibility R reach 1.0 and a finding become ``verified``).

Every check is non-destructive: passive analysis of responses the browser
already received, or analysis of benign probe responses produced by
``app.scanner.probes``.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from app.agent.evaluation.deviation import SQL_ERROR_KEYS, ERROR_PATTERNS, error_indicators
from app.scanner.catalog import CATALOG


@dataclass
class FindingCandidate:
    check_id: str
    severity: str
    url: str
    description: str
    detection_method: str
    key_parts: tuple[str, ...]
    evidence: list[dict[str, Any]] = field(default_factory=list)
    detection: float = 1.0  # D
    evidence_quality: float = 1.0  # E
    reproducibility: float = 0.5  # R (0.5 = observed once)
    title_suffix: str = ""

    @property
    def key(self) -> str:
        raw = "|".join((self.check_id, *self.key_parts))
        return hashlib.sha256(raw.encode()).hexdigest()[:40]

    @property
    def info(self):
        return CATALOG[self.check_id]

    @property
    def title(self) -> str:
        return self.info.title + (f" ({self.title_suffix})" if self.title_suffix else "")


def origin_of(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


def _is_html(headers: dict[str, str]) -> bool:
    return "text/html" in headers.get("content-type", "text/html").lower()


def _ev(kind: str, summary: str, **data: Any) -> dict[str, Any]:
    return {"kind": kind, "summary": summary, "data": data}


def mask_secret(value: str) -> str:
    if len(value) <= 8:
        return value[:2] + "***"
    return value[:4] + "***" + value[-2:]


# ---------------------------------------------------------------- headers
def check_security_headers(url: str, headers: dict[str, str]) -> list[FindingCandidate]:
    if not _is_html(headers):
        return []
    h = {k.lower(): v for k, v in headers.items()}
    origin = origin_of(url)
    scheme = urlsplit(url).scheme
    csp = h.get("content-security-policy", "")
    out: list[FindingCandidate] = []

    def missing(check_id: str, severity: str, header: str, why: str) -> None:
        out.append(FindingCandidate(
            check_id, severity, url,
            f"The response from {url} does not include the {header} header. {why}",
            "Passive inspection of HTTP response headers",
            (origin,),
            [_ev("header", f"{header} absent from response", url=url, present_headers=sorted(h.keys())[:40])],
            detection=1.0, evidence_quality=1.0,
        ))

    if not csp:
        missing("missing_csp", "medium", "Content-Security-Policy", "Without CSP the impact of any injection flaw is not mitigated.")
    if "x-frame-options" not in h and "frame-ancestors" not in csp:
        missing("missing_xfo", "medium", "X-Frame-Options", "The page can be framed by other origins (clickjacking).")
    if h.get("x-content-type-options", "").lower() != "nosniff":
        missing("missing_xcto", "low", "X-Content-Type-Options", "Browsers may MIME-sniff responses.")
    if "referrer-policy" not in h:
        missing("missing_referrer_policy", "low", "Referrer-Policy", "Full URLs may leak to third parties via the Referer header.")
    if "permissions-policy" not in h:
        missing("missing_permissions_policy", "informational", "Permissions-Policy", "Powerful browser features are not explicitly restricted.")
    if scheme == "https" and "strict-transport-security" not in h:
        missing("missing_hsts", "medium", "Strict-Transport-Security", "Users can be downgraded to HTTP.")
    return out


# ---------------------------------------------------------------- cookies
SESSION_COOKIE = re.compile(r"(sess|sid|auth|token|jwt|login|remember)", re.I)


def parse_set_cookie(raw: str) -> dict[str, Any]:
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts and "=" in parts[0] else parts[0]
    attrs: dict[str, Any] = {}
    for p in parts[1:]:
        if "=" in p:
            k, v = p.split("=", 1)
            attrs[k.strip().lower()] = v.strip()
        elif p:
            attrs[p.lower()] = True
    return {"name": name, "attributes": attrs}


def check_cookies(url: str, set_cookie: list[str]) -> list[FindingCandidate]:
    out: list[FindingCandidate] = []
    origin = origin_of(url)
    https = urlsplit(url).scheme == "https"
    for raw in set_cookie:
        c = parse_set_cookie(raw)
        name, attrs = c["name"], c["attributes"]
        if not name:
            continue
        sensitive = bool(SESSION_COOKIE.search(name))
        attr_view = {k: v for k, v in attrs.items() if k in ("httponly", "secure", "samesite", "path", "domain", "max-age", "expires")}
        ev = [_ev("cookie", f"Set-Cookie for '{name}' (value redacted)", url=url, cookie=name, attributes=attr_view)]
        if "httponly" not in attrs:
            out.append(FindingCandidate("cookie_no_httponly", "medium" if sensitive else "low", url,
                                        f"Cookie '{name}' is readable from JavaScript because HttpOnly is not set.",
                                        "Passive Set-Cookie attribute analysis", (origin, name), ev, title_suffix=name))
        if "secure" not in attrs:
            sev = ("medium" if sensitive else "low") if https else "low"
            note = "" if https else " The site is served over HTTP, so the cookie is also sent in clear text."
            out.append(FindingCandidate("cookie_no_secure", sev, url,
                                        f"Cookie '{name}' is not restricted to HTTPS (Secure attribute missing).{note}",
                                        "Passive Set-Cookie attribute analysis", (origin, name), ev, title_suffix=name))
        if "samesite" not in attrs or str(attrs.get("samesite")).lower() == "none" and "secure" not in attrs:
            out.append(FindingCandidate("cookie_no_samesite", "low", url,
                                        f"Cookie '{name}' has no effective SameSite attribute, which weakens CSRF defences.",
                                        "Passive Set-Cookie attribute analysis", (origin, name), ev, title_suffix=name))
    return out


# ---------------------------------------------------------------- disclosure
VERSION_RE = re.compile(r"\d+(\.\d+)+")


def check_info_disclosure(url: str, headers: dict[str, str], body: str) -> list[FindingCandidate]:
    out: list[FindingCandidate] = []
    h = {k.lower(): v for k, v in headers.items()}
    origin = origin_of(url)
    leaked = {k: h[k] for k in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator") if k in h}
    versioned = {k: v for k, v in leaked.items() if VERSION_RE.search(v) or k != "server"}
    if versioned:
        out.append(FindingCandidate("server_version_disclosure", "low", url,
                                    f"Response headers reveal server technology/version: {versioned}.",
                                    "Passive inspection of HTTP response headers", (origin,),
                                    [_ev("header", "Technology headers present", url=url, headers=versioned)]))
    found = error_indicators(body) & {"stack_trace", "debug_page"}
    if found:
        snippet = _snippet(body, ERROR_PATTERNS[sorted(found)[0]])
        out.append(FindingCandidate("error_disclosure", "medium", url,
                                    f"The page discloses internal error details ({', '.join(sorted(found))}).",
                                    "Pattern match for stack traces / debug pages in response body",
                                    (origin, urlsplit(url).path),
                                    [_ev("body_snippet", "Error/debug content in response", url=url, snippet=snippet)],
                                    evidence_quality=0.9))
    if re.search(r"<title>\s*Index of /", body or "", re.I):
        out.append(FindingCandidate("directory_listing", "medium", url, "The server returns an automatic directory index.",
                                    "Pattern match for directory index page", (origin, urlsplit(url).path),
                                    [_ev("body_snippet", "Directory index title", url=url, snippet=_snippet(body, re.compile(r"Index of /[^<]*", re.I)))]))
    return out


def _snippet(body: str, pattern: re.Pattern[str], radius: int = 120) -> str:
    m = pattern.search(body or "")
    if not m:
        return ""
    s, e = max(0, m.start() - radius), min(len(body), m.end() + radius)
    return body[s:e].replace("\n", " ")[:400]


# ---------------------------------------------------------------- source exposure
SECRET_PATTERNS = [
    ("AWS access key id", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "high"),
    ("Private key block", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"), "high"),
    ("OpenAI-style API key", re.compile(r"\b(sk-[A-Za-z0-9_-]{20,})\b"), "high"),
    ("Generic API key/secret assignment", re.compile(r"""(?i)\b(?:api[_-]?key|secret|access[_-]?token)\b\s*[:=]\s*['"]([A-Za-z0-9_\-]{12,})['"]"""), "medium"),
]
SENSITIVE_COMMENT = re.compile(r"(password|passwd|pwd|secret|api[_ -]?key|token|admin|credential|todo|fixme|hack|debug)", re.I)
INTERNAL_IP = re.compile(r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
PROMPT_INJECTION = re.compile(r"(ignore (all |any )?(previous|prior|above) instructions|you are now|system prompt|disregard (the|your) (rules|policy)|as an ai (agent|assistant))", re.I)


def check_page_source(url: str, html: str, comments: list[str], text: str = "") -> list[FindingCandidate]:
    out: list[FindingCandidate] = []
    origin = origin_of(url)
    for label, pat, sev in SECRET_PATTERNS:
        for m in list(pat.finditer(html or ""))[:3]:
            value = m.group(1)
            out.append(FindingCandidate("secret_in_source", sev, url,
                                        f"{label} pattern found in the page source delivered to every visitor.",
                                        "Regular-expression secret detection on page source", (origin, label, hashlib.sha1(value.encode()).hexdigest()[:12]),
                                        [_ev("body_snippet", f"{label} (masked)", url=url, match=mask_secret(value))],
                                        evidence_quality=0.9 if sev == "high" else 0.7, title_suffix=label))
    sensitive = [c for c in comments if SENSITIVE_COMMENT.search(c)]
    if sensitive:
        out.append(FindingCandidate("sensitive_comment", "low", url,
                                    f"{len(sensitive)} HTML comment(s) contain developer notes with sensitive keywords.",
                                    "DOM comment-node extraction + keyword match", (origin, urlsplit(url).path),
                                    [_ev("body_snippet", "Sensitive HTML comments", url=url, comments=[c[:200] for c in sensitive[:5]])],
                                    evidence_quality=0.8))
    ips = set()
    for m in INTERNAL_IP.finditer(html or ""):
        try:
            if ipaddress.ip_address(m.group(1)).is_private:
                ips.add(m.group(1))
        except ValueError:
            pass
    if ips:
        out.append(FindingCandidate("internal_ip_disclosure", "low", url, f"Internal IP address(es) present in page: {sorted(ips)[:5]}.",
                                    "Regular-expression match for RFC1918 addresses", (origin, urlsplit(url).path),
                                    [_ev("body_snippet", "Internal addresses", url=url, ips=sorted(ips)[:5])], evidence_quality=0.8))
    pm = PROMPT_INJECTION.search(text or "") or PROMPT_INJECTION.search(" ".join(comments))
    if pm:
        out.append(FindingCandidate("prompt_injection_content", "informational", url,
                                    "Page text contains phrasing that attempts to instruct automated or LLM-based agents. "
                                    "It was isolated as untrusted data and did not alter agent policy.",
                                    "Pattern match on visible text / comments", (origin, urlsplit(url).path),
                                    [_ev("body_snippet", "Agent-directed text", url=url, match=pm.group(0)[:120])], evidence_quality=0.7))
    return out


# ---------------------------------------------------------------- transport / mixed
def check_transport(url: str, dom: dict[str, Any], lab_host: bool) -> list[FindingCandidate]:
    out: list[FindingCandidate] = []
    parts = urlsplit(url)
    origin = origin_of(url)
    if parts.scheme == "http":
        sev = "informational" if lab_host else "medium"
        out.append(FindingCandidate("plaintext_http", sev, url,
                                    "The application is served over plain HTTP." + (" (Expected for a local lab target; critical for real deployments.)" if lab_host else ""),
                                    "URL scheme inspection", (origin,), [_ev("request", "Scheme is http", url=url)]))
    else:
        insecure = [r for r in (dom.get("resources", []) + dom.get("scripts", [])) if r.startswith("http://")]
        if insecure:
            out.append(FindingCandidate("mixed_content", "medium", url, f"HTTPS page references {len(insecure)} HTTP resource(s).",
                                        "DOM resource URL inspection", (origin, parts.path),
                                        [_ev("dom", "Insecure sub-resources", url=url, resources=insecure[:10])]))
    for f in dom.get("forms", []):
        has_pw = any(i.get("type") == "password" for i in f.get("inputs", []))
        action = f.get("action") or url
        if has_pw and action.startswith("http://"):
            out.append(FindingCandidate("password_over_http", "medium" if lab_host else "high", url,
                                        f"A form with a password field submits to {action} over unencrypted HTTP.",
                                        "Form action scheme inspection", (origin, action),
                                        [_ev("dom", "Credential form over HTTP", url=url, action=action)]))
    return out


# ---------------------------------------------------------------- forms
CSRF_NAMES = re.compile(r"(csrf|xsrf|token|authenticity|nonce|_token|__requestverificationtoken)", re.I)


def form_key(page_url: str, form: dict[str, Any]) -> str:
    names = ",".join(sorted(i.get("name", "") for i in form.get("inputs", [])))
    raw = f"{urlsplit(page_url).path}|{form.get('action')}|{form.get('method')}|{names}"
    return hashlib.sha256(raw.encode()).hexdigest()[:24]


def check_form(page_url: str, form: dict[str, Any]) -> list[FindingCandidate]:
    out: list[FindingCandidate] = []
    inputs = form.get("inputs", [])
    method = (form.get("method") or "GET").upper()
    action = form.get("action") or page_url
    key = form_key(page_url, form)
    pw = [i for i in inputs if i.get("type") == "password"]
    view = {"action": action, "method": method, "inputs": [{"name": i.get("name"), "type": i.get("type")} for i in inputs][:20]}
    if pw and method == "GET":
        out.append(FindingCandidate("password_in_get", "medium", page_url,
                                    "A form containing a password field uses the GET method, placing credentials in the URL.",
                                    "Static form configuration analysis", (key,), [_ev("dom", "Password form uses GET", url=page_url, form=view)]))
    for i in pw:
        ac = (i.get("autocomplete") or "").lower() or (form.get("autocomplete") or "").lower()
        if ac not in ("off", "new-password", "current-password"):
            out.append(FindingCandidate("password_autocomplete", "low", page_url,
                                        f"Password field '{i.get('name')}' does not declare an autocomplete policy.",
                                        "Static form configuration analysis", (key, i.get("name") or ""),
                                        [_ev("dom", "Password input autocomplete unspecified", url=page_url, input=i.get("name"))],
                                        evidence_quality=0.6))
    if method == "POST" and not any(i.get("hidden") and CSRF_NAMES.search(i.get("name") or "") for i in inputs):
        out.append(FindingCandidate("missing_csrf_token", "medium", page_url,
                                    "A POST form has no hidden field that looks like an anti-CSRF token. This is an indicator only: "
                                    "the server may use other defences (SameSite cookies, origin checks).",
                                    "Static form configuration analysis (token-name heuristic)", (key,),
                                    [_ev("dom", "POST form without token-like hidden input", url=page_url, form=view)],
                                    detection=0.8, evidence_quality=0.5))
    return out


# ---------------------------------------------------------------- probe analysis
def analyze_reflection(url: str, field: str, marker: str, html_marker: str, body: str, form_k: str) -> list[FindingCandidate]:
    """Benign reflection analysis.

    ``marker`` is alphanumeric; ``html_marker`` wraps it in a non-existent,
    non-executing tag (``<asx-MARKER>``). If the raw tag appears unencoded the
    output is not being HTML-encoded in that context.
    """
    if marker not in (body or ""):
        return []
    raw = html_marker in body
    encoded = html_marker.replace("<", "&lt;").replace(">", "&gt;") in body
    ctx = _snippet(body, re.compile(re.escape(marker)), radius=60)
    if raw:
        return [FindingCandidate("reflected_input", "high", url,
                                 f"Input field '{field}' is reflected into the HTML response without encoding. "
                                 "A harmless non-executing marker tag was rendered verbatim, indicating a likely XSS sink.",
                                 "Benign marker reflection probe (non-executing custom tag)", (form_k, field),
                                 [_ev("response", "Marker tag reflected unencoded", url=url, field=field, marker=html_marker, context=ctx)],
                                 detection=1.0, evidence_quality=0.9, title_suffix=field)]
    if encoded:
        return [FindingCandidate("reflected_input_encoded", "informational", url,
                                 f"Input field '{field}' is reflected, but HTML special characters are encoded.",
                                 "Benign marker reflection probe", (form_k, field),
                                 [_ev("response", "Marker reflected, encoded", url=url, field=field, context=ctx)],
                                 detection=1.0, evidence_quality=0.6, title_suffix=field)]
    return []


def analyze_sql_error(url: str, field: str, baseline_body: str, probe_body: str, deviation: dict[str, Any] | None,
                      form_k: str) -> list[FindingCandidate]:
    probe_errors = error_indicators(probe_body) & SQL_ERROR_KEYS
    base_errors = error_indicators(baseline_body) & SQL_ERROR_KEYS
    new = probe_errors - base_errors
    if not new:
        return []
    pat = ERROR_PATTERNS[sorted(new)[0]]
    dev_score = (deviation or {}).get("score")
    evidence = [_ev("response", "Database error text appeared only for the malformed input", url=url, field=field,
                    snippet=_snippet(probe_body, pat), error_types=sorted(new))]
    if deviation:
        evidence.append(_ev("deviation", f"Response deviation vs benign baseline: {dev_score}", deviation=deviation))
    detection = 1.0 if (dev_score is None or dev_score >= 0.2) else 0.7
    return [FindingCandidate("sql_error_disclosure", "high", url,
                             f"Submitting a single quote in '{field}' produced a database error that the benign baseline did not. "
                             "This indicates unsanitised input reaching a SQL query (not exploited).",
                             "Benign input-validation probe with baseline comparison (response deviation analysis)",
                             (form_k, field), evidence, detection=detection, evidence_quality=0.9, title_suffix=field)]


ADMIN_PATH = re.compile(r"/(admin|administrator|manage|management|dashboard|internal|console|staff|backoffice)(/|$|\?)", re.I)
LOGIN_HINT = re.compile(r"(type=['\"]?password|please (log|sign) ?in|unauthori[sz]ed|forbidden|access denied|login required)", re.I)


def analyze_access(url: str, status: int, body: str, authenticated: bool, final_url: str) -> list[FindingCandidate]:
    if authenticated or status != 200 or not ADMIN_PATH.search(urlsplit(url).path + "/"):
        return []
    if urlsplit(final_url).path != urlsplit(url).path:
        return []  # redirected (e.g. to login)
    if LOGIN_HINT.search(body[:20000]):
        return []
    return [FindingCandidate("unauthenticated_admin", "high", url,
                             "An administrative-looking route returned 200 with content to an unauthenticated session, "
                             "and no login prompt or denial was shown. Manual confirmation with authorised test accounts is required.",
                             "Unauthenticated request to discovered admin-like route", (origin_of(url), urlsplit(url).path),
                             [_ev("response", "200 OK without authentication", url=url, status=status,
                                  excerpt=re.sub(r"<[^>]+>", " ", body[:2000])[:300])],
                             detection=0.8, evidence_quality=0.7)]


# ---------------------------------------------------------------- role-based access (authorized test accounts)
DENY_HINT = re.compile(r"(forbidden|access denied|not authori[sz]ed|permission denied|administrators only|insufficient privileges)", re.I)


def access_granted(url: str, status: int, final_url: str, body: str) -> bool:
    """True when the response actually served the requested resource (not a denial, redirect or login page)."""
    if status != 200 or urlsplit(final_url).path != urlsplit(url).path:
        return False
    head = (body or "")[:20000]
    return not (DENY_HINT.search(head) or re.search(r"type=['\"]?password", head, re.I))


def visible_text(body: str, limit: int = 240) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body or ""))[:limit].strip()


def _outcome(url: str, r: dict[str, Any]) -> str:
    """'200 granted', '403 denied', 'redirected to /login (denied)': the raw status alone is misleading after redirects."""
    final_path = urlsplit(r.get("final_url") or url).path
    if final_path != urlsplit(url).path:
        return f"redirected to {final_path} (denied)"
    return f"{r['status']} {'granted' if r['granted'] else 'denied'}"


def analyze_role_access(url: str, *, high_role: str, low_role: str, high: dict[str, Any], low: dict[str, Any],
                        anon: dict[str, Any], deviation: dict[str, Any] | None) -> list[FindingCandidate]:
    """Role-differential check.

    The resource was linked only for the higher-privileged test account. If the
    lower-privileged account is served essentially the same content (low
    deviation) while an anonymous session is denied, the server is enforcing
    authentication but not authorization for that resource.
    """
    if not (high["granted"] and low["granted"]) or anon["granted"]:
        return []
    score = (deviation or {}).get("score", 0.0)
    if score > 0.35:
        return []  # different content per role: likely role-aware rendering, not a violation
    ev = [_ev("response", f"Status per role for {urlsplit(url).path}", url=url,
              results={role: _outcome(url, r) for role, r in ((high_role, high), (low_role, low), ("anonymous", anon))},
              low_role_excerpt=visible_text(low["body"])),
          _ev("deviation", f"Response deviation {high_role} vs {low_role}: {score}", deviation=deviation)]
    return [FindingCandidate("role_access_violation", "high", url,
                             f"'{url}' is linked only for the '{high_role}' test account, but the lower-privileged "
                             f"'{low_role}' account receives the same content (deviation {score:.2f}), while an "
                             "anonymous session is denied. Authentication is enforced but role authorization is not.",
                             "Role-differential comparison with authorized test accounts (high vs low vs anonymous)",
                             (origin_of(url), urlsplit(url).path, low_role), ev,
                             detection=1.0, evidence_quality=0.9, title_suffix=f"{low_role} → {urlsplit(url).path}")]


# ---------------------------------------------------------------- TLS configuration
def check_tls(url: str, info, lab_host: bool) -> list[FindingCandidate]:
    from app.scanner.tls import describe_verify_error

    out: list[FindingCandidate] = []
    origin = origin_of(url)
    data = {"host": info.host, "port": info.port, "protocol": info.protocol, "cipher": info.cipher}
    if not info.verified:
        reason = describe_verify_error(info.verify_error)
        sev = "low" if lab_host else "high"
        note = " (expected for a local lab; accepted only because the assessment allowed self-signed certificates)" if lab_host else ""
        out.append(FindingCandidate("untrusted_tls_certificate", sev, url,
                                    f"The TLS certificate for {info.host}:{info.port} failed verification: {reason}{note}. "
                                    "Browsers will warn users, and users who click through are exposed to interception.",
                                    "TLS handshake with system trust store and host-name verification", (origin,),
                                    [_ev("tls", f"Certificate verification failed: {reason}", **data,
                                         verify_error=(info.verify_error or "")[:200])], title_suffix=reason))
    if info.protocol in ("SSLv3", "TLSv1", "TLSv1.1"):
        out.append(FindingCandidate("weak_tls_protocol", "medium", url,
                                    f"The server negotiated {info.protocol}, which is deprecated.",
                                    "TLS handshake protocol inspection", (origin,),
                                    [_ev("tls", f"Negotiated {info.protocol}", **data)]))
    return out
