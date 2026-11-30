"""Catalog of security checks: metadata, OWASP mapping and remediation."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CheckInfo:
    check_id: str
    title: str
    category: str
    owasp: str
    cwe: str
    remediation: str
    cap_status: str | None = None  # maximum verification status this check can claim


A05 = "A05:2021 Security Misconfiguration"
A02 = "A02:2021 Cryptographic Failures"
A03 = "A03:2021 Injection"
A01 = "A01:2021 Broken Access Control"
A04 = "A04:2021 Insecure Design"
A07 = "A07:2021 Identification and Authentication Failures"

CATALOG: dict[str, CheckInfo] = {c.check_id: c for c in [
    CheckInfo("missing_csp", "Missing Content-Security-Policy header", "Missing security headers", A05, "CWE-693",
              "Define a restrictive Content-Security-Policy (e.g. default-src 'self'; object-src 'none'; frame-ancestors 'none') and remove unsafe-inline where possible."),
    CheckInfo("missing_xfo", "Missing clickjacking protection (X-Frame-Options / frame-ancestors)", "Missing security headers", A05, "CWE-1021",
              "Send X-Frame-Options: DENY (or SAMEORIGIN) or a CSP frame-ancestors directive."),
    CheckInfo("missing_xcto", "Missing X-Content-Type-Options: nosniff", "Missing security headers", A05, "CWE-693",
              "Send X-Content-Type-Options: nosniff on all responses."),
    CheckInfo("missing_referrer_policy", "Missing Referrer-Policy header", "Missing security headers", A05, "CWE-200",
              "Send Referrer-Policy: strict-origin-when-cross-origin (or stricter)."),
    CheckInfo("missing_permissions_policy", "Missing Permissions-Policy header", "Missing security headers", A05, "CWE-693",
              "Send a Permissions-Policy that disables unused browser features (camera, microphone, geolocation...)."),
    CheckInfo("missing_hsts", "Missing HTTP Strict-Transport-Security", "Weak transport configuration", A02, "CWE-319",
              "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses."),
    CheckInfo("cookie_no_httponly", "Cookie set without HttpOnly", "Insecure cookie attributes", A05, "CWE-1004",
              "Set the HttpOnly attribute on session and authentication cookies."),
    CheckInfo("cookie_no_secure", "Cookie set without Secure", "Insecure cookie attributes", A02, "CWE-614",
              "Set the Secure attribute and serve the application over HTTPS only."),
    CheckInfo("cookie_no_samesite", "Cookie set without SameSite", "Insecure cookie attributes", A01, "CWE-1275",
              "Set SameSite=Lax (or Strict) on session cookies."),
    CheckInfo("server_version_disclosure", "Server software version disclosed in headers", "Information disclosure", A05, "CWE-200",
              "Remove or genericise Server / X-Powered-By headers and version strings."),
    CheckInfo("error_disclosure", "Verbose error or stack trace disclosed", "Information disclosure", A05, "CWE-209",
              "Disable debug mode in production and return generic error pages; log details server-side."),
    CheckInfo("directory_listing", "Directory listing enabled", "Information disclosure", A05, "CWE-548",
              "Disable automatic directory indexes on the web server."),
    CheckInfo("sensitive_comment", "Sensitive information in HTML comments", "Sensitive information exposure", A05, "CWE-615",
              "Strip developer comments from production HTML; never place credentials or internal notes in client-side code."),
    CheckInfo("secret_in_source", "Secret-like value exposed in page source", "Sensitive information exposure", A02, "CWE-798",
              "Remove secrets from client-delivered code, rotate any exposed credential, and load secrets server-side only."),
    CheckInfo("internal_ip_disclosure", "Internal IP address disclosed", "Information disclosure", A05, "CWE-200",
              "Avoid exposing internal addressing in responses."),
    CheckInfo("untrusted_tls_certificate", "TLS certificate is not trusted", "Weak transport configuration", A02, "CWE-295",
              "Serve a certificate issued by a trusted CA that matches the host name and is within its validity period; automate renewal."),
    CheckInfo("weak_tls_protocol", "Outdated TLS protocol negotiated", "Weak transport configuration", A02, "CWE-326",
              "Disable TLS 1.0/1.1 (and SSL); allow only TLS 1.2 and 1.3 with modern cipher suites."),
    CheckInfo("mixed_content", "Mixed content: HTTPS page loads HTTP resources", "Mixed content", A02, "CWE-319",
              "Load every sub-resource over HTTPS; add CSP upgrade-insecure-requests."),
    CheckInfo("plaintext_http", "Application served over unencrypted HTTP", "Weak transport configuration", A02, "CWE-319",
              "Serve the application only over HTTPS and redirect HTTP to HTTPS."),
    CheckInfo("password_over_http", "Credential form submits over unencrypted HTTP", "Weak transport configuration", A02, "CWE-319",
              "Serve login pages and their form targets over HTTPS only."),
    CheckInfo("password_in_get", "Password field submitted with GET", "Insecure form configuration", A04, "CWE-598",
              "Submit credential forms with POST so secrets do not appear in URLs, logs or history."),
    CheckInfo("password_autocomplete", "Password field allows autocomplete", "Insecure form configuration", A07, "CWE-522",
              "Use autocomplete=\"current-password\"/\"new-password\" deliberately; avoid enabling autofill on shared-device flows.",
              cap_status="likely"),
    CheckInfo("missing_csrf_token", "State-changing form without an anti-CSRF token", "Insecure form configuration", A01, "CWE-352",
              "Add a per-session anti-CSRF token to POST forms and validate it server-side (plus SameSite cookies).",
              cap_status="likely"),
    CheckInfo("reflected_input", "Unencoded reflection of user input (potential XSS)", "Reflected input handling", A03, "CWE-79",
              "Context-aware output encoding for all user-controlled data; add a strict CSP as defence in depth."),
    CheckInfo("reflected_input_encoded", "User input reflected (encoded)", "Reflected input handling", A03, "CWE-79",
              "Input is reflected but HTML-encoded; keep context-aware encoding consistent across all sinks.",
              cap_status="likely"),
    CheckInfo("sql_error_disclosure", "Database error disclosed on malformed input (potential SQL injection)", "SQL error disclosure", A03, "CWE-89",
              "Use parameterised queries everywhere and suppress database error messages in responses."),
    CheckInfo("unauthenticated_admin", "Administrative route accessible without authentication", "Broken access control indicators", A01, "CWE-284",
              "Enforce server-side authorisation on every administrative route; deny by default.",
              cap_status="likely"),
    CheckInfo("role_access_violation", "Lower-privileged role can access a privileged resource", "Broken access control indicators", A01, "CWE-285",
              "Enforce role/permission checks server-side on every privileged route (not only an authenticated-session check); deny by default and add authorization tests per role."),
    CheckInfo("prompt_injection_content", "Page contains instructions aimed at AI agents", "Information disclosure", A04, "CWE-1427",
              "Informational: the page contains text that tries to instruct automated/LLM agents. AutoSecAgent treated it as untrusted data.",
              cap_status="likely"),
]}

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
