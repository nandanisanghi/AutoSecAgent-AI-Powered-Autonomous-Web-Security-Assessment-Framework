"""Module G: Response deviation and information analysis.

The deviation score compares a *baseline* response (benign input) with an
*observed* response (probe input) across explainable components, each in
[0, 1], combined with normalized weights:

    deviation = sum_i w_i * d_i / sum_i w_i

Components: status, headers, content length, DOM structure, error indicators,
redirects, cookies and validation messages. This is a heuristic distance, not a
statistical test; it is used as one signal for confidence, never on its own.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

VOLATILE_HEADERS = {"date", "content-length", "etag", "last-modified", "expires", "age", "x-request-id", "set-cookie", "server-timing"}

ERROR_PATTERNS: dict[str, re.Pattern[str]] = {
    "sql_syntax": re.compile(r"(you have an error in your sql syntax|sql syntax.*?error|syntax error at or near|unterminated quoted string|unclosed quotation mark|quoted string not properly terminated)", re.I),
    "sqlite": re.compile(r"(sqlite3?\.OperationalError|SQLite error|near \".*?\": syntax error|SQLITE_ERROR)", re.I),
    "mysql": re.compile(r"(mysql_fetch|mysqli?_|MySQLSyntaxErrorException|com\.mysql\.jdbc)", re.I),
    "postgres": re.compile(r"(PG::SyntaxError|psycopg2?\.errors|PostgreSQL.*?ERROR)", re.I),
    "oracle": re.compile(r"\bORA-\d{5}\b"),
    "mssql": re.compile(r"(Microsoft OLE DB Provider for SQL Server|SQLServer JDBC Driver|System\.Data\.SqlClient)", re.I),
    "odbc": re.compile(r"(ODBC (SQL Server )?Driver|SQLSTATE\[)", re.I),
    "stack_trace": re.compile(r"(Traceback \(most recent call last\)|at [a-zA-Z0-9_.$]+\([A-Za-z0-9_]+\.java:\d+\)|Exception in thread|Stack trace:|\bat .*?\.cs:line \d+)", re.I),
    "debug_page": re.compile(r"(Werkzeug Debugger|Whoops! There was an error|DEBUG = True|Django Version:|Laravel.*?Exception)", re.I),
}

SQL_ERROR_KEYS = {"sql_syntax", "sqlite", "mysql", "postgres", "oracle", "mssql", "odbc"}

VALIDATION_PATTERN = re.compile(r"(invalid|is required|must be|not allowed|please enter|too long|too short)", re.I)
TAG_PATTERN = re.compile(r"<\s*([a-zA-Z][a-zA-Z0-9-]*)")

DEFAULT_DEVIATION_WEIGHTS = {
    "status": 0.20,
    "headers": 0.05,
    "length": 0.15,
    "dom": 0.15,
    "errors": 0.30,
    "redirect": 0.05,
    "cookies": 0.05,
    "validation": 0.05,
}


def error_indicators(text: str) -> set[str]:
    return {k for k, p in ERROR_PATTERNS.items() if p.search(text or "")}


@dataclass
class ResponseProfile:
    status: int | None
    headers: dict[str, str]
    length: int
    tags: Counter
    errors: set[str]
    redirect: str | None
    cookie_names: set[str]
    validation_messages: set[str]
    body: str = field(repr=False, default="")

    @classmethod
    def build(cls, status: int | None, headers: dict[str, str], body: str, set_cookie: list[str] | None = None,
              redirect: str | None = None) -> "ResponseProfile":
        body = body or ""
        return cls(
            status=status,
            headers={k.lower(): v for k, v in (headers or {}).items()},
            length=len(body),
            tags=Counter(t.lower() for t in TAG_PATTERN.findall(body[:200_000])),
            errors=error_indicators(body),
            redirect=redirect,
            cookie_names={c.split("=", 1)[0].strip() for c in (set_cookie or []) if "=" in c},
            validation_messages={m.lower() for m in VALIDATION_PATTERN.findall(body[:100_000])},
            body=body,
        )


@dataclass
class DeviationResult:
    score: float
    components: dict[str, float]
    summary: list[str]
    new_errors: set[str]

    def to_dict(self) -> dict[str, Any]:
        return {"score": round(self.score, 4), "components": {k: round(v, 4) for k, v in self.components.items()},
                "summary": self.summary, "new_errors": sorted(self.new_errors)}


def _jaccard_distance(a: set, b: set) -> float:
    if not a and not b:
        return 0.0
    return 1.0 - len(a & b) / len(a | b)


def _counter_distance(a: Counter, b: Counter) -> float:
    keys = set(a) | set(b)
    if not keys:
        return 0.0
    diff = sum(abs(a[k] - b[k]) for k in keys)
    total = sum(a[k] + b[k] for k in keys)
    return diff / total if total else 0.0


def compute_deviation(baseline: ResponseProfile, observed: ResponseProfile,
                      weights: dict[str, float] | None = None) -> DeviationResult:
    w = dict(DEFAULT_DEVIATION_WEIGHTS)
    if weights:
        w.update({k: max(0.0, float(v)) for k, v in weights.items() if k in w})
    total_w = sum(w.values()) or 1.0
    summary: list[str] = []
    comp: dict[str, float] = {}

    if baseline.status == observed.status:
        comp["status"] = 0.0
    elif baseline.status and observed.status and baseline.status // 100 == observed.status // 100:
        comp["status"] = 0.5
        summary.append(f"Status changed {baseline.status} -> {observed.status}")
    else:
        comp["status"] = 1.0
        summary.append(f"Status class changed {baseline.status} -> {observed.status}")

    hb = {k for k in baseline.headers if k not in VOLATILE_HEADERS}
    ho = {k for k in observed.headers if k not in VOLATILE_HEADERS}
    comp["headers"] = _jaccard_distance(hb, ho)
    if comp["headers"] > 0:
        summary.append(f"Header set differs (+{sorted(ho - hb)[:5]} -{sorted(hb - ho)[:5]})")

    mx = max(baseline.length, observed.length)
    comp["length"] = abs(baseline.length - observed.length) / mx if mx else 0.0
    if comp["length"] > 0.1:
        summary.append(f"Content length {baseline.length} -> {observed.length}")

    comp["dom"] = _counter_distance(baseline.tags, observed.tags)
    if comp["dom"] > 0.1:
        summary.append(f"DOM structure distance {comp['dom']:.2f}")

    new_errors = observed.errors - baseline.errors
    comp["errors"] = 1.0 if new_errors else 0.0
    if new_errors:
        summary.append(f"New error indicators: {', '.join(sorted(new_errors))}")

    comp["redirect"] = 0.0 if baseline.redirect == observed.redirect else 1.0
    if comp["redirect"]:
        summary.append(f"Redirect changed {baseline.redirect} -> {observed.redirect}")

    comp["cookies"] = _jaccard_distance(baseline.cookie_names, observed.cookie_names)
    comp["validation"] = _jaccard_distance(baseline.validation_messages, observed.validation_messages)
    if comp["validation"] > 0:
        summary.append("Form validation messages changed")

    score = sum(w[k] * comp[k] for k in w) / total_w
    return DeviationResult(score=min(1.0, max(0.0, score)), components=comp, summary=summary, new_errors=new_errors)


def information_gain(known_before: dict[str, int], known_after: dict[str, int]) -> float:
    """Explainable information-gain *approximation* (not entropy).

    Fraction of newly discovered application elements (endpoints, forms,
    inputs, technologies, findings) relative to everything known afterwards,
    averaged over element kinds that exist.
    """
    ratios = []
    for kind, after in known_after.items():
        before = known_before.get(kind, 0)
        if after <= 0:
            continue
        ratios.append(max(0, after - before) / after)
    return sum(ratios) / len(ratios) if ratios else 0.0
