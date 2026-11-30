"""Module B helpers: technology fingerprinting and authentication-state hints."""
from __future__ import annotations

import re
from typing import Any

TECH_SIGNATURES: list[tuple[str, str, re.Pattern[str]]] = [
    ("header", "server", re.compile(r"(nginx|apache|iis|uvicorn|gunicorn|werkzeug|caddy|express|jetty|tomcat)", re.I)),
    ("header", "x-powered-by", re.compile(r"(php|express|asp\.net|next\.js|servlet)", re.I)),
    ("script", "", re.compile(r"(jquery|react|vue|angular|bootstrap|lodash|htmx|alpine)", re.I)),
    ("cookie", "", re.compile(r"(PHPSESSID|JSESSIONID|ASP\.NET_SessionId|csrftoken|laravel_session|connect\.sid)", re.I)),
]


def detect_technologies(headers: dict[str, str], dom: dict[str, Any], set_cookie: list[str]) -> list[str]:
    found: set[str] = set()
    h = {k.lower(): v for k, v in headers.items()}
    for kind, name, pat in TECH_SIGNATURES:
        if kind == "header" and name in h:
            for m in pat.finditer(h[name]):
                found.add(m.group(1).lower())
        elif kind == "script":
            for s in dom.get("scripts", []):
                for m in pat.finditer(s):
                    found.add(m.group(1).lower())
        elif kind == "cookie":
            for c in set_cookie:
                m = pat.search(c.split("=", 1)[0])
                if m:
                    found.add(f"cookie:{m.group(1)}")
    gen = (dom.get("meta") or {}).get("generator")
    if gen:
        found.add(f"generator:{gen[:40]}")
    return sorted(found)


def looks_authenticated(dom: dict[str, Any]) -> bool:
    return bool(dom.get("has_logout"))


def dom_summary(dom: dict[str, Any]) -> dict[str, Any]:
    return {
        "title": dom.get("title"),
        "forms": len(dom.get("forms", [])),
        "inputs": sum(len(f.get("inputs", [])) for f in dom.get("forms", [])),
        "links": len(dom.get("links", [])),
        "buttons": len(dom.get("buttons", [])),
        "scripts": len(dom.get("scripts", [])),
        "inline_scripts": dom.get("inline_scripts", 0),
        "iframes": dom.get("iframes", 0),
        "comments": len(dom.get("comments", [])),
        "elements": dom.get("element_count", 0),
        "meta": dom.get("meta", {}),
    }
