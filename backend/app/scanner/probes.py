"""Whitelisted, benign probe payload generation.

The LLM never supplies payloads. Probe values come only from here:

* Reflection: an alphanumeric marker plus a non-existent, non-executing custom
  tag (``<asx-TOKEN>``). No script, no event handler, no JavaScript URL.
* SQL error disclosure: a benign baseline word and the same word with a single
  trailing quote. No boolean/union/time-based or stacked payloads.
"""
from __future__ import annotations

import random
import string
from typing import Any

BENIGN_BASELINE = "autosec"
SQL_PROBE = "autosec'"

DEFAULT_VALUES = {
    "email": "probe@example.invalid",
    "number": "1",
    "tel": "5550100",
    "url": "https://example.invalid/",
    "date": "2026-01-01",
    "password": "AutoSec-NotARealPassword-1",
    "search": "autosec",
}
SKIP_TYPES = {"submit", "button", "reset", "image", "file", "checkbox", "radio", "hidden"}


def reflection_payload(rng: random.Random) -> tuple[str, str, str]:
    token = "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(10))
    marker = f"asx{token}"
    html_marker = f"<asx-{token}>"
    return marker, html_marker, f"{marker}{html_marker}"


def testable_fields(form: dict[str, Any]) -> list[str]:
    return [i["name"] for i in form.get("inputs", [])
            if i.get("name") and (i.get("type") or "text") not in SKIP_TYPES and i.get("tag") != "button"]


def build_form_data(form: dict[str, Any], target_field: str, value: str) -> dict[str, str]:
    """Fill a form: benign defaults everywhere, the probe value in one field.

    Hidden fields keep their original value lengths unknown (values are not
    stored), so they are sent empty; this is acceptable for detection purposes.
    """
    data: dict[str, str] = {}
    for i in form.get("inputs", []):
        name = i.get("name")
        if not name:
            continue
        typ = (i.get("type") or "text").lower()
        if typ in ("submit", "button", "reset", "image", "file"):
            continue
        if name == target_field:
            data[name] = value
        elif typ in ("checkbox", "radio"):
            data[name] = "on"
        elif typ == "hidden":
            data[name] = ""
        else:
            data[name] = DEFAULT_VALUES.get(typ, BENIGN_BASELINE)
    return data
