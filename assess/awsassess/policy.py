"""Reading IAM and resource policy documents."""

from __future__ import annotations

import json
from urllib.parse import unquote


def as_list(value) -> list:
    return value if isinstance(value, list) else [] if value is None else [value]


def document(value) -> dict:
    """A policy document from the form an API returns it in: dict, JSON or URL-encoded JSON."""
    if not isinstance(value, str):
        return value or {}
    return json.loads(value if value.lstrip().startswith("{") else unquote(value))


def statements(value, effect: str = "Allow") -> list[dict]:
    return [s for s in as_list(document(value).get("Statement")) if s.get("Effect") == effect]


def open_to_anyone(value) -> bool:
    """An Allow statement for every principal with no condition narrowing it."""
    for statement in statements(value):
        principal = statement.get("Principal")
        if isinstance(principal, dict):
            principal = as_list(principal.get("AWS"))
        if "*" in as_list(principal) and not statement.get("Condition"):
            return True
    return False


def full_admin(value) -> bool:
    return any("*" in as_list(s.get("Action")) and "*" in as_list(s.get("Resource")) and not s.get("Condition")
               for s in statements(value))


def denies_http(value) -> bool:
    for statement in statements(value, "Deny"):
        actions = {a.lower() for a in as_list(statement.get("Action"))}
        secure = [str(v).lower() for operator, block in (statement.get("Condition") or {}).items()
                  if operator.lower().startswith("bool")
                  for key, values in block.items() if key.lower() == "aws:securetransport"
                  for v in as_list(values)]
        principal = statement.get("Principal")
        everyone = principal == "*" or (isinstance(principal, dict) and "*" in as_list(principal.get("AWS")))
        if everyone and "false" in secure and actions & {"*", "s3:*"}:
            return True
    return False
