"""The assessor's decisions, applied to a run before the report is written.

A review changes wording and ratings, removes false positives or accepted
risks (with a reason, listed in the report) and records evidence for CIS
controls that AWS APIs cannot decide. Nothing is removed silently.
"""

from __future__ import annotations

import copy

from awsassess.core import SEVERITIES

_TEXT = ("title", "description", "impact", "recommendation")
_CONFIRMED = {"sg-admin": "active-open-ports", "sg-all": "active-open-ports"}


def key(finding: dict) -> str:
    return f"{finding['check']}:{finding['severity']}"


def add_context(findings: list[dict], environment: str = "", data_held: str = "") -> None:
    """Ties generic wording to this client and to what testing confirmed."""
    seen = {f["check"] for f in findings}
    for finding in findings:
        extra = []
        partner = _CONFIRMED.get(finding["check"])
        if partner in seen:
            extra.append("Active testing reached sensitive ports on this account from the internet.")
        if finding["severity"] in ("Critical", "High") and (environment or data_held):
            where = f"This affects the {environment} environment" if environment else "This affects an environment"
            extra.append(where + (f", which holds {data_held}." if data_held else "."))
        if extra:
            finding["impact"] = " ".join([finding.get("impact", ""), *extra]).strip()


def validate(edits: dict, attestations: dict) -> None:
    """Catches mistakes in review files before a long run."""
    for name, change in edits.items():
        if change.get("include") is False and not str(change.get("reason", "")).strip():
            raise ValueError(f"give a reason for leaving out: {name}")
        if change.get("severity") and change["severity"] not in SEVERITIES:
            raise ValueError(f"unknown severity: {change['severity']}")
    for number, note in attestations.items():
        if not str(note.get("by", "")).strip() or not str(note.get("evidence", "")).strip():
            raise ValueError(f"attestation {number} needs 'by' and 'evidence'")


def apply(result: dict, edits: dict) -> dict:
    """A copy of `result` with the edits, keyed as `key` gives them."""
    result = copy.deepcopy(result)
    kept, excluded = [], list(result.get("excluded", []))
    for finding in result["findings"]:
        change = edits.get(key(finding)) or {}
        if change.get("include") is False:
            reason = str(change.get("reason", "")).strip()
            if not reason:
                raise ValueError(f"give a reason for leaving out: {finding['title']}")
            excluded.append({"title": finding["title"], "severity": finding["severity"], "reason": reason})
            continue
        severity = change.get("severity")
        if severity:
            if severity not in SEVERITIES:
                raise ValueError(f"unknown severity: {severity}")
            finding["severity"] = severity
        for name in _TEXT:
            if str(change.get(name, "")).strip():
                finding[name] = str(change[name]).strip()
        kept.append(finding)
    kept.sort(key=lambda f: SEVERITIES.index(f["severity"]))
    result["findings"], result["excluded"] = kept, excluded
    result["counts"] = {s: sum(f["severity"] == s for f in kept) for s in SEVERITIES}
    return result


def attest(cis_result: dict, attestations: dict) -> dict:
    """Records evidence a person has seen. MANUAL controls, and the alerting controls
    5.1 to 5.15 (a SIEM may do the alerting), can be passed this way."""
    validate({}, attestations)
    cis_result = copy.deepcopy(cis_result)
    results = {r["id"]: r for r in cis_result["results"]}
    for number, note in attestations.items():
        item = results.get(number)
        alerting = number.startswith("5.") and number != "5.16"
        if item is None or not (item["status"] == "MANUAL" or alerting and item["status"] == "FAIL"):
            why = "it did not run" if item is None else f"its result is {item['status']}"
            cis_result.setdefault("not_checked", []).append(f"attestation for {number} not applied: {why}")
            continue
        item["detail"] = (f"Attested by {str(note['by']).strip()}, not verified by the tool: "
                          f"{str(note['evidence']).strip()} (tool result: {item['status']}. {item['detail']})")
        item["status"], item["attested"] = "PASS", True
    return cis_result
