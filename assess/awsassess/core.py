"""Shared pieces of the AWS assessment: API access, findings, severity.

Only list, describe and get calls are made. A call that fails is recorded, so a
missing permission shows up as "not checked" and never as a clean result.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field

from awsassess.evidence import redact

_CLIENTS = threading.RLock()  # creating clients from one session is not thread-safe

SEVERITIES = ("Critical", "High", "Medium", "Low")


@dataclass
class Finding:
    check: str
    severity: str
    title: str
    description: str
    recommendation: str
    resources: list[dict] = field(default_factory=list)
    proof: list[dict] = field(default_factory=list)
    impact: str = ""


class Context:
    def __init__(self, session):
        self.session = session
        self.findings: dict[str, Finding] = {}
        self.not_checked: list[str] = []
        self.account = ""
        self.failures = 0
        self.regions: list[str] = []
        self._clients: dict = {}
        self._cache: dict = {}
        self.calls: list[tuple] = []  # (service, operation, region, parameters, redacted response)
        self._lock = threading.RLock()
        self.record = True  # the CIS run needs no evidence
        self.logs: "Context | None" = None  # sign-in for a central logging account

    def client(self, service: str, region: str | None = None):
        key = (service, region)
        with _CLIENTS:
            if key not in self._clients:
                self._clients[key] = self.session.client(service, region_name=region)
            return self._clients[key]

    def _record(self, service: str, operation: str, region: str | None, params: dict, response) -> None:
        if self.record:
            self.calls.append((service, operation, region, params, redact(response)))

    def call(self, service: str, operation: str, region: str | None = None, *, absent=(), **kwargs):
        """The response, or None if the call failed. Error codes in `absent`
        mean "not configured": they return {} and aren't recorded."""
        try:
            response = getattr(self.client(service, region), operation)(**kwargs)
            self._record(service, operation, region, kwargs, response)
            return response
        except Exception as exc:  # botocore raises many types; all mean "no answer"
            code = getattr(exc, "response", {}).get("Error", {}).get("Code") or type(exc).__name__
            if code in absent:
                return {}
            self.skip(f"{service}:{operation}", region, code)
            return None

    def items(self, service: str, operation: str, key: str, region: str | None = None, **kwargs):
        """All items under `key` across pages, or None if the listing failed."""
        try:
            client = self.client(service, region)
            if client.can_paginate(operation):
                found = [item for page in client.get_paginator(operation).paginate(**kwargs)
                         for item in page.get(key, [])]
            else:
                found = list(getattr(client, operation)(**kwargs).get(key, []))
            self._record(service, operation, region, kwargs, {key: found})
            return found
        except Exception as exc:
            code = getattr(exc, "response", {}).get("Error", {}).get("Code") or type(exc).__name__
            self.skip(f"{service}:{operation}", region, code)
            return None

    def _cached(self, key, fetch):
        if key not in self._cache:
            before = self.failures
            value = fetch()
            self._cache[key] = (value, self.failures > before)
        value, failed = self._cache[key]
        if failed:  # a repeat of a failed call still counts against whoever asked
            self.failures += 1
        return value

    def get(self, service: str, operation: str, region: str | None = None, *, absent=(), **kwargs):
        """`call`, made once per run."""
        return self._cached(("get", service, operation, region, repr(sorted(kwargs.items()))),
                            lambda: self.call(service, operation, region, absent=absent, **kwargs))

    def list(self, service: str, operation: str, key: str, region: str | None = None, **kwargs):
        """All items as `items` gives them, fetched once per run; [] if the listing failed."""
        return self._cached(("list", service, operation, region, repr(sorted(kwargs.items()))),
                            lambda: self.items(service, operation, key, region, **kwargs)) or []

    def skip(self, what: str, region: str | None, why: str) -> None:
        with self._lock:
            self.failures += 1
            note = f"{what} ({region or 'global'}): {why}"
            if note not in self.not_checked:
                self.not_checked.append(note)

    def add(self, check: str, severity: str, title: str, description: str, recommendation: str,
            resource: str, detail: str = "", region: str | None = None, proof: dict | None = None) -> None:
        entry = {"resource": resource, "region": region or "global", "detail": detail}
        if proof:  # the exact command tried on this resource
            entry["command"] = proof["command"]
        with self._lock:
            finding = self.findings.setdefault(
                check + severity, Finding(check, severity, title, description, recommendation))
            if entry not in finding.resources:
                finding.resources.append(entry)
            if proof and len(finding.proof) < 3 and proof not in finding.proof:
                finding.proof.append(proof)

    def sorted_findings(self) -> list[Finding]:
        for finding in self.findings.values():  # regions run in parallel: keep reports stable
            finding.resources.sort(key=lambda r: (r["region"], r["resource"], r["detail"]))
        return sorted(self.findings.values(), key=lambda f: (SEVERITIES.index(f.severity), f.check))
