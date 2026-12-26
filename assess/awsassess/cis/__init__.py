"""CIS AWS Foundations Benchmark v7.0.0.

Each control is a function returning (status, detail). The rules for the status:
a problem that was seen is FAIL; otherwise a call that failed makes it ERROR, so
missing permissions never read as PASS, or as FAIL; MANUAL means a person has to decide.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable, NamedTuple

from awsassess.core import Context

VERSION = "7.0.0"
STATUSES = ("FAIL", "ERROR", "MANUAL", "PASS", "NA")


class Control(NamedTuple):
    id: str
    level: int
    risk: str
    title: str
    remediation: str
    check: Callable[[Context], tuple[str, str]]


CONTROLS: list[Control] = []


# controls where FAIL means "did not find it": if a call failed, it may simply not have been seen
_INFERRED_FROM_ABSENCE = {"2.3", "2.8", "2.9", "2.15", "2.18", "4.1", "4.2", "4.3", "4.4", "4.5", "4.7", "4.8", "4.9",
                          "7.4.1", "7.4.4", *(f"5.{n}" for n in range(1, 16))}


def control(id: str, level: int, risk: str, title: str, remediation: str):
    def register(check):
        CONTROLS.append(Control(id, level, risk, title, remediation, check))
        return check
    return register


def manual(id: str, level: int, risk: str, title: str, how: str) -> None:
    control(id, level, risk, title, how)(lambda ctx: ("MANUAL", "Cannot be decided from AWS APIs."))


def verdict(bad: list[str], good: str) -> tuple[str, str]:
    return ("FAIL", "; ".join(bad)) if bad else ("PASS", good)


def evaluate(ctx: Context, item: Control) -> dict:
    before = ctx.failures
    try:
        status, detail = item.check(ctx)
    except Exception as exc:  # one broken control must not end the run, or pass
        status, detail = "ERROR", f"{type(exc).__name__}: {exc}"
        ctx.skip(f"control {item.id}", None, detail)
    if ctx.failures > before and (status != "FAIL" or item.id in _INFERRED_FROM_ABSENCE):
        status, detail = "ERROR", "Some AWS calls failed, so this could not be decided. See Not checked."
    return {"id": item.id, "level": item.level, "risk": item.risk, "title": item.title,
            "status": status, "detail": detail, "remediation": item.remediation}


def _order(item: Control) -> list[int]:
    return [int(part) for part in item.id.split(".")]


def run(session, regions: list[str] | None = None, level: int = 2, on_progress=lambda message: None,
        log_session=None) -> dict:
    from awsassess.assess import connect
    from awsassess.core import Context
    from awsassess.cis import bedrock, identity, monitoring, network, storage  # noqa  (registers controls)

    ctx, identity_arn = connect(session, regions)
    ctx.record = False
    if log_session is not None:  # the account that holds the CloudTrail log group
        ctx.logs = Context(log_session)
        ctx.logs.record = False
        ctx.logs.account = ctx.logs.client("sts").get_caller_identity()["Account"]
    results = []
    for item in sorted(CONTROLS, key=_order):
        if item.level > level:
            continue
        on_progress(f"CIS {item.id} {item.title}")
        results.append(evaluate(ctx, item))
    return {
        "benchmark": f"CIS AWS Foundations Benchmark v{VERSION}",
        "account": ctx.account,
        "identity": identity_arn,
        "regions": ctx.regions,
        "level": level,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "results": results,
        "not_checked": ctx.not_checked,
    }
