"""One run, from sign-in to report files. The command line and the GUI both use it."""

from __future__ import annotations

import dataclasses
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from awsassess import cis, protect, remediation, report, review
from awsassess.assess import run as assess_run


@dataclass
class Options:
    regions: list | None = None
    level: int = 2
    benchmark: bool = True
    active: bool = False
    authorised_by: str = ""
    inside: bool = False
    logging_profile: str = ""
    logging_role: str = ""

    def check(self) -> None:
        if self.active and not self.authorised_by.strip():
            raise ValueError("active testing needs the name or reference of who authorised it")
        if self.logging_profile and self.logging_role:
            raise ValueError("give a logging profile or a logging role, not both")


def logging_session(session, options: Options):
    """Sign-in for the account that holds the CloudTrail log group, or None."""
    import boto3

    if options.logging_profile:
        return boto3.Session(profile_name=options.logging_profile)
    if options.logging_role:
        got = session.client("sts").assume_role(RoleArn=options.logging_role, RoleSessionName="aws-cis-review")
        keys = got["Credentials"]
        return boto3.Session(aws_access_key_id=keys["AccessKeyId"], aws_secret_access_key=keys["SecretAccessKey"],
                             aws_session_token=keys["SessionToken"])
    return None


def collect(session, options: Options, on_progress=lambda message: None) -> tuple[dict, dict | None]:
    """(assessment as plain data, CIS result or None)."""
    options.check()
    there = logging_session(session, options) if options.benchmark else None
    with ThreadPoolExecutor(max_workers=1) as background:  # both runs only read, so they can overlap
        pending = (background.submit(cis.run, session, options.regions, options.level, log_session=there)
                   if options.benchmark else None)
        found = assess_run(session, options.regions, on_progress=on_progress, active=options.active,
                           authorised_by=options.authorised_by, inside=options.inside)
        if pending:
            on_progress("Waiting for the CIS checks ...")
        benchmark = pending.result() if pending else None
    result = {**found, "findings": [dataclasses.asdict(f) for f in found["findings"]]}
    result["counts"] = report.counts(result)
    return result, benchmark


def write(result: dict, benchmark: dict | None, out: Path, *, info: dict | None = None, template: Path | None = None,
          formal: bool = True, edits: dict | None = None, attestations: dict | None = None) -> list[Path]:
    """Applies the review and writes every report. `out` is the main HTML file."""
    from awsassess import wordreport
    from awsassess.cis import report as cis_report

    info = info or wordreport.engagement(None)
    result = json.loads(json.dumps(result))
    review.add_context(result["findings"], info.get("environment", ""), info.get("data_held", ""))
    result = review.apply(result, edits or {})
    if attestations:
        if benchmark is None:
            raise ValueError("attestations need a CIS run")
        benchmark = review.attest(benchmark, attestations)
    for finding in result["findings"]:
        finding["guide"] = remediation.guide(finding, str(result["account"]))
    out = Path(out).with_suffix(".html")
    paths = list(report.write(result, out))
    script = out.with_name(out.stem + "-reproduce.sh")
    script.write_text(remediation.script(result, info["finding_prefix"]), encoding="utf-8", newline="\n")
    protect.restrict([script])
    paths.append(script)
    if benchmark:
        paths += cis_report.write(benchmark, out.with_name(out.stem + "-cis.html"))
    if formal:
        paths.append(wordreport.write(result, out.with_name(out.stem + "-formal.docx"), info, benchmark, template))
    return paths
