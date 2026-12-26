"""Runs every check across an account."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from awsassess import active as active_tests
from awsassess import compute, data, evidence, extra, iam, inside as inside_checks, monitoring, patching, services
from awsassess.core import Context
from awsassess.impacts import IMPACT


class AwsError(RuntimeError):
    pass


def connect(session, regions: list[str] | None = None) -> tuple[Context, str]:
    """Signs in and settles which regions to check."""
    ctx = Context(session)
    try:
        identity = ctx.client("sts").get_caller_identity()
    except Exception as exc:
        raise AwsError(f"Could not sign in to AWS: {exc}") from exc
    ctx.account = identity["Account"]

    if not regions:
        listed = ctx.call("ec2", "describe_regions", "us-east-1")
        if listed is None:
            raise AwsError("Could not list regions; give them with --region.")
        regions = sorted(r["RegionName"] for r in listed["Regions"])
    ctx.regions = list(regions)
    return ctx, identity.get("Arn", "")


def scope(active: bool, authorised_by: str, inside: bool) -> str:
    """What was and was not done, for the reports."""
    done = ["Read-only configuration review using AWS APIs. Vulnerability results come from AWS Inspector and "
            "Systems Manager."]
    if inside:
        done.append("ECS task definitions and EKS workloads were reviewed, and running images were scanned where "
                    "Trivy was available.")
    if active:
        done.append(f"Network and web testing of the account's public addresses was authorised by {authorised_by}. "
                    "It confirmed exposure without exploiting it.")
    else:
        done.append("Nothing was port scanned and no application was tested.")
    done.append("No exploitation was performed.")
    return " ".join(done)


def run(session, regions: list[str] | None = None, on_progress=lambda message: None, workers: int = 6,
        active: bool = False, authorised_by: str = "", inside: bool = False) -> dict:
    ctx, identity_arn = connect(session, regions)
    regions = ctx.regions

    def guarded(check, *args):
        try:
            return check(ctx, *args)
        except Exception as exc:  # one broken check must not end the assessment, or pass silently
            ctx.skip(f"check {check.__name__}", args[0] if args else None, f"{type(exc).__name__}: {exc}")

    on_progress("Checking IAM ...")
    for check in (iam.users, iam.roles):
        guarded(check)
    on_progress("Checking storage, logging, DNS and CDN ...")
    for check in (data.buckets, monitoring.logging_checks, monitoring.distributions, extra.dns):
        guarded(check)

    def one_region(region: str) -> None:
        on_progress(f"Checking {region} ...")
        running = guarded(compute.servers, region) or 0
        functions = ctx.items("lambda", "list_functions", "Functions", region)
        databases = ctx.items("rds", "describe_db_instances", "DBInstances", region)
        for check in (compute.network, compute.clusters, compute.functions, compute.registries,
                      data.disks, data.databases, data.caches, monitoring.load_balancers,
                      monitoring.account_settings, services.policies, services.stores, extra.firewalls):
            guarded(check, region)
        guarded(compute.vulnerabilities, region, running)
        guarded(patching.patches, region)
        if inside:
            guarded(inside_checks.run, region)
        in_use = bool(running or functions or databases)
        guarded(monitoring.threats, region, in_use)
        if in_use:
            guarded(extra.recording, region)

    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(regions)))) as pool:
        list(pool.map(one_region, regions))
    if active:
        guarded(active_tests.run, on_progress)
    findings = ctx.sorted_findings()
    evidence.attach(findings, ctx.calls)
    for finding in findings:
        finding.impact = IMPACT.get(finding.check, "")

    return {
        "account": ctx.account,
        "identity": identity_arn,
        "regions": regions,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "findings": findings,
        "not_checked": ctx.not_checked,
        "scope": scope(active, authorised_by, inside),
        "active": active,
    }
