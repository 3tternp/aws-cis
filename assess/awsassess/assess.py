"""Runs every check across an account."""

from __future__ import annotations

from datetime import datetime, timezone

from awsassess import compute, data, iam, monitoring, services
from awsassess.core import Context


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


def run(session, regions: list[str] | None = None, on_progress=lambda message: None) -> dict:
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
    on_progress("Checking storage, logging and CDN ...")
    for check in (data.buckets, monitoring.logging_checks, monitoring.distributions):
        guarded(check)
    for region in regions:
        on_progress(f"Checking {region} ...")
        running = guarded(compute.servers, region) or 0
        functions = ctx.items("lambda", "list_functions", "Functions", region)
        databases = ctx.items("rds", "describe_db_instances", "DBInstances", region)
        for check in (compute.network, compute.clusters, compute.functions, compute.registries,
                      data.disks, data.databases, data.caches, monitoring.load_balancers,
                      monitoring.account_settings, services.policies, services.stores):
            guarded(check, region)
        guarded(compute.vulnerabilities, region, running)
        guarded(monitoring.threats, region, bool(running or functions or databases))

    return {
        "account": ctx.account,
        "identity": identity_arn,
        "regions": regions,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "findings": ctx.sorted_findings(),
        "not_checked": ctx.not_checked,
    }
