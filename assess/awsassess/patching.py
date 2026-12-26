"""Missing patches from Systems Manager, so servers are covered without AWS Inspector."""

from __future__ import annotations

from awsassess.core import Context


def patches(ctx: Context, region: str) -> None:
    reservations = ctx.items("ec2", "describe_instances", "Reservations", region) or []
    running = sorted(i["InstanceId"] for r in reservations for i in r["Instances"] if i["State"]["Name"] == "running")
    if not running:
        return
    managed = ctx.items("ssm", "describe_instance_information", "InstanceInformationList", region)
    if managed is None:
        return
    managed = {m["InstanceId"] for m in managed} & set(running)
    states = {}
    listed = sorted(managed)
    for start in range(0, len(listed), 50):
        for state in ctx.items("ssm", "describe_instance_patch_states", "InstancePatchStates", region,
                               InstanceIds=listed[start:start + 50]) or []:
            states[state["InstanceId"]] = state
    for instance, state in sorted(states.items()):
        missing, failed = state.get("MissingCount", 0), state.get("FailedCount", 0)
        if missing or failed:
            ctx.add("patch-missing", "Medium", "Servers missing patches according to Patch Manager",
                    "The last patch scan found updates that are not installed.", "Run a patch installation and "
                    "schedule it.", instance, f"{missing} missing, {failed} failed", region)
    status = ctx.call("inspector2", "batch_get_account_status", region)
    scanned = ((status or {}).get("accounts") or [{}])[0].get("resourceState", {}).get("ec2", {}).get("status")
    if scanned != "ENABLED":
        for instance in running:
            if instance not in states:
                why = "no patch scan yet" if instance in managed else "not managed by Systems Manager"
                ctx.add("patch-unknown", "Medium", "Servers whose patch level is unknown",
                        "Neither AWS Inspector nor Patch Manager reports on them.",
                        "Turn on AWS Inspector, or manage them with Systems Manager and run a patch scan.",
                        instance, why, region)
