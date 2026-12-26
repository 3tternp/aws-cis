"""Firewall rule modes, DNS records and per-region recording."""

from __future__ import annotations

from awsassess.core import Context

_PUBLIC_RESOLVERS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9"}


def firewalls(ctx: Context, region: str) -> None:
    """Managed rule groups on a load balancer that only count what they match."""
    for lb in ctx.items("elbv2", "describe_load_balancers", "LoadBalancers", region) or []:
        if lb.get("Scheme") != "internet-facing" or lb.get("Type") != "application":
            continue
        got = ctx.call("wafv2", "get_web_acl_for_resource", region, ResourceArn=lb["LoadBalancerArn"])
        acl = (got or {}).get("WebACL") or {}
        groups = (acl.get("PreProcessFirewallManagerRuleGroups", []) + acl.get("Rules", [])
                  + acl.get("PostProcessFirewallManagerRuleGroups", []))
        counting = [g["Name"] for g in groups if "Count" in (g.get("OverrideAction") or {})]
        if counting:
            ctx.add("waf-count", "Low", "Firewall rule groups that count but do not block",
                    "Matching requests are recorded and let through.", "Review the matches, then block.",
                    lb["LoadBalancerName"], ", ".join(counting), region)


def dns(ctx: Context) -> None:
    for zone in ctx.items("route53", "list_hosted_zones", "HostedZones") or []:
        if zone.get("Config", {}).get("PrivateZone"):
            continue
        for record in ctx.items("route53", "list_resource_record_sets", "ResourceRecordSets",
                                HostedZoneId=zone["Id"]) or []:
            values = {r.get("Value") for r in record.get("ResourceRecords", [])}
            if record.get("Type") == "A" and values & _PUBLIC_RESOLVERS:
                ctx.add("dns-public-resolver", "Low", "DNS records pointing at public resolvers",
                        "The record sends visitors to a third-party address, and is probably left over from testing.",
                        "Remove the record.", record["Name"], ", ".join(sorted(values)))


def recording(ctx: Context, region: str) -> None:
    """Config and Access Analyzer where resources run."""
    got = ctx.call("config", "describe_configuration_recorders", region)
    if got is not None and not got.get("ConfigurationRecorders"):
        ctx.add("config-off", "Medium", "AWS Config is not recording where resources run",
                "Configuration changes are not recorded.", "Enable AWS Config in every region in use.",
                "AWS Config", region=region)
    found = ctx.items("accessanalyzer", "list_analyzers", "analyzers", region)
    if found is not None and not any(a.get("status") == "ACTIVE" for a in found):
        ctx.add("analyzer-off", "Low", "IAM Access Analyzer is off where resources run",
                "Access granted to outsiders is not analysed.", "Create an analyzer in every region in use.",
                "Access Analyzer", region=region)
