"""Section 6: EC2 networking and instances."""

from __future__ import annotations

from awsassess.cis import control, verdict
from awsassess.cis.identity import _instances
from awsassess.core import Context

_ADMIN = (22, 3389)


def _covers(protocol: str, low, high, ports) -> bool:
    if protocol == "-1":
        return True
    if protocol not in ("tcp", "udp", "6", "17"):
        return False
    return any((low if low is not None else 0) <= port <= (high if high is not None else 65535) for port in ports)


def _groups(ctx: Context):
    for region in ctx.regions:
        for group in ctx.list("ec2", "describe_security_groups", "SecurityGroups", region):
            yield region, group


def open_groups(ctx: Context, ports, source: str) -> list[str]:
    found = []
    for region, group in _groups(ctx):
        for rule in group.get("IpPermissions", []):
            sources = [r.get("CidrIp") for r in rule.get("IpRanges", [])]
            sources += [r.get("CidrIpv6") for r in rule.get("Ipv6Ranges", [])]
            if source in sources and _covers(rule.get("IpProtocol"), rule.get("FromPort"), rule.get("ToPort"), ports):
                found.append(f"{group['GroupId']} ({region})")
                break
    return found


def nacl_allows(entries: list[dict], source: str, port: int) -> bool:
    """Entries apply in rule number order; the first match for a packet from anywhere decides."""
    field = "Ipv6CidrBlock" if ":" in source else "CidrBlock"
    for entry in sorted(entries, key=lambda e: e["RuleNumber"]):
        span = entry.get("PortRange", {})
        if (not entry.get("Egress") and entry.get(field) == source
                and _covers(entry.get("Protocol"), span.get("From"), span.get("To"), (port,))):
            return entry.get("RuleAction") == "allow"
    return False


@control("6.1.1", 1, "Medium", "Ensure EBS volume encryption is enabled in all regions",
         "aws ec2 enable-ebs-encryption-by-default --region REGION")
def ebs_default(ctx: Context):
    off = []
    for region in ctx.regions:
        got = ctx.get("ec2", "get_ebs_encryption_by_default", region)
        if got is not None and not got.get("EbsEncryptionByDefault"):
            off.append(region)
    return verdict(off, "On in every region checked.")


@control("6.1.2", 1, "High", "Ensure CIFS access is restricted to trusted networks to prevent unauthorized access",
         "Remove rules allowing port 445 from anywhere.")
def cifs(ctx: Context):
    return verdict(sorted(set(open_groups(ctx, (445,), "0.0.0.0/0") + open_groups(ctx, (445,), "::/0"))),
                   "No group opens port 445 to the internet.")


@control("6.2", 1, "High",
         "Ensure no Network ACLs allow ingress from 0.0.0.0/0 to remote server administration ports",
         "Restrict or deny ports 22 and 3389 in the listed network ACLs.")
def nacls(ctx: Context):
    bad = []
    for region in ctx.regions:
        for acl in ctx.list("ec2", "describe_network_acls", "NetworkAcls", region):
            if any(nacl_allows(acl.get("Entries", []), source, port)
                   for source in ("0.0.0.0/0", "::/0") for port in _ADMIN):
                bad.append(f"{acl['NetworkAclId']} ({region})")
    return verdict(bad, "No network ACL opens administration ports.")


@control("6.3", 1, "High",
         "Ensure no security groups allow ingress from 0.0.0.0/0 to remote server administration ports",
         "Remove the rules, or restrict the source; use Session Manager for access.")
def sg_ipv4(ctx: Context):
    return verdict(open_groups(ctx, _ADMIN, "0.0.0.0/0"), "No group opens administration ports over IPv4.")


@control("6.4", 1, "High",
         "Ensure no security groups allow ingress from ::/0 to remote server administration ports",
         "Remove the rules, or restrict the source; use Session Manager for access.")
def sg_ipv6(ctx: Context):
    return verdict(open_groups(ctx, _ADMIN, "::/0"), "No group opens administration ports over IPv6.")


@control("6.5", 2, "Medium", "Ensure the default security group of every VPC restricts all traffic",
         "Remove every inbound and outbound rule from each default security group.")
def default_groups(ctx: Context):
    return verdict([f"{g['GroupId']} ({r})" for r, g in _groups(ctx)
                    if g.get("GroupName") == "default" and (g.get("IpPermissions") or g.get("IpPermissionsEgress"))],
                   "Default groups have no rules.")


@control("6.6", 2, "Medium", 'Ensure routing tables for VPC peering are "least access"',
         "Route only the subnets that need the peer, not whole VPC ranges.")
def peering(ctx: Context):
    routes = [f"{route.get('DestinationCidrBlock')} via {route['VpcPeeringConnectionId']} "
              f"in {table['RouteTableId']} ({region})"
              for region in ctx.regions
              for table in ctx.list("ec2", "describe_route_tables", "RouteTables", region)
              for route in table.get("Routes", []) if route.get("VpcPeeringConnectionId")]
    return ("MANUAL", "Review: " + "; ".join(routes)) if routes else ("NA", "No peering routes.")


@control("6.7", 1, "High", "Ensure that the EC2 Metadata Service only allows IMDSv2",
         "aws ec2 modify-instance-metadata-options --instance-id ID --http-tokens required")
def imdsv2(ctx: Context):
    bad = [f"{i['InstanceId']} ({r})" for r, i in _instances(ctx)
           if i.get("MetadataOptions", {}).get("HttpEndpoint") != "disabled"
           and i.get("MetadataOptions", {}).get("HttpTokens") != "required"]
    return verdict(bad, "Every instance requires IMDSv2.")


@control("6.8", 2, "Low", "Ensure VPC Endpoints are used for access to AWS Services",
         "Create VPC endpoints for the AWS services your workloads call.")
def endpoints(ctx: Context):
    count = sum(len(ctx.list("ec2", "describe_vpc_endpoints", "VpcEndpoints", r)) for r in ctx.regions)
    return "MANUAL", f"{count} VPC endpoint(s) exist; compare with the services in use."
