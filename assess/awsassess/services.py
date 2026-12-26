"""Resource policies open to anyone, and further data stores."""

from __future__ import annotations

from awsassess.core import Context
from awsassess.exposure import public_policies
from awsassess.policy import open_to_anyone


def policies(ctx: Context, region: str) -> None:
    for kind, name in public_policies(ctx, region):
        ctx.add("policy-public", "High", "Resource policies open to anyone",
                "The policy allows every AWS identity with no condition.",
                "Name the principals allowed, or add a limiting condition.", name, kind, region)


def stores(ctx: Context, region: str) -> None:
    for cluster in ctx.items("redshift", "describe_clusters", "Clusters", region) or []:
        name = cluster["ClusterIdentifier"]
        if cluster.get("PubliclyAccessible"):
            ctx.add("redshift-public", "High", "Data warehouses with a public address",
                    "The cluster may be reachable from the internet.", "Turn off public accessibility.",
                    name, region=region)
        if not cluster.get("Encrypted"):
            ctx.add("redshift-encryption", "High", "Unencrypted data warehouses", "Data is stored unencrypted.",
                    "Enable encryption.", name, region=region)

    for entry in (ctx.call("opensearch", "list_domain_names", region) or {}).get("DomainNames", []):
        got = ctx.call("opensearch", "describe_domain", region, DomainName=entry["DomainName"])
        domain = (got or {}).get("DomainStatus")
        if not domain:
            continue
        name = domain["DomainName"]
        fine_grained = domain.get("AdvancedSecurityOptions", {}).get("Enabled")
        if not domain.get("VPCOptions") and not fine_grained and open_to_anyone(domain.get("AccessPolicies")):
            ctx.add("opensearch-public", "Critical", "Search domains open to the internet",
                    "Anyone can read and change the indexed data.",
                    "Move the domain into a VPC or restrict its access policy.", name, region=region)
        if not domain.get("EncryptionAtRestOptions", {}).get("Enabled"):
            ctx.add("opensearch-encryption", "Medium", "Unencrypted search domains", "Data is stored unencrypted.",
                    "Enable encryption at rest.", name, region=region)

    for table in ctx.items("dynamodb", "list_tables", "TableNames", region) or []:
        got = ctx.call("dynamodb", "describe_continuous_backups", region, TableName=table)
        backups = (got or {}).get("ContinuousBackupsDescription", {})
        if got and backups.get("PointInTimeRecoveryDescription", {}).get("PointInTimeRecoveryStatus") != "ENABLED":
            ctx.add("dynamodb-pitr", "Low", "Tables without point-in-time recovery",
                    "Deleted or overwritten items can't be restored to a moment in time.",
                    "Enable point-in-time recovery.", table, region=region)
