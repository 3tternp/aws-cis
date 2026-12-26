"""Storage, databases and caches."""

from __future__ import annotations

from datetime import date, timedelta

from awsassess.core import Context

# end of standard support, by engine and version prefix; update when AWS does
END_OF_SUPPORT = {
    ("postgres", "11."): date(2024, 2, 29), ("postgres", "12."): date(2025, 2, 28),
    ("postgres", "13."): date(2026, 2, 28), ("postgres", "14."): date(2027, 2, 28),
    ("mysql", "5.7"): date(2024, 2, 29), ("mysql", "8.0"): date(2026, 7, 31),
    ("redis", "4."): date(2026, 1, 31), ("redis", "5."): date(2026, 1, 31), ("redis", "6."): date(2027, 1, 31),
}
_PUBLIC_GROUPS = ("AllUsers", "AuthenticatedUsers")


def _engine(ctx: Context, engine: str, version: str, name: str, region: str, today: date | None = None) -> None:
    today = today or date.today()
    for (kind, prefix), end in END_OF_SUPPORT.items():
        if engine == kind and version.startswith(prefix) and end < today + timedelta(days=180):
            ended = end < today
            ctx.add("engine-eol", "Medium" if ended else "Low",
                    "Database engines past standard support" if ended else "Database engines nearing end of support",
                    "According to the dates built into this tool. Old engines stop receiving normal fixes.",
                    "Plan the upgrade.", name, f"{engine} {version}, support ends {end.isoformat()}", region)


def buckets(ctx: Context) -> None:
    account = ctx.call("s3control", "get_public_access_block", "us-east-1", AccountId=ctx.account,
                       absent=("NoSuchPublicAccessBlockConfiguration",))
    account_block = (account or {}).get("PublicAccessBlockConfiguration", {})
    blocked = len(account_block) == 4 and all(account_block.values())
    if account is not None and not blocked:
        ctx.add("s3-account-block", "Medium", "S3 public access is not blocked account-wide",
                "One wrong bucket policy or ACL can publish data.", "Turn on all four account-level settings.",
                f"account {ctx.account}")
    for bucket in ctx.items("s3", "list_buckets", "Buckets") or []:
        name = bucket["Name"]
        if blocked:  # AWS ignores public ACLs and policies, so none of them take effect
            continue
        own = ctx.call("s3", "get_public_access_block", Bucket=name,
                       absent=("NoSuchPublicAccessBlockConfiguration",))
        config = (own or {}).get("PublicAccessBlockConfiguration", {})
        policy = ctx.call("s3", "get_bucket_policy_status", Bucket=name, absent=("NoSuchBucketPolicy",))
        acl = ctx.call("s3", "get_bucket_acl", Bucket=name)
        public = []
        if (policy or {}).get("PolicyStatus", {}).get("IsPublic") and not (
                config.get("RestrictPublicBuckets") or account_block.get("RestrictPublicBuckets")):
            public.append("bucket policy")
        if not (config.get("IgnorePublicAcls") or account_block.get("IgnorePublicAcls")):
            public += [f"ACL grants {g['Permission']}" for g in (acl or {}).get("Grants", [])
                       if g["Grantee"].get("URI", "").endswith(_PUBLIC_GROUPS)]
        if public:
            ctx.add("s3-public", "High", "Publicly accessible S3 buckets",
                    "Anyone on the internet can use the access granted.",
                    "Remove public access, or confirm the bucket is meant to be public.", name, ", ".join(public))


def disks(ctx: Context, region: str) -> None:
    default = ctx.call("ec2", "get_ebs_encryption_by_default", region)
    if default is not None and not default.get("EbsEncryptionByDefault"):
        ctx.add("ebs-default", "Low", "New EBS volumes are not encrypted by default",
                "Volumes can be created unencrypted.", "Enable default encryption.", "EBS settings", region=region)
    block = ctx.call("ec2", "get_snapshot_block_public_access_state", region)
    if block is not None and block.get("State") == "unblocked":
        ctx.add("ebs-snapshot-block", "Medium", "EBS snapshots can be made public",
                "Block public access for snapshots is off.", "Turn it on.", "EBS settings", region=region)
    for snapshot in ctx.items("ec2", "describe_snapshots", "Snapshots", region,
                              OwnerIds=["self"], RestorableByUserIds=["all"]) or []:
        ctx.add("ebs-public", "High", "Public EBS snapshots", "Anyone can copy the disk contents.",
                "Make the snapshots private.", snapshot["SnapshotId"], region=region)
    for image in ctx.items("ec2", "describe_images", "Images", region, Owners=["self"]) or []:
        if image.get("Public"):
            ctx.add("ami-public", "High", "Public machine images", "Anyone can launch a copy of the image.",
                    "Make the images private unless meant to be shared.", image["ImageId"], region=region)


def databases(ctx: Context, region: str) -> None:
    forced: dict = {}
    for db in ctx.items("rds", "describe_db_instances", "DBInstances", region) or []:
        name, engine = db["DBInstanceIdentifier"], db.get("Engine", "")
        if db.get("PubliclyAccessible"):
            ctx.add("rds-public", "High", "Databases with a public address", "The database may be reachable "
                    "from the internet.", "Turn off public accessibility.", name, region=region)
        if not db.get("StorageEncrypted"):
            ctx.add("rds-encryption", "High", "Unencrypted databases", "Data is stored unencrypted.",
                    "Restore into an encrypted instance.", name, region=region)
        if not db.get("DeletionProtection"):
            ctx.add("rds-deletion", "Low", "Databases without deletion protection",
                    "A mistake can delete the database.", "Enable deletion protection.", name, region=region)
        if db.get("BackupRetentionPeriod", 0) < 7:
            ctx.add("rds-backup", "Medium", "Short database backup retention",
                    "Fewer than seven days of backups are kept.", "Keep at least seven days.", name,
                    f"{db.get('BackupRetentionPeriod', 0)} day(s)", region)
        _engine(ctx, engine, db.get("EngineVersion", ""), name, region)

        parameter = {"postgres": "rds.force_ssl", "mysql": "require_secure_transport",
                     "mariadb": "require_secure_transport"}.get(engine)
        groups = db.get("DBParameterGroups") or []
        if parameter and groups:
            group = groups[0]["DBParameterGroupName"]
            if group not in forced:
                values = ctx.items("rds", "describe_db_parameters", "Parameters", region, DBParameterGroupName=group)
                forced[group] = None if values is None else next(
                    (p.get("ParameterValue") for p in values if p["ParameterName"] == parameter), "0") or "0"
            if forced[group] is not None and forced[group].lower() not in ("1", "on"):
                ctx.add("rds-tls", "Medium", "Databases accept unencrypted connections",
                        "Clients are not required to use TLS.", f"Require TLS ({parameter}).", name, region=region)


def caches(ctx: Context, region: str) -> None:
    for cache in ctx.items("elasticache", "describe_cache_clusters", "CacheClusters", region) or []:
        name = cache["CacheClusterId"]
        engine = cache.get("Engine", "")
        if engine in ("redis", "valkey") and not (
                cache.get("TransitEncryptionEnabled") and cache.get("AtRestEncryptionEnabled")):
            ctx.add("cache-encryption", "Medium", "Caches without encryption in transit and at rest",
                    "Cached data may be read on the network or from storage.", "Enable both.", name, region=region)
        _engine(ctx, engine, cache.get("EngineVersion", ""), name, region)
