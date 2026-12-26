"""Section 3: S3, RDS and EFS."""

from __future__ import annotations

from awsassess.cis import control, verdict
from awsassess.core import Context
from awsassess.policy import denies_http


def buckets(ctx: Context) -> list[str]:
    return [b["Name"] for b in ctx.list("s3", "list_buckets", "Buckets")]


@control("3.1.1", 2, "Medium", "Ensure S3 Bucket Policy is set to deny HTTP requests",
         "Add a Deny statement for all principals on s3:* when aws:SecureTransport is false.")
def https_only(ctx: Context):
    bad = []
    for name in buckets(ctx):
        got = ctx.get("s3", "get_bucket_policy", Bucket=name, absent=("NoSuchBucketPolicy",))
        if got is not None and not denies_http(got.get("Policy")):
            bad.append(name)
    return verdict(bad, "Every bucket denies HTTP.")


@control("3.1.2", 2, "Medium", "Ensure MFA Delete is enabled on S3 buckets",
         "As root with MFA: aws s3api put-bucket-versioning with MFADelete=Enabled.")
def mfa_delete(ctx: Context):
    bad = []
    for name in buckets(ctx):
        got = ctx.get("s3", "get_bucket_versioning", Bucket=name)
        if got is not None and got.get("MFADelete") != "Enabled":
            bad.append(name)
    return verdict(bad, "MFA Delete is on everywhere.")


@control("3.1.3", 2, "Medium", "Ensure all data in Amazon S3 has been discovered, classified, and secured",
         "Enable Amazon Macie, run discovery jobs and act on the results.")
def data_discovery(ctx: Context):
    off = []
    for region in ctx.regions:
        got = ctx.get("macie2", "get_macie_session", region, absent=("AccessDeniedException",))
        if (got or {}).get("status") != "ENABLED":
            off.append(region)
    if len(off) == len(ctx.regions):
        return "MANUAL", "Macie is off or not readable; confirm how data is classified."
    return "MANUAL", "Macie is on in some regions; review its coverage and findings."


@control("3.1.4", 1, "High", "Ensure that S3 is configured with 'Block Public Access' enabled",
         "Turn on all four Block Public Access settings for the account and each bucket.")
def block_public(ctx: Context):
    def full(got) -> bool:
        config = (got or {}).get("PublicAccessBlockConfiguration", {})
        return len(config) == 4 and all(config.values())

    none = ("NoSuchPublicAccessBlockConfiguration",)
    account = ctx.get("s3control", "get_public_access_block", "us-east-1", AccountId=ctx.account, absent=none)
    if full(account):
        return "PASS", "Blocked for the whole account."
    bad = []
    for name in buckets(ctx):
        got = ctx.get("s3", "get_public_access_block", Bucket=name, absent=none)
        if got is not None and not full(got):
            bad.append(name)
    if account is not None and not bad:
        return "FAIL", "Not blocked at account level."
    return verdict(bad, "Blocked on every bucket.")


@control("3.1.5", 2, "Medium", "Ensure S3 Buckets Have Encryption at Rest Enabled with Appropriate Key Management",
         "Set default encryption, using SSE-KMS where the data needs your own key.")
def bucket_encryption(ctx: Context):
    none, s3_keys = [], []
    for name in buckets(ctx):
        got = ctx.get("s3", "get_bucket_encryption", Bucket=name,
                      absent=("ServerSideEncryptionConfigurationNotFoundError",))
        if got is None:
            continue
        rules = got.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
        kinds = {r.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm") for r in rules} - {None}
        if not kinds:
            none.append(name)
        elif kinds == {"AES256"}:
            s3_keys.append(name)
    if none:
        return "FAIL", "; ".join(none)
    if s3_keys:
        return "MANUAL", "Encrypted with S3-managed keys, confirm that is enough: " + ", ".join(s3_keys)
    return "PASS", "Every bucket uses KMS."


def _databases(ctx: Context):
    for region in ctx.regions:
        for db in ctx.list("rds", "describe_db_instances", "DBInstances", region):
            yield db, f"{db['DBInstanceIdentifier']} ({region})"


def _database_control(id, level, risk, title, how, is_bad) -> None:
    control(id, level, risk, title, how)(
        lambda ctx: verdict([name for db, name in _databases(ctx) if is_bad(db)], "All instances comply."))


_database_control("3.2.1", 1, "High", "Ensure that encryption-at-rest is enabled for RDS instances",
                  "Restore an encrypted copy of a snapshot.", lambda db: not db.get("StorageEncrypted"))
_database_control("3.2.2", 1, "Medium", "Ensure the Auto Minor Version Upgrade feature is enabled for RDS instances",
                  "aws rds modify-db-instance --auto-minor-version-upgrade",
                  lambda db: not db.get("AutoMinorVersionUpgrade"))
_database_control("3.2.3", 1, "High", "Ensure that RDS instances are not publicly accessible",
                  "aws rds modify-db-instance --no-publicly-accessible", lambda db: db.get("PubliclyAccessible"))
_database_control("3.2.4", 1, "Medium", "Ensure Multi-AZ deployments are used for enhanced availability in Amazon RDS",
                  "Enable Multi-AZ on instances that need availability.",
                  # Aurora spreads copies across zones at cluster level
                  lambda db: not db.get("MultiAZ") and not db.get("Engine", "").startswith("aurora"))
_database_control("3.2.5", 2, "Low", "Ensure Deletion Protection is Enabled for RDS Instances",
                  "aws rds modify-db-instance --deletion-protection",
                  lambda db: not db.get("DeletionProtection") and not db.get("DBClusterIdentifier"))


@control("3.3.1", 1, "High", "Ensure that encryption is enabled for EFS file systems",
         "Copy the data to a new encrypted file system.")
def efs(ctx: Context):
    return verdict([f"{f['FileSystemId']} ({region})" for region in ctx.regions
                    for f in ctx.list("efs", "describe_file_systems", "FileSystems", region)
                    if not f.get("Encrypted")], "All file systems are encrypted.")
