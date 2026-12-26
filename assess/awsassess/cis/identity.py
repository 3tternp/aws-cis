"""Section 2: AWS Organizations and identity."""

from __future__ import annotations

import csv
import io
import time
from datetime import datetime, timezone

from awsassess.cis import control, manual, verdict
from awsassess.core import Context
from awsassess.exposure import public_policies
from awsassess.policy import full_admin, open_to_anyone

_SUPPORT = "arn:aws:iam::aws:policy/AWSSupportAccess"
_CLOUDSHELL = "arn:aws:iam::aws:policy/AWSCloudShellFullAccess"


@control("2.1.1", 2, "High", "Ensure centralized root access in AWS Organizations",
         "In the management account, enable IAM root credentials management.")
def central_root(ctx: Context):
    got = ctx.get("iam", "list_organizations_features", absent=(
        "OrganizationNotFoundException", "AccountNotManagementOrDelegatedAdministratorException"))
    if not got:
        return "MANUAL", "Run from the management or delegated administrator account to check this."
    on = "RootCredentialsManagement" in got.get("EnabledFeatures", [])
    return verdict([] if on else ["root credentials management is not enabled"], "Enabled.")


for _id, _title, _how in (
    ("2.1.2", "Ensure authorization guardrails for all AWS Organization accounts",
     "Attach service control and resource control policies to the root or every OU."),
    ("2.1.3", "Ensure Organizations management account is not used for workloads",
     "Review the management account for workload resources and move them to member accounts."),
    ("2.1.4", "Ensure Organizational Units are structured by environment and sensitivity",
     "Review the OU layout against your environments and data classes."),
    ("2.1.5", "Ensure delegated admin manages AWS Organizations policies",
     "Set an Organizations resource policy that delegates policy management."),
    ("2.1.6", "Ensure delegated admins manage AWS Organizations-integrated services",
     "Register delegated administrators for integrated services."),
):
    manual(_id, 2, "Medium", _title, _how)

manual("2.2", 1, "Medium", "Maintain current AWS account contact details",
       "Check the contact details under Billing and Cost Management, Account.")


@control("2.3", 1, "Medium", "Ensure security contact information is registered",
         "Add a security alternate contact: aws account put-alternate-contact --alternate-contact-type SECURITY ...")
def security_contact(ctx: Context):
    got = ctx.get("account", "get_alternate_contact", "us-east-1", AlternateContactType="SECURITY",
                  absent=("ResourceNotFoundException",))
    return verdict([] if (got or {}).get("AlternateContact") else ["no security contact"], "Registered.")


def _summary(ctx: Context) -> dict:
    return (ctx.get("iam", "get_account_summary") or {}).get("SummaryMap", {})


@control("2.4", 1, "Critical", "Ensure no 'root' user account access key exists",
         "Sign in as root and delete its access keys.")
def root_key(ctx: Context):
    return verdict(["root has access keys"] if _summary(ctx).get("AccountAccessKeysPresent") else [], "No root keys.")


@control("2.5", 1, "Critical", "Ensure MFA is enabled for the 'root' user account",
         "Sign in as root and register an MFA device.")
def root_mfa(ctx: Context):
    summary = _summary(ctx)
    missing = summary and not summary.get("AccountMFAEnabled")
    return verdict(["root has no MFA"] if missing else [], "Root MFA is enabled.")


@control("2.6", 2, "High", "Ensure hardware MFA is enabled for the 'root' user account",
         "Replace a virtual MFA device on root with a hardware key.")
def root_hardware_mfa(ctx: Context):
    summary = _summary(ctx)
    if summary and not summary.get("AccountMFAEnabled"):
        return "FAIL", "root has no MFA"
    virtual = ctx.list("iam", "list_virtual_mfa_devices", "VirtualMFADevices", AssignmentStatus="Assigned")
    on_root = any(d.get("User", {}).get("Arn", "").endswith(":root") for d in virtual)
    return verdict(["root uses a virtual MFA device"] if on_root else [], "Root MFA is not a virtual device.")


def _report(ctx: Context) -> list[dict]:
    def build():
        for _ in range(15):
            state = ctx.call("iam", "generate_credential_report")
            if state is None or state.get("State") == "COMPLETE":
                break
            time.sleep(2)
        got = ctx.call("iam", "get_credential_report")
        return list(csv.DictReader(io.StringIO(got["Content"].decode()))) if got else []

    return ctx._cached("credential-report", build)


def _users(ctx: Context) -> list[dict]:
    return [row for row in _report(ctx) if row["user"] != "<root_account>"]


def age_days(stamp: str | None) -> int | None:
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat((stamp or "").replace("Z", "+00:00"))).days
    except ValueError:  # "N/A", "no_information", "not_supported"
        return None


@control("2.7", 1, "High", "Eliminate use of the 'root' user for administrative and daily tasks",
         "Use roles for daily work and review CloudTrail for root activity.")
def root_use(ctx: Context):
    root = next((r for r in _report(ctx) if r["user"] == "<root_account>"), {})
    used = [root.get(k) for k in ("password_last_used", "access_key_1_last_used_date", "access_key_2_last_used_date")]
    seen = sorted(u for u in used if age_days(u) is not None)
    return "MANUAL", f"Root last used {seen[-1]}; confirm why." if seen else "No root use recorded."


def _password(ctx: Context) -> dict:
    got = ctx.get("iam", "get_account_password_policy", absent=("NoSuchEntity",))
    return (got or {}).get("PasswordPolicy", {})


@control("2.8", 1, "Medium", "Ensure IAM password policy requires minimum length of 14 or greater",
         "aws iam update-account-password-policy --minimum-password-length 14")
def password_length(ctx: Context):
    length = _password(ctx).get("MinimumPasswordLength", 0)
    return verdict([] if length >= 14 else [f"minimum length is {length or 'not set'}"], f"Minimum length {length}.")


@control("2.9", 1, "Medium", "Ensure IAM password policy prevents password reuse",
         "aws iam update-account-password-policy --password-reuse-prevention 24")
def password_reuse(ctx: Context):
    remembered = _password(ctx).get("PasswordReusePrevention", 0)
    return verdict([] if remembered >= 24 else [f"remembers {remembered} passwords"], "Remembers 24.")


@control("2.10", 1, "High", "Ensure MFA is enabled for all IAM users that have a console password",
         "Assign an MFA device to each listed user, or remove the console password.")
def user_mfa(ctx: Context):
    return verdict([r["user"] for r in _users(ctx)
                    if r.get("password_enabled") == "true" and r.get("mfa_active") != "true"],
                   "Every console user has MFA.")


def unused_credentials(row: dict, limit: int = 45) -> list[str]:
    """A credential never used counts from when it was set."""
    stale = []
    if row.get("password_enabled") == "true":
        age = age_days(row.get("password_last_used"))
        if age is None:
            age = age_days(row.get("password_last_changed"))
        if age is None:
            age = age_days(row.get("user_creation_time"))
        if age is not None and age > limit:
            stale.append(f"password ({age} days)")
    for n in ("1", "2"):
        if row.get(f"access_key_{n}_active") != "true":
            continue
        age = age_days(row.get(f"access_key_{n}_last_used_date"))
        if age is None:
            age = age_days(row.get(f"access_key_{n}_last_rotated"))
        if age is not None and age > limit:
            stale.append(f"key {n} ({age} days)")
    return stale


@control("2.11", 1, "Medium", "Ensure credentials unused for 45 days or more are disabled",
         "Deactivate or delete the listed passwords and access keys.")
def unused(ctx: Context):
    return verdict([f"{r['user']}: {', '.join(s)}" for r in _users(ctx) if (s := unused_credentials(r))],
                   "No unused credentials.")


@control("2.12", 1, "Medium", "Ensure access keys are rotated every 90 days or less",
         "Rotate or delete the listed keys, and prefer roles.")
def rotation(ctx: Context):
    old = []
    for row in _report(ctx):
        for n in ("1", "2"):
            age = age_days(row.get(f"access_key_{n}_last_rotated"))
            if row.get(f"access_key_{n}_active") == "true" and age is not None and age > 90:
                old.append(f"{row['user']} key {n} ({age} days)")
    return verdict(old, "All active keys are 90 days old or newer.")


@control("2.13", 1, "Medium", "Ensure IAM users receive permissions only through groups",
         "Move attached and inline user policies to groups.")
def group_permissions(ctx: Context):
    direct = []
    for user in ctx.list("iam", "list_users", "Users"):
        name = user["UserName"]
        attached = ctx.list("iam", "list_attached_user_policies", "AttachedPolicies", UserName=name)
        inline = ctx.list("iam", "list_user_policies", "PolicyNames", UserName=name)
        if attached or inline:
            direct.append(f"{name} ({', '.join([p['PolicyName'] for p in attached] + inline)})")
    return verdict(direct, "No user has its own policies.")


@control("2.14", 1, "High", 'Ensure IAM policies that allow full "*:*" administrative privileges are not attached',
         "Detach the listed policies and grant only what is needed.")
def admin_policies(ctx: Context):
    bad = []
    for policy in ctx.list("iam", "list_policies", "Policies", OnlyAttached=True):
        got = ctx.get("iam", "get_policy_version", PolicyArn=policy["Arn"], VersionId=policy["DefaultVersionId"])
        if got and full_admin(got["PolicyVersion"]["Document"]):
            bad.append(policy["PolicyName"])
    return verdict(bad, "No attached policy grants *:*.")


def _attached_to(ctx: Context, arn: str) -> dict:
    return ctx.get("iam", "list_entities_for_policy", PolicyArn=arn) or {}


@control("2.15", 1, "Low", "Ensure a support role has been created to manage incidents with AWS Support",
         "Create a role and attach the AWSSupportAccess policy.")
def support_role(ctx: Context):
    return verdict([] if _attached_to(ctx, _SUPPORT).get("PolicyRoles") else ["no role has AWSSupportAccess"],
                   "A support role exists.")


def _instances(ctx: Context):
    for region in ctx.regions:
        for reservation in ctx.list("ec2", "describe_instances", "Reservations", region):
            for instance in reservation["Instances"]:
                if instance["State"]["Name"] != "terminated":
                    yield region, instance


@control("2.16", 2, "Medium", "Ensure IAM instance roles are used for AWS resource access from instances",
         "Attach an instance profile to each listed instance.")
def instance_roles(ctx: Context):
    return verdict([f"{i['InstanceId']} ({r})" for r, i in _instances(ctx) if not i.get("IamInstanceProfile")],
                   "Every instance has a role.")


@control("2.17", 1, "Medium", "Ensure that all expired SSL/TLS certificates stored in AWS IAM are removed",
         "aws iam delete-server-certificate --server-certificate-name NAME")
def certificates(ctx: Context):
    listed = ctx.list("iam", "list_server_certificates", "ServerCertificateMetadataList")
    now = datetime.now(timezone.utc)
    return verdict([c["ServerCertificateName"] for c in listed if c.get("Expiration") and c["Expiration"] < now],
                   "No expired certificates.")


@control("2.18", 1, "Medium", "Ensure that IAM External Access Analyzer is enabled for all regions",
         "aws accessanalyzer create-analyzer --analyzer-name NAME --type ACCOUNT --region REGION")
def access_analyzer(ctx: Context):
    missing = []
    for region in ctx.regions:
        found = ctx.list("accessanalyzer", "list_analyzers", "analyzers", region)
        if not any(a.get("status") == "ACTIVE" and a.get("type") in ("ACCOUNT", "ORGANIZATION") for a in found):
            missing.append(region)
    return verdict(missing, "Active in every region checked.")


@control("2.19", 2, "Medium", "Ensure IAM users are managed centrally via identity federation or AWS Organizations",
         "Use IAM Identity Center or federation in place of IAM users.")
def central_users(ctx: Context):
    return "MANUAL", f"{len(ctx.list('iam', 'list_users', 'Users'))} IAM user(s) exist in this account."


@control("2.20", 1, "Medium", "Ensure access to AWSCloudShellFullAccess is restricted",
         "Detach AWSCloudShellFullAccess, or confirm who needs it.")
def cloudshell(ctx: Context):
    got = _attached_to(ctx, _CLOUDSHELL)
    holders = [x[f"{kind}Name"] for kind in ("Role", "User", "Group") for x in got.get(f"Policy{kind}s", [])]
    return ("MANUAL", "Attached to: " + ", ".join(holders)) if holders else ("PASS", "Not attached.")


@control("2.21", 1, "High", 'Ensure AWS resource policies do not allow unrestricted access using "Principal": "*"',
         "Name the principals, or add a condition that limits who can use the resource.")
def wildcard_principals(ctx: Context):
    bad = []
    for bucket in ctx.list("s3", "list_buckets", "Buckets"):
        got = ctx.get("s3", "get_bucket_policy", Bucket=bucket["Name"], absent=("NoSuchBucketPolicy",))
        if open_to_anyone((got or {}).get("Policy")):
            bad.append(f"S3 bucket {bucket['Name']}")
    bad += [f"{kind} {name} ({region})" for region in ctx.regions for kind, name in public_policies(ctx, region)]
    if bad:
        return "FAIL", "; ".join(bad)
    return "MANUAL", "None found in S3, SQS, SNS, KMS, Secrets Manager, Lambda or ECR. Check other services."
