"""IAM users, root account, password policy and role trust."""

from __future__ import annotations

import csv
import io
import json
import time
from datetime import datetime, timezone
from urllib.parse import unquote

from awsassess.core import Context

_ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
_READ_ALL = "arn:aws:iam::aws:policy/ReadOnlyAccess"
_MAX_KEY_AGE = 90


def _list(value) -> list:
    return value if isinstance(value, list) else [] if value is None else [value]


def _document(value) -> dict:
    return json.loads(unquote(value)) if isinstance(value, str) else value or {}


def _age_days(stamp: str) -> int | None:
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat(stamp.replace("Z", "+00:00"))).days
    except ValueError:  # "N/A", "not_supported"
        return None


def users(ctx: Context) -> None:
    for _ in range(15):
        state = ctx.call("iam", "generate_credential_report")
        if state is None or state.get("State") == "COMPLETE":
            break
        time.sleep(2)
    report = ctx.call("iam", "get_credential_report")
    if report:
        for row in csv.DictReader(io.StringIO(report["Content"].decode())):
            _user(ctx, row)

    policy = ctx.call("iam", "get_account_password_policy", absent=("NoSuchEntity",))
    if policy is not None:
        rules = policy.get("PasswordPolicy", {})
        if rules.get("MinimumPasswordLength", 0) < 14 or not rules.get("PasswordReusePrevention"):
            ctx.add("iam-password-policy", "Medium", "Weak or missing IAM password policy",
                    "The password policy does not require 14 characters and prevent reuse.",
                    "Set a minimum length of 14 and prevent password reuse.", "account password policy",
                    f"minimum length {rules.get('MinimumPasswordLength', 'not set')}")


def _user(ctx: Context, row: dict) -> None:
    name = row["user"]
    keys = [n for n in ("1", "2") if row.get(f"access_key_{n}_active") == "true"]
    if name == "<root_account>":
        if keys:
            ctx.add("iam-root-key", "Critical", "Root account has access keys",
                    "Root keys can't be limited by any policy.", "Delete the root access keys.", "root")
        if row.get("mfa_active") != "true":
            ctx.add("iam-root-mfa", "Critical", "Root account has no MFA",
                    "A stolen root password gives full control of the account.", "Enable MFA on root.", "root")
        return
    if row.get("password_enabled") == "true" and row.get("mfa_active") != "true":
        ctx.add("iam-user-mfa", "Medium", "Console users without MFA",
                "A leaked password is enough to sign in.", "Require MFA for every console user.", name)
    for n in keys:
        age = _age_days(row.get(f"access_key_{n}_last_rotated", ""))
        if age is not None and age > _MAX_KEY_AGE:
            ctx.add("iam-old-key", "Medium", "Access keys older than 90 days",
                    "Long-lived keys are more likely to have leaked.",
                    "Rotate or delete them, and prefer roles.", name, f"key {n} is {age} days old")
    if len(keys) > 1:
        ctx.add("iam-two-keys", "Low", "Users with two active access keys",
                "Extra keys are often forgotten.", "Keep one active key at most.", name)


def roles(ctx: Context) -> None:
    listed = ctx.items("iam", "list_roles", "Roles")
    for role in listed or []:
        if role.get("Path", "").startswith("/aws-service-role/"):
            continue
        _trust(ctx, role)


def _trust(ctx: Context, role: dict) -> None:
    name = role["RoleName"]
    external, anyone, open_oidc, no_external_id = [], False, [], False
    for statement in _list(_document(role.get("AssumeRolePolicyDocument")).get("Statement")):
        if statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal", {})
        conditions = statement.get("Condition") or {}
        keys = {k.lower(): _list(v) for block in conditions.values() for k, v in block.items()}
        if principal == "*":
            principal = {"AWS": "*"}
        for arn in _list(principal.get("AWS")):
            if arn == "*":
                anyone = anyone or not conditions
            else:
                account = arn.split(":")[4] if arn.startswith("arn:") else arn
                if account.isdigit() and account != ctx.account:
                    external.append(arn)
                    if (arn.endswith(":root") or arn.isdigit()) and "sts:externalid" not in keys:
                        no_external_id = True
        for provider in _list(principal.get("Federated")):
            # any public CI provider: without a subject condition, every tenant of it can assume the role
            host = provider.split("oidc-provider/", 1)[-1]
            if host in ("token.actions.githubusercontent.com", "gitlab.com", "app.terraform.io"):
                subjects = keys.get(f"{host}:sub", [])
                if not subjects or any(s in ("*", "repo:*", "repo:*/*") for s in subjects):
                    open_oidc.append(host)

    if anyone:
        ctx.add("iam-trust-anyone", "Critical", "Role can be assumed by anyone",
                "The trust policy allows any AWS identity with no condition.",
                "Name the exact principals allowed.", name)
    if open_oidc:
        ctx.add("iam-oidc-open", "Critical", "Role can be assumed from any CI repository",
                "The trust policy has no condition on the token subject, so a pipeline in any repository "
                "or workspace of that provider can assume the role.",
                "Add a condition on the sub claim naming your organisation, repository and branch.",
                name, ", ".join(open_oidc))
    if not external:
        return

    attached = ctx.items("iam", "list_attached_role_policies", "AttachedPolicies", RoleName=name) or []
    managed = {p["PolicyArn"] for p in attached}
    who = ", ".join(sorted(set(external)))
    if _ADMIN in managed:
        ctx.add("iam-external-admin", "High", "Other accounts hold administrator access",
                "Anyone who compromises the trusted identity controls this account.",
                "Replace AdministratorAccess with only the permissions needed.", name, who)
    if no_external_id:
        ctx.add("iam-external-id", "High" if managed & {_ADMIN, _READ_ALL} else "Medium",
                "Another account is trusted as a whole, with no external ID",
                "Any identity that account permits can assume the role (confused deputy risk). "
                "Your own organisation's accounts may be expected here.",
                "Name the exact role trusted, and require an external ID for third parties.", name, who)

    for policy in ctx.items("iam", "list_role_policies", "PolicyNames", RoleName=name) or []:
        response = ctx.call("iam", "get_role_policy", RoleName=name, PolicyName=policy)
        for statement in _list(_document((response or {}).get("PolicyDocument")).get("Statement")):
            actions = {a.lower() for a in _list(statement.get("Action"))}
            if (statement.get("Effect") == "Allow" and actions & {"iam:passrole", "iam:*", "*"}
                    and "*" in _list(statement.get("Resource")) and not statement.get("Condition")):
                ctx.add("iam-external-passrole", "High", "Externally assumed role can pass any role",
                        "With iam:PassRole on all resources, the caller may be able to gain a stronger role.",
                        "Limit iam:PassRole to named roles and set iam:PassedToService.", name, f"{who}; {policy}")
