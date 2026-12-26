"""Proof of concept: the API response behind each finding.

Every response is kept while the assessment runs. For a finding, the smallest
part of the response that names the resource is shown, with the AWS CLI command
that returns it. Values that could be secrets are removed before anything is kept.
"""

from __future__ import annotations

import collections
import csv
import io
import json
import re
import shlex

_HIDDEN = "<hidden>"
_SECRET_KEY = re.compile(r"(password|secret(?!.*(arn|id|name|list)$)|^sessiontoken$|^userdata$|privatekey|"
                         r"secretaccesskey|^authorizationdata$|^headervalue$|^authorizationtoken$)", re.I)
# policy settings that only describe passwords
_SAFE_KEYS = {"passwordpolicy", "passwordreuseprevention", "minimumpasswordlength", "requireuppercasecharacters"}
_MAX_LINES = 40

# what each check looks at: the other fields of a record are left out of the picture
_FIELDS = {
    ("iam", "list_roles"): "RoleName Arn AssumeRolePolicyDocument RoleLastUsed",
    ("ec2", "describe_security_groups"): "GroupId GroupName IpPermissions",
    ("ec2", "describe_instances"): "InstanceId State MetadataOptions PublicIpAddress",
    ("inspector2", "list_findings"): "resources id severity title exploitAvailable fixAvailable",
    ("guardduty", "get_findings"): "Type Severity Resource InstanceDetails InstanceId Service EventFirstSeen "
                                   "Action DnsRequestAction Domain",
    ("guardduty", "get_detector"): "Status Features Name",
    ("rds", "describe_db_instances"): "DBInstanceIdentifier Engine EngineVersion DeletionProtection "
                                      "PubliclyAccessible StorageEncrypted BackupRetentionPeriod MultiAZ",
    ("elasticache", "describe_cache_clusters"): "CacheClusterId Engine EngineVersion TransitEncryptionEnabled "
                                                "AtRestEncryptionEnabled",
    ("eks", "describe_cluster"): "cluster name resourcesVpcConfig endpointPublicAccess publicAccessCidrs logging "
                                 "clusterLogging types enabled accessConfig authenticationMode deletionProtection "
                                 "encryptionConfig",
    ("lambda", "list_functions"): "FunctionName Runtime Environment Variables",
    ("ecr", "describe_repositories"): "repositoryName imageTagMutability",
    ("elbv2", "describe_listeners"): "Listeners Port Protocol SslPolicy DefaultActions Type",
    ("wafv2", "get_web_acl_for_resource"): "WebACL Name DefaultAction Rules PreProcessFirewallManagerRuleGroups "
                                           "PostProcessFirewallManagerRuleGroups OverrideAction Count None Action "
                                           "Allow Block",
    ("cloudfront", "list_distributions"): "DistributionList Items Id DomainName Aliases WebACLId",
    ("cloudfront", "get_distribution_config"): "DistributionConfig Logging Enabled Bucket",
    ("ssm", "get_service_setting"): "ServiceSetting SettingId SettingValue",
}

# check id -> the calls that show it, best first
SOURCES: dict[str, tuple[tuple[str, str], ...]] = {}


def _contains(node, keys: set) -> bool:
    if isinstance(node, dict):
        return any(k in keys or _contains(v, keys) for k, v in node.items())
    return isinstance(node, list) and any(_contains(v, keys) for v in node)


def _prune(node, keys: set):
    """Drops the fields the check does not look at. A wanted field with nothing to pick inside is kept whole."""
    if isinstance(node, dict):
        return {k: _prune(v, keys) if _contains(v, keys) else v for k, v in node.items() if k in keys}
    if isinstance(node, list):
        return [_prune(v, keys) for v in node]
    return node


def _sources(service: str, operation: str, *checks: str) -> None:
    for check in checks:
        SOURCES[check] = SOURCES.get(check, ()) + ((service, operation),)


_sources("iam", "get_credential_report", "iam-root-key", "iam-root-mfa", "iam-user-mfa", "iam-old-key", "iam-two-keys")
_sources("iam", "get_account_password_policy", "iam-password-policy")
_sources("iam", "list_roles", "iam-trust-anyone", "iam-oidc-open", "iam-external-id")
_sources("iam", "list_attached_role_policies", "iam-external-admin")
_sources("iam", "list_roles", "iam-external-admin")
_sources("iam", "get_role_policy", "iam-external-passrole")
_sources("ec2", "describe_security_groups", "sg-all", "sg-admin")
_sources("ec2", "describe_instances", "ec2-imdsv1")
_sources("inspector2", "list_findings", "vuln-server", "vuln-image")
_sources("inspector2", "batch_get_account_status", "inspector-off", "inspector-coverage")
_sources("guardduty", "list_detectors", "guardduty-off")
_sources("guardduty", "get_detector", "guardduty-protection")
_sources("guardduty", "get_findings", "testing-domain", "guardduty-findings")
_sources("ssm", "describe_instance_patch_states", "patch-missing")
_sources("ssm", "describe_instance_information", "patch-unknown")
_sources("s3control", "get_public_access_block", "s3-account-block")
_sources("s3", "get_bucket_policy_status", "s3-public")
_sources("s3", "get_bucket_acl", "s3-public")
_sources("ec2", "get_ebs_encryption_by_default", "ebs-default")
_sources("ec2", "get_snapshot_block_public_access_state", "ebs-snapshot-block")
_sources("ec2", "describe_snapshots", "ebs-public")
_sources("ec2", "describe_images", "ami-public")
_sources("rds", "describe_db_instances", "rds-public", "rds-encryption", "rds-deletion", "rds-backup", "engine-eol")
_sources("elasticache", "describe_cache_clusters", "cache-encryption", "engine-eol")
_sources("rds", "describe_db_parameters", "rds-tls")  # see _tls_setting
_sources("eks", "describe_cluster", "eks-public", "eks-many-cidrs", "eks-logs", "eks-secrets", "eks-access")
_sources("lambda", "list_functions", "lambda-runtime", "lambda-secrets")
_sources("lambda", "get_function_url_config", "lambda-url")
_sources("ecr", "describe_repositories", "ecr-mutable")
_sources("cloudtrail", "describe_trails", "cloudtrail-off", "cloudtrail-validation")
_sources("cloudtrail", "get_event_selectors", "cloudtrail-reads")
_sources("config", "describe_configuration_recorders", "config-off")
_sources("accessanalyzer", "list_analyzers", "analyzer-off")
_sources("ssm", "get_service_setting", "ssm-sharing")
_sources("elbv2", "describe_listeners", "alb-http", "alb-tls")
_sources("wafv2", "get_web_acl_for_resource", "alb-waf", "waf-count")
_sources("cloudfront", "get_distribution_config", "cloudfront-logs")
_sources("cloudfront", "list_distributions", "cloudfront-waf", "cloudfront-logs")
_sources("redshift", "describe_clusters", "redshift-public", "redshift-encryption")
_sources("opensearch", "describe_domain", "opensearch-public", "opensearch-encryption")
_sources("dynamodb", "describe_continuous_backups", "dynamodb-pitr")
_sources("route53", "list_resource_record_sets", "dns-public-resolver")
for _service, _operation in (("sqs", "get_queue_attributes"), ("sns", "get_topic_attributes"),
                             ("kms", "get_key_policy"), ("secretsmanager", "get_resource_policy"),
                             ("lambda", "get_policy"), ("ecr", "get_repository_policy")):
    _sources(_service, _operation, "policy-public")


def redact(value, key: str = ""):
    """A copy that is safe to put in a report. Environment variables keep their names, not their values."""
    low = key.lower()
    if low not in _SAFE_KEYS and _SECRET_KEY.search(key) and isinstance(value, (str, bytes)):
        return _HIDDEN
    if isinstance(value, dict):
        if low == "variables":
            return {k: _HIDDEN for k in value}
        return {k: redact(v, k) for k, v in value.items() if k != "ResponseMetadata"}
    if isinstance(value, list):
        if low == "environment":  # ECS style: [{"name": ..., "value": ...}]
            return [{**v, "value": _HIDDEN} if isinstance(v, dict) and "value" in v else redact(v, key)
                    for v in value]
        return [redact(v, key) for v in value]
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value


def command(service: str, operation: str, region: str | None, params: dict) -> str:
    cli_service = {"s3": "s3api", "config": "configservice"}.get(service, service)
    parts = ["aws", cli_service, operation.replace("_", "-")]
    if operation == "get_findings" and len(params.get("FindingIds", [])) > 1:
        params = {**params, "FindingIds": params["FindingIds"][:2]}
    for name, value in params.items():
        flag = "--" + re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", name).lower()
        if isinstance(value, list) and all(isinstance(v, str) for v in value):
            parts += [flag, *map(shlex.quote, value)]
        else:
            parts += [flag, shlex.quote(value if isinstance(value, str) else json.dumps(value, default=str))]
    if region:
        parts += ["--region", region]
    return " ".join(parts)


def _smallest(node, needle: str):
    """The smallest dictionary under `node` that has `needle` in one of its own values or keys."""
    if isinstance(node, dict):
        for child in node.values():
            found = _smallest(child, needle)
            # a bare tag or name pair says nothing: prefer the object around it
            if found is not None:
                return node if set(found) <= {"Key", "Value", "Name"} else found
        if any(isinstance(v, str) and (v == needle or v.endswith(("/" + needle, ":" + needle)))
               for v in node.values()):
            return node
        if needle in node or any(isinstance(v, list) and needle in v for v in node.values()):
            return node
    elif isinstance(node, list):
        for child in node:
            found = _smallest(child, needle)
            if found is not None:
                return found
    return None


def _records(node):
    """Every item of every list under `node`, outermost first."""
    queue = collections.deque([node])
    while queue:
        current = queue.popleft()
        if isinstance(current, dict):
            queue += current.values()
        elif isinstance(current, list):
            yield from (item for item in current if isinstance(item, dict))
            queue += current


def _record(response, needle: str, hint: str, keys: set):
    """The record naming the resource, cut to the fields the check looks at and small enough for a page."""
    fallback = None
    for item in _records(response):
        if _smallest(item, needle) is None:
            continue
        cut = _prune(item, keys) if keys else item
        if len(json.dumps(cut, indent=2, default=str).splitlines()) > _MAX_LINES:
            continue
        if not hint or hint in json.dumps(cut, default=str):
            return cut
        fallback = fallback or cut
    if fallback is not None:
        return fallback
    found = _smallest(response, needle)
    return _prune(found, keys) or found if keys and found is not None else found


def _show(data) -> str:
    lines = json.dumps(data, indent=2, default=str).splitlines()
    if len(lines) > _MAX_LINES:
        lines = lines[:_MAX_LINES] + [f"... {len(lines) - _MAX_LINES} more lines"]
    return "\n".join(lines)


def _credential_rows(response: dict, user: str) -> str | None:
    rows = list(csv.DictReader(io.StringIO(response.get("Content", ""))))
    wanted = ("user", "password_enabled", "mfa_active", "access_key_1_active", "access_key_1_last_rotated",
              "access_key_2_active", "access_key_2_last_rotated")
    name = "<root_account>" if user == "root" else user
    for row in rows:
        if row.get("user") == name:
            return "\n".join(f"{k}: {row[k]}" for k in wanted if k in row)
    return None


def _focus(check: str, response):
    """Long responses whose telling part is near the end are cut down to it."""
    if check == "iam-external-passrole" and "PolicyDocument" in response:
        document = response["PolicyDocument"]
        statements = document.get("Statement", []) if isinstance(document, dict) else []
        statements = statements if isinstance(statements, list) else [statements]
        passing = [s for s in statements if "PassRole" in json.dumps(s) or '"iam:*"' in json.dumps(s)]
        if passing:
            return {**response, "PolicyDocument": {"Statement": passing}}
    if check == "waf-count" and "WebACL" in response:
        acl = response["WebACL"]
        counting = {key: [g for g in value if "Count" in g.get("OverrideAction", {})]
                    for key, value in acl.items() if key.endswith(("Rules", "RuleGroups"))}
        return {"WebACL": {"Name": acl.get("Name"),
                           **{key: [{"Name": g["Name"], "OverrideAction": g["OverrideAction"]} for g in value]
                              for key, value in counting.items() if value}}}
    return response


def _logging_of(calls: list, name: str) -> tuple[str, str] | None:
    """The logging setting of the distribution that answers to `name`."""
    for service, operation, at, params, response in calls:
        config = response.get("DistributionConfig", {})
        names = config.get("Aliases", {}).get("Items", [])
        if operation == "get_distribution_config" and (name in names or params.get("Id") == name):
            shown = {"Aliases": names, "Logging": config.get("Logging")}
            return command(service, operation, at, params), _show({"DistributionConfig": shown})
    return None


def _named(params: dict, needle: str) -> bool:
    return any(isinstance(v, str) and (v == needle or v.endswith(("/" + needle, ":" + needle))
                                       or f"/{needle}/" in v) for v in params.values())


def _tls_setting(calls: list, database: str, region: str | None) -> tuple[str, str] | None:
    """The TLS parameter in the parameter group that the database uses."""
    group = None
    for service, operation, at, _, response in calls:
        if (service, operation) == ("rds", "describe_db_instances") and at == region:
            for db in response.get("DBInstances", []):
                if db.get("DBInstanceIdentifier") == database and db.get("DBParameterGroups"):
                    group = db["DBParameterGroups"][0]["DBParameterGroupName"]
    for service, operation, at, params, response in calls:
        if operation == "describe_db_parameters" and at == region and params.get("DBParameterGroupName") == group:
            wanted = [p for p in response.get("Parameters", [])
                      if p.get("ParameterName") in ("rds.force_ssl", "require_secure_transport")]
            keep = {"ParameterName", "ParameterValue"}
            return command(service, operation, at, params), _show(_prune(wanted, keep))
    return None


def proof(calls: list, check: str, resource: str, region: str, detail: str = "") -> tuple[str, str] | None:
    """(command, output) showing `resource` for this check, or None if nothing recorded shows it."""
    needle = resource.split(" (")[0]
    where = None if region == "global" else region
    if check == "rds-tls":
        return _tls_setting(calls, needle, where)
    if check == "cloudfront-logs":
        found = _logging_of(calls, needle)
        if found:
            return found
    for source in SOURCES.get(check, ()):
        matching = [c for c in calls if (c[0], c[1]) == source and (where is None or c[2] in (where, None))]
        keys = set(_FIELDS.get(source, "").split())
        # calls made for this resource come first: their whole answer is the proof
        for service, operation, at, params, response in matching:
            if _named(params, needle):
                response = _focus(check, response)
                return command(service, operation, at, params), _show(_prune(response, keys) or response
                                                                      if keys else response)
        for service, operation, at, params, response in matching:
            if operation == "get_credential_report":
                text = _credential_rows(response, needle)
            else:
                found = _record(response, needle, detail.split(" at ")[0], keys)
                text = None if found is None else _show(found)
            if text:
                return command(service, operation, at, params), text
        # settings that belong to the account or region, not to a named resource
        if matching and (len(matching) == 1 and where or not where and needle.startswith(("account", "CloudTrail"))):
            service, operation, at, params, response = matching[0]
            return command(service, operation, at, params), _show(_prune(response, keys) or response
                                                                  if keys else response)
    return None


def attach(findings: list, calls: list, per_finding: int = 3) -> None:
    by_call: dict = collections.defaultdict(list)
    for call in calls:
        by_call[(call[0], call[1])].append(call)
    for finding in findings:
        relevant = [c for source in SOURCES.get(finding.check, ()) for c in by_call[source]]
        if finding.check == "rds-tls":
            relevant += by_call[("rds", "describe_db_instances")]
        seen: dict = {}
        # a few examples are enough: the full list of resources is in the finding
        for entry in finding.resources[:per_finding * 2]:
            found = proof(relevant, finding.check, entry["resource"], entry["region"], entry["detail"])
            if found:
                seen[found] = True
            if len(seen) == per_finding:
                break
        if not finding.proof:  # some checks record their own
            finding.proof = [{"command": c, "output": o} for c, o in seen]
