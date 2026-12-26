"""Sections 4 and 5: logging and monitoring."""

from __future__ import annotations

import re

from awsassess.cis import control, verdict
from awsassess.cis.storage import buckets
from awsassess.core import Context


def _trails(ctx: Context) -> list[dict]:
    return ctx.list("cloudtrail", "describe_trails", "trailList", "us-east-1")


def _logging(ctx: Context, trail: dict) -> bool:
    got = ctx.get("cloudtrail", "get_trail_status", trail.get("HomeRegion"), Name=trail["TrailARN"])
    return bool((got or {}).get("IsLogging"))


def _selectors(ctx: Context, trail: dict) -> dict:
    return ctx.get("cloudtrail", "get_event_selectors", trail.get("HomeRegion"), TrailName=trail["TrailARN"]) or {}


def records_all_management(selectors: dict) -> bool:
    if any(s.get("IncludeManagementEvents") and s.get("ReadWriteType") == "All"
           for s in selectors.get("EventSelectors", [])):
        return True
    for selector in selectors.get("AdvancedEventSelectors", []):
        fields = {f["Field"]: f for f in selector.get("FieldSelectors", [])}
        if fields.get("eventCategory", {}).get("Equals") == ["Management"] and set(fields) == {"eventCategory"}:
            return True
    return False


def records_all_s3(selectors: dict, kind: str) -> bool:
    """Whether object events of `kind` ("Read" or "Write") are recorded for every bucket."""
    for selector in selectors.get("EventSelectors", []):
        if selector.get("ReadWriteType") not in ("All", f"{kind}Only"):
            continue
        for resource in selector.get("DataResources", []):
            if resource.get("Type") == "AWS::S3::Object" and {"arn:aws:s3", "arn:aws:s3:::"} & set(
                    resource.get("Values", [])):
                return True
    for selector in selectors.get("AdvancedEventSelectors", []):
        fields = {f["Field"]: f for f in selector.get("FieldSelectors", [])}
        read_only = fields.get("readOnly", {}).get("Equals")
        if (fields.get("eventCategory", {}).get("Equals") == ["Data"]
                and fields.get("resources.type", {}).get("Equals") == ["AWS::S3::Object"]
                and set(fields) <= {"eventCategory", "resources.type", "readOnly"}
                and read_only in (None, ["true" if kind == "Read" else "false"])):
            return True
    return False


def _active_trails(ctx: Context) -> list[dict]:
    """Multi-region trails that are logging every management event."""
    return [t for t in _trails(ctx) if t.get("IsMultiRegionTrail") and _logging(ctx, t)
            and records_all_management(_selectors(ctx, t))]


@control("4.1", 1, "High", "Ensure CloudTrail is enabled in all regions",
         "Create a multi-region trail that records read and write management events, and keep it logging.")
def cloudtrail(ctx: Context):
    return verdict([] if _active_trails(ctx) else ["no multi-region trail logs all management events"],
                   "A multi-region trail is logging.")


@control("4.2", 2, "Medium", "Ensure CloudTrail log file validation is enabled",
         "aws cloudtrail update-trail --name NAME --enable-log-file-validation")
def validation(ctx: Context):
    if not _trails(ctx):
        return "FAIL", "no trails"
    return verdict([t["Name"] for t in _trails(ctx) if not t.get("LogFileValidationEnabled")],
                   "Validation is on for every trail.")


@control("4.3", 2, "Medium", "Ensure AWS Config is enabled in all regions",
         "Enable a Config recorder for all resource types in every region, and start it.")
def config(ctx: Context):
    bad, global_types = [], False
    for region in ctx.regions:
        got = ctx.get("config", "describe_configuration_recorders", region)
        status = ctx.get("config", "describe_configuration_recorder_status", region)
        if got is None or status is None:
            continue
        running = {s["name"] for s in status.get("ConfigurationRecordersStatus", [])
                   if s.get("recording") and s.get("lastStatus", "").upper() != "FAILURE"}
        groups = [r.get("recordingGroup", {}) for r in got.get("ConfigurationRecorders", [])
                  if r["name"] in running]
        if not any(g.get("allSupported") for g in groups):
            bad.append(region)
        global_types = global_types or any(g.get("includeGlobalResourceTypes") for g in groups)
    if not bad and not global_types:
        bad.append("global resource types are not recorded in any region")
    return verdict(bad, "Recording in every region checked.")


@control("4.4", 1, "Medium", "Ensure that server access logging is enabled on the CloudTrail S3 bucket",
         "Turn on server access logging for each CloudTrail bucket.")
def trail_bucket_logging(ctx: Context):
    if not _trails(ctx):
        return "FAIL", "no trails"
    bad = []
    for name in sorted({t["S3BucketName"] for t in _trails(ctx)}):
        got = ctx.get("s3", "get_bucket_logging", Bucket=name)
        if got is not None and not got.get("LoggingEnabled"):
            bad.append(name)
    return verdict(bad, "Access logging is on.")


@control("4.5", 2, "Medium", "Ensure CloudTrail logs are encrypted at rest using KMS CMKs",
         "aws cloudtrail update-trail --name NAME --kms-key-id KEY")
def trail_kms(ctx: Context):
    if not _trails(ctx):
        return "FAIL", "no trails"
    return verdict([t["Name"] for t in _trails(ctx) if not t.get("KmsKeyId")], "Every trail uses a KMS key.")


@control("4.6", 2, "Low", "Ensure rotation for customer-created symmetric CMKs is enabled",
         "aws kms enable-key-rotation --key-id KEY")
def key_rotation(ctx: Context):
    bad = []
    for region in ctx.regions:
        for key in ctx.list("kms", "list_keys", "Keys", region):
            got = ctx.get("kms", "describe_key", region, KeyId=key["KeyId"])
            meta = (got or {}).get("KeyMetadata", {})
            if (meta.get("KeyManager") != "CUSTOMER" or meta.get("KeyState") != "Enabled"
                    or meta.get("KeySpec") != "SYMMETRIC_DEFAULT" or meta.get("Origin") != "AWS_KMS"):
                continue
            status = ctx.get("kms", "get_key_rotation_status", region, KeyId=key["KeyId"])
            if status is not None and not status.get("KeyRotationEnabled"):
                bad.append(f"{key['KeyId']} ({region})")
    return verdict(bad, "Rotation is on for every eligible key.")


@control("4.7", 2, "Medium", "Ensure VPC flow logging is enabled in all VPCs",
         "Create a flow log for each listed VPC.")
def flow_logs(ctx: Context):
    bad = []
    for region in ctx.regions:
        logged = {f["ResourceId"] for f in ctx.list("ec2", "describe_flow_logs", "FlowLogs", region)
                  if f.get("FlowLogStatus") == "ACTIVE"}
        bad += [f"{v['VpcId']} ({region})" for v in ctx.list("ec2", "describe_vpcs", "Vpcs", region)
                if v["VpcId"] not in logged]
    return verdict(bad, "Every VPC has flow logs.")


def _object_logging(ctx: Context, kind: str):
    if not buckets(ctx):
        return "NA", "No buckets."
    logged = any(t.get("IsMultiRegionTrail") and _logging(ctx, t) and records_all_s3(_selectors(ctx, t), kind)
                 for t in _trails(ctx))
    return verdict([] if logged else [f"no multi-region trail records S3 {kind.lower()} events for all buckets"],
                   "Recorded for all buckets.")


@control("4.8", 2, "Medium", "Ensure that object-level logging for write events is enabled for S3 buckets",
         "Add S3 data events (write) for all buckets to a multi-region trail.")
def s3_writes(ctx: Context):
    return _object_logging(ctx, "Write")


@control("4.9", 2, "Medium", "Ensure that object-level logging for read events is enabled for S3 buckets",
         "Add S3 data events (read) for all buckets to a multi-region trail.")
def s3_reads(ctx: Context):
    return _object_logging(ctx, "Read")


@control("4.10", 1, "Medium", "Ensure all AWS-managed web front-end services have access logging enabled",
         "Enable access logging on CloudFront distributions, load balancers and API stages.")
def front_end_logging(ctx: Context):
    bad, unsure = [], []
    marker = None
    while True:
        extra = {"Marker": marker} if marker else {}
        page = (ctx.get("cloudfront", "list_distributions", **extra) or {}).get("DistributionList", {})
        for dist in page.get("Items", []):
            got = ctx.get("cloudfront", "get_distribution_config", Id=dist["Id"])
            if got and not got["DistributionConfig"].get("Logging", {}).get("Enabled"):
                unsure.append(f"CloudFront {dist['Id']} has no standard logging")
        marker = page.get("NextMarker")
        if not marker:
            break
    for region in ctx.regions:
        for lb in ctx.list("elbv2", "describe_load_balancers", "LoadBalancers", region):
            if lb.get("Type") == "gateway":
                continue
            got = ctx.get("elbv2", "describe_load_balancer_attributes", region,
                          LoadBalancerArn=lb["LoadBalancerArn"])
            if got and {"Key": "access_logs.s3.enabled", "Value": "true"} not in got.get("Attributes", []):
                bad.append(f"load balancer {lb['LoadBalancerName']} ({region})")
        for api in ctx.list("apigateway", "get_rest_apis", "items", region):
            got = ctx.get("apigateway", "get_stages", region, restApiId=api["id"])
            bad += [f"API {api['name']}/{s['stageName']} ({region})" for s in (got or {}).get("item", [])
                    if not s.get("accessLogSettings", {}).get("destinationArn")]
    if bad:
        return "FAIL", "; ".join(bad + unsure)
    if unsure:
        return "MANUAL", "; ".join(unsure) + "; check for CloudWatch log delivery."
    return "PASS", "Logging is on for every front end found."


def pattern_matches(pattern: str, required: tuple[str, ...]) -> bool:
    """Whether a metric filter pattern mentions every term, ignoring spacing and quoting."""
    text = re.sub(r"""[\s"'()]""", "", pattern)
    return all(re.sub(r"""[\s"'()]""", "", term) in text for term in required)


def alerting(ctx: Context, required: tuple[str, ...], there: Context | None = None):
    """A metric filter on a trail's log group, with an alarm that notifies a subscribed SNS topic."""
    there = there or ctx  # filters and alarms live with the log group
    for trail in _active_trails(ctx):
        group = trail.get("CloudWatchLogsLogGroupArn", "")
        if not group or (there is not ctx and group.split(":")[4] != there.account):
            continue
        region, name = group.split(":")[3], group.split(":")[6]
        for item in there.list("logs", "describe_metric_filters", "metricFilters", region, logGroupName=name):
            if not pattern_matches(item.get("filterPattern", ""), required):
                continue
            for metric in item.get("metricTransformations", []):
                got = there.get("cloudwatch", "describe_alarms_for_metric", region,
                              MetricName=metric["metricName"], Namespace=metric["metricNamespace"])
                for alarm in (got or {}).get("MetricAlarms", []):
                    for topic in alarm.get("AlarmActions", []) if alarm.get("ActionsEnabled", True) else []:
                        if not topic.startswith("arn:aws:sns:"):
                            continue
                        subs = there.list("sns", "list_subscriptions_by_topic", "Subscriptions",
                                        topic.split(":")[3], TopicArn=topic)
                        if any(s.get("SubscriptionArn", "").startswith("arn:") for s in subs):
                            return True
    return False


def _log_accounts_elsewhere(ctx: Context) -> list[str]:
    """Other accounts that hold the log groups of the multi-region trails seen here."""
    found = {t["CloudWatchLogsLogGroupArn"].split(":")[4] for t in _trails(ctx)
             if t.get("IsMultiRegionTrail") and t.get("CloudWatchLogsLogGroupArn")}
    return sorted(found - {ctx.account})


def _monitored_there(ctx: Context, required: tuple[str, ...]):
    there, before = ctx.logs, ctx.logs.failures
    found = alerting(ctx, required, there)
    if there.failures > before:  # an unanswered call must not read as PASS or FAIL
        for note in there.not_checked:
            ctx.skip("logging account", None, note)
        ctx.failures += 1
    if found:
        return "PASS", f"A filter and alarm with a subscriber exist in logging account {there.account}."
    return "FAIL", (f"No matching metric filter with an alarm and subscriber in logging account {there.account}. "
                    "Monitoring done in another tool is not visible here.")


def _monitored(ctx: Context, required: tuple[str, ...]):
    elsewhere = _log_accounts_elsewhere(ctx)
    if ctx.logs is not None and ctx.logs.account in elsewhere:
        return _monitored_there(ctx, required)
    if elsewhere:  # filters and alarms live with the log group, which can't be read from here
        return "MANUAL", (f"CloudTrail logs go to account {', '.join(elsewhere)}; "
                          "give its sign-in as the logging account, or check there.")
    if alerting(ctx, required):
        return "PASS", "A filter and alarm with a subscriber exist."
    return "FAIL", ("No matching metric filter with an alarm and subscriber on a multi-region trail that "
                    "records all management events. Monitoring done in another tool is not visible here.")


def _sources(service: str, *events: str) -> tuple[str, ...]:
    return (f"$.eventSource={service}",) + tuple(f"$.eventName={e}" for e in events)


# id, level, risk, title, terms the filter pattern must contain
_ALARMS = (
    ("5.1", 2, "Medium", "unauthorized API calls are monitored", ("UnauthorizedOperation", "AccessDenied")),
    ("5.2", 1, "Medium", "management console sign-in without MFA is monitored",
     ("$.eventName=ConsoleLogin", "$.additionalEventData.MFAUsed!=Yes")),
    ("5.3", 1, "High", "usage of the 'root' account is monitored",
     ("$.userIdentity.type=Root", "$.userIdentity.invokedByNOTEXISTS")),
    ("5.4", 1, "Medium", "IAM policy changes are monitored",
     ("DeleteGroupPolicy", "PutRolePolicy", "CreatePolicy", "AttachRolePolicy", "DetachUserPolicy")),
    ("5.5", 1, "Medium", "CloudTrail configuration changes are monitored",
     ("CreateTrail", "UpdateTrail", "DeleteTrail", "StartLogging", "StopLogging")),
    ("5.6", 2, "Low", "AWS Management Console authentication failures are monitored",
     ("ConsoleLogin", "Failed authentication")),
    ("5.7", 2, "Low", "disabling or scheduled deletion of customer created CMKs is monitored",
     _sources("kms.amazonaws.com", "DisableKey", "ScheduleKeyDeletion")),
    ("5.8", 1, "Medium", "S3 bucket policy changes are monitored",
     _sources("s3.amazonaws.com", "PutBucketAcl", "PutBucketPolicy", "DeleteBucketPolicy")),
    ("5.9", 2, "Low", "AWS Config configuration changes are monitored",
     _sources("config.amazonaws.com", "StopConfigurationRecorder", "DeleteDeliveryChannel")),
    ("5.10", 2, "Low", "security group changes are monitored",
     ("AuthorizeSecurityGroupIngress", "RevokeSecurityGroupIngress", "CreateSecurityGroup", "DeleteSecurityGroup")),
    ("5.11", 2, "Low", "Network Access Control List (NACL) changes are monitored",
     ("CreateNetworkAcl", "DeleteNetworkAcl", "ReplaceNetworkAclEntry", "ReplaceNetworkAclAssociation")),
    ("5.12", 1, "Low", "changes to network gateways are monitored",
     ("CreateCustomerGateway", "DeleteCustomerGateway", "CreateInternetGateway", "DetachInternetGateway")),
    ("5.13", 1, "Low", "route table changes are monitored",
     ("CreateRoute", "CreateRouteTable", "ReplaceRoute", "DeleteRouteTable", "DisassociateRouteTable")),
    ("5.14", 1, "Low", "VPC changes are monitored",
     ("CreateVpc", "DeleteVpc", "ModifyVpcAttribute", "AcceptVpcPeeringConnection", "DeleteVpcPeeringConnection")),
    ("5.15", 1, "Low", "AWS Organizations changes are monitored",
     ("organizations.amazonaws.com", "AcceptHandshake", "CreateAccount", "LeaveOrganization", "MoveAccount")),
)


def _alarm_control(id, level, risk, title, required) -> None:
    control(id, level, risk, f"Ensure {title}",
            "Send CloudTrail to CloudWatch Logs, add the metric filter from the benchmark, and alarm on it "
            "to an SNS topic with a confirmed subscriber.")(
        lambda ctx: _monitored(ctx, required))


for _row in _ALARMS:
    _alarm_control(*_row)


@control("5.16", 2, "Medium", "Ensure AWS Security Hub is enabled", "Enable Security Hub in every region.")
def security_hub(ctx: Context):
    off = []
    for region in ctx.regions:
        got = ctx.get("securityhub", "describe_hub", region,
                      absent=("InvalidAccessException", "ResourceNotFoundException"))
        if got is not None and not got.get("HubArn"):
            off.append(region)
    return verdict(off, "Enabled in every region checked.")
