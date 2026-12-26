"""Threat detection, logging, edge protection and account settings."""

from __future__ import annotations

from awsassess.core import Context

# domains used to confirm blind injection and request forgery
_TESTING_DOMAINS = (".oast.pro", ".oast.live", ".oast.site", ".oast.online", ".oast.fun", ".oast.me",
                    ".interact.sh", ".oastify.com", ".burpcollaborator.net")
_PROTECTIONS = {"EKS_AUDIT_LOGS", "EKS_RUNTIME_MONITORING", "RUNTIME_MONITORING", "LAMBDA_NETWORK_LOGS",
                "RDS_LOGIN_EVENTS", "EBS_MALWARE_PROTECTION", "S3_DATA_EVENTS"}


def threats(ctx: Context, region: str, in_use: bool) -> None:
    detectors = ctx.items("guardduty", "list_detectors", "DetectorIds", region)
    if detectors is None:
        return
    if not detectors:
        if in_use:
            ctx.add("guardduty-off", "Medium", "Threat detection is off where resources run",
                    "Attacks in this region may go unnoticed.", "Enable GuardDuty in every region.",
                    "GuardDuty", region=region)
        return
    for detector in detectors:
        info = ctx.call("guardduty", "get_detector", region, DetectorId=detector) or {}
        off = sorted(f["Name"] for f in info.get("Features", [])
                     if f["Name"] in _PROTECTIONS and f.get("Status") == "DISABLED")
        if off:
            ctx.add("guardduty-protection", "Low", "Threat detection protections are off",
                    "Some attack types are not monitored.", "Enable the plans that match services in use.",
                    "GuardDuty", ", ".join(off), region)
        ids = ctx.items("guardduty", "list_findings", "FindingIds", region, DetectorId=detector,
                        FindingCriteria={"Criterion": {"service.archived": {"Eq": ["false"]}}}) or []
        for start in range(0, len(ids), 50):
            response = ctx.call("guardduty", "get_findings", region, DetectorId=detector,
                                FindingIds=ids[start:start + 50]) or {}
            for finding in response.get("Findings", []):
                _threat(ctx, finding, region)


def _threat(ctx: Context, finding: dict, region: str) -> None:
    resource = finding.get("Resource", {}).get("InstanceDetails", {}).get("InstanceId") or finding.get("Type", "")
    domain = finding.get("Service", {}).get("Action", {}).get("DnsRequestAction", {}).get("Domain", "")
    seen = finding.get("Service", {}).get("EventFirstSeen", "")[:19]
    if domain.lower().rstrip(".").endswith(_TESTING_DOMAINS):
        ctx.add("testing-domain", "High", "Servers contacted attack testing domains",
                "These domains confirm that a server processed a test or attack payload. Check whether an "
                "authorised test was running.", "If none was, investigate as an incident.",
                resource, f"{domain} at {seen}", region)
    elif finding.get("Severity", 0) >= 7:
        ctx.add("guardduty-findings", "High", "Open high-severity threat detection findings",
                "GuardDuty reports activity that needs investigation.", "Investigate and archive each one.",
                resource, f"{finding.get('Type')} at {seen}", region)


def logging_checks(ctx: Context) -> None:
    trails = ctx.items("cloudtrail", "describe_trails", "trailList", "us-east-1")
    if trails is None:
        return
    active = []
    for trail in trails:
        if not trail.get("IsMultiRegionTrail"):
            continue
        status = ctx.call("cloudtrail", "get_trail_status", trail.get("HomeRegion", "us-east-1"),
                          Name=trail["TrailARN"])
        if status is None or status.get("IsLogging"):
            active.append(trail)
    if not active:
        ctx.add("cloudtrail-off", "High", "No multi-region CloudTrail is logging",
                "Account activity can't be investigated.", "Create a multi-region trail.", "CloudTrail")
    selectors = [ctx.call("cloudtrail", "get_event_selectors", t.get("HomeRegion", "us-east-1"),
                          TrailName=t["TrailARN"]) for t in active]
    if active and all(s is not None and not _records_reads(s) for s in selectors):
        ctx.add("cloudtrail-reads", "Medium", "CloudTrail does not record read activity",
                "Only changes are logged, so looking around the account leaves no record.",
                "Record both read and write management events.", active[0]["Name"])
    for trail in active:
        if not trail.get("LogFileValidationEnabled"):
            ctx.add("cloudtrail-validation", "Low", "CloudTrail log validation is off",
                    "Changes to log files would not be detected.", "Enable log file validation.", trail["Name"])


def _records_reads(selectors: dict) -> bool:
    if any(s.get("IncludeManagementEvents") and s.get("ReadWriteType") in ("All", "ReadOnly")
           for s in selectors.get("EventSelectors", [])):
        return True
    for selector in selectors.get("AdvancedEventSelectors", []):
        fields = {f["Field"]: f.get("Equals") for f in selector.get("FieldSelectors", [])}
        if fields.get("eventCategory") == ["Management"] and fields.get("readOnly") != ["false"]:
            return True
    return False


def account_settings(ctx: Context, region: str) -> None:
    setting = ctx.call("ssm", "get_service_setting", region,
                       SettingId="/ssm/documents/console/public-sharing-permission")
    if (setting or {}).get("ServiceSetting", {}).get("SettingValue") == "Enable":
        ctx.add("ssm-sharing", "Low", "SSM documents can be shared publicly",
                "A document with internal details could be published.", "Block public sharing.",
                "Systems Manager", region=region)


def load_balancers(ctx: Context, region: str) -> None:
    for lb in ctx.items("elbv2", "describe_load_balancers", "LoadBalancers", region) or []:
        if lb.get("Scheme") != "internet-facing" or lb.get("Type") != "application":
            continue
        name = lb["LoadBalancerName"]
        for listener in ctx.items("elbv2", "describe_listeners", "Listeners", region,
                                  LoadBalancerArn=lb["LoadBalancerArn"]) or []:
            if listener.get("Protocol") == "HTTP" and any(
                    a.get("Type") == "forward" for a in listener.get("DefaultActions", [])):
                ctx.add("alb-http", "Medium", "Load balancer serves unencrypted HTTP",
                        "Traffic is forwarded without TLS.", "Redirect HTTP to HTTPS.", name,
                        f"port {listener.get('Port')}", region)
            policy = listener.get("SslPolicy", "")
            if policy and "TLS13" not in policy and "FS" not in policy:
                ctx.add("alb-tls", "Low", "Older TLS policy on load balancers",
                        "The policy may permit weak cipher suites.", "Use a current TLS 1.2/1.3 policy.",
                        name, policy, region)
        acl = ctx.call("wafv2", "get_web_acl_for_resource", region, ResourceArn=lb["LoadBalancerArn"])
        if acl is not None and not acl.get("WebACL"):
            ctx.add("alb-waf", "Low", "Public load balancers without a web application firewall",
                    "Common web attacks are not filtered.", "Attach a web ACL.", name, region=region)


def distributions(ctx: Context) -> None:
    response = ctx.call("cloudfront", "list_distributions")
    pending = (response or {}).get("DistributionList", {})
    while pending:
        for dist in pending.get("Items", []):
            name = (dist.get("Aliases", {}).get("Items") or [dist.get("DomainName", dist["Id"])])[0]
            logging_config = ctx.call("cloudfront", "get_distribution_config", Id=dist["Id"])
            config = (logging_config or {}).get("DistributionConfig")
            if config is not None and not config.get("Logging", {}).get("Enabled"):
                ctx.add("cloudfront-logs", "Low", "CDN distributions without standard access logging",
                        "Requests may not be recorded (CloudWatch log delivery is not checked).",
                        "Enable access logging.", name)
            if not dist.get("WebACLId"):
                ctx.add("cloudfront-waf", "Low", "CDN distributions without a web application firewall",
                        "Common web attacks are not filtered at the edge.", "Attach a web ACL.", name)
        marker = pending.get("NextMarker")
        more = ctx.call("cloudfront", "list_distributions", Marker=marker) if marker else None
        pending = (more or {}).get("DistributionList", {})
