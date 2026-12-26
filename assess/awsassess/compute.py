"""Servers, network exposure, containers, functions and their scan results."""

from __future__ import annotations

import collections
import re

from awsassess.core import Context

_ADMIN_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server",
                6379: "Redis", 27017: "MongoDB", 9200: "OpenSearch", 23: "Telnet", 445: "SMB"}
# runtimes AWS no longer patches
_OLD_RUNTIMES = {"python2.7", "python3.6", "python3.7", "python3.8", "python3.9", "nodejs10.x", "nodejs12.x",
                 "nodejs14.x", "nodejs16.x", "nodejs18.x", "ruby2.5", "ruby2.7", "go1.x", "java8", "dotnet6",
                 "dotnetcore3.1", "provided"}
_SECRET_NAME = re.compile(r"(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_KEY)(?!.*(ARN|NAME|PATH|ID$))", re.I)


def network(ctx: Context, region: str) -> None:
    for group in ctx.items("ec2", "describe_security_groups", "SecurityGroups", region) or []:
        for rule in group.get("IpPermissions", []):
            sources = [r["CidrIp"] for r in rule.get("IpRanges", [])] + [r["CidrIpv6"] for r in rule.get("Ipv6Ranges", [])]
            if not {"0.0.0.0/0", "::/0"} & set(sources):
                continue
            label = f"{group['GroupId']} ({group.get('GroupName', '')})"
            if rule.get("IpProtocol") == "-1":
                ctx.add("sg-all", "Critical", "Security group open to the internet on every port",
                        "Anything attached to it can be reached on any port.",
                        "Allow only the ports and sources needed.", label, region=region)
                continue
            low, high = rule.get("FromPort", 0), rule.get("ToPort", 65535)
            exposed = [f"{port} {name}" for port, name in _ADMIN_PORTS.items() if low <= port <= high]
            if exposed and rule.get("IpProtocol") in ("tcp", "6"):
                ctx.add("sg-admin", "High", "Administration or database ports open to the internet",
                        "These services are a common target for password guessing and exploits.",
                        "Restrict the source addresses or use Session Manager or a VPN.", label,
                        ", ".join(exposed), region)


def servers(ctx: Context, region: str) -> int:
    reservations = ctx.items("ec2", "describe_instances", "Reservations", region) or []
    running = [i for r in reservations for i in r["Instances"] if i["State"]["Name"] == "running"]
    for instance in running:
        if instance.get("MetadataOptions", {}).get("HttpTokens") != "required":
            ctx.add("ec2-imdsv1", "Medium", "Instances still allow IMDSv1",
                    "A request forgery flaw in an application can steal the instance role's credentials.",
                    "Set HttpTokens to required.", instance["InstanceId"], region=region)
    return len(running)


def vulnerabilities(ctx: Context, region: str, running: int) -> None:
    """Critical and High package findings that AWS Inspector already holds."""
    status = ctx.call("inspector2", "batch_get_account_status", region)
    if status is None:
        return
    state = (status.get("accounts") or [{}])[0].get("state", {}).get("status")
    if state != "ENABLED":
        if running:
            ctx.add("inspector-off", "Medium", "Vulnerability scanning is not enabled",
                    "AWS Inspector is off, so servers and images here were not assessed for missing patches.",
                    "Enable AWS Inspector.", "Inspector", f"{running} running instance(s)", region)
        return
    resources = (status.get("accounts") or [{}])[0].get("resourceState", {})
    off = sorted(k for k in ("ec2", "ecr", "lambda") if resources.get(k, {}).get("status") == "DISABLED")
    if off and running:
        ctx.add("inspector-coverage", "Low", "Vulnerability scanning does not cover every resource type",
                "AWS Inspector is on, but some resource types are not scanned.", "Turn on the missing scan types.",
                "Inspector", "not scanned: " + ", ".join(off), region)
    findings = ctx.items("inspector2", "list_findings", "findings", region, filterCriteria={
        "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}],
        "severity": [{"comparison": "EQUALS", "value": "CRITICAL"}, {"comparison": "EQUALS", "value": "HIGH"}],
    })
    counts: dict = collections.defaultdict(collections.Counter)
    for finding in findings or []:
        if finding.get("type") != "PACKAGE_VULNERABILITY" or finding.get("severity") not in ("CRITICAL", "HIGH"):
            continue
        resource = finding["resources"][0]
        if resource["type"] == "AWS_ECR_CONTAINER_IMAGE":
            name = resource.get("details", {}).get("awsEcrContainerImage", {}).get("repositoryName", resource["id"])
            key = ("image", name)
        else:
            key = ("server", resource["id"])
        counts[key][finding["severity"]] += 1
        counts[key]["exploit"] += finding.get("exploitAvailable") == "YES"
    for (kind, name), c in sorted(counts.items(), key=lambda kv: -kv[1]["CRITICAL"]):
        detail = f"{c['CRITICAL']} critical, {c['HIGH']} high, {c['exploit']} with a known exploit"
        if kind == "server":
            ctx.add("vuln-server", "High", "Servers and functions with unpatched vulnerabilities",
                    "AWS Inspector reports Critical or High package vulnerabilities (counted per package).",
                    "Patch or rebuild from current images, on a regular schedule.", name, detail, region)
        else:
            ctx.add("vuln-image", "Medium", "Container images with vulnerabilities",
                    "AWS Inspector reports Critical or High vulnerabilities; this may include old images.",
                    "Rebuild on current base images and expire old ones.", name, detail, region)


def clusters(ctx: Context, region: str) -> None:
    for name in ctx.items("eks", "list_clusters", "clusters", region) or []:
        cluster = (ctx.call("eks", "describe_cluster", region, name=name) or {}).get("cluster")
        if not cluster:
            continue
        network_config = cluster.get("resourcesVpcConfig", {})
        allowed = network_config.get("publicAccessCidrs", [])
        if network_config.get("endpointPublicAccess") and "0.0.0.0/0" in allowed:
            ctx.add("eks-public", "High", "Kubernetes API open to the internet",
                    "Anyone can reach the cluster API.", "Restrict the allowed addresses or make it private.",
                    name, region=region)
        elif network_config.get("endpointPublicAccess") and len(allowed) > 10:
            ctx.add("eks-many-cidrs", "Medium", "Kubernetes API allows a long list of addresses",
                    "Long lists tend to keep addresses that have changed hands.",
                    "Remove stale entries or use a private endpoint.", name, f"{len(allowed)} ranges", region)
        logged = {t for entry in cluster.get("logging", {}).get("clusterLogging", [])
                  if entry.get("enabled") for t in entry.get("types", [])}
        missing = sorted({"api", "audit", "authenticator", "controllerManager", "scheduler"} - logged)
        if missing:
            ctx.add("eks-logs", "Low", "Kubernetes control plane logs incomplete",
                    "Some cluster activity is not recorded.", "Enable all log types.", name,
                    "missing: " + ", ".join(missing), region)
        mode = cluster.get("accessConfig", {}).get("authenticationMode")
        if mode == "CONFIG_MAP" or cluster.get("deletionProtection") is False:
            ctx.add("eks-access", "Low", "Kubernetes cluster access and deletion settings",
                    "Access is managed only in the aws-auth ConfigMap, or the cluster can be deleted by mistake.",
                    "Move to EKS access entries and enable deletion protection.", name,
                    f"authentication {mode}, deletion protection {cluster.get('deletionProtection')}", region)
        if not cluster.get("encryptionConfig"):
            ctx.add("eks-secrets", "Low", "Kubernetes secrets without a customer KMS key",
                    "Envelope encryption with your own key is not configured.", "Configure secrets encryption.",
                    name, region=region)


def functions(ctx: Context, region: str) -> None:
    for function in ctx.items("lambda", "list_functions", "Functions", region) or []:
        name = function["FunctionName"]
        if function.get("Runtime") in _OLD_RUNTIMES:
            ctx.add("lambda-runtime", "Medium", "Lambda functions on unsupported runtimes",
                    "The runtime no longer receives security updates.", "Move to a supported runtime.",
                    name, function["Runtime"], region)
        # names only: values are never read into the report
        suspicious = [k for k in function.get("Environment", {}).get("Variables", {}) if _SECRET_NAME.search(k)]
        if suspicious:
            ctx.add("lambda-secrets", "Medium", "Possible secrets in Lambda environment variables",
                    "Anyone who can read the function configuration can read them.",
                    "Keep secrets in Secrets Manager or Parameter Store.", name, ", ".join(sorted(suspicious)), region)
        url = ctx.call("lambda", "get_function_url_config", region, FunctionName=name,
                       absent=("ResourceNotFoundException",))
        if url and url.get("AuthType") == "NONE":
            ctx.add("lambda-url", "High", "Lambda function URL without authentication",
                    "Anyone who has the address can invoke the function.",
                    "Use AWS_IAM authentication, or confirm that it is meant to be public.", name, region=region)


def registries(ctx: Context, region: str) -> None:
    for repo in ctx.items("ecr", "describe_repositories", "repositories", region) or []:
        if repo.get("imageTagMutability") == "MUTABLE":
            ctx.add("ecr-mutable", "Low", "Container image tags can be overwritten",
                    "A tag can be replaced, changing what gets deployed.", "Make tags immutable.",
                    repo["repositoryName"], region=region)
