"""Opt-in look inside containers and clusters: ECS task definitions, the
Kubernetes API of EKS clusters and, when Trivy is installed, the running images.

Everything is read-only. Kubernetes access needs an EKS access entry for the
assessing identity (for example AmazonEKSAdminViewPolicy) and a network path to
the cluster; without them the cluster is listed under Not checked.
"""

from __future__ import annotations

import base64
import collections
import json
import os
import shutil
import ssl
import subprocess
import urllib.parse
import urllib.request

from awsassess.compute import _SECRET_NAME
from awsassess.core import Context

_SYSTEM = {"kube-system", "amazon-cloudwatch", "amazon-guardduty"}
_IMAGE_LIMIT = 40


def ecs(ctx: Context, region: str) -> list[str]:
    """Task definition settings. Returns the images they use."""
    images = []
    for family in ctx.items("ecs", "list_task_definition_families", "families", region, status="ACTIVE") or []:
        got = ctx.call("ecs", "describe_task_definition", region, taskDefinition=family)
        task = (got or {}).get("taskDefinition", {})
        for container in task.get("containerDefinitions", []):
            name = f"{family}/{container.get('name')}"
            images.append(container.get("image", ""))
            weak = [label for label, on in (("privileged", container.get("privileged")),
                                            ("host network", task.get("networkMode") == "host"),
                                            ("runs as root", str(container.get("user", "")).split(":")[0]
                                             in ("root", "0"))) if on]
            if weak:
                ctx.add("ecs-privileged", "Medium", "Containers with more host access than usual",
                        "Breaking out of the application reaches further.", "Remove the setting where possible.",
                        name, ", ".join(weak), region,
                        proof={"command": f"aws ecs describe-task-definition --task-definition {family} --region {region}",
                               "output": json.dumps({"name": container.get("name"), "networkMode": task.get("networkMode"),
                                                     "privileged": container.get("privileged"),
                                                     "user": container.get("user")}, indent=2)})
            secrets = [e["name"] for e in container.get("environment", []) if _SECRET_NAME.search(e.get("name", ""))]
            if secrets:
                ctx.add("ecs-secrets", "Medium", "Possible secrets in task definition environment variables",
                        "Anyone who can read the task definition can read them.",
                        "Use the secrets setting with Secrets Manager or Parameter Store.", name,
                        ", ".join(sorted(secrets)), region,
                        proof={"command": f"aws ecs describe-task-definition --task-definition {family} --region {region}",
                               "output": "environment names: " + ", ".join(sorted(secrets)) + " (values hidden)"})
    return images


def eks_token(session, cluster: str, region: str) -> str:
    """The token `aws eks get-token` would give: a signed GetCallerIdentity address."""
    from botocore.signers import RequestSigner

    sts = session.client("sts", region_name=region)
    signer = RequestSigner(sts.meta.service_model.service_id, region, "sts", "v4", session.get_credentials(),
                           session.events)
    url = signer.generate_presigned_url(
        {"method": "GET", "url": f"https://sts.{region}.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15",
         "body": {}, "headers": {"x-k8s-aws-id": cluster}, "context": {}},
        region_name=region, expires_in=60, operation_name="")
    return "k8s-aws-v1." + base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def kube_reader(session, cluster: dict, region: str):
    """A function that lists a Kubernetes collection, following pages."""
    context = ssl.create_default_context(cadata=base64.b64decode(cluster["certificateAuthority"]["data"]).decode())
    token = eks_token(session, cluster["name"], region)

    def read(path: str) -> list[dict]:
        items, more = [], ""
        while True:
            query = urllib.parse.urlencode({"limit": 500, **({"continue": more} if more else {})})
            request = urllib.request.Request(f"{cluster['endpoint']}{path}?{query}",
                                             headers={"Authorization": f"Bearer {token}"})
            with urllib.request.urlopen(request, timeout=20, context=context) as response:
                page = json.load(response)
            items += page.get("items", [])
            more = page.get("metadata", {}).get("continue", "")
            if not more:
                return items

    return read


def workloads(ctx: Context, cluster: str, region: str, read) -> list[str]:
    """Checks what runs in one cluster. `read` lists an API path. Returns the images."""
    pods = read("/api/v1/pods")
    images = []
    for pod in pods:
        space, name, spec = pod["metadata"]["namespace"], pod["metadata"]["name"], pod.get("spec", {})
        containers = spec.get("containers", []) + spec.get("initContainers", [])
        images += [c.get("image", "") for c in containers]
        if space in _SYSTEM:
            continue
        # pods of one controller differ only in their suffix: report them once
        owner = (pod["metadata"].get("ownerReferences") or [{}])[0].get("name", name)
        label = f"{cluster}: {space}/{owner}"
        show = f"kubectl get pod -n {space} {name} -o json"
        weak = [text for text, on in (
            ("privileged", any(c.get("securityContext", {}).get("privileged") for c in containers)),
            ("host network", spec.get("hostNetwork")), ("host processes", spec.get("hostPID")),
            ("host path mounted", any("hostPath" in v for v in spec.get("volumes", []))),
            ("runs as root", any(c.get("securityContext", {}).get("runAsUser",
                                 spec.get("securityContext", {}).get("runAsUser")) == 0 for c in containers))) if on]
        if weak:
            ctx.add("k8s-privileged", "High" if "privileged" in weak else "Medium",
                    "Pods with access to their host", "Breaking out of the application can reach the node.",
                    "Remove the setting and enforce the restricted Pod Security Standard.", label, ", ".join(weak),
                    region, proof={"command": show, "output": json.dumps(
                        {"hostNetwork": spec.get("hostNetwork", False), "hostPID": spec.get("hostPID", False),
                         "securityContext": [c.get("securityContext", {}) for c in containers],
                         "hostPath": [v["hostPath"].get("path") for v in spec.get("volumes", []) if "hostPath" in v]},
                        indent=2)})
        literal = sorted({e["name"] for c in containers for e in c.get("env", [])
                          if e.get("value") and _SECRET_NAME.search(e.get("name", ""))})
        if literal:
            ctx.add("k8s-secrets", "Medium", "Secrets written into pod definitions",
                    "Anyone who can read pods can read the values.", "Use Kubernetes secrets or an external store.",
                    label, ", ".join(literal), region,
                    proof={"command": show, "output": "literal values set for: " + ", ".join(literal) + " (hidden)"})

    for binding in read("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"):
        if binding.get("roleRef", {}).get("name") != "cluster-admin":
            continue
        for subject in binding.get("subjects") or []:
            broad = subject.get("name") in ("system:anonymous", "system:unauthenticated", "system:authenticated",
                                            "system:serviceaccounts") or (
                subject.get("kind") == "ServiceAccount" and subject.get("name") == "default")
            if broad:
                who = f"{subject.get('kind')} {subject.get('namespace', '')}/{subject.get('name')}"
                ctx.add("k8s-admin-binding", "Critical", "Cluster administrator granted to a broad identity",
                        "Many or unknown callers have full control of the cluster.", "Delete the binding.",
                        f"{cluster}: {binding['metadata']['name']}", who, region,
                        proof={"command": "kubectl get clusterrolebinding " + binding["metadata"]["name"] + " -o json",
                               "output": json.dumps({"roleRef": binding["roleRef"], "subjects": binding["subjects"]},
                                                    indent=2)})

    covered = {p["metadata"]["namespace"] for p in read("/apis/networking.k8s.io/v1/networkpolicies")}
    bare = sorted({p["metadata"]["namespace"] for p in pods} - covered - _SYSTEM)
    if bare:
        ctx.add("k8s-no-netpol", "Low", "Namespaces without network policies",
                "Any pod can talk to any other, so one compromise spreads easily.", "Add default-deny policies.",
                cluster, ", ".join(bare), region,
                proof={"command": "kubectl get networkpolicies -A", "output": "namespaces with pods and no policy: "
                       + ", ".join(bare)})
    return images


def eks(ctx: Context, region: str) -> list[str]:
    images = []
    for name in ctx.items("eks", "list_clusters", "clusters", region) or []:
        cluster = (ctx.call("eks", "describe_cluster", region, name=name) or {}).get("cluster")
        if not cluster:
            continue
        try:
            images += workloads(ctx, name, region, kube_reader(ctx.session, cluster, region))
        except Exception as exc:  # no access entry, or no network path to the API
            reason = f"HTTP {exc.code}" if hasattr(exc, "code") else type(exc).__name__
            ctx.skip(f"Kubernetes workloads of {name}", region, reason)
    return images


def scan_images(ctx: Context, region: str, images: list[str]) -> None:
    """Trivy over the account's own registry images that are in use. Needs no AWS Inspector."""
    own = sorted({i for i in images if i.startswith(f"{ctx.account}.dkr.ecr.{region}.amazonaws.com/")})
    if not own:
        return
    if not shutil.which("trivy"):
        ctx.skip("container image contents", region, "install Trivy to scan the running images")
        return
    got = ctx.call("ecr", "get_authorization_token", region)
    if got is None:
        return
    user, password = base64.b64decode(got["authorizationData"][0]["authorizationToken"]).decode().split(":", 1)
    # the registry password goes to Trivy in its environment, not on a command line
    env = {**os.environ, "TRIVY_USERNAME": user, "TRIVY_PASSWORD": password}
    if len(own) > _IMAGE_LIMIT:
        ctx.skip("container image contents", region, f"only the first {_IMAGE_LIMIT} of {len(own)} images scanned")
    for image in own[:_IMAGE_LIMIT]:
        command = ["trivy", "image", "--quiet", "--format", "json", "--scanners", "vuln,secret",
                   "--severity", "CRITICAL,HIGH", image]
        try:
            done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=900, check=True)
            report = json.loads(done.stdout)
        except (subprocess.SubprocessError, OSError, ValueError) as exc:
            ctx.skip(f"image scan of {image}", region, type(exc).__name__)
            continue
        _image_findings(ctx, region, image, report, " ".join(command))


def _image_findings(ctx: Context, region: str, image: str, report: dict, command: str) -> None:
    results = report.get("Results", [])
    packages = [v for r in results for v in r.get("Vulnerabilities") or []]
    label = image.split("/", 1)[1]
    if packages:
        counts = collections.Counter(v["Severity"] for v in packages)
        fixable = [v for v in packages if v.get("FixedVersion")]
        ctx.add("image-packages", "Medium", "Running container images have vulnerable packages",
                "Trivy found Critical or High vulnerabilities in images that are in use.",
                "Rebuild on current base images.", label,
                f"{counts['CRITICAL']} critical, {counts['HIGH']} high, {len(fixable)} with a fix", region,
                proof={"command": command, "output": "\n".join(
                    f"{v['VulnerabilityID']} {v.get('PkgName')} {v.get('InstalledVersion')} -> "
                    f"{v.get('FixedVersion') or 'no fix'}" for v in (fixable or packages)[:10])})
    # rule and file only: the matched text is the secret
    secrets = [f"{s.get('RuleID')} in {r.get('Target')}" for r in results for s in r.get("Secrets") or []]
    if secrets:
        ctx.add("image-secrets", "High", "Secrets stored inside container images",
                "Anyone who can pull the image can read them.", "Remove them, rebuild and change the secrets.",
                label, f"{len(secrets)} match(es)", region,
                proof={"command": command, "output": "\n".join(secrets[:10]) + "\n(values not copied)"})


def run(ctx: Context, region: str) -> None:
    images = ecs(ctx, region) + eks(ctx, region)
    scan_images(ctx, region, images)
