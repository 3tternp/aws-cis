"""Active tests against local servers, in-cluster checks, the review step and the GUI."""

import json
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from awsassess import active, cis, engine, inside, protect, review
from awsassess.core import Context
from awsassess.gui.server import App, handler

from test_assess import ACCOUNT, ApiError, FakeSession
from test_cis import BUSY, CheckedSession


def serve(cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), cls)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Leaky(BaseHTTPRequestHandler):
    server_version, sys_version = "nginx/1.18.0", ""

    def log_message(self, *args):
        pass

    def do_GET(self):
        body = {"/": b"<html>hi</html>", "/.env": b"DB_PASSWORD=hunter2\n"}.get(self.path)
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Set-Cookie", "session=topsecret")
        self.end_headers()
        self.wfile.write(body or b"")


def test_private_and_metadata_addresses_are_never_probed():
    for host in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "localhost", "::1", "no-such-host.invalid"):
        assert active.public_address(host) is None, host


def test_web_checks_report_exposure_without_keeping_content(monkeypatch):
    server = serve(Leaky)
    port = server.server_address[1]
    monkeypatch.setattr(active, "public_address", lambda host: "127.0.0.1")
    monkeypatch.setattr(active, "_WEB_PORTS", {port})
    ctx = Context(FakeSession({}))
    try:
        assert active.probe(ctx, "site.test", "i-1", "r", ports=(port,)) == [port]
    finally:
        server.shutdown()
        server.server_close()
    found = {f.check: f for f in ctx.sorted_findings()}
    assert {"active-exposed-file", "active-no-https", "active-banner"} <= set(found)
    text = json.dumps([f.proof for f in found.values()])
    assert "hunter2" not in text and "topsecret" not in text


def test_active_testing_needs_an_authoriser():
    with pytest.raises(ValueError, match="authorised"):
        engine.collect(FakeSession(ACCOUNT), engine.Options(active=True, benchmark=False))


def test_nothing_is_probed_unless_asked(monkeypatch):
    monkeypatch.setattr(active, "run", lambda *a: pytest.fail("probed without permission"))
    result, _ = engine.collect(FakeSession(ACCOUNT), engine.Options(benchmark=False))
    assert "Nothing was port scanned" in result["scope"]


def test_cluster_checks():
    answers = {
        "/api/v1/pods": [{"metadata": {"namespace": "shop", "name": "web-1", "ownerReferences": [{"name": "web"}]},
                          "spec": {"containers": [{"image": "x", "securityContext": {"privileged": True},
                                                   "env": [{"name": "API_TOKEN", "value": "abc123"}]}]}}],
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings": [
            {"metadata": {"name": "oops"}, "roleRef": {"name": "cluster-admin"},
             "subjects": [{"kind": "Group", "name": "system:authenticated"}]}],
        "/apis/networking.k8s.io/v1/networkpolicies": [],
    }
    ctx = Context(FakeSession({}))
    assert inside.workloads(ctx, "c", "r", answers.__getitem__) == ["x"]
    found = {f.check: f for f in ctx.sorted_findings()}
    assert set(found) == {"k8s-privileged", "k8s-secrets", "k8s-admin-binding", "k8s-no-netpol"}
    assert "abc123" not in json.dumps([f.proof for f in found.values()])


def test_unreachable_cluster_is_reported_not_passed():
    ctx = Context(FakeSession({("eks", "list_clusters"): {"clusters": ["c"]},
                               ("eks", "describe_cluster"): {"cluster": {"name": "c"}}}))
    inside.eks(ctx, "r")
    assert any("Kubernetes workloads of c" in n for n in ctx.not_checked) and not ctx.findings


def test_image_scan_results_leave_secrets_out():
    ctx = Context(FakeSession({}))
    inside._image_findings(ctx, "r", "1.dkr.ecr.r.amazonaws.com/app:1", {"Results": [
        {"Target": "/app/.env", "Secrets": [{"RuleID": "aws-key", "Match": "AKIAEXAMPLE"}]},
        {"Vulnerabilities": [{"VulnerabilityID": "CVE-1", "Severity": "HIGH", "PkgName": "p"}]}]}, "trivy image app")
    assert {f.check for f in ctx.sorted_findings()} == {"image-secrets", "image-packages"}
    assert "AKIAEXAMPLE" not in json.dumps([f.proof for f in ctx.sorted_findings()])


def test_patch_manager_covers_servers_without_inspector():
    from awsassess import patching

    ctx = Context(FakeSession({
        ("ec2", "describe_instances"): {"Reservations": [{"Instances": [
            {"InstanceId": i, "State": {"Name": "running"}} for i in ("i-1", "i-2")]}]},
        ("ssm", "describe_instance_information"): {"InstanceInformationList": [{"InstanceId": "i-1"}]},
        ("ssm", "describe_instance_patch_states"): {"InstancePatchStates": [{"InstanceId": "i-1", "MissingCount": 3}]},
    }))
    patching.patches(ctx, "r")
    found = {f.check: [r["resource"] for r in f.resources] for f in ctx.sorted_findings()}
    assert found == {"patch-missing": ["i-1"], "patch-unknown": ["i-2"]}


def test_central_logging_account_is_checked():
    trail = dict(BUSY[("cloudtrail", "describe_trails")]["trailList"][0],
                 CloudWatchLogsLogGroupArn="arn:aws:logs:us-east-1:999999999999:log-group:trail:*")
    here = {**BUSY, ("cloudtrail", "describe_trails"): {"trailList": [trail]}}
    there = {**BUSY, ("sts", "get_caller_identity"): {"Account": "999999999999", "Arn": "x"}}

    def status(**kwargs):
        run = cis.run(CheckedSession(here), ["us-east-1"], **kwargs)
        return next(r for r in run["results"] if r["id"] == "5.1")

    assert status()["status"] == "MANUAL"
    assert status(log_session=CheckedSession(there))["status"] == "PASS"
    refused = {**there, ("logs", "describe_metric_filters"): ApiError("AccessDenied")}
    assert status(log_session=CheckedSession(refused))["status"] == "ERROR"


def test_review_changes_are_applied_and_nothing_vanishes_silently():
    finding = {"check": "c", "severity": "Low", "title": "t", "description": "d", "impact": "", "resources": [],
               "recommendation": "r"}
    result = {"findings": [finding]}
    with pytest.raises(ValueError, match="reason"):
        review.apply(result, {"c:Low": {"include": False}})
    out = review.apply(result, {"c:Low": {"include": False, "reason": "accepted"}})
    assert out["findings"] == [] and out["excluded"][0]["reason"] == "accepted"
    raised = review.apply(result, {"c:Low": {"severity": "High", "title": "new"}})["findings"][0]
    assert (raised["severity"], raised["title"]) == ("High", "new") and finding["severity"] == "Low"


def test_attestation_rules():
    run = {"results": [{"id": "5.1", "status": "FAIL", "detail": "none"}, {"id": "2.1", "status": "FAIL", "detail": ""}]}
    note = {"by": "A", "evidence": "SIEM rule 7"}
    done = review.attest(run, {"5.1": note})["results"][0]
    assert done["status"] == "PASS" and "not verified by the tool" in done["detail"]
    with pytest.raises(ValueError):
        review.attest(run, {"5.1": {"by": "A"}})
    refused = review.attest(run, {"2.1": note, "9.9": note})
    assert [r["status"] for r in refused["results"]] == ["FAIL", "FAIL"] and len(refused["not_checked"]) == 2


def test_encrypted_archive_replaces_the_readable_files(tmp_path):
    pyzipper = pytest.importorskip("pyzipper")
    plain = tmp_path / "r.json"
    plain.write_text("weakness")
    with pytest.raises(ValueError):
        protect.encrypt([plain], tmp_path / "r.zip", "short")
    archive = protect.encrypt([plain], tmp_path / "r.zip", "a long password")
    assert not plain.exists()
    with pyzipper.AESZipFile(archive) as bundle:
        with pytest.raises(RuntimeError):
            bundle.read("r.json", pwd=b"wrong password!")
        assert bundle.read("r.json", pwd=b"a long password") == b"weakness"


def test_gui_from_run_to_report(tmp_path):
    app = App(tmp_path, session_factory=lambda auth: CheckedSession(BUSY))
    server = serve(handler(app))
    base = f"http://127.0.0.1:{server.server_address[1]}"

    def ask(path, body=None, token=app.token, headers=None):
        request = urllib.request.Request(base + path, data=None if body is None else json.dumps(body).encode(),
                                         headers={"X-Token": token, **(headers or {})})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=60) as response:
            data = response.read()
            return json.loads(data) if response.headers["Content-Type"] == "application/json" else data

    try:
        for refused in (dict(path="/api/setup", token="wrong"), dict(path="/api/run", body={}, token=""),
                        dict(path="/api/setup", headers={"Host": "evil.example"})):
            with pytest.raises(urllib.error.HTTPError) as error:
                ask(**refused)
            assert error.value.code == 403
        assert b"AWS assessment" in ask("/", token="")
        ask("/api/run", {"regions": "us-east-1", "auth": {}})
        for _ in range(200):
            if ask("/api/status")["state"] != "running":
                break
            time.sleep(0.05)
        assert ask("/api/status")["state"] == "done", ask("/api/status")
        results = ask("/api/results")
        first = results["findings"][0]["key"]
        manual = next(c["id"] for c in results["controls"] if c["status"] == "MANUAL")
        made = ask("/api/report", {"engagement": {"client": "Acme"}, "password": "",
                                   "edits": {first: {"title": "Edited title"}},
                                   "attestations": {manual: {"by": "A", "evidence": "seen"}}})
        assert "aws-report-formal.docx" in made["files"]
        assert b"Edited title" in ask(f"/api/download?name=aws-report.json&token={app.token}", token="")
        assert b"Attested by A" in ask(f"/api/download?name=aws-report-cis.json&token={app.token}", token="")
        for name in ("../../etc/passwd", "nope"):
            with pytest.raises(urllib.error.HTTPError):
                ask(f"/api/download?name={name}&token={app.token}")
        locked = ask("/api/report", {"password": "a long password"})
        assert locked["files"] == ["aws-reports.zip"]
    finally:
        server.shutdown()
        server.server_close()


def test_environment_values_and_registry_tokens_are_never_kept():
    from awsassess.evidence import redact

    kept = json.dumps(redact({"containerDefinitions": [{"environment": [{"name": "A", "value": "s3cret"}]}],
                              "authorizationData": [{"authorizationToken": "s3cret"}]}))
    assert "s3cret" not in kept and '"A"' in kept


def test_cluster_token_is_a_signed_identity_request():
    import base64

    boto3 = pytest.importorskip("boto3")
    session = boto3.Session(aws_access_key_id="AKIDEXAMPLE", aws_secret_access_key="x", region_name="us-east-1")
    token = inside.eks_token(session, "prod", "us-east-1")
    address = base64.urlsafe_b64decode(token.split(".", 1)[1] + "===").decode()
    assert token.startswith("k8s-aws-v1.") and "Action=GetCallerIdentity" in address
    assert "x-k8s-aws-id" in address and "X-Amz-Signature=" in address


def test_tls_checks_against_a_local_server(tmp_path, monkeypatch):
    import ssl
    import subprocess

    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    try:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out",
                        str(cert), "-days", "5", "-subj", "/CN=localhost"], check=True, capture_output=True)
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("openssl is not available")
    server = ThreadingHTTPServer(("127.0.0.1", 0), Leaky)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.handle_error = lambda *args: None  # failed handshakes are the point
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    try:
        assert "self" in active.certificate_problem("127.0.0.1", port, "localhost")
        assert active.old_tls("127.0.0.1", port, "localhost") == []
        assert active.http_get("127.0.0.1", port, "localhost", tls=True)[0] == 200
    finally:
        server.shutdown()
        server.server_close()
