"""The assessment, against a fake account (no AWS calls)."""

import io
import json
from datetime import date

import pytest

from awsassess import assess, data, report
from awsassess.core import Context
from awsassess.__main__ import main

ME, OTHER = "111111111111", "222222222222"


class ApiError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class FakeSession:
    """answers[(service, operation)] is a response, a function of the arguments, or an ApiError."""

    def __init__(self, answers):
        self.answers = answers

    def client(self, service, region_name=None):
        answers = self.answers

        class Client:
            def can_paginate(self, operation):
                return False

            def __getattr__(self, operation):
                def call(**kwargs):
                    value = answers.get((service, operation), {})
                    if callable(value):
                        value = value(**kwargs)
                    if isinstance(value, Exception):
                        raise value
                    return value

                return call

        return Client()


def trust(principal, condition=None):
    statement = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    return {"Statement": [{**statement, **({"Condition": condition} if condition else {})}]}


REPORT = (b"user,password_enabled,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_2_active,"
          b"access_key_2_last_rotated\n<root_account>,true,true,false,N/A,false,N/A\n"
          b"alice,true,false,true,2020-01-01T00:00:00+00:00,false,N/A\n")
GITHUB = f"arn:aws:iam::{ME}:oidc-provider/token.actions.githubusercontent.com"

ACCOUNT = {
    ("sts", "get_caller_identity"): {"Account": ME, "Arn": f"arn:aws:iam::{ME}:user/auditor"},
    ("iam", "generate_credential_report"): {"State": "COMPLETE"},
    ("iam", "get_credential_report"): {"Content": REPORT},
    ("iam", "get_account_password_policy"): ApiError("NoSuchEntity"),
    ("iam", "list_roles"): {"Roles": [
        {"RoleName": "ci", "AssumeRolePolicyDocument": trust(
            {"Federated": GITHUB},
            {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}})},
        {"RoleName": "ci-limited", "AssumeRolePolicyDocument": trust(
            {"Federated": GITHUB},
            {"StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme/app:*"}})},
        {"RoleName": "vendor", "AssumeRolePolicyDocument": trust({"AWS": f"arn:aws:iam::{OTHER}:root"})},
        {"RoleName": "own", "AssumeRolePolicyDocument": trust({"AWS": f"arn:aws:iam::{ME}:root"})},
    ]},
    ("iam", "list_attached_role_policies"): {"AttachedPolicies": [
        {"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]},
    ("iam", "list_role_policies"): {"PolicyNames": ["pass"]},
    ("iam", "get_role_policy"): {"PolicyDocument": {"Statement": {
        "Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}}},
    ("ec2", "describe_regions"): {"Regions": [{"RegionName": "us-east-1"}]},
    ("ec2", "describe_security_groups"): {"SecurityGroups": [
        {"GroupId": "sg-1", "GroupName": "web", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]},
    ("ec2", "describe_instances"): {"Reservations": [{"Instances": [
        {"InstanceId": "i-1", "State": {"Name": "running"}, "MetadataOptions": {"HttpTokens": "optional"}}]}]},
    ("ec2", "describe_snapshots"): ApiError("UnauthorizedOperation"),
    ("inspector2", "batch_get_account_status"): {"accounts": [{"state": {"status": "ENABLED"}}]},
    ("inspector2", "list_findings"): {"findings": [
        {"type": "PACKAGE_VULNERABILITY", "severity": "CRITICAL", "exploitAvailable": "YES",
         "resources": [{"type": "AWS_EC2_INSTANCE", "id": "i-1"}]}]},
    ("guardduty", "list_detectors"): {"DetectorIds": ["d"]},
    ("guardduty", "list_findings"): {"FindingIds": ["f"]},
    ("guardduty", "get_findings"): {"Findings": [{"Severity": 2, "Resource": {"InstanceDetails": {"InstanceId": "i-1"}},
                                                  "Service": {"Action": {"DnsRequestAction": {
                                                      "Domain": "abc.oast.pro"}}}}]},
    ("lambda", "list_functions"): {"Functions": [
        {"FunctionName": "job", "Runtime": "python3.9",
         "Environment": {"Variables": {"DB_PASSWORD": "hunter2-do-not-print", "API_KEY_ARN": "x"}}}]},
    ("lambda", "get_function_url_config"): ApiError("ResourceNotFoundException"),
}


def by_check(result):
    return {f.check: f for f in result["findings"]}


def test_finds_problems_and_reports_what_it_could_not_check(tmp_path):
    result = assess.run(FakeSession(ACCOUNT))
    found = by_check(result)
    for check in ("iam-oidc-open", "iam-external-admin", "iam-external-id", "iam-external-passrole", "iam-user-mfa",
                  "iam-old-key", "iam-password-policy", "sg-admin", "ec2-imdsv1", "vuln-server", "testing-domain",
                  "lambda-runtime", "lambda-secrets", "cloudtrail-off", "s3-account-block"):
        assert check in found, check
    assert [r["resource"] for r in found["iam-oidc-open"].resources] == ["ci"]
    assert [r["resource"] for r in found["iam-external-admin"].resources] == ["vendor"]
    assert "sg-all" not in found and "lambda-url" not in found and "iam-root-mfa" not in found
    assert found["lambda-secrets"].resources[0]["detail"] == "DB_PASSWORD"
    assert any("describe_snapshots" in n and "UnauthorizedOperation" in n for n in result["not_checked"])
    assert [f.severity for f in result["findings"]] == sorted(
        (f.severity for f in result["findings"]), key=("Critical", "High", "Medium", "Low").index)

    html, js, docx = report.write(result, tmp_path / "r.html")
    assert "hunter2" not in html.read_text() + js.read_text()
    assert "UnauthorizedOperation" in html.read_text()
    assert json.loads(js.read_text())["counts"]["Critical"] >= 1
    assert docx.stat().st_size > 5000


def test_names_from_the_account_are_escaped_and_cannot_break_the_word_file(tmp_path):
    ctx = Context(FakeSession({}))
    ctx.add("x", "Low", "t", "d", "r", "<script>alert(1)</script>\x00")
    result = {"account": ME, "identity": "me", "regions": [], "generated": "now",
              "findings": ctx.sorted_findings(), "not_checked": []}
    html, _, docx = report.write(result, tmp_path / "r.html")
    assert "<script>alert" not in html.read_text() and docx.exists()


def test_bad_credentials_stop_with_a_message():
    with pytest.raises(assess.AwsError):
        assess.run(FakeSession({("sts", "get_caller_identity"): ApiError("InvalidClientTokenId")}))


def test_engine_support_dates():
    ctx = Context(FakeSession({}))
    for version in ("13.4", "14.2", "16.1"):
        data._engine(ctx, "postgres", version, version, "r", today=date(2026, 12, 1))
    assert {f.severity: f.resources[0]["resource"] for f in ctx.findings.values()} == {"Medium": "13.4", "Low": "14.2"}


def test_cli(monkeypatch, tmp_path, capsys):
    boto3 = pytest.importorskip("boto3")
    monkeypatch.setattr(boto3, "Session", lambda **kwargs: FakeSession(ACCOUNT))
    out = tmp_path / "aws.html"
    assert main(["--out", str(out)]) == 1
    assert "could not be checked" in capsys.readouterr().err and out.with_suffix(".docx").exists()


def test_every_api_call_exists_in_botocore():
    """The fake accepts any name, so check names against AWS's own service definitions."""
    botocore = pytest.importorskip("botocore.session")
    import re
    from pathlib import Path

    session = botocore.get_session()
    source = io.StringIO()
    for path in Path(assess.__file__).parent.glob("*.py"):
        source.write(path.read_text())
    calls = re.findall(r'ctx\.(call|items|get|list)\(\s*"([\w-]+)",\s*"(\w+)"(?:,\s*"(\w+)")?', source.getvalue())
    assert len(calls) > 40
    for kind, service, operation, key in calls:
        model = session.get_service_model(service)
        names = {re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", n).lower(): n
                 for n in model.operation_names}
        flat = {n.replace("_", ""): v for n, v in names.items()}
        assert operation.replace("_", "") in flat, f"{service}.{operation}"
        if kind in ("items", "list"):
            shape = model.operation_model(flat[operation.replace("_", "")]).output_shape
            assert key in shape.members, f"{service}.{operation} has no {key}"
