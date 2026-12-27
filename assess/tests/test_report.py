"""Proof of concept, redaction and the formal Word report."""

import dataclasses
import json
import subprocess

import pytest
from docx import Document

from awsassess import assess, evidence, remediation, wordreport
from awsassess.__main__ import main

from test_assess import ACCOUNT, FakeSession
from test_cis import BUSY, CheckedSession


def test_secrets_never_reach_the_evidence():
    response = {"Functions": [{"FunctionName": "f", "Environment": {"Variables": {"DB_PASSWORD": "s3cret", "A": "v"}}}],
                "MasterUserPassword": "s3cret", "PasswordPolicy": {"MinimumPasswordLength": 8},
                "SecretList": [{"Name": "n", "ARN": "arn:x"}], "UserData": "s3cret"}
    text = json.dumps(evidence.redact(response))
    assert "s3cret" not in text and '"v"' not in text
    assert "DB_PASSWORD" in text and "MinimumPasswordLength" in text and "arn:x" in text


def test_every_finding_shows_the_response_behind_it():
    result = assess.run(FakeSession(ACCOUNT))
    proofs = {f.check: f.proof for f in result["findings"]}
    for check in ("iam-oidc-open", "iam-external-passrole", "iam-user-mfa", "sg-admin", "ec2-imdsv1",
                  "testing-domain", "lambda-runtime", "lambda-secrets", "iam-old-key"):
        assert proofs[check], check
    assert "oast.pro" in proofs["testing-domain"][0]["output"]
    assert proofs["sg-admin"][0]["command"].startswith("aws ec2 describe-security-groups --region us-east-1")
    assert "hunter2" not in json.dumps(proofs)


def test_parallel_regions_give_the_same_report():
    answers = {**ACCOUNT, ("ec2", "describe_regions"): {"Regions": [{"RegionName": f"r{n}"} for n in range(9)]}}
    serial, parallel = (assess.run(FakeSession(answers), workers=n) for n in (1, 6))
    assert [(f.check, f.resources) for f in serial["findings"]] == [(f.check, f.resources) for f in parallel["findings"]]


def words(path):
    document = Document(str(path))
    cells = [c.text for t in document.tables for r in t.rows for c in r.cells]
    return "\n".join([p.text for p in document.paragraphs] + cells), document


def test_full_run_writes_the_formal_report(monkeypatch, tmp_path):
    boto3 = pytest.importorskip("boto3")
    monkeypatch.setattr(boto3, "Session", lambda **kwargs: CheckedSession(BUSY))
    info = tmp_path / "e.json"
    info.write_text(json.dumps({"client": "Acme", "author": "A. Person"}))
    out = tmp_path / "aws.html"
    assert main(["--full", "--engagement", str(info), "--out", str(out), "--region", "us-east-1"]) == 1
    report = tmp_path / "aws-formal.docx"
    text, document = words(report)
    assert "Acme AWS Vulnerability Assessment" in text and "A. Person" in text
    assert "@@" not in text and "Issue: example" not in text
    assert "Issue: Role can be assumed from any CI repository" in text and "AWS-001" in text
    assert "need manual verification" in text and "2.10" in text
    assert len(document.inline_shapes) > 10
    assert "Steps to Reproduce" in text and "How to Fix" in text and "Confirm the Fix" in text
    assert "THIS_FILE AWS-001" in (tmp_path / "aws-reproduce.sh").read_text()

    # the report can itself serve as the template for the next one
    again = wordreport.write(json.loads(out.with_suffix(".json").read_text()), tmp_path / "again.docx",
                             wordreport.engagement(None), None, report)
    assert "Issue: Role can be assumed from any CI repository" in words(again)[0]


def test_wrong_engagement_setting_is_refused(tmp_path):
    info = tmp_path / "e.json"
    info.write_text('{"clinet": "typo"}')
    with pytest.raises(ValueError, match="clinet"):
        wordreport.engagement(info)


def test_every_check_has_impact_text_and_evidence_source():
    import re
    from pathlib import Path

    from awsassess.impacts import IMPACT

    source = "".join(p.read_text() for p in Path(assess.__file__).parent.glob("*.py"))
    checks = set(re.findall(r'ctx\.add\(\s*"([a-z0-9-]+)"', source))
    assert len(checks) > 50
    assert checks <= set(IMPACT), checks - set(IMPACT)
    # the engine check takes its id as the first argument too
    # active and in-container checks record their own evidence
    own = ("active-", "ecs-", "k8s-", "image-")
    listed = {c for c in checks if not c.startswith(own)}
    assert listed <= set(evidence.SOURCES), listed - set(evidence.SOURCES)


def test_proof_is_cut_to_what_the_check_looks_at():
    calls = [("cloudfront", "list_distributions", None, {}, {"DistributionList": {"Items": [
        {"Id": "E1", "DomainName": "d.net", "Comment": "x", "Origins": {"Items": list(range(99))},
         "Aliases": {"Items": ["www.example.com"]}, "WebACLId": ""}]}}),
             ("rds", "describe_db_instances", "r", {}, {"DBInstances": [
                 {"DBInstanceIdentifier": "db", "DBParameterGroups": [{"DBParameterGroupName": "g"}]}]}),
             ("rds", "describe_db_parameters", "r", {"DBParameterGroupName": "g"}, {"Parameters": [
                 {"ParameterName": "rds.force_ssl", "ParameterValue": "0"}, {"ParameterName": "other"}]}),
             ("wafv2", "get_web_acl_for_resource", "r", {"ResourceArn": "arn:x:loadbalancer/app/lb/1"},
              {"WebACL": {"Rules": [{"Name": "bots", "OverrideAction": {"Count": {}}}]}})]
    _, cdn = evidence.proof(calls, "cloudfront-waf", "www.example.com", "global")
    assert "WebACLId" in cdn and "Origins" not in cdn
    _, tls = evidence.proof(calls, "rds-tls", "db", "r")
    assert "rds.force_ssl" in tls and "other" not in tls
    trust = {"Statement": [{"Principal": {"AWS": "*"}, "Condition": {}}]}
    open_role = [("iam", "list_roles", None, {}, {"Roles": [{"RoleName": "r", "Path": "/",
                                                           "AssumeRolePolicyDocument": trust}]})]
    shown = evidence.proof(open_role, "iam-trust-anyone", "r", "global")[1]
    assert '"Principal"' in shown and '"*"' in shown and "Path" not in shown
    ports = [("ec2", "describe_security_groups", "r", {}, {"SecurityGroups": [
        {"GroupId": "sg-1", "OwnerId": "1", "IpPermissions": [{"FromPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]})]
    shown = evidence.proof(ports, "sg-admin", "sg-1 (web)", "r")[1]
    assert "0.0.0.0/0" in shown and "22" in shown and "OwnerId" not in shown
    assert "bots" in evidence.proof(calls, "waf-count", "lb", "r")[1]


def test_long_responses_are_cut_to_the_telling_part():
    filler = [{"Effect": "Allow", "Action": f"s3:Get{n}", "Resource": "*"} for n in range(60)]
    calls = [("iam", "get_role_policy", None, {"RoleName": "r", "PolicyName": "p"}, {"RoleName": "r", "PolicyDocument": {
        "Statement": filler + [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]}}),
             ("wafv2", "get_web_acl_for_resource", "r", {"ResourceArn": "arn:x:loadbalancer/app/lb/1"}, {"WebACL": {
                 "Rules": [{"Name": f"allow{n}", "Action": {"Allow": {}}} for n in range(60)],
                 "PreProcessFirewallManagerRuleGroups": [{"Name": "bots", "OverrideAction": {"Count": {}}}]}}),
             ("cloudfront", "get_distribution_config", None, {"Id": "E1"}, {"DistributionConfig": {
                 "Aliases": {"Items": ["www.example.com"]}, "Logging": {"Enabled": False}}})]
    assert "iam:PassRole" in evidence.proof(calls, "iam-external-passrole", "r", "global")[1]
    assert "bots" in evidence.proof(calls, "waf-count", "lb", "r")[1]
    assert '"Enabled": false' in evidence.proof(calls, "cloudfront-logs", "www.example.com", "global")[1]


def test_every_check_has_replication_steps():
    import re
    from pathlib import Path

    source = "".join(p.read_text() for p in Path(assess.__file__).parent.glob("*.py"))
    checks = set(re.findall(r'ctx\.add\(\s*"([a-z0-9-]+)"', source))
    assert checks <= set(remediation.GUIDE), checks - set(remediation.GUIDE)


def test_names_from_the_account_cannot_become_commands():
    finding = {"check": "rds-public", "severity": "High", "title": "t\nsecond line",
               "resources": [{"resource": "a; echo INJECTED\necho INJECTED", "region": "us-east-1",
                              "detail": "$(echo INJECTED)"}]}
    text = remediation.script({"account": "1", "generated": "now", "findings": [finding]})
    assert "--db-instance-identifier ID " in text
    for line in text.splitlines():
        # the name may only appear inside a quoted message
        assert "INJECTED" not in line or line.startswith(("say ", "#")), line


def test_the_script_parses(tmp_path):
    result = assess.run(FakeSession(ACCOUNT))
    plain = {**result, "findings": [dataclasses.asdict(f) for f in result["findings"]]}
    path = tmp_path / "r.sh"
    path.write_text(remediation.script(plain))
    subprocess.run(["bash", "-n", str(path)], check=True)
    commands = [c for f in plain["findings"] for case in remediation.cases(f, "1") for c in case["commands"]]
    reads = ("get-", "list-", "describe-", "generate-credential", "batch-get")
    assert commands and all(c.split()[2].startswith(reads) for c in commands if c.startswith("aws ")), commands
