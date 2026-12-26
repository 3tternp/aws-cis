"""The CIS run against a fake account. Every call is validated against AWS's own API definitions."""

import json
import re

import pytest

from awsassess import cis, policy
from awsassess.__main__ import main
from awsassess.cis import monitoring, network
from awsassess.cis import report as cis_report
from awsassess.cis.identity import unused_credentials

from test_assess import ACCOUNT, ApiError, FakeSession

botocore_session = pytest.importorskip("botocore.session")
from botocore.validate import validate_parameters  # noqa: E402


class CheckedSession(FakeSession):
    """A FakeSession that rejects calls, or parameters, the real API doesn't have."""

    def __init__(self, answers):
        super().__init__(answers)
        self.real = botocore_session.get_session()
        self.invalid = []

    def get_available_regions(self, service):
        return ["us-east-1"]

    def client(self, service, region_name=None):
        fake, model, invalid = super().client(service, region_name), self.real.get_service_model(service), self.invalid
        operations = {re.sub("_", "", n).lower(): n for n in model.operation_names}

        class Client:
            def can_paginate(self, operation):
                return False

            def __getattr__(self, operation):
                def call(**kwargs):
                    name = operations.get(operation.replace("_", ""))
                    if name is None:
                        invalid.append(f"{service}.{operation} does not exist")
                    elif model.operation_model(name).input_shape is not None:
                        try:
                            validate_parameters(kwargs, model.operation_model(name).input_shape)
                        except Exception as exc:
                            invalid.append(f"{service}.{operation}: {exc}")
                    return getattr(fake, operation)(**kwargs)

                return call

        return Client()


ARN = "arn:aws:cloudtrail:us-east-1:111111111111:trail/main"
# enough of each resource that the per-resource calls are made
BUSY = {
    **ACCOUNT,
    ("iam", "list_users"): {"Users": [{"UserName": "alice"}]},
    ("iam", "list_policies"): {"Policies": [
        {"PolicyName": "all", "Arn": "arn:aws:iam::111111111111:policy/all", "DefaultVersionId": "v1"}]},
    ("iam", "get_policy_version"): {"PolicyVersion": {"Document": {"Statement": [
        {"Effect": "Allow", "Action": ["*"], "Resource": "*"}]}}},
    ("s3", "list_buckets"): {"Buckets": [{"Name": "logs"}]},
    ("cloudtrail", "describe_trails"): {"trailList": [{
        "Name": "main", "TrailARN": ARN, "HomeRegion": "us-east-1", "IsMultiRegionTrail": True, "S3BucketName": "logs",
        "CloudWatchLogsLogGroupArn": "arn:aws:logs:us-east-1:111111111111:log-group:trail:*"}]},
    ("cloudtrail", "get_trail_status"): {"IsLogging": True},
    ("cloudtrail", "get_event_selectors"): {"EventSelectors": [
        {"ReadWriteType": "All", "IncludeManagementEvents": True,
         "DataResources": [{"Type": "AWS::S3::Object", "Values": ["arn:aws:s3"]}]}]},
    ("logs", "describe_metric_filters"): {"metricFilters": [{
        "filterPattern": '{ ($.errorCode = "*UnauthorizedOperation") || ($.errorCode = "AccessDenied*") }',
        "metricTransformations": [{"metricName": "m", "metricNamespace": "n"}]}]},
    ("cloudwatch", "describe_alarms_for_metric"): {"MetricAlarms": [
        {"AlarmActions": ["arn:aws:sns:us-east-1:111111111111:alerts"]}]},
    ("sns", "list_subscriptions_by_topic"): {"Subscriptions": [{"SubscriptionArn": "arn:aws:sns:x"}]},
    ("kms", "list_keys"): {"Keys": [{"KeyId": "k"}]},
    ("sqs", "list_queues"): {"QueueUrls": ["https://sqs/q"]},
    ("sns", "list_topics"): {"Topics": [{"TopicArn": "arn:aws:sns:us-east-1:111111111111:t"}]},
    ("secretsmanager", "list_secrets"): {"SecretList": [{"ARN": "arn:secret:s", "Name": "s"}]},
    ("ecr", "describe_repositories"): {"repositories": [{"repositoryName": "app"}]},
    ("ec2", "describe_vpcs"): {"Vpcs": [{"VpcId": "vpc-1"}]},
    ("cloudfront", "list_distributions"): {"DistributionList": {"Items": [{"Id": "E1", "DomainName": "d"}]}},
    ("elbv2", "describe_load_balancers"): {"LoadBalancers": [
        {"LoadBalancerArn": "arn:lb", "LoadBalancerName": "lb", "Type": "application", "Scheme": "internal"}]},
    ("apigateway", "get_rest_apis"): {"items": [{"id": "a", "name": "api"}]},
    ("redshift", "describe_clusters"): {"Clusters": [{"ClusterIdentifier": "w"}]},
    ("opensearch", "list_domain_names"): {"DomainNames": [{"DomainName": "search"}]},
    ("dynamodb", "list_tables"): {"TableNames": ["table"]},
    ("bedrock", "list_guardrails"): {"guardrails": [{"id": "g1", "name": "g"}]},
    ("bedrock", "list_model_customization_jobs"): {"modelCustomizationJobSummaries": [
        {"jobArn": "arn:aws:bedrock:us-east-1:111111111111:model-customization-job/j", "jobName": "j"}]},
    ("bedrock", "list_marketplace_model_endpoints"): {"marketplaceModelEndpoints": [
        {"endpointArn": "arn:aws:sagemaker:us-east-1:111111111111:endpoint/e"}]},
    ("bedrock-agent", "list_knowledge_bases"): {"knowledgeBaseSummaries": [{"knowledgeBaseId": "KB1", "name": "kb"}]},
}


def statuses(result):
    return {r["id"]: r["status"] for r in result["results"]}


def test_every_control_runs_with_real_api_calls(tmp_path):
    from awsassess import assess

    session = CheckedSession(BUSY)
    result = cis.run(session)
    assess.run(session)  # the assessment's new checks too
    assert session.invalid == []
    crashed = [n for n in result["not_checked"] if n.startswith("control ")]
    assert crashed == []
    ids = [r["id"] for r in result["results"]]
    assert len(ids) == len(set(ids)) == 94 and ids.index("2.9") < ids.index("2.10")

    got = statuses(result)
    for check in ("2.10", "2.12", "2.14", "3.1.1", "6.3", "6.7", "4.7"):
        assert got[check] == "FAIL", check
    for check in ("2.4", "4.1", "4.8", "4.9", "5.1"):
        assert got[check] == "PASS", check
    assert got["5.3"] == "FAIL" and got["2.2"] == "MANUAL"

    html, js, docx = cis_report.write(result, tmp_path / "c.json")
    assert html.suffix == ".html" and json.loads(js.read_text())["counts"]["FAIL"] > 0 and docx.exists()


def test_a_denied_call_is_never_a_pass():
    class Denied(CheckedSession):
        def __init__(self):
            super().__init__({})

        def client(self, service, region_name=None):
            class Client:
                def can_paginate(self, operation):
                    return False

                def __getattr__(self, operation):
                    def call(**kwargs):
                        if operation == "get_caller_identity":
                            return {"Account": "111111111111"}
                        raise ApiError("AccessDenied")

                    return call

            return Client()

    result = cis.run(Denied(), ["us-east-1"])
    passed = [r["id"] for r in result["results"] if r["status"] == "PASS"]
    assert passed == []
    assert [r["id"] for r in result["results"] if r["status"] == "FAIL"] == []
    assert statuses(result)["2.4"] == statuses(result)["6.3"] == "ERROR"


def test_level_one_leaves_out_level_two():
    result = cis.run(CheckedSession(ACCOUNT), level=1)
    assert result["results"] and all(r["level"] == 1 for r in result["results"])


def test_policies():
    deny = {"Statement": [{"Effect": "Deny", "Principal": "*", "Action": "s3:*",
                           "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}
    assert policy.denies_http(json.dumps(deny))
    assert not policy.denies_http({"Statement": [{**deny["Statement"][0], "Principal": {"AWS": "arn:aws:iam::1:root"}}]})
    assert policy.full_admin({"Statement": {"Effect": "Allow", "Action": "*", "Resource": ["*"]}})
    assert policy.open_to_anyone({"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}}]})
    assert not policy.open_to_anyone(None)


def test_network_rules():
    deny_then_allow = [
        {"RuleNumber": 90, "Protocol": "6", "PortRange": {"From": 22, "To": 22}, "CidrBlock": "0.0.0.0/0",
         "RuleAction": "deny", "Egress": False},
        {"RuleNumber": 100, "Protocol": "-1", "CidrBlock": "0.0.0.0/0", "RuleAction": "allow", "Egress": False}]
    assert not network.nacl_allows(deny_then_allow, "0.0.0.0/0", 22)
    assert network.nacl_allows(deny_then_allow, "0.0.0.0/0", 3389)
    assert network._covers("tcp", 0, 65535, (22,)) and network._covers("-1", None, None, (22,))
    assert not network._covers("icmp", -1, -1, (22,))


def test_unused_credentials_counts_never_used_keys():
    row = {"access_key_1_active": "true", "access_key_1_last_used_date": "N/A",
           "access_key_1_last_rotated": "2020-01-01T00:00:00+00:00", "access_key_2_active": "false",
           "access_key_2_last_used_date": "2019-01-01T00:00:00+00:00", "password_enabled": "false"}
    assert len(unused_credentials(row)) == 1 and unused_credentials(row)[0].startswith("key 1")


def test_s3_data_events_with_advanced_selectors():
    fields = [{"Field": "eventCategory", "Equals": ["Data"]},
              {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
              {"Field": "readOnly", "Equals": ["false"]}]
    selectors = {"AdvancedEventSelectors": [{"FieldSelectors": fields}]}
    assert monitoring.records_all_s3(selectors, "Write") and not monitoring.records_all_s3(selectors, "Read")


def test_cis_cli(monkeypatch, tmp_path):
    boto3 = pytest.importorskip("boto3")
    monkeypatch.setattr(boto3, "Session", lambda **kwargs: CheckedSession(ACCOUNT))
    assert main(["--cis", "--out", str(tmp_path / "c.html")]) == 1
    assert (tmp_path / "c.docx").exists()


def test_alarms_are_manual_when_the_log_group_is_in_another_account():
    trail = {**BUSY[("cloudtrail", "describe_trails")]["trailList"][0],
             "CloudWatchLogsLogGroupArn": "arn:aws:logs:us-east-1:222222222222:log-group:trail:*"}
    result = cis.run(CheckedSession({**BUSY, ("cloudtrail", "describe_trails"): {"trailList": [trail]}}))
    assert {statuses(result)[f"5.{n}"] for n in range(1, 16)} == {"MANUAL"}
