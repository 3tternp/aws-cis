"""Which resources have a policy that lets anyone in."""

from __future__ import annotations

from awsassess.core import Context
from awsassess.policy import open_to_anyone


def public_policies(ctx: Context, region: str):
    """Yields (kind, name) for queues, topics, keys, secrets, functions and repositories open to anyone."""
    for url in ctx.list("sqs", "list_queues", "QueueUrls", region):
        got = ctx.get("sqs", "get_queue_attributes", region, QueueUrl=url, AttributeNames=["Policy"])
        if open_to_anyone((got or {}).get("Attributes", {}).get("Policy")):
            yield "SQS queue", url.rsplit("/", 1)[-1]
    for topic in ctx.list("sns", "list_topics", "Topics", region):
        got = ctx.get("sns", "get_topic_attributes", region, TopicArn=topic["TopicArn"])
        if open_to_anyone((got or {}).get("Attributes", {}).get("Policy")):
            yield "SNS topic", topic["TopicArn"].rsplit(":", 1)[-1]
    for key in ctx.list("kms", "list_keys", "Keys", region):
        got = ctx.get("kms", "get_key_policy", region, KeyId=key["KeyId"], PolicyName="default")
        if open_to_anyone((got or {}).get("Policy")):
            yield "KMS key", key["KeyId"]
    for secret in ctx.list("secretsmanager", "list_secrets", "SecretList", region):
        got = ctx.get("secretsmanager", "get_resource_policy", region, SecretId=secret["ARN"])
        if open_to_anyone((got or {}).get("ResourcePolicy")):
            yield "secret", secret["Name"]
    for function in ctx.list("lambda", "list_functions", "Functions", region):
        got = ctx.get("lambda", "get_policy", region, FunctionName=function["FunctionName"],
                      absent=("ResourceNotFoundException",))
        if open_to_anyone((got or {}).get("Policy")):
            yield "Lambda function", function["FunctionName"]
    for repo in ctx.list("ecr", "describe_repositories", "repositories", region):
        got = ctx.get("ecr", "get_repository_policy", region, repositoryName=repo["repositoryName"],
                      absent=("RepositoryPolicyNotFoundException",))
        if open_to_anyone((got or {}).get("policyText")):
            yield "ECR repository", repo["repositoryName"]
