"""Section 7: Amazon Bedrock."""

from __future__ import annotations

from awsassess.cis import control, manual, verdict
from awsassess.cis.identity import age_days
from awsassess.cis.monitoring import _logging, _selectors, _trails
from awsassess.core import Context
from awsassess.policy import as_list, statements


def _regions(ctx: Context) -> list[str]:
    available = set(ctx.session.get_available_regions("bedrock"))
    return [r for r in ctx.regions if r in available]


def _each(ctx: Context, service: str, operation: str, key: str):
    for region in _regions(ctx):
        for item in ctx.list(service, operation, key, region):
            yield region, item


def _knowledge_bases(ctx: Context):
    return list(_each(ctx, "bedrock-agent", "list_knowledge_bases", "knowledgeBaseSummaries"))


for _id, _level, _title, _how in (
    ("7.1.1", 1, "Ensure least privilege IAM policies are used for generative AI model invocation",
     "Limit bedrock:InvokeModel* to named model ARNs and trusted principals."),
    ("7.1.2", 1, "Ensure separation between generative AI model invocation and model management IAM roles",
     "Use different roles to invoke models and to manage them."),
    ("7.1.3", 1, "Ensure Bedrock Agent execution roles are scoped to least privilege",
     "Review each agent role for wildcard actions and resources."),
    ("7.1.4", 2, "Ensure service control policies restrict generative AI model invocation to an approved model list",
     "Add an SCP that denies invocation of models outside the approved list."),
):
    manual(_id, _level, "Medium", _title, _how)


@control("7.1.5", 2, "Medium", "Ensure Bedrock service-role trust policies carry source account and ARN conditions",
         "Add aws:SourceAccount and aws:SourceArn conditions to the trust policy.")
def trust_conditions(ctx: Context):
    bad = []
    for role in ctx.list("iam", "list_roles", "Roles"):
        for statement in statements(role.get("AssumeRolePolicyDocument")):
            principal = statement.get("Principal")
            services = as_list(principal.get("Service")) if isinstance(principal, dict) else []
            if "bedrock.amazonaws.com" not in services or role.get("Path", "").startswith("/aws-service-role/"):
                continue
            keys = {k.lower() for block in (statement.get("Condition") or {}).values() for k in block}
            if not {"aws:sourceaccount", "aws:sourcearn"} <= keys:
                bad.append(role["RoleName"])
                break
    return verdict(bad, "Every Bedrock role has both conditions.")


@control("7.1.6", 1, "Medium", "Ensure Amazon Bedrock long-term API keys are rotated every 90 days or less",
         "Delete or replace the listed service-specific credentials.")
def api_keys(ctx: Context):
    old = []
    for user in ctx.list("iam", "list_users", "Users"):
        got = ctx.get("iam", "list_service_specific_credentials", UserName=user["UserName"],
                      ServiceName="bedrock.amazonaws.com")
        for key in (got or {}).get("ServiceSpecificCredentials", []):
            created = key["CreateDate"]
            age = age_days(created if isinstance(created, str) else created.isoformat())
            if key.get("Status") == "Active" and age is not None and age > 90:
                old.append(f"{user['UserName']} ({age} days)")
    return verdict(old, "No Bedrock API key is older than 90 days.")


for _id, _level, _title, _how in (
    ("7.2.1", 1, "Ensure a guardrail is associated with every generative AI invocation point",
     "Attach a guardrail to each agent, flow and application that calls a model."),
    ("7.2.2", 1, "Ensure generative AI environments are monitored for invocation points without a guardrail",
     "Alert on invocations that carry no guardrail."),
    ("7.2.3", 2, "Ensure guardrail evaluation occurs independently of agent reasoning for agentic workloads",
     "Apply guardrails outside the agent's own prompt or tool choice."),
):
    manual(_id, _level, "Medium", _title, _how)


@control("7.2.4", 1, "Medium", "Ensure Amazon Bedrock guardrails enforce content and prompt-attack filters",
         "Turn on content filters including PROMPT_ATTACK in each guardrail.")
def guardrail_filters(ctx: Context):
    guardrails = list(_each(ctx, "bedrock", "list_guardrails", "guardrails"))
    if not guardrails:
        return "NA", "No guardrails; see 7.2.1."
    bad = []
    for region, item in guardrails:
        got = ctx.get("bedrock", "get_guardrail", region, guardrailIdentifier=item["id"])
        if got is None:
            continue
        filters = {f["type"]: f for f in got.get("contentPolicy", {}).get("filters", [])}
        attack = filters.get("PROMPT_ATTACK", {}).get("inputStrength", "NONE")
        if attack == "NONE" or len(filters) < 2:
            bad.append(f"{item.get('name', item['id'])} ({region})")
    return verdict(bad, "Every guardrail filters content and prompt attacks.")


for _id, _title, _how in (
    ("7.2.5", "Ensure Amazon Bedrock guardrails filter sensitive information for personal data workloads",
     "Add sensitive information filters to guardrails that see personal data."),
    ("7.2.6", "Ensure guardrails serving retrieval-augmented workloads apply contextual grounding checks",
     "Add contextual grounding checks to retrieval guardrails."),
    ("7.3.1", "Ensure Amazon Bedrock resources have encryption at rest with appropriate key management",
     "Use customer managed KMS keys where the data needs them."),
    ("7.3.2", "Ensure Amazon Bedrock account data retention matches the workload's data sensitivity",
     "Review the account's data retention setting."),
):
    manual(_id, 2, "Medium", _title, _how)


def _records_bedrock(selectors: dict) -> bool:
    for selector in selectors.get("AdvancedEventSelectors", []):
        fields = {f["Field"]: f.get("Equals", []) for f in selector.get("FieldSelectors", [])}
        if "Data" in fields.get("eventCategory", []) and any(
                t.startswith("AWS::Bedrock") for t in fields.get("resources.type", [])):
            return True
    return False


@control("7.4.1", 2, "Medium", "Ensure CloudTrail captures Amazon Bedrock data-plane events",
         "Add Bedrock data event selectors to a trail.")
def bedrock_data_events(ctx: Context):
    found = any(_logging(ctx, t) and _records_bedrock(_selectors(ctx, t)) for t in _trails(ctx))
    return verdict([] if found else ["no trail records Bedrock data events"], "Recorded.")


@control("7.4.2", 2, "Medium", "Ensure Amazon Bedrock model invocation logging is enabled in every operational Region",
         "Enable model invocation logging in the Bedrock settings of each region used.")
def invocation_logging(ctx: Context):
    off = []
    for region in _regions(ctx):
        got = ctx.get("bedrock", "get_model_invocation_logging_configuration", region)
        if got is not None and not got.get("loggingConfig"):
            off.append(region)
    return verdict(off, "On in every Bedrock region checked.")


manual("7.4.3", 2, "Medium", "Ensure Amazon Bedrock model invocation log destinations protect sensitive data",
       "Restrict and encrypt the log bucket and log group, and set retention.")


@control("7.4.4", 1, "Low", "Ensure Amazon Bedrock knowledge base ingestion log delivery is enabled",
         "Configure APPLICATION_LOGS delivery for each knowledge base.")
def ingestion_logs(ctx: Context):
    bases = _knowledge_bases(ctx)
    if not bases:
        return "NA", "No knowledge bases."
    bad = []
    for region, base in bases:
        sources = ctx.list("logs", "describe_delivery_sources", "deliverySources", region)
        delivered = {d["deliverySourceName"] for d in
                     ctx.list("logs", "describe_deliveries", "deliveries", region)}
        if not any(s["name"] in delivered and any(a.endswith(f"/{base['knowledgeBaseId']}")
                                                  for a in s.get("resourceArns", [])) for s in sources):
            bad.append(f"{base.get('name', base['knowledgeBaseId'])} ({region})")
    return verdict(bad, "Every knowledge base delivers logs.")


@control("7.5.1", 2, "Low", "Ensure Amazon Bedrock is accessed through interface VPC endpoints",
         "Create bedrock-runtime interface endpoints in the VPCs that call Bedrock.")
def bedrock_endpoints(ctx: Context):
    count = sum(1 for r in _regions(ctx) for e in ctx.list("ec2", "describe_vpc_endpoints", "VpcEndpoints", r)
                if ".bedrock" in e.get("ServiceName", ""))
    return "MANUAL", f"{count} Bedrock endpoint(s) exist; confirm callers use them."


@control("7.5.2", 2, "Medium", "Ensure Amazon Bedrock jobs run in a private VPC with no public egress",
         "Give model customization jobs a VPC configuration with private subnets.")
def private_jobs(ctx: Context):
    jobs = list(_each(ctx, "bedrock", "list_model_customization_jobs", "modelCustomizationJobSummaries"))
    if not jobs:
        return "NA", "No model customization jobs."
    bad = []
    for region, job in jobs:
        got = ctx.get("bedrock", "get_model_customization_job", region, jobIdentifier=job["jobArn"])
        if got is not None and not got.get("vpcConfig"):
            bad.append(f"{job.get('jobName', job['jobArn'])} ({region})")
    if bad:
        return "FAIL", "; ".join(bad)
    return "MANUAL", "Jobs have a VPC; confirm its subnets have no route to the internet."


@control("7.5.3", 2, "High", "Ensure vector stores backing Amazon Bedrock knowledge bases are not publicly accessible",
         "Remove public access from the database or search collection behind each knowledge base.")
def vector_stores(ctx: Context):
    bases = _knowledge_bases(ctx)
    if not bases:
        return "NA", "No knowledge bases."
    return "MANUAL", "Check the vector store of: " + ", ".join(f"{b.get('name')} ({r})" for r, b in bases)


@control("7.5.4", 2, "Medium", "Ensure Bedrock Marketplace model endpoints are network-isolated and in a VPC",
         "Recreate the endpoint with a VPC configuration.")
def marketplace(ctx: Context):
    endpoints = list(_each(ctx, "bedrock", "list_marketplace_model_endpoints", "marketplaceModelEndpoints"))
    if not endpoints:
        return "NA", "No Marketplace model endpoints."
    bad = []
    for region, item in endpoints:
        got = ctx.get("bedrock", "get_marketplace_model_endpoint", region, endpointArn=item["endpointArn"])
        sage = ((got or {}).get("marketplaceModelEndpoint", {}).get("endpointConfig", {}).get("sageMaker", {}))
        if got is not None and not sage.get("vpc"):
            bad.append(f"{item['endpointArn'].rsplit('/', 1)[-1]} ({region})")
    return verdict(bad, "Every endpoint is in a VPC.")
