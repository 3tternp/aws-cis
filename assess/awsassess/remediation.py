"""How the client reproduces each finding, fixes it and confirms the fix.

For every check: read-only commands that show the problem, what the output looks
like before and after, and the fix. The fix is only ever printed, never run.

Placeholders: {id} resource name, {region}, {account}, {detail}, and {a}, {b},
{c} for the parts of a compound name. A value is only put into a command if it
is made of harmless characters; names come from the account being assessed.
"""

from __future__ import annotations

import re
import shlex

_SAFE = re.compile(r"[A-Za-z0-9_.:/@=+,-]+")
_COMMANDS = ("aws ", "kubectl ", "curl ", "nc ", "printf ", "openssl ", "trivy ")
_FIELD = re.compile(r"\{(id|region|account|detail|a|b|c)\}")

# check id -> (commands that show it, vulnerable when, fixed when, fix)
GUIDE: dict[str, tuple[tuple[str, ...], str, str, tuple[str, ...]]] = {}


def _add(check: str, show, bad: str, good: str, *fix: str) -> None:
    GUIDE[check] = ((show,) if isinstance(show, str) else tuple(show), bad, good, fix)


# ---------- identity ----------
_REPORT = ("aws iam generate-credential-report",
           "aws iam get-credential-report --query Content --output text | base64 --decode")
_add("iam-root-key", "aws iam get-account-summary --query SummaryMap.AccountAccessKeysPresent",
     "the value is 1", "the value is 0",
     "Sign in as root, open Security credentials, and deactivate the access key.",
     "Watch for anything that stops working, move it to an IAM role, then delete the key.")
_add("iam-root-mfa", "aws iam get-account-summary --query SummaryMap.AccountMFAEnabled",
     "the value is 0", "the value is 1",
     "Sign in as root, open Security credentials, and assign an MFA device (a hardware key if possible).")
_add("iam-user-mfa", ("aws iam get-login-profile --user-name {id}", "aws iam list-mfa-devices --user-name {id}"),
     "a login profile exists and MFADevices is empty", "MFADevices lists a device, or there is no login profile",
     "Have the user register MFA under IAM > Users > Security credentials.",
     "If the user doesn't need the console: aws iam delete-login-profile --user-name {id}",
     "Enforce it with a policy that denies actions when aws:MultiFactorAuthPresent is false, or move to "
     "IAM Identity Center.")
_add("iam-old-key", "aws iam list-access-keys --user-name {id}",
     "an Active key has a CreateDate more than 90 days ago", "no Active key is older than 90 days",
     "Create a new key, update whatever uses the old one, then disable it:",
     "aws iam update-access-key --user-name {id} --access-key-id OLD_KEY_ID --status Inactive",
     "After a few days without failures: aws iam delete-access-key --user-name {id} --access-key-id OLD_KEY_ID")
_add("iam-two-keys", "aws iam list-access-keys --user-name {id}",
     "two keys have Status Active", "at most one key is Active",
     "Find which key is in use: aws iam get-access-key-last-used --access-key-id KEY_ID",
     "aws iam update-access-key --user-name {id} --access-key-id UNUSED_KEY_ID --status Inactive")
_add("iam-password-policy", "aws iam get-account-password-policy",
     "NoSuchEntity, or MinimumPasswordLength below 14, or no PasswordReusePrevention",
     "MinimumPasswordLength is 14 or more and PasswordReusePrevention is set",
     "aws iam update-account-password-policy --minimum-password-length 14 --password-reuse-prevention 24 "
     "--require-symbols --require-numbers --require-uppercase-characters --require-lowercase-characters")

_TRUST = "aws iam get-role --role-name {id} --query Role.AssumeRolePolicyDocument"
_EDIT_TRUST = ("Save the trust policy to trust.json, make the change, then: "
               "aws iam update-assume-role-policy --role-name {id} --policy-document file://trust.json")
_add("iam-trust-anyone", _TRUST, 'an Allow statement has Principal "*" and no Condition',
     "every Allow statement names exact principals",
     'Replace "*" with the ARNs of the roles that need access.', _EDIT_TRUST)
_add("iam-oidc-open", _TRUST,
     "the CI provider is trusted with no condition on <provider>:sub, or a wildcard subject",
     "a condition on <provider>:sub names your organisation, repository and branch",
     'Add a condition such as {"StringLike": {"token.actions.githubusercontent.com:sub": '
     '"repo:ORG/REPO:ref:refs/heads/main"}}.', _EDIT_TRUST)
_add("iam-external-admin", ("aws iam list-attached-role-policies --role-name {id}", _TRUST),
     "AdministratorAccess is attached and the trust policy names another account",
     "AdministratorAccess is no longer attached",
     "Attach a policy with only the permissions the other account needs, test it, then:",
     "aws iam detach-role-policy --role-name {id} --policy-arn arn:aws:iam::aws:policy/AdministratorAccess")
_add("iam-external-id", _TRUST,
     "another account's :root is trusted with no sts:ExternalId condition",
     "the principal is an exact role, or an sts:ExternalId condition is present",
     'Name the exact role trusted, and add {"StringEquals": {"sts:ExternalId": "VALUE_FROM_THE_THIRD_PARTY"}}.',
     _EDIT_TRUST)
_add("iam-external-passrole", "aws iam get-role-policy --role-name {id} --policy-name {b}",
     'an Allow statement covers iam:PassRole on Resource "*" with no Condition',
     "iam:PassRole lists named role ARNs and has an iam:PassedToService condition",
     "Limit iam:PassRole to the roles really passed, save the policy to policy.json, then: "
     "aws iam put-role-policy --role-name {id} --policy-name {b} --policy-document file://policy.json")

# ---------- network and compute ----------
_SG = "aws ec2 describe-security-groups --group-ids {id} --region {region} --query 'SecurityGroups[].IpPermissions'"
_add("sg-all", _SG, 'a rule with IpProtocol "-1" allows 0.0.0.0/0 or ::/0', "no such rule is listed",
     "Add narrow rules for the ports that are needed first, then remove the open rule:",
     "aws ec2 revoke-security-group-ingress --group-id {id} --protocol -1 --cidr 0.0.0.0/0 --region {region}",
     "For IPv6 use --ip-permissions with Ipv6Ranges ::/0.")
_add("sg-admin", _SG, "an administration or database port ({detail}) allows 0.0.0.0/0 or ::/0",
     "those ports allow only known addresses, or are not open",
     "Add a rule for your own address range or use Session Manager, then remove the open rule, for each port:",
     "aws ec2 revoke-security-group-ingress --group-id {id} --protocol tcp --port PORT --cidr 0.0.0.0/0 "
     "--region {region}")
_add("ec2-imdsv1", "aws ec2 describe-instances --instance-ids {id} --region {region} "
     "--query 'Reservations[].Instances[].MetadataOptions'", 'HttpTokens is "optional"', 'HttpTokens is "required"',
     "Check the CloudWatch metric MetadataNoToken is zero, so nothing still relies on IMDSv1, then:",
     "aws ec2 modify-instance-metadata-options --instance-id {id} --http-tokens required --region {region}")
_add("vuln-server", "aws inspector2 list-findings --region {region} --filter-criteria "
     "'{\"resourceId\":[{\"comparison\":\"EQUALS\",\"value\":\"{id}\"}]}' --query 'findings[].[severity,title]'",
     "CRITICAL or HIGH packages are listed", "no CRITICAL or HIGH finding remains after the next scan",
     "Patch with Systems Manager Patch Manager or your package manager, or rebuild from a current image.")
_add("vuln-image", "aws inspector2 list-findings --region {region} --filter-criteria "
     "'{\"ecrImageRepositoryName\":[{\"comparison\":\"EQUALS\",\"value\":\"{id}\"}]}' "
     "--query 'findings[].[severity,title]'", "CRITICAL or HIGH packages are listed",
     "no CRITICAL or HIGH finding remains for images in use",
     "Rebuild on a current base image, push, redeploy, and expire old images with a lifecycle policy.")
_add("inspector-off", "aws inspector2 batch-get-account-status --region {region}", "status is not ENABLED",
     "status is ENABLED", "aws inspector2 enable --resource-types EC2 ECR LAMBDA --region {region}")
_add("inspector-coverage", "aws inspector2 batch-get-account-status --region {region}",
     "a resource type shows DISABLED", "every resource type in use shows ENABLED",
     "aws inspector2 enable --resource-types EC2 ECR LAMBDA --region {region}")
_PATCH = ("aws ssm describe-instance-patch-states --instance-ids {id} --region {region}",)
_add("patch-missing", _PATCH, "MissingCount or FailedCount is above 0", "both are 0",
     "aws ssm send-command --document-name AWS-RunPatchBaseline --parameters Operation=Install "
     "--instance-ids {id} --region {region}", "This can restart the server: run it in a maintenance window.")
_add("patch-unknown", ("aws ssm describe-instance-information --region {region} "
                       "--filters Key=InstanceIds,Values={id}",) + _PATCH,
     "the instance is not listed, or has no patch state", "a patch state with a recent scan is returned",
     "Give the instance a role with AmazonSSMManagedInstanceCore and make sure the SSM agent runs.",
     "aws ssm send-command --document-name AWS-RunPatchBaseline --parameters Operation=Scan "
     "--instance-ids {id} --region {region}")
_add("lambda-runtime", "aws lambda get-function-configuration --function-name {id} --region {region} "
     "--query Runtime", "a runtime that is no longer supported ({detail})", "a supported runtime",
     "Test the code on a current runtime, then: aws lambda update-function-configuration --function-name {id} "
     "--runtime NEW_RUNTIME --region {region}")
_add("lambda-secrets", "aws lambda get-function-configuration --function-name {id} --region {region} "
     "--query 'keys(Environment.Variables)'", "variable names such as {detail} are listed",
     "no variable holds a secret value",
     "Move each value to Secrets Manager or Parameter Store, read it at run time, remove the variable.",
     "Change the secret: its old value has been readable.")
_add("lambda-url", "aws lambda get-function-url-config --function-name {id} --region {region}",
     'AuthType is "NONE"', 'AuthType is "AWS_IAM", or there is no URL',
     "Confirm it isn't meant to be public, then: aws lambda update-function-url-config --function-name {id} "
     "--auth-type AWS_IAM --region {region}")
_add("ecr-mutable", "aws ecr describe-repositories --repository-names {id} --region {region} "
     "--query 'repositories[].imageTagMutability'", '"MUTABLE"', '"IMMUTABLE"',
     "Make sure the pipeline doesn't reuse tags such as latest, then: aws ecr put-image-tag-mutability "
     "--repository-name {id} --image-tag-mutability IMMUTABLE --region {region}")

# ---------- Kubernetes ----------
_EKS = "aws eks describe-cluster --name {id} --region {region} --query "
_add("eks-public", _EKS + "cluster.resourcesVpcConfig",
     "endpointPublicAccess is true and publicAccessCidrs holds 0.0.0.0/0", "0.0.0.0/0 is not allowed",
     "aws eks update-cluster-config --name {id} --region {region} --resources-vpc-config "
     "publicAccessCidrs=YOUR_OFFICE_CIDR,endpointPrivateAccess=true")
_add("eks-many-cidrs", _EKS + "cluster.resourcesVpcConfig.publicAccessCidrs",
     "more than ten address ranges are listed", "only ranges still in use are listed",
     "aws eks update-cluster-config --name {id} --region {region} --resources-vpc-config "
     "publicAccessCidrs=CIDR1,CIDR2")
_add("eks-logs", _EKS + "cluster.logging", "some log types are missing or disabled ({detail})",
     "all five log types are enabled",
     "aws eks update-cluster-config --name {id} --region {region} --logging "
     "'{\"clusterLogging\":[{\"types\":[\"api\",\"audit\",\"authenticator\",\"controllerManager\",\"scheduler\"],"
     "\"enabled\":true}]}'")
_add("eks-access", _EKS + "'cluster.[accessConfig.authenticationMode,deletionProtection]'",
     '"CONFIG_MAP", or deletion protection is false', "an API mode and deletion protection true",
     "Create access entries for current users first; the mode change cannot be undone.",
     "aws eks update-cluster-config --name {id} --region {region} --access-config "
     "authenticationMode=API_AND_CONFIG_MAP",
     "aws eks update-cluster-config --name {id} --region {region} --deletion-protection")
_add("eks-secrets", _EKS + "cluster.encryptionConfig", "null or empty", "a KMS key is listed for secrets",
     "Association with a key cannot be removed later.",
     "aws eks associate-encryption-config --cluster-name {id} --region {region} --encryption-config "
     "'[{\"resources\":[\"secrets\"],\"provider\":{\"keyArn\":\"KEY_ARN\"}}]'")

_TASK = "aws ecs describe-task-definition --task-definition {a} --region {region} --query "
_add("ecs-privileged", _TASK + "'taskDefinition.[networkMode,containerDefinitions[].[name,privileged,user]]'",
     "container {b} shows: {detail}", "the setting is gone in the revision the service runs",
     "Register a new task definition revision without the setting and update the service to use it.")
_add("ecs-secrets", _TASK + "'taskDefinition.containerDefinitions[].environment[].name'",
     "names such as {detail} are listed as plain environment variables", "they are under secrets instead",
     "Store the values in Secrets Manager, reference them with the secrets setting, and change the old values.")
_KUBE = "aws eks update-kubeconfig --name {a} --region {region}"
_add("k8s-privileged", (_KUBE, "kubectl get pods -n {b} -o yaml"), "pods of {c} show: {detail}",
     "new pods no longer show these settings",
     "Remove the setting from the Deployment or DaemonSet and redeploy.",
     "kubectl label namespace {b} pod-security.kubernetes.io/warn=restricted")
_add("k8s-secrets", (_KUBE, "kubectl get pods -n {b} -o yaml"),
     "pods of {c} set literal values for {detail}", "the values come from secretKeyRef or an external store",
     "Move the values into a Secret or external store, redeploy, and change the old values.")
_add("k8s-admin-binding", (_KUBE, "kubectl get clusterrolebinding {b} -o yaml"),
     "cluster-admin is bound to {detail}", "the binding is gone",
     "Confirm nothing legitimate depends on it, then: kubectl delete clusterrolebinding {b}")
_add("k8s-no-netpol", ("aws eks update-kubeconfig --name {id} --region {region}", "kubectl get networkpolicies -A"),
     "these namespaces have no policy: {detail}", "each has a default-deny policy plus the allowed traffic",
     "Apply a default-deny NetworkPolicy per namespace, with rules for DNS and the traffic needed. "
     "The cluster's network plugin must enforce policies.")

_IMAGE = "trivy image --severity CRITICAL,HIGH {account}.dkr.ecr.{region}.amazonaws.com/{id} --scanners "
_add("image-packages", _IMAGE + "vuln",
     "CRITICAL or HIGH vulnerabilities are listed", "none with an available fix remain",
     "Rebuild on a current base image, update the packages, push and redeploy.")
_add("image-secrets", _IMAGE + "secret", "secrets are reported", "no secret is reported",
     "Change the secrets first, then remove them from the build, rebuild and delete the old images.")

# ---------- storage and databases ----------
_add("s3-account-block", "aws s3control get-public-access-block --account-id {account} --region us-east-1",
     "an error saying there is no configuration, or any of the four settings is false",
     "all four settings are true",
     "Check no bucket is meant to be public (for example a static website), then:",
     "aws s3control put-public-access-block --account-id {account} --region us-east-1 "
     "--public-access-block-configuration "
     "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true")
_add("s3-public", ("aws s3api get-bucket-policy-status --bucket {id}", "aws s3api get-bucket-acl --bucket {id}"),
     "IsPublic is true, or a grant names AllUsers or AuthenticatedUsers", "IsPublic is false and no such grant",
     "If the content must be public, serve it through CloudFront. Otherwise:",
     "aws s3api put-public-access-block --bucket {id} --public-access-block-configuration "
     "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true")
_add("ebs-default", "aws ec2 get-ebs-encryption-by-default --region {region}", "false", "true",
     "aws ec2 enable-ebs-encryption-by-default --region {region}")
_add("ebs-snapshot-block", "aws ec2 get-snapshot-block-public-access-state --region {region}",
     'State is "unblocked"', 'State is "block-all-sharing"',
     "aws ec2 enable-snapshot-block-public-access --state block-all-sharing --region {region}")
_add("ebs-public", "aws ec2 describe-snapshot-attribute --snapshot-id {id} --attribute createVolumePermission "
     "--region {region}", 'Group "all" is listed', "Group \"all\" is not listed",
     "aws ec2 modify-snapshot-attribute --snapshot-id {id} --attribute createVolumePermission --operation-type "
     "remove --group-names all --region {region}", "Treat anything on the disk as disclosed and change secrets.")
_add("ami-public", "aws ec2 describe-images --image-ids {id} --region {region} --query 'Images[].Public'",
     "true", "false",
     "aws ec2 modify-image-attribute --image-id {id} --launch-permission 'Remove=[{Group=all}]' --region {region}")

_DB = "aws rds describe-db-instances --db-instance-identifier {id} --region {region} --query 'DBInstances[]."
_MODIFY = "aws rds modify-db-instance --db-instance-identifier {id} --region {region} "
_add("rds-public", _DB + "PubliclyAccessible'", "true", "false",
     _MODIFY + "--no-publicly-accessible --apply-immediately",
     "Confirm applications connect from inside the VPC first.")
_add("rds-encryption", _DB + "StorageEncrypted'", "false", "true (on the replacement instance)",
     "Encryption can't be switched on in place. Plan downtime: snapshot, copy with encryption, restore, "
     "repoint applications.",
     "aws rds create-db-snapshot --db-instance-identifier {id} --db-snapshot-identifier {id}-plain --region {region}",
     "aws rds copy-db-snapshot --source-db-snapshot-identifier {id}-plain --target-db-snapshot-identifier "
     "{id}-encrypted --kms-key-id alias/aws/rds --region {region}",
     "aws rds restore-db-instance-from-db-snapshot --db-instance-identifier {id}-enc --db-snapshot-identifier "
     "{id}-encrypted --region {region}")
_add("rds-deletion", _DB + "DeletionProtection'", "false", "true",
     _MODIFY + "--deletion-protection --apply-immediately")
_add("rds-backup", _DB + "BackupRetentionPeriod'", "below 7", "7 or more",
     _MODIFY + "--backup-retention-period 7", "Turning backups on from 0 causes a short outage.")
_add("rds-tls", _DB + "DBParameterGroups'",
     "the parameter group listed has rds.force_ssl or require_secure_transport off (see aws rds "
     "describe-db-parameters)", "the parameter is 1 or ON",
     "A default parameter group can't be edited: create a custom one and attach it.",
     "Set rds.force_ssl=1 (PostgreSQL) or require_secure_transport=ON (MySQL, MariaDB) with "
     "aws rds modify-db-parameter-group, after clients are set to use TLS.")
_add("cache-encryption", "aws elasticache describe-cache-clusters --cache-cluster-id {id} --region {region} "
     "--query 'CacheClusters[].[TransitEncryptionEnabled,AtRestEncryptionEnabled]'", "either value is false",
     "both are true",
     "At-rest encryption can't be added in place: create a new encrypted replication group from a backup and "
     "repoint clients.")
_add("engine-eol", _DB + "[Engine,EngineVersion]'", "a version past or near end of support ({detail})",
     "a supported version",
     "Test the application on the new version, take a snapshot, then upgrade:",
     _MODIFY + "--engine-version NEW_VERSION --allow-major-version-upgrade")
_add("redshift-public", "aws redshift describe-clusters --cluster-identifier {id} --region {region} "
     "--query 'Clusters[].PubliclyAccessible'", "true", "false",
     "aws redshift modify-cluster --cluster-identifier {id} --no-publicly-accessible --region {region}")
_add("redshift-encryption", "aws redshift describe-clusters --cluster-identifier {id} --region {region} "
     "--query 'Clusters[].Encrypted'", "false", "true",
     "aws redshift modify-cluster --cluster-identifier {id} --encrypted --region {region}",
     "The cluster is read-only while it is being encrypted.")
_DOMAIN = "aws opensearch describe-domain --domain-name {id} --region {region} --query DomainStatus."
_add("opensearch-public", _DOMAIN + "AccessPolicies", 'Principal "*" is allowed and the domain is not in a VPC',
     "the policy names exact principals",
     "Restrict the policy now: aws opensearch update-domain-config --domain-name {id} --access-policies "
     "file://policy.json --region {region}",
     "Then move to a domain inside a VPC with fine-grained access control. Check the logs for past access.")
_add("opensearch-encryption", _DOMAIN + "EncryptionAtRestOptions", "Enabled is false", "Enabled is true",
     "aws opensearch update-domain-config --domain-name {id} --encryption-at-rest-options Enabled=true "
     "--region {region}")
_add("dynamodb-pitr", "aws dynamodb describe-continuous-backups --table-name {id} --region {region}",
     "PointInTimeRecoveryStatus is DISABLED", "it is ENABLED",
     "aws dynamodb update-continuous-backups --table-name {id} --point-in-time-recovery-specification "
     "PointInTimeRecoveryEnabled=true --region {region}")

# ---------- logging, detection, edge ----------
_add("guardduty-off", "aws guardduty list-detectors --region {region}", "DetectorIds is empty",
     "a detector ID is returned", "aws guardduty create-detector --enable --region {region}")
_DETECTOR = "aws guardduty list-detectors --region {region} --query 'DetectorIds[0]' --output text"
_add("guardduty-protection", "aws guardduty get-detector --detector-id $(" + _DETECTOR + ") --region {region} "
     "--query Features", "these protections are DISABLED: {detail}", "they are ENABLED",
     "Enable each plan in GuardDuty > Protection plans (charges apply).")
_FINDINGS = "aws guardduty list-findings --detector-id $(" + _DETECTOR + ") --region {region}"
_add("guardduty-findings", _FINDINGS, "open findings are listed ({detail})",
     "each has been investigated and archived",
     "Read each with aws guardduty get-findings. Isolate affected resources and change their credentials.",
     "Archive only after the cause is understood.")
_add("testing-domain", _FINDINGS, "a finding shows a DNS request to {detail}",
     "the test is confirmed as authorised, or the incident is closed",
     "Ask who was testing at that time. If nobody, treat it as an incident: isolate the server, keep its disk, "
     "change its credentials and fix the flaw that was exercised.")
_add("cloudtrail-off", "aws cloudtrail describe-trails --region us-east-1",
     "no trail has IsMultiRegionTrail true, or get-trail-status shows IsLogging false",
     "a multi-region trail shows IsLogging true",
     "In the CloudTrail console, create a multi-region trail with log validation into a restricted bucket.")
_add("cloudtrail-reads", "aws cloudtrail get-event-selectors --trail-name {id} --region us-east-1",
     'management events are "WriteOnly"', 'ReadWriteType is "All"',
     "aws cloudtrail put-event-selectors --trail-name {id} --region TRAIL_HOME_REGION --event-selectors "
     "'[{\"ReadWriteType\":\"All\",\"IncludeManagementEvents\":true}]'",
     "This replaces existing selectors: include any data event selectors you already have.")
_add("cloudtrail-validation", "aws cloudtrail describe-trails --trail-name-list {id} --region us-east-1 "
     "--query 'trailList[].LogFileValidationEnabled'", "false", "true",
     "aws cloudtrail update-trail --name {id} --enable-log-file-validation --region TRAIL_HOME_REGION")
_add("config-off", "aws configservice describe-configuration-recorders --region {region}",
     "ConfigurationRecorders is empty", "a recorder is listed and recording",
     "In the AWS Config console for {region}, turn on recording of all resources with a delivery bucket.")
_add("analyzer-off", "aws accessanalyzer list-analyzers --region {region}", "no ACTIVE analyzer",
     "an ACTIVE analyzer",
     "aws accessanalyzer create-analyzer --analyzer-name account-analyzer --type ACCOUNT --region {region}")
_SHARING = "--setting-id /ssm/documents/console/public-sharing-permission --region {region}"
_add("ssm-sharing", "aws ssm get-service-setting " + _SHARING, 'SettingValue is "Enable"',
     'SettingValue is "Disable"', "aws ssm update-service-setting --setting-value Disable " + _SHARING)
_LB = ("aws elbv2 describe-load-balancers --names {id} --region {region} "
       "--query 'LoadBalancers[0].LoadBalancerArn' --output text")
_LISTENERS = "aws elbv2 describe-listeners --load-balancer-arn $(" + _LB + ") --region {region}"
_add("alb-http", _LISTENERS, "an HTTP listener has a forward action", "HTTP listeners only redirect to HTTPS",
     "Make sure an HTTPS listener works, then: aws elbv2 modify-listener --listener-arn LISTENER_ARN "
     "--default-actions 'Type=redirect,RedirectConfig={Protocol=HTTPS,Port=443,StatusCode=HTTP_301}' "
     "--region {region}")
_add("alb-tls", _LISTENERS, "SslPolicy is {detail}", "SslPolicy is a TLS 1.2/1.3 policy",
     "aws elbv2 modify-listener --listener-arn LISTENER_ARN --ssl-policy ELBSecurityPolicy-TLS13-1-2-2021-06 "
     "--region {region}")
_ACL = "aws wafv2 get-web-acl-for-resource --resource-arn $(" + _LB + ") --region {region}"
_add("alb-waf", _ACL, "no WebACL is returned", "a WebACL is returned",
     "Create a web ACL with AWS managed rules in count mode, review, then block. Attach it:",
     "aws wafv2 associate-web-acl --web-acl-arn WEB_ACL_ARN --resource-arn LOAD_BALANCER_ARN --region {region}")
_add("waf-count", _ACL, 'these rule groups have OverrideAction "Count": {detail}', 'their OverrideAction is "None"',
     "Review the sampled requests for false matches, then remove the Count override in AWS WAF (or in "
     "Firewall Manager if the group comes from there).")
_DIST = ("aws cloudfront list-distributions --query \"DistributionList.Items[?DomainName=='{id}' || "
         "contains(Aliases.Items || [''], '{id}')].")
_add("cloudfront-waf", _DIST + "[Id,WebACLId]\"", "WebACLId is empty", "WebACLId names a web ACL",
     "In the CloudFront console open the distribution, then Security, and turn on web application firewall.")
_add("cloudfront-logs", (_DIST + "Id\" --output text",
                         "aws cloudfront get-distribution-config --id DISTRIBUTION_ID "
                         "--query DistributionConfig.Logging"),
     "Enabled is false", "Enabled is true (or CloudWatch log delivery is set up)",
     "In the CloudFront console open the distribution, then Logging, and send logs to a bucket or CloudWatch.")
_add("dns-public-resolver", "aws route53 list-hosted-zones --query 'HostedZones[].[Id,Name]'",
     "the record {id} holds {detail} (see aws route53 list-resource-record-sets --hosted-zone-id ZONE_ID)",
     "the record is gone or holds the right address",
     "Delete or correct the record in the Route 53 console.")

# ---------- resource policies: the command depends on the kind of resource ----------
_POLICIES = {
    "SQS queue": "aws sqs get-queue-attributes --queue-url $(aws sqs get-queue-url --queue-name {id} --region "
                 "{region} --output text) --attribute-names Policy --region {region}",
    "SNS topic": "aws sns get-topic-attributes --topic-arn arn:aws:sns:{region}:{account}:{id} --region {region}",
    "KMS key": "aws kms get-key-policy --key-id {id} --policy-name default --region {region}",
    "secret": "aws secretsmanager get-resource-policy --secret-id {id} --region {region}",
    "Lambda function": "aws lambda get-policy --function-name {id} --region {region}",
    "ECR repository": "aws ecr get-repository-policy --repository-name {id} --region {region}",
}
_add("policy-public", (), 'an Allow statement has Principal "*" and no Condition',
     "every Allow statement names principals or has a limiting condition",
     'Edit the resource policy: replace "*" with the accounts or roles that need access, or add a condition '
     "such as aws:PrincipalOrgID.")

# ---------- active testing: from outside the account ----------
_OUTSIDE = "Run these from a computer outside the account, only against your own systems."
_add("active-open-ports", (), "the connection succeeds for: {detail}",
     "the connection times out or is refused", "Restrict the security group rule or remove the public address.",
     _OUTSIDE)
_add("active-no-auth", (), "the service answers without a password ({detail})", "no answer from outside",
     "Close the port in the security group, turn on authentication, and check the data and logs for misuse.",
     _OUTSIDE)
_add("active-s3-list", "curl -s 'https://s3.{region}.amazonaws.com/{id}?list-type=2&max-keys=0'",
     "the answer is a ListBucketResult", "the answer is AccessDenied",
     "aws s3api put-public-access-block --bucket {id} --public-access-block-configuration "
     "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true")
_add("active-exposed-file", (), "the request returns 200 with the file ({detail})", "it returns 403 or 404",
     "Remove the file or block the path, then change every secret it held.", _OUTSIDE)
_add("active-old-tls", ("openssl s_client -connect {id} -tls1 </dev/null",
                        "openssl s_client -connect {id} -tls1_1 </dev/null"),
     "a handshake completes ({detail}); recent OpenSSL may need -cipher DEFAULT@SECLEVEL=0",
     "both handshakes fail", "Select a security policy that allows TLS 1.2 and later only.")
_add("active-certificate", "openssl s_client -connect {id} -servername {a} </dev/null",
     "{detail}", "Verify return code is 0 and the expiry date is well ahead",
     "Renew or replace the certificate, preferably with AWS Certificate Manager so it renews itself.")
_add("active-no-https", (), "200 instead of a redirect", "301 or 308 to https://",
     "Redirect all HTTP requests to HTTPS at the load balancer, CDN or web server.")
_add("active-headers", (), "missing: {detail}", "the headers are present",
     "Add them in the application, a CloudFront response headers policy or the load balancer.")
_add("active-banner", (), "a version number appears ({detail})", "no version number",
     "Turn off version disclosure in the web server or application settings.")


def _parts(check: str, resource: str, detail: str) -> dict:
    """The names a command needs, taken from how the check labels its resources."""
    name = resource.split(" (")[0]
    values = {"id": name, "detail": detail, "a": "", "b": "", "c": ""}
    if check == "iam-external-passrole":
        values["b"] = detail.rsplit("; ", 1)[-1]
    elif check.startswith("ecs-"):
        values["a"], _, values["b"] = name.partition("/")
    elif check.startswith("k8s-"):
        cluster, _, rest = name.partition(": ")
        values["a"] = cluster
        values["b"], _, values["c"] = rest.partition("/") if "/" in rest else (rest, "", "")
    elif check.startswith("active-"):
        values["a"] = name.rsplit(":", 1)[0]
    elif check == "s3-account-block":
        values["id"] = "account"
    return values


def _fill(text: str, values: dict, command: bool) -> str:
    """`text` with its placeholders filled. In a command, a value that isn't harmless stays unfilled."""
    def value(match):
        found = str(values.get(match.group(1), ""))
        if not found or command and not _SAFE.fullmatch(found):
            return match.group(1).upper() if command else found
        return found

    return _FIELD.sub(value, text)


def _show_commands(check: str, values: dict, entry: dict) -> list[str]:
    if check == "policy-public":
        kind = _POLICIES.get(values["detail"])
        return [_fill(kind, values, True)] if kind else []
    templates = GUIDE[check][0]
    if check.startswith("active-") and not templates:  # recorded by the test itself
        return [entry["command"]] if entry.get("command") else []
    if check == "engine-eol" and values["detail"].startswith(("redis", "valkey")):
        templates = ("aws elasticache describe-cache-clusters --cache-cluster-id {id} --region {region} "
                     "--query 'CacheClusters[].[Engine,EngineVersion]'",)
    return [_fill(t, values, True) for t in templates]


def cases(finding: dict, account: str) -> list[dict]:
    """One entry per affected resource: the commands that show the problem on it."""
    check = finding["check"]
    if check not in GUIDE:
        return []
    found = []
    for entry in finding["resources"]:
        region = entry["region"] if entry["region"] != "global" else "us-east-1"
        values = {**_parts(check, entry["resource"], entry["detail"]), "region": region, "account": account}
        _, bad, good, fix = GUIDE[check]
        steps = []
        for line in fix:
            # a line is a command, a sentence, or a sentence ending in ": command"
            at = 0 if line.startswith(_COMMANDS) else min(
                (line.find(": " + c) + 2 for c in _COMMANDS if ": " + c in line), default=-1)
            if at == 0:
                steps.append(_fill(line, values, True))
            elif at > 0:
                steps.append(_fill(line[:at], values, False) + _fill(line[at:], values, True))
            else:
                steps.append(_fill(line, values, False))
        found.append({"resource": entry["resource"], "region": entry["region"],
                      "commands": _show_commands(check, values, entry),
                      "vulnerable": _fill(bad, values, False), "fixed": _fill(good, values, False), "fix": steps})
    return found


def guide(finding: dict, account: str) -> dict | None:
    """Numbered steps for a report, worked through on the first affected resource."""
    found = cases(finding, account)
    if not found:
        return None
    first = found[0]
    steps = ["Sign in to the AWS account with read-only access (the SecurityAudit policy is enough to look) "
             "and confirm the account: aws sts get-caller-identity"]
    steps += [f"Run: {command}" for command in first["commands"]]
    steps.append(f"The issue is present when: {first['vulnerable']}.")
    others = len(found) - 1
    return {"resource": first["resource"], "steps": steps, "fix": first["fix"],
            "confirm": f"Run the same command(s) again. It is fixed when: {first['fixed']}."
            + (f" Repeat for the other {others} affected resource(s); the reproduction script covers all of them."
               if others else "")}


def _line(text) -> str:
    """One line, so that a name can't end a comment and start a command."""
    return " ".join(re.sub(r"[\x00-\x1f\x7f\u0085\u2028\u2029]", " ", str(text)).split())


def script(result: dict, prefix: str = "AWS") -> str:
    """A bash script that reproduces every finding. It reads; active-test findings also connect to their targets."""
    prefix = re.sub(r"[^A-Za-z0-9_-]", "", prefix) or "AWS"
    out = ["#!/usr/bin/env bash",
           f"# Reproduce the findings of the AWS assessment of account {_line(result['account'])}, "
           f"{_line(result['generated'])}.",
           "# Needs the AWS CLI v2 signed in to that account; some findings also need kubectl, curl, openssl or trivy.",
           "# It changes nothing. The fixes are comments: review each one before running it.",
           "# Usage: bash THIS_FILE              every finding",
           f"#        bash THIS_FILE {prefix}-001 ...   only those (use after a fix to confirm it)",
           "export AWS_PAGER=''",
           'wanted=" $* "',
           'want() { [ "$wanted" = "  " ] || [[ "$wanted" == *" $1 "* ]]; }',
           "say() { printf '%s\\n' \"$@\"; }",
           "", "say 'Signed in as:'", "aws sts get-caller-identity"]
    for number, finding in enumerate(result["findings"], 1):
        ident = f"{prefix}-{number:03d}"
        title = _line(f"{ident} [{finding['severity']}] {finding['title']}")
        out += ["", "#" + "-" * 70, f"# {title}", f"if want {ident}; then",
                f"say '' {shlex.quote('=== ' + title)}"]
        found = cases(finding, str(result["account"]))
        if not found:
            out.append("say 'No command for this finding; see the report.'")
        for case in found:
            out += ["", f"say '' {shlex.quote(_line('--- ' + case['resource'] + ' (' + case['region'] + ')'))}",
                    f"say {shlex.quote(_line('Vulnerable when: ' + case['vulnerable']))} "
                    f"{shlex.quote(_line('Fixed when: ' + case['fixed']))}"]
            for command in case["commands"]:
                command = _line(command)
                out += [f"say {shlex.quote('$ ' + command)}", command]
            out += ["# Fix:"] + [f"#   {_line(step)}" for step in case["fix"]]
        out.append("fi")
    return "\n".join(out) + "\n"
