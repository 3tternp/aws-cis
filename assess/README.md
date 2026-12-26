# AWS security assessment

A read-only review of an AWS account with HTML, Word and JSON reports. It
also holds the CIS AWS Foundations Benchmark checks that the scripts in the parent
folder run (`python -m awsassess --cis`; see the [main README](../README.md)). Only test accounts
you are authorised to assess.

```bash
cd assess
pip install -r requirements.txt
aws configure --profile client
python -m awsassess --profile client --out aws-report.html
```

Use an identity with the AWS managed `SecurityAudit` or `ReadOnlyAccess` policy.
It only lists and describes (plus generating the IAM credential report), and
credentials are never taken on the command line or written to the report. The
reports describe the account's weaknesses, so don't commit or share them openly.

## What it checks

- IAM users, password policy and role trust: open CI roles, cross-account
  admin, missing external ID, `iam:PassRole`
- Open security groups and IMDSv1
- AWS Inspector and GuardDuty results, including lookups of attack testing domains
- S3, EBS and AMI exposure; RDS and ElastiCache encryption and end of support
- EKS, Lambda and ECR settings; CloudTrail, load balancers and CloudFront
- SQS, SNS, KMS, Secrets Manager, Lambda and ECR policies open to anyone
- Redshift and OpenSearch exposure and encryption; DynamoDB point-in-time recovery

## Limits

The default run is not a CIS benchmark (use `--cis`). It has no network or web application testing, and
reports missing patches only where AWS Inspector is enabled. Read the report's
**Not checked** section: a call that fails (usually a missing permission) is
listed there.

Exit code: 0 no High or Critical, 1 High or Critical found, 2 some checks could
not run, 3 it could not start.

## Tests

```bash
pip install pytest
python -m pytest tests
```
