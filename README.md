# aws-cis

Read-only security checks for an AWS account you are authorised to assess, with HTML, Word and JSON reports.

- **CIS checker** (`cis_aws.sh`, `cis_aws.ps1`): the CIS AWS Foundations Benchmark **v7.0.0**
- **[Security assessment](assess/)**: a wider review (IAM trust, exposure, patching, threat findings, data stores)

This is not a CIS-certified tool.

## Requirements

- Python 3.9 or newer. The first run installs the packages into `assess/.venv`; nothing is installed system-wide.
- AWS credentials for an identity with the AWS managed `SecurityAudit` policy. Some calls may also need
  `ReadOnlyAccess`; anything that is refused is listed in the report under **Not checked**.

## Usage

```bash
git clone https://github.com/3tternp/aws-cis
cd aws-cis
./cis_aws.sh --profile client        # Linux and macOS
.\cis_aws.ps1 --profile client       # Windows PowerShell
```

Without `--profile`, the standard AWS credential chain is used (environment variables, SSO, instance role).
To type access keys instead, use `--prompt`; the secret is not shown.

| Option | Meaning |
|---|---|
| `--region NAME` | Check only this region; repeatable. Default: every enabled region |
| `--level 1` | Only Level 1 controls. Default: all |
| `--out FILE.html` | Report path; `.json` and `.docx` are written beside it |

Reports are named `cis_aws_7.0.0_report_YYYYMMDD_HHMMSS.*`. They describe the account's weaknesses, so don't
commit or share them openly.

## Reading the results

| Status | Meaning |
|---|---|
| PASS | The check ran and found no problem |
| FAIL | A problem was found |
| MANUAL | A person has to decide; the detail says what to look at |
| ERROR | A call failed, so nothing is concluded. See **Not checked** |
| NA | Nothing in the account that the control applies to |

Exit code: 0 no FAIL or ERROR, 1 at least one FAIL, 2 some controls could not be checked, 3 it could not start.
MANUAL controls don't affect the exit code.

## Coverage and limits

All recommendations in sections 2 to 7 of v7.0.0 are listed (organizations, identity, storage, logging,
monitoring, networking, Amazon Bedrock). Many are checked automatically; the rest are reported as MANUAL.

- Monitoring controls (5.1 to 5.15) look for CloudWatch metric filters and alarms. The filter match looks for
  the key terms of each pattern, not the exact expression. Alerting done in a SIEM is not seen.
- 2.21 looks at S3, SQS, SNS, KMS, Secrets Manager, Lambda and ECR policies only.
- Control numbers changed between benchmark versions, so don't compare IDs with v5.0.0 reports.

## Changes from the v5.0.0 scripts

The two scripts now run the same Python code, so Linux, macOS and Windows give the same results. They no longer
install the AWS CLI or `jq`, or use `sudo` or Chocolatey.
