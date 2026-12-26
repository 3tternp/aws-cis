# 🛡️ aws-cis

**Vulnerability assessment and configuration review for AWS, from one command, with proof of concept for each finding.**

🔒 Read-only &nbsp;·&nbsp; 📋 CIS AWS Foundations Benchmark v7.0.0 &nbsp;·&nbsp; 📄 Word, HTML and JSON reports &nbsp;·&nbsp; 🐧 🍎 🪟 Linux, macOS, Windows

> ⚠️ Only assess accounts you are authorised to test. This is not a CIS-certified tool.

## 📚 Contents

[🚀 Quick start](#-quick-start) · [🔑 Access](#-access) · [🧭 Modes](#-modes) · [⚙️ Options](#️-options) ·
[🔍 Checks](#-what-it-checks) · [📄 Report](#-the-formal-report) · [🚦 Results](#-reading-the-results) ·
[🚧 Limits](#-limits) · [🧪 Development](#-development) · [📝 Changelog](CHANGELOG.md)

## 🚀 Quick start

Needs 🐍 Python 3.9 or newer. The first run installs the packages into `assess/.venv`.

```bash
git clone https://github.com/3tternp/aws-cis
cd aws-cis
./assess.sh --profile client        # 🐧 Linux and 🍎 macOS
.\assess.ps1 --profile client       # 🪟 Windows PowerShell
```

A run takes several minutes, longer for accounts with many resources.

## 🔑 Access

Use an identity with the AWS managed `SecurityAudit` policy. Some calls may also need `ReadOnlyAccess`;
anything refused is listed in the report under **Not checked**.

| How | Option |
|---|---|
| 👤 Named profile | `--profile client` |
| 🌐 Standard chain (environment, SSO, instance role) | none |
| ⌨️ Type the keys (secret is hidden) | `--prompt` |

Keys are never taken on the command line. The tool only lists and describes; the one thing it asks AWS to
make is the IAM credential report.

## 🧭 Modes

| Command | What you get |
|---|---|
| 🧾 `./assess.sh` | Assessment + CIS review + formal Word report with proof of concept |
| ✅ `./cis_aws.sh` | CIS benchmark only |
| 🔎 `python -m awsassess` (in `assess/`) | Assessment only |

## ⚙️ Options

| Option | Meaning |
|---|---|
| 🌍 `--region NAME` | Check only this region; repeatable. Default: every enabled region |
| 🎚️ `--level 1` | Only CIS Level 1 controls |
| 💾 `--out FILE.html` | Where to write; the other report files go beside it |
| 🏢 `--engagement FILE.json` | Client and assessor names for the Word report |
| 🎨 `--template FILE.docx` | Your own Word report layout |
| 🏷️ `--version` | Show the version |

## 🔍 What it checks

| | Area | Examples |
|---|---|---|
| 👥 | Identity | CI roles open to any repository, outside accounts with admin, `iam:PassRole`, MFA, old keys |
| 🌐 | Exposure | Open security groups, public S3, AMIs, snapshots, databases, resource policies |
| 🩹 | Vulnerabilities | AWS Inspector findings with known exploits and fixes, unscanned resource types, IMDSv1 |
| 🚨 | Threats | GuardDuty findings, lookups of attack testing domains, detection switched off |
| 🗄️ | Data | Encryption, TLS enforcement, backups, deletion protection, engines past support |
| ☸️ | Containers and functions | EKS endpoint, logs and access; Lambda runtimes and secrets; mutable ECR tags |
| 🧱 | Edge | TLS policy, missing or count-only web application firewall, CDN logging, odd DNS records |
| 📜 | Logging | CloudTrail, read events, AWS Config, Access Analyzer |
| ✅ | Benchmark | Every recommendation in CIS v7.0.0 sections 2 to 7 |

## 📄 The formal report

`./assess.sh` writes `aws-report-report.docx`: cover, document control, executive summary, risk chart,
findings table, one section per finding (rating, affected resources, impact, recommendation,
**proof of concept**), conclusion, disclaimers, items not checked and failed CIS recommendations.

📸 **Proof of concept** is a terminal-style picture of the AWS CLI equivalent of the call and an excerpt of
the response the tool received. Values that look like secrets (environment variable values, passwords,
user data) are hidden before anything is kept. Review the pictures before you send a report.

### 🏢 Your names

Copy [`assess/engagement.example.json`](assess/engagement.example.json), fill it in, and pass it with
`--engagement`. An optional `"logo"` is the path of a picture for the cover.

### 🎨 Your template

`--template your-report.docx` fills your own layout. It needs:

- headings `Issue: <title>` followed later by a heading containing `Conclusion`;
- in each finding, a rating table and the labels `Affected Resources`, `Finding`, `Impact`,
  `Recommendation` and `Proof of Concept`, with at least one picture;
- tables starting `Finding ID | Issue`, `Device | Name` and `CIS ID | Requirement`.

A report made by this tool already has this shape. The tool replaces the finding sections, those tables,
the executive summary, the pie chart and the scope table. ✋ Everything else, including the cover, cover
letter, dates and names, stays as written in your template, so check it before sending.

## 🚦 Reading the results

| Status | Meaning |
|---|---|
| ✅ PASS | The check ran and found no problem |
| ❌ FAIL | A problem was found |
| 👀 MANUAL | A person has to decide; the detail says what to look at |
| ⚠️ ERROR | A call failed, so nothing is concluded |
| ➖ NA | Nothing in the account that the control applies to |

| Exit code | CIS only | With the assessment |
|---|---|---|
| 0 | No FAIL or ERROR | No High or Critical |
| 1 | At least one FAIL | High or Critical found |
| 2 | Some controls not checked | Some checks could not run |
| 3 | Could not start | Could not start |

## 🚧 Limits

- 🙅 No exploitation, port scanning, web application testing or looking inside containers and clusters.
- 🩹 Missing patches are reported only where AWS Inspector is enabled.
- 📡 CIS 5.1 to 5.15 look for CloudWatch metric filters and alarms. They are MANUAL when the logs go to
  another account, and alerting done in a SIEM is not seen.
- 🧠 Ratings and wording are generic. Read every finding and adjust it to the client before issuing a report.
- 🔐 Reports describe live weaknesses. Never commit or share them openly.

## 🧪 Development

```bash
cd assess
pip install -r requirements.txt pytest
python -m pytest tests
```

Tests use fake AWS sessions and need no account. Licence: [LICENSE](LICENSE).
