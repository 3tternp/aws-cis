# 🛡️ aws-cis

**Vulnerability assessment and configuration review for AWS, from one command, with proof of concept for each finding.**

🔒 Read-only by default &nbsp;·&nbsp; 🖥️ Web interface &nbsp;·&nbsp; 📋 CIS AWS Foundations Benchmark v7.0.0 &nbsp;·&nbsp; 📄 Word, HTML and JSON reports &nbsp;·&nbsp; 🐧 🍎 🪟 Linux, macOS, Windows

> ⚠️ Only assess accounts you are authorised to test. This is not a CIS-certified tool.

## 📚 Contents

[🖥️ Interface](#️-web-interface) · [🚀 Command line](#-command-line) · [🔬 Deeper testing](#-deeper-testing) · [🔑 Access](#-access) · [🧭 Modes](#-modes) · [⚙️ Options](#️-options) ·
[🔍 Checks](#-what-it-checks) · [📄 Report](#-the-formal-report) · [🚦 Results](#-reading-the-results) ·
[🚧 Limits](#-limits) · [🧪 Development](#-development) · [📝 Changelog](CHANGELOG.md)

## 🖥️ Web interface

Needs 🐍 Python 3.9 or newer. The first run installs the packages into `assess/.venv`.

```bash
git clone https://github.com/3tternp/aws-cis
cd aws-cis
./gui.sh            # 🐧 Linux and 🍎 macOS
.\gui.ps1           # 🪟 Windows PowerShell
```

Your browser opens on four steps:

1. 🔑 **Set up**: sign-in, regions and which tests to run.
2. ⏳ **Run**: progress.
3. 📝 **Review**: edit wording and ratings, leave findings out with a reason, attest CIS controls you verified.
4. 📄 **Report**: names, your Word template, an optional password, then download.

It listens on this computer only and needs the token in the printed address. Access keys stay in memory.
Reports go to `~/aws-cis-reports`.

## 🚀 Command line

```bash
./assess.sh --profile client        # 🐧 Linux and 🍎 macOS
.\assess.ps1 --profile client       # 🪟 Windows PowerShell
```

A run takes several minutes, longer for accounts with many resources.

## 🔬 Deeper testing

All optional, and off unless you ask.

| Option | What it does |
|---|---|
| 📡 `--active --authorised-by "ticket 42"` | TCP ports, unauthenticated services, TLS, certificates, headers, exposed files and public bucket listing |
| 📦 `--inside` | ECS task definitions, EKS pods, cluster-admin bindings and network policies; scans running images if [Trivy](https://trivy.dev) is installed |
| 📜 `--logging-profile NAME` or `--logging-role ARN` | Checks CIS 5.1 to 5.15 in the account that holds the CloudTrail log group |
| ✍️ `--attest FILE.json` | Passes CIS controls you verified yourself, e.g. SIEM alerting; the report says they were attested |
| 📝 `--review FILE.json` | Reuses review decisions on the command line |
| 🔐 `--encrypt` | Puts the reports in an AES-256 zip and removes the readable copies |

**📡 Active testing sends traffic to live systems.** Get written permission first. Targets come only from the
account's own inventory (public instance addresses, internet-facing load balancers, public databases,
CloudFront, buckets), private and metadata addresses are refused, no passwords are tried and nothing is
exploited or changed. Response bodies are not kept.

**📦 Inside clusters** the identity needs an EKS access entry (`AmazonEKSAdminViewPolicy` covers the checks)
and this computer must be able to reach the cluster API. A cluster it cannot read is listed as not checked.

```json
{ "5.1": { "by": "A. Person", "evidence": "SIEM rule 'Unauthorized API calls', tested 2 May" } }
```

A review file is keyed by check and rating, as they appear in the JSON report:

```json
{ "ecr-mutable:Low": { "include": false, "reason": "accepted by the client" },
  "sg-admin:High": { "severity": "Critical", "title": "SSH open to the internet" } }
```

## 🔑 Access

Use an identity with the AWS managed `SecurityAudit` policy. Some calls may also need `ReadOnlyAccess`;
anything refused is listed in the report under **Not checked**.

| How | Option |
|---|---|
| 👤 Named profile | `--profile client` |
| 🌐 Standard chain (environment, SSO, instance role) | none |
| ⌨️ Type the keys (secret is hidden) | `--prompt` |

Keys are never taken on the command line. Without the options above, the tool only lists and describes; the
one thing it asks AWS to make is the IAM credential report. `--inside` also asks for a registry token when
Trivy is installed, and `--logging-role` assumes the role you name.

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
| 🩹 | Vulnerabilities | AWS Inspector findings, Patch Manager gaps, servers with unknown patch level, image scans, IMDSv1 |
| 🚨 | Threats | GuardDuty findings, lookups of attack testing domains, detection switched off |
| 🗄️ | Data | Encryption, TLS enforcement, backups, deletion protection, engines past support |
| ☸️ | Containers and functions | EKS endpoint, logs and access; Lambda runtimes and secrets; mutable ECR tags |
| 🧱 | Edge | TLS policy, missing or count-only web application firewall, CDN logging, odd DNS records |
| 📜 | Logging | CloudTrail, read events, AWS Config, Access Analyzer |
| ✅ | Benchmark | Every recommendation in CIS v7.0.0 sections 2 to 7 |

## 📄 The formal report

The interface and `./assess.sh` write `aws-report-formal.docx`: cover, document control, executive summary, risk chart,
findings table, one section per finding (rating, affected resources, impact, recommendation,
**proof of concept**), conclusion, disclaimers, items not checked, items excluded after review and failed CIS
recommendations.

📸 **Proof of concept** is a terminal-style picture of the AWS CLI equivalent of the call and an excerpt of
the response the tool received. Values that look like secrets (environment variable values, passwords,
user data) are hidden before anything is kept. Review the pictures before you send a report.

### 🔁 Replicate, fix and confirm

Each finding has numbered **steps to reproduce**, **how to fix** and **confirm the fix** in the reports.
Beside them, `aws-report-reproduce.sh` covers every affected resource, so the client can check for
themselves and test again after fixing:

```bash
bash aws-report-reproduce.sh            # every finding
bash aws-report-reproduce.sh AWS-003    # one finding, e.g. after a fix
```

It runs read-only commands. Fixes are comments in the script, to be reviewed and run by hand. It needs
bash (on Windows use WSL or Git Bash, or copy the commands from the report). CIS benchmark results have
no steps.

### 🏢 Your names

Copy [`assess/engagement.example.json`](assess/engagement.example.json), fill it in, and pass it with
`--engagement`. An optional `"logo"` is the path of a picture for the cover. `"environment"` and
`"data_held"` add a sentence about the client to the impact of High and Critical findings.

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

- 🙅 **No exploitation.** Testing shows that something is exposed, not how far an attacker could get. It does
  not replace a penetration test: no logins, injection, fuzzing or business logic testing.
- 📡 **Active testing** checks a fixed list of common ports from where you run it. Addresses that are not in
  the lists above (API Gateway, Lambda URLs, Global Accelerator, IPv6) are not probed.
- 🩹 **Patches** need AWS Inspector, Systems Manager or, for images, Trivy. A server with none is reported as
  unknown, not clean. Lambda package contents need Inspector.
- 📜 **Alerting outside CloudWatch** (a SIEM) cannot be detected; attest it with evidence.
- 🧠 **Wording is templated.** The client context and the review step adapt it; the judgement is yours.
- 🔐 **Reports describe live weaknesses.** Files are readable by you only (on Linux and macOS) and can be
  encrypted, but who you send them to is up to you. Never commit them.

## 🧪 Development

```bash
cd assess
pip install -r requirements.txt pytest
python -m pytest tests
```

Tests use fake AWS sessions and need no account. Licence: [LICENSE](LICENSE).
