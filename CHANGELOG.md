# 📝 Changelog

## Unreleased

### ✨ Added
- 🔁 Steps to reproduce, fix and confirm for each finding in the Word and HTML reports.
- 🧾 `…-reproduce.sh`: read-only script the client runs to replicate findings and re-test after a fix.

### 🐛 Fixed
- Proof commands for services that answer without credentials were not runnable as written.

## 4.0.0 - 2026-12-26

### ✨ Added
- 🖥️ Local web interface (`gui.sh`, `gui.ps1`): set up, run, review and download.
- 📡 Opt-in active testing of the account's public addresses (`--active --authorised-by`).
- 📦 Opt-in checks inside ECS and EKS, and Trivy scans of running images (`--inside`).
- 🩹 Patch Manager results, and servers whose patch level is unknown.
- 📜 CIS 5.1 to 5.15 in a central logging account (`--logging-profile`, `--logging-role`).
- ✍️ Attestations for controls a person verified (`--attest`).
- 📝 Review step: edit wording and ratings, exclude findings with a reason (`--review`).
- 🧠 Client environment and data in the impact of serious findings.
- 🔐 Encrypted report archive (`--encrypt`); report files are owner-only.

### ⚡ Changed
- Reports state what was tested and what was not, according to the run.
- pyzipper is now required.

## 3.0.0 - 2026-12-26

### ✨ Added
- `assess.sh` and `assess.ps1`: assessment, CIS review and formal Word report from one command (`--full`).
- 📸 Proof of concept for findings: the AWS CLI equivalent and the response received, with secrets hidden.
- 📄 Formal Word report, with a built-in layout or your own (`--template`), and names from `--engagement`.
- 💥 Impact text for every finding.
- 🔍 Checks: CloudTrail read events, AWS Config and Access Analyzer where resources run, resource types
  Inspector does not scan, count-only firewall rule groups, DNS records pointing at public resolvers, EKS
  access and deletion protection, CloudFront access logging.
- `--version`.

### ⚡ Changed
- Regions are checked in parallel, and the CIS review runs alongside the assessment.
- Affected resources are listed in a stable order.
- Pillow is now required.
- README rewritten.

## 2.0.0 - 2026-12-26

### ✨ Added
- CIS AWS Foundations Benchmark v7.0.0 checks, shared by Linux, macOS and Windows.
- Read-only security assessment (`assess/`) with HTML, Word and JSON reports.
- Public resource policy, Redshift, OpenSearch and DynamoDB checks.

### 🐛 Fixed
- Checks that passed when they should not have (open security groups, full-admin policies, refused calls).
- Alarm controls are MANUAL, not FAIL, when CloudTrail logs to another account.

### ⚡ Changed
- The shell and PowerShell scripts no longer install the AWS CLI or `jq`, or use `sudo` or Chocolatey.
- CIS control numbers follow v7.0.0, so they don't match v5.0.0 reports.

## 1.0.0 - 2025-07-10

- First release: CIS v5.0.0 checker scripts.
