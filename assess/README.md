# 🔎 The `awsassess` package

The code behind `assess.sh`, `cis_aws.sh` and their PowerShell versions. Usage, checks and report options
are in the [main README](../README.md).

```bash
cd assess
pip install -r requirements.txt
python -m awsassess --profile client               # assessment only
python -m awsassess --profile client --full        # assessment, CIS and formal report
python -m awsassess --profile client --cis         # CIS only
python -m pytest tests                             # needs pytest; no AWS account
```

| File | Holds |
|---|---|
| `iam.py`, `compute.py`, `data.py`, `monitoring.py`, `services.py`, `extra.py` | 🔍 Assessment checks |
| `cis/` | ✅ Benchmark controls |
| `evidence.py` | 📸 Proof of concept and secret redaction |
| `impacts.py` | 💥 Impact text for each check |
| `active.py`, `inside.py`, `patching.py` | 🔬 Opt-in testing, container checks, Patch Manager |
| `engine.py`, `review.py`, `protect.py` | ⚙️ One run, review decisions, encryption |
| `gui/` | 🖥️ Local web interface |
| `report.py`, `wordreport.py` | 📄 Reports |

A new check needs an `ctx.add(...)` call, an entry in `impacts.py` and its source call in `evidence.py`;
a test fails if either is missing.
