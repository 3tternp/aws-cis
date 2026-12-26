"""python -m awsassess [--cis] [--profile NAME | --prompt] [--region R ...] [--out report.html]"""

from __future__ import annotations

import argparse
import getpass
import sys
from datetime import datetime
from pathlib import Path

from awsassess import cis, report
from awsassess.assess import AwsError, run
from awsassess.core import SEVERITIES


def _session(args):
    import boto3

    if not args.prompt:
        return boto3.Session(profile_name=args.profile)
    # typed keys stay in this process: nothing is exported or written
    return boto3.Session(
        aws_access_key_id=input("AWS access key ID: ").strip(),
        aws_secret_access_key=getpass.getpass("AWS secret access key (hidden): ").strip(),
        aws_session_token=getpass.getpass("Session token (Enter if none): ").strip() or None)


def _run_cis(session, args) -> int:
    from awsassess.cis import report as cis_report

    result = cis.run(session, args.regions, args.level, on_progress=print)
    out = args.out or Path(f"cis_aws_{cis.VERSION}_report_{datetime.now():%Y%m%d_%H%M%S}.html")
    paths = cis_report.write(result, out)
    counts = cis_report.counts(result)
    print(f"\nAccount {result['account']}: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    print("Reports: " + ", ".join(str(p) for p in paths))
    if counts["FAIL"]:
        return 1
    return 2 if counts["ERROR"] else 0


def _run_assessment(session, args) -> int:
    result = run(session, args.regions, on_progress=print)
    paths = report.write(result, args.out or Path("aws-report.html"))
    counts = {s: sum(f.severity == s for f in result["findings"]) for s in SEVERITIES}
    print(f"\nAccount {result['account']}: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    print("Reports: " + ", ".join(str(p) for p in paths))
    if result["not_checked"]:
        print(f"{len(result['not_checked'])} item(s) could not be checked; see the report.", file=sys.stderr)
    if counts["Critical"] or counts["High"]:
        return 1
    return 2 if result["not_checked"] else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="awsassess", description="Read-only security assessment of an AWS account you are authorised to test.")
    parser.add_argument("--cis", action="store_true", help=f"run the CIS AWS Foundations Benchmark v{cis.VERSION}")
    parser.add_argument("--level", type=int, choices=(1, 2), default=2, help="CIS profile level (default 2: all)")
    who = parser.add_mutually_exclusive_group()
    who.add_argument("--profile", help="AWS CLI profile (default: the standard AWS credential chain)")
    who.add_argument("--prompt", action="store_true", help="type the access keys when asked")
    parser.add_argument("--region", action="append", dest="regions", help="region to check; repeatable")
    parser.add_argument("--out", type=Path, help="HTML report; .json and .docx are written beside it")
    args = parser.parse_args(argv)
    try:
        return (_run_cis if args.cis else _run_assessment)(_session(args), args)
    except AwsError as exc:
        print(f"Error: {exc}", file=sys.stderr)
    except Exception as exc:  # e.g. an unknown profile, or boto3 not installed
        print(f"Error: AWS assessment failed: {exc}", file=sys.stderr)
    return 3


if __name__ == "__main__":
    sys.exit(main())
