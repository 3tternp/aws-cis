"""python -m awsassess [--profile NAME] [--region R ...] [--out report.html]"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from awsassess import report
from awsassess.assess import AwsError, run
from awsassess.core import SEVERITIES


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="awsassess", description="Read-only security assessment of an AWS account you are authorised to test.")
    parser.add_argument("--profile", help="AWS CLI profile (default: the standard AWS credential chain)")
    parser.add_argument("--region", action="append", dest="regions", help="region to check; repeatable")
    parser.add_argument("--out", type=Path, default=Path("aws-report.html"),
                        help="HTML report; .json and .docx are written beside it")
    args = parser.parse_args(argv)
    try:
        import boto3

        result = run(boto3.Session(profile_name=args.profile), args.regions, on_progress=print)
    except AwsError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3
    except Exception as exc:  # e.g. an unknown profile, or boto3 not installed
        print(f"Error: AWS assessment failed: {exc}", file=sys.stderr)
        return 3
    paths = report.write(result, args.out)

    counts = {s: sum(f.severity == s for f in result["findings"]) for s in SEVERITIES}
    print(f"\nAccount {result['account']}: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    print("Reports: " + ", ".join(str(p) for p in paths))
    if result["not_checked"]:
        print(f"{len(result['not_checked'])} item(s) could not be checked; see the report.", file=sys.stderr)
    if counts["Critical"] or counts["High"]:
        return 1
    return 2 if result["not_checked"] else 0


if __name__ == "__main__":
    sys.exit(main())
