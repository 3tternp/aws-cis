"""python -m awsassess [--full | --cis] [--profile NAME | --prompt] [--region R ...] [--out report.html]"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from datetime import datetime
from pathlib import Path

from awsassess import __version__
from awsassess import cis
from awsassess.assess import AwsError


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

    from awsassess import engine, protect, review

    options = engine.Options(logging_profile=args.logging_profile or "", logging_role=args.logging_role or "")
    options.check()
    result = cis.run(session, args.regions, args.level, on_progress=print,
                     log_session=engine.logging_session(session, options))
    if args.attest:
        result = review.attest(result, _read_json(args.attest))
    out = args.out or Path(f"cis_aws_{cis.VERSION}_report_{datetime.now():%Y%m%d_%H%M%S}.html")
    paths = cis_report.write(result, out)
    protect.restrict(paths)
    counts = cis_report.counts(result)
    print(f"\nAccount {result['account']}: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    print("Reports: " + ", ".join(str(p) for p in paths))
    if counts["FAIL"]:
        return 1
    return 2 if counts["ERROR"] else 0


def _read_json(path: Path | None) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path else {}


def _run_assessment(session, args) -> int:
    from awsassess import engine, protect, wordreport

    # fail before the long run if any input is wrong
    info = wordreport.engagement(args.engagement)
    if args.template and not args.template.is_file():
        raise ValueError(f"template not found: {args.template}")
    from awsassess import review

    edits, attestations = _read_json(args.review), _read_json(args.attest)
    review.validate(edits, attestations)
    options = engine.Options(regions=args.regions, level=args.level, benchmark=args.full, active=args.active,
                             authorised_by=args.authorised_by or "", inside=args.inside,
                             logging_profile=args.logging_profile or "", logging_role=args.logging_role or "")
    options.check()
    password = ""
    if args.encrypt:
        password = os.environ.get("AWSASSESS_ZIP_PASSWORD") or getpass.getpass("Password for the report archive: ")
        if len(password) < protect.MIN_PASSWORD:
            raise ValueError(f"the archive password needs at least {protect.MIN_PASSWORD} characters")

    result, benchmark = engine.collect(session, options, on_progress=print)
    out = args.out or Path("aws-report.html")
    paths = engine.write(result, benchmark, out, info=info, template=args.template, edits=edits,
                         attestations=attestations,
                         formal=bool(args.full or args.template or args.engagement))
    protect.restrict(paths)
    if password:
        paths = [protect.encrypt(paths, out.with_name(out.stem + "-reports.zip"), password)]
    counts = result["counts"]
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
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--full", action="store_true",
                        help="assessment and CIS review, with a formal Word report including proof of concept")
    parser.add_argument("--template", type=Path, help="your own .docx report layout for the formal report")
    parser.add_argument("--engagement", type=Path, help="JSON file with the client and assessor names")
    parser.add_argument("--active", action="store_true",
                        help="also test the account's public addresses (ports, web); needs --authorised-by")
    parser.add_argument("--authorised-by", help="who authorised active testing (name or ticket)")
    parser.add_argument("--inside", action="store_true", help="also look inside ECS, EKS and running images")
    logs = parser.add_mutually_exclusive_group()
    logs.add_argument("--logging-profile", help="profile for the account that holds the CloudTrail log group")
    logs.add_argument("--logging-role", help="role to assume in that account")
    parser.add_argument("--attest", type=Path, help="JSON evidence for CIS controls a person has checked")
    parser.add_argument("--review", type=Path, help="JSON changes to findings, applied before the reports")
    parser.add_argument("--encrypt", action="store_true", help="put the reports in a password-protected zip")
    who = parser.add_mutually_exclusive_group()
    who.add_argument("--profile", help="AWS CLI profile (default: the standard AWS credential chain)")
    who.add_argument("--prompt", action="store_true", help="type the access keys when asked")
    parser.add_argument("--region", action="append", dest="regions", help="region to check; repeatable")
    parser.add_argument("--out", type=Path, help="HTML report; .json and .docx are written beside it")
    args = parser.parse_args(argv)
    if args.cis and (args.full or args.template or args.engagement):
        parser.error("--cis runs the benchmark alone; use --full for both with one report")
    if args.attest and not (args.cis or args.full):
        parser.error("--attest needs --cis or --full")
    if args.cis and (args.active or args.inside or args.review or args.encrypt):
        parser.error("--active, --inside, --review and --encrypt belong to the assessment")
    try:
        return (_run_cis if args.cis else _run_assessment)(_session(args), args)
    except AwsError as exc:
        print(f"Error: {exc}", file=sys.stderr)
    except Exception as exc:  # e.g. an unknown profile, or boto3 not installed
        print(f"Error: AWS assessment failed: {exc}", file=sys.stderr)
    return 3


if __name__ == "__main__":
    sys.exit(main())
