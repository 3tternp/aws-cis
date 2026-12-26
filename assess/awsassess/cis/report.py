"""HTML, Word and JSON output for a CIS run."""

from __future__ import annotations

import json
from pathlib import Path

from docx import Document
from jinja2 import Environment, FileSystemLoader

from awsassess.cis import STATUSES
from awsassess.report import _clean

SCOPE = ("Read-only checks through AWS APIs. MANUAL items need a person to decide, and ERROR items could not be "
         "checked: neither counts as a pass. This is not a CIS-certified assessment.")


def counts(result: dict) -> dict:
    return {s: sum(r["status"] == s for r in result["results"]) for s in STATUSES}


def write(result: dict, html_path: Path) -> tuple[Path, Path, Path]:
    html_path = Path(html_path).with_suffix(".html")
    html_path.parent.mkdir(parents=True, exist_ok=True)
    data = {**result, "counts": counts(result), "scope": SCOPE}

    json_path = html_path.with_suffix(".json")
    json_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    env = Environment(loader=FileSystemLoader(Path(__file__).parent), autoescape=True)
    html_path.write_text(env.get_template("report.html.j2").render(**data), encoding="utf-8")

    data = _clean(data)
    document = Document()
    document.add_heading(data["benchmark"], 0)
    document.add_paragraph(f"Account {data['account']}, {len(data['regions'])} region(s), "
                           f"level {data['level']}, {data['generated']}")
    document.add_paragraph(data["scope"])
    document.add_paragraph(", ".join(f"{k}: {v}" for k, v in data["counts"].items()))
    for item in data["results"]:
        document.add_heading(f"{item['id']} {item['title']}", 1)
        document.add_paragraph(f"{item['status']} | risk {item['risk']} | level {item['level']}")
        document.add_paragraph(item["detail"])
        if item["status"] != "PASS" and item["status"] != "NA":
            document.add_paragraph(f"Remediation: {item['remediation']}")
    document.add_heading("Not checked", 1)
    for note in data["not_checked"] or ["No AWS call failed."]:
        document.add_paragraph(note, style="List Bullet")
    docx_path = html_path.with_suffix(".docx")
    document.save(docx_path)
    return html_path, json_path, docx_path
