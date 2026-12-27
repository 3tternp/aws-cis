"""HTML, Word and JSON output for an AWS assessment."""

from __future__ import annotations

import dataclasses
import json
import re
from pathlib import Path

from docx import Document
from jinja2 import Environment, FileSystemLoader

from awsassess.core import SEVERITIES

_SHOWN = 200
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\ud800-\udfff\ufffe\uffff]")


def counts(result: dict) -> dict:
    return {s: sum(f["severity"] == s for f in result["findings"]) for s in SEVERITIES}


def _clean(value):
    """Drops characters Word's XML can't hold (names and tags come from the account)."""
    if isinstance(value, str):
        return _CONTROL_CHARS_RE.sub("", value)
    if isinstance(value, list):
        return [_clean(v) for v in value]
    return {k: _clean(v) for k, v in value.items()} if isinstance(value, dict) else value


def write(result: dict, html_path: Path) -> tuple[Path, Path, Path]:
    html_path = Path(html_path).with_suffix(".html")  # --out x.json must not be overwritten
    html_path.parent.mkdir(parents=True, exist_ok=True)
    findings = [dataclasses.asdict(f) if dataclasses.is_dataclass(f) else f for f in result["findings"]]
    data = {**result, "findings": findings}
    data["counts"] = counts(data)
    data.setdefault("scope", "Read-only configuration review using AWS APIs.")

    json_path = html_path.with_suffix(".json")
    json_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    env = Environment(loader=FileSystemLoader(Path(__file__).parent), autoescape=True)
    html_path.write_text(env.get_template("report.html.j2").render(shown=_SHOWN, **data), encoding="utf-8")

    docx_path = html_path.with_suffix(".docx")
    _write_docx(_clean(data), docx_path)
    return html_path, json_path, docx_path


def _write_docx(data: dict, path: Path) -> None:
    document = Document()
    document.add_heading("AWS Security Assessment", 0)
    document.add_paragraph(f"Account {data['account']}, {len(data['regions'])} region(s), {data['generated']}")
    document.add_paragraph(data["scope"])
    document.add_paragraph(", ".join(f"{k}: {v}" for k, v in data["counts"].items()))
    for number, finding in enumerate(data["findings"], start=1):
        document.add_heading(f"AWS-{number:03d} {finding['title']}", 1)
        document.add_paragraph(f"Rating: {finding['severity']}")
        document.add_heading("Finding", 2)
        document.add_paragraph(finding["description"])
        document.add_heading("Recommendation", 2)
        document.add_paragraph(finding["recommendation"])
        document.add_heading("Evidence", 2)
        table = document.add_table(rows=1, cols=3)
        table.style = "Light Grid Accent 1"
        for cell, text in zip(table.rows[0].cells, ("Resource", "Region", "Detail")):
            cell.text = text
        for item in finding["resources"][:_SHOWN]:
            for cell, text in zip(table.add_row().cells, (item["resource"], item["region"], item["detail"])):
                cell.text = text
        if len(finding["resources"]) > _SHOWN:
            document.add_paragraph(f"{len(finding['resources']) - _SHOWN} more are listed in the JSON report.")
        guide = finding.get("guide")
        if guide:
            document.add_heading("Steps to reproduce", 2)
            for n, step in enumerate(guide["steps"], 1):
                document.add_paragraph(f"Step {n}. {step}")
            document.add_heading("How to fix", 2)
            for step in guide["fix"]:
                document.add_paragraph(step, style="List Bullet")
            document.add_heading("Confirm the fix", 2)
            document.add_paragraph(guide["confirm"])
    if data.get("excluded"):
        document.add_heading("Excluded after review", 1)
        for item in data["excluded"]:
            document.add_paragraph(f"{item['title']} ({item['severity']}): {item['reason']}", style="List Bullet")
    document.add_heading("Not checked", 1)
    if data["not_checked"]:
        for note in data["not_checked"]:
            document.add_paragraph(note, style="List Bullet")
    else:
        document.add_paragraph("Every check in this tool ran. That is not every possible check.")
    document.save(path)
