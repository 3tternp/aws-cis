"""The formal Word report: front matter, summary, one section per finding with
proof of concept, conclusion and appendices.

The same code fills either the built-in layout or your own .docx template
(--template). A template needs these markers, which the built-in layout has:
headings "Issue: <title>", the labels "Affected Resources", "Finding",
"Impact", "Recommendation" and "Proof of Concept", and tables whose first row
starts "Finding ID | Issue", "Device | Name" and "CIS ID | Requirement".
"""

from __future__ import annotations

import collections
import copy
import io
import json
import re
import textwrap
from pathlib import Path

from docx import Document
from docx.enum.text import WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor
from docx.text.paragraph import Paragraph
from PIL import Image, ImageDraw, ImageFont

from awsassess.core import SEVERITIES
from awsassess.report import _clean

DEFAULTS = {
    "client": "Client",
    "client_contact": "[To be filled]",
    "assessor": "Assessor",
    "author": "[To be filled]",
    "reviewer": "[To be filled]",
    "approver": "[To be filled]",
    "classification": "Confidential",
    "version": "0.1 (Draft)",
    "logo": "",
    "finding_prefix": "AWS",
    "environment": "",
    "data_held": "",
}
_COLOURS = {"Critical": "C00000", "High": "FF0000", "Medium": "FFC000", "Low": "70AD47"}
# how much work a fix usually is; anything not listed is QUICK
_PLANNED = {"patch-missing", "patch-unknown", "image-packages", "image-secrets", "k8s-privileged", "k8s-secrets",
            "k8s-no-netpol", "ecs-privileged", "ecs-secrets", "active-headers", "vuln-server", "vuln-image", "rds-encryption", "rds-tls", "rds-backup", "engine-eol", "cache-encryption",
            "eks-secrets", "eks-access", "lambda-runtime", "lambda-secrets", "cloudtrail-reads", "alb-tls",
            "cloudfront-waf", "alb-waf", "redshift-encryption", "opensearch-encryption", "testing-domain",
            "iam-external-passrole", "policy-public"}
_INVOLVED = {"iam-external-admin", "opensearch-public"}
_SHOWN = 30


def engagement(path: Path | None) -> dict:
    """Names used on the cover and control pages. Keep this file out of public repositories."""
    given = json.loads(Path(path).read_text(encoding="utf-8")) if path else {}
    unknown = set(given) - set(DEFAULTS)
    if unknown:
        raise ValueError(f"unknown engagement settings: {', '.join(sorted(unknown))}")
    return {**DEFAULTS, **given}


def fix_rating(check: str) -> str:
    return "INVOLVED" if check in _INVOLVED else "PLANNED" if check in _PLANNED else "QUICK"


# ---------- images ----------

def _font(size: int):
    for name in ("DejaVuSansMono.ttf", "consola.ttf", "Menlo.ttc", "cour.ttf"):
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    return ImageFont.load_default(size)


def terminal(blocks: list[dict], title: str, width: int = 112) -> list[bytes]:
    """Commands and responses drawn as terminal pictures, split to fit a page."""
    rows = []
    for block in blocks:
        rows += [(True, line) for line in textwrap.wrap("$ " + block["command"], width, break_on_hyphens=False)]
        for line in block["output"].splitlines():
            rows += [(False, part) for part in textwrap.wrap(line, width, drop_whitespace=False) or [""]]
        rows.append((False, ""))
    font, pictures = _font(17), []
    for start in range(0, len(rows), 56):
        part = rows[start:start + 56]
        image = Image.new("RGB", (1200, 52 + 23 * len(part)), (30, 30, 36))
        draw = ImageDraw.Draw(image)
        draw.rectangle([0, 0, 1200, 38], fill=(52, 52, 62))
        draw.text((14, 9), title, font=font, fill=(235, 235, 235))
        for row, (is_command, text) in enumerate(part):
            draw.text((14, 48 + row * 23), text, font=font, fill=(130, 220, 140) if is_command else (222, 222, 222))
        buffer = io.BytesIO()
        image.save(buffer, "PNG")
        pictures.append(buffer.getvalue())
    return pictures


def chart(counts: dict) -> bytes:
    image = Image.new("RGB", (1000, 420), "white")
    draw, font = ImageDraw.Draw(image), _font(26)
    total = sum(counts.values()) or 1
    angle = -90.0
    for severity in SEVERITIES:
        sweep = 360 * counts[severity] / total
        if sweep:
            draw.pieslice([80, 20, 460, 400], angle, angle + sweep, fill="#" + _COLOURS[severity])
        angle += sweep
    for row, severity in enumerate(SEVERITIES):
        draw.rectangle([580, 110 + row * 55, 610, 140 + row * 55], fill="#" + _COLOURS[severity])
        draw.text((630, 110 + row * 55), f"{severity}: {counts[severity]}", font=font, fill="black")
    buffer = io.BytesIO()
    image.save(buffer, "PNG")
    return buffer.getvalue()


# ---------- built-in layout ----------

def _shade(cell, colour: str) -> None:
    fill = OxmlElement("w:shd")
    fill.set(qn("w:val"), "clear")
    fill.set(qn("w:fill"), colour)
    cell._tc.get_or_add_tcPr().append(fill)


def _table(document, rows: list[list[str]], header: bool = True):
    table = document.add_table(rows=len(rows), cols=len(rows[0]))
    table.style = "Table Grid"
    for r, values in enumerate(rows):
        for c, value in enumerate(values):
            cell = table.cell(r, c)
            cell.text = value
            if header and r == 0:
                _shade(cell, "1F4E79")
                cell.paragraphs[0].runs[0].font.color.rgb = RGBColor(255, 255, 255)
                cell.paragraphs[0].runs[0].font.bold = True
    return table


def _page_break(document) -> None:
    document.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


def _field(paragraph, instruction: str, shown: str) -> None:
    for kind, text in (("begin", None), (None, instruction), ("separate", None), (None, shown), ("end", None)):
        run = paragraph.add_run()
        if kind:
            mark = OxmlElement("w:fldChar")
            mark.set(qn("w:fldCharType"), kind)
            run._r.append(mark)
        elif text == instruction:
            code = OxmlElement("w:instrText")
            code.text = text
            run._r.append(code)
        else:
            run.text = text


def _method(result: dict) -> str:
    text = "Read-only AWS API calls, AWS Inspector, Systems Manager and GuardDuty results"
    return text + (", authorised network and web testing" if result.get("active") else "")


def skeleton(info: dict, result: dict) -> Document:
    document = Document()
    document.styles["Normal"].font.size = Pt(10.5)
    title = f"{info['client']} AWS Vulnerability Assessment and Configuration Review Report"
    date = result["generated"][:10]
    section = document.sections[0]
    section.different_first_page_header_footer = True
    section.header.paragraphs[0].text = f"{title} | Version {info['version']}"
    footer = section.footer.paragraphs[0]
    footer.text = info["classification"] + " | Page "
    _field(footer, "PAGE", "1")

    if info["logo"]:
        document.add_picture(info["logo"], width=Inches(2.5))
    document.add_heading(title, 0)
    for line in (info["client"], f"Version {info['version']}", date, info["classification"],
                 f"Prepared by {info['assessor']}"):
        document.add_paragraph(line).alignment = 1
    _page_break(document)

    document.add_heading("Document Control", 1)
    _table(document, [["Title", "Classification", "Version"], [title, info["classification"], info["version"]]])
    document.add_paragraph()
    _table(document, [["Role", "Name", "Date", "Signature"], ["Author", info["author"], date, ""],
                      ["Reviewer", info["reviewer"], "", ""], ["Approver", info["approver"], "", ""],
                      ["Client contact", info["client_contact"], "", ""]])
    _page_break(document)

    document.add_heading("Table of Contents", 1)
    _field(document.add_paragraph(), 'TOC \\o "1-2" \\h', "Right-click and choose Update Field.")
    _page_break(document)

    document.add_heading("Chapter 1: Executive Summary", 1)
    document.add_paragraph(f"{info['assessor']} assessed AWS account {result['account']} of {info['client']}.")
    document.add_heading("Scope", 2)
    _table(document, [["Target", "Method"], [f"AWS account {result['account']}, {len(result['regions'])} region(s)",
                                             _method(result)]])
    document.add_heading("Security Audit Summary", 2)
    document.add_paragraph("@@SUMMARY@@")
    _page_break(document)

    document.add_heading("Chapter 2: Security Audit", 1)
    document.add_heading("Risk Classification", 2)
    document.add_paragraph("@@CHART@@")
    document.add_heading("Findings Summary", 2)
    _table(document, [["Finding ID", "Issue", "Overall Rating"], ["ID", "Issue", "CRITICAL"]])
    _page_break(document)

    document.add_heading("Assessment Findings", 1)
    # one example finding, copied for each real one
    document.add_heading("Issue: example", 2)
    _table(document, [["Overall Rating", "CRITICAL"], ["Impact", "CRITICAL"], ["Fix", "QUICK"],
                      ["Finding ID", "ID"]], header=False)
    document.add_paragraph()
    for label in ("Affected Resources", "Finding", "Impact", "Recommendation", "Proof of Concept"):
        document.add_paragraph().add_run(label).bold = True
        if label in ("Affected Resources", "Recommendation"):
            document.add_paragraph("item", style="List Bullet")
        elif label == "Proof of Concept":
            document.add_paragraph("intro")
            document.add_paragraph().add_run().add_picture(io.BytesIO(chart(dict.fromkeys(SEVERITIES, 1))),
                                                           width=Inches(1))
        else:
            document.add_paragraph("text")
    _page_break(document)

    document.add_heading("Chapter 3: Conclusion", 1)
    document.add_paragraph("@@CONCLUSION@@")
    _table(document, [["Device", "Name", "Findings", "Highest Rating"], ["d", "n", "f", "CRITICAL"]])
    _page_break(document)

    document.add_heading("Appendix A - Method, Limits and Disclaimer", 1)
    for line in (
        result.get("scope", "All activity was read-only."),
        "The assessment reflects the account at the time it was run. It cannot find every weakness, and new ones "
        "appear after the date of this report.",
        "Proof of concept pictures show the command for each check, or its equivalent, and an excerpt of what "
        "the tool received. Values that could be secrets are hidden.",
        "This report describes live weaknesses. Share it only with people who need it."):
        document.add_paragraph(line)
    document.add_heading("Appendix B - Items Not Checked", 1)
    document.add_paragraph("@@NOTCHECKED@@")
    if result.get("excluded"):
        document.add_heading("Excluded After Review", 2)
        for item in result["excluded"]:
            document.add_paragraph(f"{item['title']} ({item['severity']}): {item['reason']}", style="List Bullet")
    document.add_heading("Appendix C - CIS AWS Foundations Benchmark Failed Recommendations", 1)
    document.add_paragraph("@@CIS@@")
    _table(document, [["CIS ID", "Requirement", "Failing"], ["id", "title", "n"]])
    return document


# ---------- filling ----------

def _text(element) -> str:
    return "".join(t.text or "" for t in element.iter(qn("w:t")))


def _set(paragraph, value: str) -> None:
    """Replaces the words of a paragraph, keeping the look of its first run."""
    runs = list(paragraph.iter(qn("w:r")))
    if not runs:
        run = OxmlElement("w:r")
        paragraph.append(run)
        runs = [run]
    keep = next((r for r in runs if (r.findtext(qn("w:t")) or "").strip()), runs[0])
    for run in runs:
        if run is not keep:
            run.getparent().remove(run)
    for child in list(keep):
        if child.tag != qn("w:rPr"):
            keep.remove(child)
    text = OxmlElement("w:t")
    text.text = value
    text.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
    keep.append(text)


def _copy(element, value: str | None = None):
    clone = copy.deepcopy(element)
    for tag in ("w:bookmarkStart", "w:bookmarkEnd"):
        for mark in list(clone.iter(qn(tag))):
            mark.getparent().remove(mark)
    if value is not None:
        _set(clone, value)
    return clone


def _cell(cell, value: str, colour: str = "") -> None:
    paragraphs = cell.findall(qn("w:p"))
    _set(paragraphs[0], value)
    for extra in paragraphs[1:]:
        cell.remove(extra)
    if colour:
        for run in paragraphs[0].iter(qn("w:r")):
            properties = run.find(qn("w:rPr"))
            if properties is None:
                properties = OxmlElement("w:rPr")
                run.insert(0, properties)
            for old in properties.findall(qn("w:color")):
                properties.remove(old)
            mark = OxmlElement("w:color")
            mark.set(qn("w:val"), colour)
            properties.append(mark)


def _rows(table, values: list[tuple[list[str], int, str]]) -> None:
    """Replaces the body rows. Each entry is (cell texts, coloured column, colour)."""
    rows = table.findall(qn("w:tr"))
    prototype = rows[1]
    for row in rows[1:]:
        table.remove(row)
    for texts, column, colour in values:
        row = _copy(prototype)
        for index, (cell, text) in enumerate(zip(row.findall(qn("w:tc")), texts)):
            _cell(cell, text, colour if index == column else "")
        table.append(row)


class _Body:
    def __init__(self, document):
        self.document = document
        self.body = document.element.body

    def paragraph(self, test) -> object | None:
        return next((e for e in self.body if e.tag == qn("w:p") and test(_text(e))), None)

    def table(self, first: str, second: str):
        for element in self.body:
            if element.tag == qn("w:tbl"):
                cells = element.find(qn("w:tr")).findall(qn("w:tc"))
                if len(cells) > 1 and _text(cells[0]).startswith(first) and _text(cells[1]).startswith(second):
                    return element
        return None

    def picture(self, like, data: bytes):
        paragraph = _copy(like)
        for run in list(paragraph.findall(qn("w:r"))):
            paragraph.remove(run)
        width, height = Image.open(io.BytesIO(data)).size
        Paragraph(paragraph, self.document._body).add_run().add_picture(
            io.BytesIO(data), width=Inches(min(6.0, 8.0 * width / height)))
        return paragraph


def _block(body: _Body) -> tuple[list, dict]:
    """The example findings in the document, and the pieces to build new ones from."""
    elements = list(body.body)
    start = next((i for i, e in enumerate(elements) if e.tag == qn("w:p") and _text(e).startswith("Issue: ")), None)
    end = next((i for i, e in enumerate(elements)
                if start is not None and i > start and e.tag == qn("w:p") and "Conclusion" in _text(e)), None)
    if start is None or end is None:
        raise ValueError('template needs "Issue: ..." headings followed by a "Conclusion" heading')
    old = elements[start:end]

    def labelled(label):
        found = next((i for i, e in enumerate(old) if _text(e).strip() == label), None)
        if found is None:
            raise ValueError(f'template finding has no "{label}" label')
        return found

    affected = labelled("Affected Resources")
    finding = labelled("Finding")
    parts = {
        "heading": old[0],
        "table": next(e for e in old if e.tag == qn("w:tbl")),
        "label": old[affected],
        "bullet": old[affected + 1],
        "body": old[finding + 1],
        "picture": next(e for e in old if e.findall(".//" + qn("w:drawing"))),
        "break": next((e for e in old if e.findall(".//" + qn("w:br"))), None),
    }
    parts["blank"] = next((e for e in old if e.tag == qn("w:p") and not _text(e)
                           and not e.findall(".//" + qn("w:drawing")) and not e.findall(".//" + qn("w:br"))),
                          OxmlElement("w:p"))
    return old, parts


def _summary(findings: list, counts: dict, cis: dict | None, scope: str) -> list[str]:
    lines = [f"The assessment records {len(findings)} findings: " + ", ".join(
        f"{counts[s]} rated {s}" for s in SEVERITIES) + "."]
    top = [f"{f['id']} {f['title']}" for f in findings if f["severity"] in ("Critical", "High")][:6]
    if top:
        lines.append("Act first on: " + "; ".join(top) + ".")
    if cis:
        tally = collections.Counter(r["status"] for r in cis["results"])
        lines.append(f"{cis['benchmark']}: of {len(cis['results'])} recommendations, {tally['PASS']} passed, "
                     f"{tally['FAIL']} failed, {tally['MANUAL']} need manual verification, {tally['ERROR']} could "
                     f"not be checked and {tally['NA']} did not apply.")
    lines.append(scope)
    return lines


def _replace_marker(body: _Body, marker: str, lines: list[str]) -> None:
    found = body.paragraph(lambda t: t.strip() == marker)
    if found is None:
        return
    for line in lines:
        found.addprevious(_copy(found, line))
    body.body.remove(found)


def _template_summary(body: _Body, lines: list[str]) -> None:
    """In a template without markers, everything under "Security Audit Summary" is replaced."""
    elements = list(body.body)
    start = next((i for i, e in enumerate(elements) if _text(e).strip() == "Security Audit Summary"
                  and e.tag == qn("w:p")), None)
    end = next((i for i, e in enumerate(elements)
                if start is not None and i > start and _text(e).startswith("Chapter 2")), None)
    if start is None or end is None:
        return
    old = elements[start + 1:end]
    like = next((e for e in old if e.tag == qn("w:p") and len(_text(e)) > 40), None)
    if like is None:
        return
    breaks = [e for e in old if e.findall(".//" + qn("w:br"))]
    for line in lines:
        elements[end].addprevious(_copy(like, line))
    if breaks:
        elements[end].addprevious(_copy(breaks[-1]))
    for element in old:
        body.body.remove(element)


def _intro(body: _Body, table, line: str) -> None:
    """Rewrites the sentence that introduces a table."""
    element = None if table is None else table.getprevious()
    while element is not None and not _text(element).strip():
        element = element.getprevious()
    if element is None or element.tag != qn("w:p") or len(_text(element)) < 60 or "@@" in _text(element):
        return
    _set(element, line)


def _version(body: _Body, benchmark: str) -> None:
    """Older benchmark numbers written into a template are brought up to the one that ran."""
    current = benchmark.rsplit(" v", 1)[-1]
    old = re.compile(r"(Benchmark v)\d+(\.\d+)+")
    for paragraph in body.body.iter(qn("w:p")):
        whole = _text(paragraph)
        if old.search(whole) and old.sub(lambda m: m.group(1) + current, whole) != whole:
            texts = [t for t in paragraph.iter(qn("w:t")) if t.text]
            holder = next((t for t in texts if old.search(t.text)), None)
            if holder is not None:
                holder.text = old.sub(lambda m: m.group(1) + current, holder.text)
            else:
                _set(paragraph, old.sub(lambda m: m.group(1) + current, whole))


def _contents(body: _Body, findings: list) -> None:
    """A template's typed table of contents: one line per finding, with page numbers Word fills in."""
    lines = [p for sdt in body.body.findall(qn("w:sdt")) for p in sdt.iter(qn("w:p"))
             if _text(p).startswith("Issue: ")]
    if not lines:
        return
    for number, finding in enumerate(findings):
        line = copy.deepcopy(lines[0])
        for child in list(line):
            if child.tag != qn("w:pPr"):
                line.remove(child)
        paragraph = Paragraph(line, body.document._body)
        paragraph.add_run("Issue: " + finding["title"]).add_tab()
        _field(paragraph, f"PAGEREF _Finding{number} \\h", "")
        lines[0].addprevious(line)
    for line in lines:
        line.getparent().remove(line)
    setting = OxmlElement("w:updateFields")
    setting.set(qn("w:val"), "true")
    body.document.settings.element.append(setting)


def write(result: dict, path: Path, info: dict, cis: dict | None = None, template: Path | None = None) -> Path:
    """`result` is an assessment (findings as dictionaries), `cis` an optional CIS run."""
    result, cis, info = _clean(result), _clean(cis) if cis else None, _clean(info)
    document = Document(str(template)) if template else skeleton(info, result)
    body = _Body(document)
    findings = [{**f, "id": f"{info['finding_prefix']}-{n:03d}"} for n, f in enumerate(result["findings"], 1)]
    counts = {s: sum(f["severity"] == s for f in findings) for s in SEVERITIES}

    old, parts = _block(body)
    anchor = old[-1].getnext()
    old_pictures = {blip.get(qn("r:embed")) for e in old for blip in e.iter(qn("a:blip"))}
    for number, finding in enumerate(findings):
        rating, colour = finding["severity"].upper(), _COLOURS[finding["severity"]]
        heading = _copy(parts["heading"], "Issue: " + finding["title"])
        start, stop = OxmlElement("w:bookmarkStart"), OxmlElement("w:bookmarkEnd")
        start.set(qn("w:id"), str(900 + number))
        start.set(qn("w:name"), f"_Finding{number}")
        stop.set(qn("w:id"), str(900 + number))
        heading.insert(1, start)
        heading.append(stop)
        table = _copy(parts["table"])
        for row, value, shade in zip(table.findall(qn("w:tr")),
                                     (rating, rating, fix_rating(finding["check"]), finding["id"]),
                                     (colour, colour, "", "")):
            _cell(row.findall(qn("w:tc"))[1], value, shade)

        def label(text=None):
            return [_copy(parts["blank"]), _copy(parts["label"], text)]

        resources = [f"{r['resource']} ({r['region']})" + (f": {r['detail']}" if r["detail"] else "")
                     for r in finding["resources"][:_SHOWN]]
        if len(finding["resources"]) > _SHOWN:
            resources.append(f"and {len(finding['resources']) - _SHOWN} more, listed in the JSON report")
        new = [heading, table] + label("Affected Resources") + [_copy(parts["bullet"], r) for r in resources]
        new += label("Finding") + [_copy(parts["body"], finding["description"])]
        new += label("Impact") + [_copy(parts["body"], finding.get("impact") or finding["description"])]
        new += label("Recommendation") + [_copy(parts["bullet"], finding["recommendation"])]
        new += label("Proof of Concept")
        if finding["proof"]:
            new.append(_copy(parts["body"], "The command for each check, or its equivalent, with the response received:"))
            title = f"AWS account {result['account']} - tool output, {result['generated'][:10]}"
            new += [body.picture(parts["picture"], p) for p in terminal(finding["proof"], title)]
        else:
            new.append(_copy(parts["body"], "No single API response shows this; see the affected resources."))
        guide = finding.get("guide")
        if guide:
            new += label("Steps to Reproduce") + [_copy(parts["body"], f"Worked through for {guide['resource']}:")]
            new += [_copy(parts["bullet"], f"Step {n}. {s}") for n, s in enumerate(guide["steps"], 1)]
            new += label("How to Fix") + [_copy(parts["bullet"], s) for s in guide["fix"]]
            new += label("Confirm the Fix") + [_copy(parts["body"], guide["confirm"])]
        if parts["break"] is not None:
            new.append(_copy(parts["break"]))
        for element in new:
            anchor.addprevious(element)
    for element in old:
        body.body.remove(element)
    for rid in old_pictures - {b.get(qn("r:embed")) for b in body.body.iter(qn("a:blip"))}:
        document.part.drop_rel(rid)

    device = f"AWS account {result['account']}"
    conclusion = (f"{len(findings)} findings were recorded for {device}. "
                  "Fix the Critical and High findings first.")
    summary_table = body.table("Finding ID", "Issue")
    if summary_table is not None:
        _rows(summary_table, [([f["id"], f["title"], f["severity"].upper()], 2, _COLOURS[f["severity"]])
                              for f in findings])
    conclusion_table = body.table("Device", "Name")
    if conclusion_table is not None:
        _rows(conclusion_table, [([device, "AWS APIs and services", f["title"], f["severity"].upper()], 3,
                                  _COLOURS[f["severity"]]) for f in findings])
    cis_table = body.table("CIS ID", "Requirement")
    if cis_table is not None:
        failed = [r for r in (cis or {}).get("results", []) if r["status"] == "FAIL"]
        _rows(cis_table, [([r["id"], r["title"], str(len(r["detail"].split("; ")))], -1, "") for r in failed]
              or [(["-", "No CIS run in this report" if not cis else "No recommendation failed", "-"], -1, "")])

    lines = _summary(findings, counts, cis, result.get("scope", ""))
    if template:
        _template_summary(body, lines)
        # the template's own wording about an earlier engagement must not survive
        _intro(body, conclusion_table, conclusion)
        _intro(body, cis_table, f"Results of the {cis['benchmark']} checks. A recommendation fails if any resource "
               "fails it." if cis else "The CIS checks were not part of this run.")
        if cis:
            _version(body, cis["benchmark"])
        scope = body.table("Target", "Name")
        if scope is not None:
            _rows(scope, [([f"{device}, {len(result['regions'])} region(s)",
                            _method(result)], -1, "")])
    _replace_marker(body, "@@SUMMARY@@", lines)
    _replace_marker(body, "@@CONCLUSION@@", [conclusion])
    notes = list(result["not_checked"]) + [n for n in (cis or {}).get("not_checked", [])
                                           if n not in result["not_checked"]]
    _replace_marker(body, "@@NOTCHECKED@@", notes or ["Every call the tool made was answered."])
    _replace_marker(body, "@@CIS@@", [f"Results of the {cis['benchmark']} checks." if cis else
                                      "The CIS checks were not part of this run."])
    marker = body.paragraph(lambda t: t.strip() == "@@CHART@@")
    if marker is not None:
        marker.addprevious(body.picture(marker, chart(counts)))
        body.body.remove(marker)
    if template:
        _contents(body, findings)
        check_template_chart(document, counts)
    for number, properties in enumerate(body.body.iter(qn("wp:docPr")), 2000):
        properties.set("id", str(number))
    if not template:
        setting = OxmlElement("w:updateFields")
        setting.set(qn("w:val"), "true")
        document.settings.element.append(setting)

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    document.save(path)
    return path


def check_template_chart(document, counts: dict) -> None:
    """Puts the counts into a template's own pie chart, if it has one."""
    values = [str(counts[s]) for s in SEVERITIES]
    for relation in document.part.rels.values():
        if relation.reltype.endswith("/chart"):
            part = relation.target_part
            xml = part.blob.decode()
            cache = re.search(r"<c:val>.*?</c:val>", xml, re.S)
            if cache and cache.group(0).count("<c:v>") == len(values):
                numbers = iter(values)
                part._blob = xml.replace(cache.group(0), re.sub(
                    r"<c:v>[^<]*</c:v>", lambda _: f"<c:v>{next(numbers)}</c:v>", cache.group(0))).encode()
