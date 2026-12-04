import html
import json

from . import __version__
from .rules import RULES

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def to_json(result):
    return json.dumps({
        "tool": "pkgsentry", "version": __version__,
        "files": result["files"], "dependencies": result["dependencies"],
        "findings": [f.to_dict() for f in result["findings"]],
    }, indent=2)


def to_sarif(result):
    used = sorted({f.rule_id for f in result["findings"]})
    rules = [{"id": r, "name": RULES[r][0], "shortDescription": {"text": RULES[r][0]},
              "help": {"text": RULES[r][4]},
              "properties": {"tags": [RULES[r][2], RULES[r][3]]}} for r in used]
    results = [{
        "ruleId": f.rule_id, "level": SARIF_LEVEL[f.severity],
        "message": {"text": f.message + " Fix: " + f.fix},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": f.file.replace("\\", "/")},
            "region": {"startLine": max(f.line, 1)}}}],
        "properties": {"score": f.score, "package": f.package, "why": f.why_score},
    } for f in result["findings"]]
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "PkgSentry", "version": __version__, "rules": rules}},
                  "results": results}]}, indent=2)


def to_html(result):
    rows = []
    for f in result["findings"]:
        rows.append(
            "<tr class='%s'><td>%d</td><td>%s</td><td>%s</td><td>%s</td><td>%s:%d</td>"
            "<td>%s<br><small>%s</small></td><td>%s<br><small>%s &middot; %s</small></td></tr>" % (
                f.severity, f.score, f.severity, html.escape(f.rule_id), html.escape(f.package),
                html.escape(f.file), f.line, html.escape(f.message),
                html.escape("; ".join(f.why_score)), html.escape(f.fix), f.attack, f.cwe))
    counts = {}
    for f in result["findings"]:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = " ".join("<span class='pill %s'>%s: %d</span>" % (s, s, counts.get(s, 0))
                       for s in ("critical", "high", "medium", "low"))
    return """<!doctype html><html><head><meta charset="utf-8"><title>PkgSentry report</title>
<style>
body{font-family:system-ui,sans-serif;margin:2rem;color:#1b1f24}
table{border-collapse:collapse;width:100%%}th,td{border:1px solid #d0d7de;padding:6px 8px;text-align:left;vertical-align:top;font-size:14px}
th{background:#f6f8fa}.pill{padding:2px 10px;border-radius:12px;margin-right:6px;color:#fff;font-size:13px}
.critical .pill,.pill.critical{background:#8b0000}.pill.high{background:#d1242f}.pill.medium{background:#bf8700}.pill.low{background:#57606a}
tr.critical td:first-child{background:#ffd8d3}tr.high td:first-child{background:#ffe3e0}tr.medium td:first-child{background:#fff4d1}
small{color:#57606a}
</style></head><body><h1>PkgSentry report</h1>
<p>%d files, %d dependencies, %d findings. %s</p>
<table><tr><th>Score</th><th>Severity</th><th>Rule</th><th>Package</th><th>Location</th><th>Finding and score reasons</th><th>Fix and mapping</th></tr>
%s</table></body></html>""" % (len(result["files"]), result["dependencies"], len(result["findings"]), summary, "\n".join(rows))


def to_text(result):
    lines = ["PkgSentry: %d files, %d dependencies, %d findings" % (
        len(result["files"]), result["dependencies"], len(result["findings"]))]
    for f in result["findings"]:
        lines.append("[%3d %-8s] %s %s:%d  %s" % (f.score, f.severity, f.rule_id, f.file, f.line, f.message))
        lines.append("      score: " + "; ".join(f.why_score))
        lines.append("      fix:   " + f.fix)
    return "\n".join(lines)
