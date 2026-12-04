"""Detection rules. Each rule yields Findings with an explainable score."""
import re

from . import typosquat
from .models import Finding
from .popular import popular

SEVERITY_BASE = {"critical": 85, "high": 65, "medium": 40, "low": 20}

RULES = {
    "PS-001": ("Possible typosquatted package", "high", "T1195.001", "CWE-829",
               "Check the name on the registry. If you meant the popular package, install that one."),
    "PS-002": ("Unpinned or open-ended version", "medium", "T1195.001", "CWE-1395",
               "Pin an exact version and commit a lockfile so builds are repeatable."),
    "PS-003": ("Dependency fetched from git or a raw URL", "medium", "T1195.002", "CWE-829",
               "Use a registry release, or pin to a full commit hash you have reviewed."),
    "PS-004": ("Install-time script runs code on install", "medium", "T1195.001", "CWE-829",
               "Review what runs at install. Use `npm ci --ignore-scripts` unless a script is required."),
    "PS-005": ("No integrity hash recorded", "medium", "T1195.002", "CWE-494",
               "Use `pip install --require-hashes` with pinned hashes, or a lockfile with integrity fields."),
    "PS-006": ("Insecure or extra package index", "high", "T1195.002", "CWE-319",
               "Use https and a single trusted index. Extra indexes enable dependency confusion."),
    "PS-007": ("Suspicious command in install script", "critical", "T1195.001", "CWE-829",
               "Do not install until you have read the script. Downloading and running code at install is a common malware pattern."),
}

SUSPICIOUS_SCRIPT = re.compile(
    r"(curl|wget)[^|;&]*\|\s*(sh|bash)|base64\s+(-d|--decode)|\beval\b|powershell|"
    r"Invoke-Expression|nc\s+-e|/dev/tcp/|child_process|https?://\d{1,3}(\.\d{1,3}){3}", re.I)

_PIN = re.compile(r"^==\s*[\w.]+$")


def _finding(rule_id, file, line, package, message, extra=0, reasons=None):
    title, sev, attack, cwe, fix = RULES[rule_id]
    base = SEVERITY_BASE[sev]
    score = max(0, min(100, base + extra))
    why = ["base %d for %s severity" % (base, sev)] + (reasons or [])
    return Finding(rule_id, title, sev, score, file, line, package, message, fix, attack, cwe, why)


def _runtime_boost(dep):
    # code that ships to users is more exposed than build-only tooling
    if dep.kind == "dev":
        return -10, ["-10 dev-only dependency"]
    return 5, ["+5 runtime dependency"]


def scan_dependency(dep, pop, has_lockfile_for_npm):
    out = []
    boost, why = _runtime_boost(dep)

    squat = typosquat.check(dep.name, pop[dep.ecosystem])
    if squat:
        target, how = squat
        out.append(_finding("PS-001", dep.file, dep.line, dep.name,
                            "'%s' looks like '%s': %s." % (dep.name, target, how),
                            boost + 10, why + ["+10 name closely matches a popular package"]))

    if dep.source in ("git", "url"):
        out.append(_finding("PS-003", dep.file, dep.line, dep.name,
                            "'%s' is installed from a %s source, not a registry release." % (dep.name, dep.source),
                            boost, why))
    if dep.resolved.startswith("http://"):
        out.append(_finding("PS-006", dep.file, dep.line, dep.name,
                            "Lockfile resolves '%s' over plain http." % dep.name, boost, why))

    if dep.ecosystem == "pypi" and dep.source == "registry":
        if not _PIN.match(dep.spec):
            reason = "no version constraint" if not dep.spec else "the constraint '%s', which is not an exact pin" % dep.spec
            out.append(_finding("PS-002", dep.file, dep.line, dep.name,
                                "'%s' has %s." % (dep.name, reason), boost, why))
        elif not dep.has_hash:
            out.append(_finding("PS-005", dep.file, dep.line, dep.name,
                                "'%s' is pinned but has no --hash." % dep.name, boost - 15, why + ["-15 pinned already limits exposure"]))
    if dep.ecosystem == "npm" and dep.file.endswith("package.json") and dep.source == "registry":
        spec = dep.spec.strip()
        if spec in ("", "*", "latest", "x") or spec.startswith(("^", "~", ">", "<")):
            extra = boost - (10 if has_lockfile_for_npm else 0)
            reasons = why + (["-10 lockfile present"] if has_lockfile_for_npm else ["+0 no lockfile found next to it"])
            out.append(_finding("PS-002", dep.file, dep.line, dep.name,
                                "'%s' uses open range '%s'." % (dep.name, spec or "*"), extra, reasons))
    if dep.ecosystem == "npm" and dep.file.endswith("package-lock.json"):
        if not dep.has_hash and dep.source == "registry" and dep.resolved:
            out.append(_finding("PS-005", dep.file, dep.line, dep.name,
                                "Lockfile entry for '%s' has no integrity field." % dep.name, boost, why))
        if dep.install_script:
            out.append(_finding("PS-004", dep.file, dep.line, dep.name,
                                "'%s' declares an install script." % dep.name, boost, why))
    return out


def scan_scripts(scripts, file):
    out = []
    for hook, (cmd, line) in scripts.items():
        if hook != "prepare":
            out.append(_finding("PS-004", file, line, "(this project)",
                                "Your own package.json runs '%s' on %s." % (cmd, hook), 0, ["+0 first-party script"]))
        if SUSPICIOUS_SCRIPT.search(cmd):
            out.append(_finding("PS-007", file, line, "(this project)",
                                "Script '%s' contains a risky command: %s" % (hook, cmd), 10,
                                ["+10 pattern matches remote code execution or obfuscation"]))
    return out


def scan_options(options, file):
    out = []
    for line, text in options:
        m = re.match(r"^(--extra-index-url|--index-url|-i|--find-links|-f)[\s=]+(\S+)", text)
        if not m:
            continue
        flag, url = m.group(1), m.group(2)
        if url.startswith("http://"):
            out.append(_finding("PS-006", file, line, "(index)", "%s uses plain http: %s" % (flag, url), 10,
                                ["+10 traffic can be tampered with in transit"]))
        elif flag == "--extra-index-url":
            out.append(_finding("PS-006", file, line, "(index)",
                                "--extra-index-url lets pip pick a same-named package from a second index (dependency confusion).",
                                0, ["+0 needs a package name collision to be exploited"]))
    return out


def load_popular():
    return {"pypi": popular("pypi"), "npm": popular("npm")}
