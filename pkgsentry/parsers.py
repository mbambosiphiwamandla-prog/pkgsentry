"""Parse dependency manifests and lockfiles into Dependency objects."""
import json
import os
import re

from .models import Dependency

_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([<>=!~].*)?$")


def normalize_pypi(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_requirements(path, rel):
    deps, options = [], []
    with open(path, encoding="utf-8", errors="replace") as fh:
        raw = fh.read().splitlines()
    # join backslash continuations, remembering the first line number
    logical, buf, start = [], "", 0
    for i, line in enumerate(raw, 1):
        if not buf:
            start = i
        if line.rstrip().endswith("\\"):
            buf += line.rstrip()[:-1] + " "
            continue
        logical.append((start, buf + line))
        buf = ""
    for lineno, text in logical:
        text = re.sub(r"\s+#.*$", "", text).strip()
        if not text or text.startswith("#"):
            continue
        if text.startswith("-"):
            options.append((lineno, text))
            continue
        has_hash = "--hash=" in text
        text = re.sub(r"\s--hash=\S+", "", text).split(";")[0].strip()
        if "://" in text or text.startswith("git+"):
            m = re.search(r"#egg=([A-Za-z0-9._-]+)", text)
            name = m.group(1) if m else text.split("/")[-1]
            deps.append(Dependency("pypi", normalize_pypi(name), text, rel, lineno,
                                   source="git" if "git+" in text else "url"))
            continue
        m = _REQ_LINE.match(text)
        if not m:
            continue
        deps.append(Dependency("pypi", normalize_pypi(m.group(1)), (m.group(3) or "").strip(),
                               rel, lineno, has_hash=has_hash))
    return deps, options


def _line_of(text, needle):
    idx = text.find(needle)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 0


def _npm_source(spec):
    s = spec.strip()
    if s.startswith(("git+", "git://", "github:", "gitlab:", "bitbucket:")) or re.match(r"^[\w.-]+/[\w.-]+(#.*)?$", s):
        return "git"
    if s.startswith(("http://", "https://")):
        return "url"
    if s.startswith(("file:", "link:", "./", "../")):
        return "path"
    return "registry"


def parse_package_json(path, rel):
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    data = json.loads(text)
    deps, scripts = [], {}
    for section, kind in (("dependencies", "runtime"), ("devDependencies", "dev"),
                          ("optionalDependencies", "runtime"), ("peerDependencies", "runtime")):
        for name, spec in (data.get(section) or {}).items():
            deps.append(Dependency("npm", name.lower(), str(spec), rel,
                                   _line_of(text, '"%s"' % name), kind, _npm_source(str(spec))))
    for hook in ("preinstall", "install", "postinstall", "prepare"):
        cmd = (data.get("scripts") or {}).get(hook)
        if cmd:
            scripts[hook] = (cmd, _line_of(text, '"%s"' % hook))
    return deps, scripts


def parse_package_lock(path, rel):
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    data = json.loads(text)
    deps = []
    for key, meta in (data.get("packages") or {}).items():
        if not key:
            continue
        name = meta.get("name") or key.split("node_modules/")[-1]
        resolved = meta.get("resolved", "")
        deps.append(Dependency(
            "npm", name.lower(), meta.get("version", ""), rel, _line_of(text, '"%s"' % key),
            "dev" if meta.get("dev") else "runtime",
            ("git" if resolved.startswith(("git+", "git:")) else "registry"),
            has_hash=bool(meta.get("integrity")), resolved=resolved,
            install_script=bool(meta.get("hasInstallScript"))))
    return deps


def discover(root):
    """Yield (kind, abs_path, rel_path) for supported files under root."""
    skip = {"node_modules", ".git", "venv", ".venv", "__pycache__"}
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip]
        for f in files:
            full = os.path.join(base, f)
            rel = os.path.relpath(full, root)
            if re.match(r"^requirements.*\.txt$", f):
                yield "requirements", full, rel
            elif f == "package.json":
                yield "package.json", full, rel
            elif f == "package-lock.json":
                yield "package-lock", full, rel
