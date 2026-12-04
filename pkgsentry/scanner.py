import os

from . import parsers, rules


def scan(root):
    pop = rules.load_popular()
    findings, deps_seen, files = [], 0, []
    root = os.path.abspath(root)
    found = list(parsers.discover(root))
    npm_lock_dirs = {os.path.dirname(rel) for kind, _, rel in found if kind == "package-lock"}
    for kind, full, rel in sorted(found, key=lambda x: x[2]):
        files.append(rel)
        try:
            if kind == "requirements":
                deps, options = parsers.parse_requirements(full, rel)
                findings += rules.scan_options(options, rel)
            elif kind == "package.json":
                deps, scripts = parsers.parse_package_json(full, rel)
                findings += rules.scan_scripts(scripts, rel)
            else:
                deps = parsers.parse_package_lock(full, rel)
        except (ValueError, OSError) as exc:
            findings.append(rules._finding("PS-002", rel, 0, "(file)", "Could not parse file: %s" % exc, -40, ["-40 parse failure, not a real finding"]))
            continue
        deps_seen += len(deps)
        has_lock = os.path.dirname(rel) in npm_lock_dirs
        for dep in deps:
            findings += rules.scan_dependency(dep, pop, has_lock)
    findings.sort(key=lambda f: (-f.score, f.file, f.line))
    return {"root": root, "files": files, "dependencies": deps_seen, "findings": findings}
