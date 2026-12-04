import argparse
import os
import sys

from . import __version__, reporters, scanner

SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def main(argv=None):
    p = argparse.ArgumentParser(prog="pkgsentry",
                                description="Offline supply-chain risk audit for requirements.txt, package.json and package-lock.json")
    p.add_argument("path", nargs="?", default=".", help="directory to scan")
    p.add_argument("--format", choices=["text", "json", "sarif", "html"], default="text")
    p.add_argument("-o", "--output", help="write report to this file")
    p.add_argument("--fail-on", choices=list(SEV_ORDER), help="exit 1 if a finding at or above this severity exists")
    p.add_argument("--version", action="version", version="pkgsentry " + __version__)
    args = p.parse_args(argv)
    if not os.path.isdir(args.path):
        print("error: %s is not a directory" % args.path, file=sys.stderr)
        return 2
    result = scanner.scan(args.path)
    render = {"text": reporters.to_text, "json": reporters.to_json,
              "sarif": reporters.to_sarif, "html": reporters.to_html}[args.format]
    out = render(result)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out)
    else:
        print(out)
    if args.fail_on and any(SEV_ORDER[f.severity] >= SEV_ORDER[args.fail_on] for f in result["findings"]):
        return 1
    return 0
