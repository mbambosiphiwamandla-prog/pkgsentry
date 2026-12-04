# PkgSentry

An offline software supply-chain risk auditor. It reads `requirements.txt`, `package.json` and `package-lock.json` and flags the habits that let malicious or hijacked packages into a build.

This is a learning project I built with AI help while studying for a cybersecurity career (ISC2 CC certified). It is tested on synthetic example files only. It is not a replacement for a vulnerability scanner such as `pip-audit` or `npm audit`: it looks for risky *practices and suspicious names*, not known CVEs.

## Why

Attackers do not always break software. Often they get a victim to install the wrong package. Typosquatting (`reqeusts` instead of `requests`), dependency confusion, install scripts that run code on `npm install`, and unpinned versions are all ways in. MITRE ATT&CK calls this Supply Chain Compromise (T1195).

## What it checks

| Rule | What it finds | Mapping |
|------|---------------|---------|
| PS-001 | Package name very close to a popular one (one edit, look-alike characters like `0` for `o`, separator tricks) | T1195.001, CWE-829 |
| PS-002 | Unpinned or open-ended versions (`*`, `latest`, `^`, `>=`, no constraint) | T1195.001, CWE-1395 |
| PS-003 | Dependency pulled from git or a raw URL instead of a registry release | T1195.002, CWE-829 |
| PS-004 | npm install-time scripts (yours, and dependencies marked `hasInstallScript`) | T1195.001, CWE-829 |
| PS-005 | No integrity hash (`--hash=` in requirements, `integrity` in lockfile) | T1195.002, CWE-494 |
| PS-006 | `http://` indexes or resolved URLs, and `--extra-index-url` (dependency confusion) | T1195.002, CWE-319 |
| PS-007 | Install scripts with `curl \| sh`, base64 decode, `eval`, PowerShell, raw IP downloads | T1195.001, CWE-829 |

## Explainable scoring

Every finding gets a 0 to 100 score. It starts from a base for the severity, then each adjustment is listed in the output, for example `base 65 for high severity; +5 runtime dependency; +10 name closely matches a popular package`. Dev-only dependencies and projects with a lockfile score lower. You can always see why a number is what it is.

## Usage

Python 3.8+, standard library only.

```bash
python3 -m pkgsentry examples/vulnerable_project
python3 -m pkgsentry . --format html -o report.html
python3 -m pkgsentry . --format sarif -o pkgsentry.sarif   # GitHub code scanning
python3 -m pkgsentry . --fail-on high                      # exit 1 for CI
python3 -m unittest discover -s tests
```

Formats: `text` (default), `json`, `sarif`, `html`.

## Limits (read these)

- The popular-package lists are small bundled samples (`pkgsentry/data/`), so a squat of a package not in the list is missed, and a legitimate small package with a similar name can be flagged. Treat PS-001 as "look at this", not proof.
- It does not query registries, so it cannot tell whether a package is new, deleted or already reported as malicious.
- It does not check known CVEs.
- Supported files only: `requirements*.txt`, `package.json`, `package-lock.json`.

## Layout

```
pkgsentry/
  parsers.py     read manifests and lockfiles
  typosquat.py   Damerau-Levenshtein distance and look-alike checks
  rules.py       the seven rules and the scoring
  scanner.py     walk a directory and run the rules
  reporters.py   text, JSON, SARIF, HTML
tests/           unit tests
examples/        a synthetic project with every problem planted on purpose
```

## Ideas for next steps

Add `pyproject.toml`, `Pipfile.lock`, `yarn.lock` and `go.mod` parsing; optional online checks against OSV; a larger popularity list.

## License

MIT
