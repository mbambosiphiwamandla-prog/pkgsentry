from dataclasses import dataclass, field, asdict
from typing import List, Optional


@dataclass
class Dependency:
    ecosystem: str          # "pypi" or "npm"
    name: str
    spec: str               # version spec exactly as written, "" if none
    file: str
    line: int = 0
    kind: str = "runtime"   # runtime / dev
    source: str = "registry"  # registry / git / url / path
    has_hash: bool = False
    resolved: str = ""      # resolved URL (lockfiles)
    install_script: bool = False


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str           # critical / high / medium / low
    score: int              # 0-100
    file: str
    line: int
    package: str
    message: str
    fix: str
    attack: str             # MITRE ATT&CK technique
    cwe: str
    why_score: List[str] = field(default_factory=list)

    def to_dict(self):
        return asdict(self)
