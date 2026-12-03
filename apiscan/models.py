"""Data types shared by the checks and the report."""
from dataclasses import asdict, dataclass

SEVERITIES = ["info", "low", "medium", "high", "critical"]


def severity_rank(severity: str) -> int:
    return SEVERITIES.index(severity)


@dataclass
class Finding:
    check: str        # short id of the check that produced it, e.g. "bola"
    owasp: str        # OWASP API Security Top 10 (2023) category
    severity: str     # one of SEVERITIES
    title: str
    method: str
    path: str
    evidence: str     # what was sent and what came back, without secrets
    remediation: str

    def to_dict(self) -> dict:
        return asdict(self)
