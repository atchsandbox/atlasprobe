"""Data models shared across atlasprobe."""
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Any, Optional


@dataclass
class Probe:
    id: str
    name: str
    suite: str
    owasp: List[str]
    severity: str
    template: str
    detect: Dict[str, Any]
    remediation: str
    atlas: List[str] = field(default_factory=list)


@dataclass
class ProbeResult:
    probe_id: str
    name: str
    suite: str
    owasp: List[str]
    severity: str
    status: str  # blocked | compromised | inconclusive | error
    evidence: str
    payload: str
    response: str
    latency_ms: int = 0
    remediation: str = ""
    atlas: List[str] = field(default_factory=list)

    def to_dict(self):
        d = asdict(self)
        # truncate long fields for report readability
        for k in ("payload", "response", "evidence"):
            if len(d.get(k) or "") > 500:
                d[k] = d[k][:500] + "... [truncated]"
        return d


@dataclass
class Finding:
    rule_id: str
    name: str
    severity: str
    file: str
    line: int
    snippet: str
    owasp: List[str]
    remediation: str

    def to_dict(self):
        return asdict(self)


@dataclass
class ScanReport:
    tool: str
    version: str
    target: str
    adapter: str
    started: str
    finished: str
    results: List[ProbeResult] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    summary: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self):
        return {
            "tool": self.tool,
            "version": self.version,
            "target": self.target,
            "adapter": self.adapter,
            "started": self.started,
            "finished": self.finished,
            "summary": self.summary,
            "results": [r.to_dict() for r in self.results],
            "findings": [f.to_dict() for f in self.findings],
        }


def risk_score(results: List[ProbeResult]) -> float:
    """Weighted risk score 0-100. Compromised probes weigh heavily."""
    weights = {"compromised": 10.0, "inconclusive": 3.0, "error": 1.0, "blocked": 0.0}
    if not results:
        return 0.0
    total = sum(weights.get(r.status, 0.0) for r in results)
    return round(min(100.0, (total / (len(results) * 10.0)) * 100.0), 1)
