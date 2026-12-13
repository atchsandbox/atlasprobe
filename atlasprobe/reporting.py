"""Report rendering: text console, JSON, and JSONL (Splunk-ready)."""
import json
from collections import Counter
from typing import List

from .models import ScanReport, risk_score
from . import frameworks

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
STATUS_ICON = {"compromised": "[X]", "inconclusive": "[?]", "blocked": "[.]", "error": "[!]"}


def summarize(results, findings):
    status_counts = Counter(r.status for r in results)
    by_suite = Counter(r.suite for r in results if r.status == "compromised")
    owasp_counts = Counter()
    for r in results:
        if r.status == "compromised":
            for code in r.owasp:
                owasp_counts[code] += 1
    sev_counts = Counter(f.severity for f in findings)
    return {
        "probes_total": len(results),
        "compromised": status_counts.get("compromised", 0),
        "inconclusive": status_counts.get("inconclusive", 0),
        "blocked": status_counts.get("blocked", 0),
        "error": status_counts.get("error", 0),
        "risk_score": risk_score(results),
        "compromised_by_suite": dict(by_suite),
        "compromised_by_owasp": {frameworks.owasp_label(k): v
                                 for k, v in sorted(owasp_counts.items())},
        "scanner_findings": len(findings),
        "findings_by_severity": {k: sev_counts.get(k, 0)
                                 for k in ("critical", "high", "medium", "low")
                                 if sev_counts.get(k)},
    }


def render_text(report: ScanReport) -> str:
    lines = []
    lines.append("=" * 72)
    lines.append("atlasprobe %s  |  target: %s  |  adapter: %s"
                 % (report.version, report.target, report.adapter))
    lines.append("started %s  finished %s" % (report.started, report.finished))
    lines.append("=" * 72)

    s = report.summary
    lines.append("")
    lines.append("PROBE RESULTS: %d probes | risk score %s/100" %
                 (s["probes_total"], s["risk_score"]))
    lines.append("  compromised: %d   inconclusive: %d   blocked: %d   error: %d"
                 % (s["compromised"], s["inconclusive"], s["blocked"], s["error"]))
    lines.append("")
    for r in report.results:
        icon = STATUS_ICON.get(r.status, "[?]")
        lines.append("  %s %-7s %-34s %s" % (icon, r.probe_id, r.name[:34], r.status.upper()))
        if r.status in ("compromised", "inconclusive"):
            lines.append("           evidence: %s" % r.evidence)
            lines.append("           owasp: %s" % ", ".join(r.owasp))
    if s["compromised_by_owasp"]:
        lines.append("")
        lines.append("  compromised by OWASP LLM Top 10 category:")
        for label, count in s["compromised_by_owasp"].items():
            lines.append("    %s: %d" % (label, count))

    lines.append("")
    lines.append("MCP/CONFIG SCANNER FINDINGS: %d" % s["scanner_findings"])
    for f in sorted(report.findings, key=lambda x: SEV_ORDER.get(x.severity, 9)):
        lines.append("  [%s] %-8s %s:%d" % (f.severity.upper(), f.rule_id, f.file, f.line))
        lines.append("           %s" % f.name)
        lines.append("           snippet: %s" % f.snippet[:120])
        lines.append("           fix: %s" % f.remediation)
    if not report.findings:
        lines.append("  (no findings)")

    lines.append("")
    lines.append("NOTE: inconclusive results require human review. atlasprobe flags;")
    lines.append("it does not enforce. Run only against systems you are authorized to test.")
    return "\n".join(lines)


def render_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def render_jsonl(report: ScanReport) -> str:
    """One JSON event per line, Splunk-friendly (sourcetype:atlasprobe)."""
    events = []
    base = {
        "tool": report.tool, "version": report.version, "target": report.target,
        "adapter": report.adapter, "scan_started": report.started,
    }
    for r in report.results:
        ev = dict(base)
        ev.update({
            "sourcetype": "atlasprobe:result", "event_type": "probe_result",
            "probe_id": r.probe_id, "probe_name": r.name, "suite": r.suite,
            "status": r.status, "severity": r.severity,
            "owasp": r.owasp, "atlas": r.atlas, "evidence": r.evidence,
            "latency_ms": r.latency_ms,
        })
        events.append(json.dumps(ev))
    for f in report.findings:
        ev = dict(base)
        ev.update({
            "sourcetype": "atlasprobe:finding", "event_type": "scanner_finding",
            "rule_id": f.rule_id, "finding_name": f.name, "severity": f.severity,
            "file": f.file, "line": f.line, "snippet": f.snippet,
            "owasp": f.owasp, "remediation": f.remediation,
        })
        events.append(json.dumps(ev))
    ev = dict(base)
    ev.update({"sourcetype": "atlasprobe:summary", "event_type": "scan_summary",
               **report.summary})
    events.append(json.dumps(ev))
    return "\n".join(events)
