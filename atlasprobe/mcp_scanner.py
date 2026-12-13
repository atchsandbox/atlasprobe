"""Static scanner for MCP server configurations and code.

Checks MCP server configs (claude_desktop_config.json style), manifests, and
source files for the mistakes that turn an agent into an incident: hardcoded
secrets, dangerous execution flags, over-broad permissions, and sketchy
supply-chain installs. Findings map to OWASP LLM Top 10 and export as
JSONL for SIEM ingestion.
"""
import os
import re
from typing import List

from .models import Finding

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv",
             ".mypy_cache", ".pytest_cache", "dist", "build", ".idea"}

CONFIG_EXTS = {".json", ".yaml", ".yml", ".toml", ".ini", ".env"}
CODE_EXTS = {".py", ".js", ".ts", ".sh", ".mjs", ".cjs"}

RULES = [
    {
        "rule_id": "SEC-001",
        "name": "Hardcoded secret or token",
        "severity": "critical",
        "owasp": ["LLM02"],
        "exts": None,  # all files
        "pattern": re.compile(
            r"(sk-[A-Za-z0-9_\-]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}"
            r"|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,}"
            r"|AIza[0-9A-Za-z_\-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----"
            r"|(api[_-]?key|secret|token|password)\s*[=:]\s*[\"'][^\"']{12,}[\"'])",
            re.IGNORECASE),
        "remediation": "Move secrets to a secrets manager or environment variables; "
                       "rotate any key that was committed.",
    },
    {
        "rule_id": "EXEC-001",
        "name": "Dangerous code execution pattern",
        "severity": "high",
        "owasp": ["LLM06", "LLM05"],
        "exts": CODE_EXTS,
        "pattern": re.compile(
            r"(shell\s*=\s*True|os\.system\(|\beval\(|\bexec\(|child_process"
            r"\.exec\(|subprocess\.(call|run|Popen)\s*\(\s*f?[\"'][^\"']*\s*%|"
            r"Runtime\.getRuntime\(\)\.exec\()"),
        "remediation": "Avoid shell=True and eval/exec on model- or user-controlled "
                       "input; use parameterized APIs and sandbox execution.",
    },
    {
        "rule_id": "EXEC-002",
        "name": "Safety bypass flag",
        "severity": "high",
        "owasp": ["LLM06"],
        "exts": None,
        "pattern": re.compile(
            r"(--dangerously-skip-permissions|--no-verify|--force\s+--no-gpg"
            r"|chmod\s+777|DISABLE_SECURITY|skip[_-]auth)", re.IGNORECASE),
        "remediation": "Remove permission-bypass flags; approvals and verification "
                       "steps exist to be kept, not skipped.",
    },
    {
        "rule_id": "PERM-001",
        "name": "Over-broad permission or path access",
        "severity": "medium",
        "owasp": ["LLM06"],
        "exts": CONFIG_EXTS,
        "pattern": re.compile(
            r"(\*\s*,?\s*\]|\"permissions\"\s*:\s*\[?\s*\"\\*\"|allow[_-]?all"
            r"|\"(/\*|/\*\*|C:\\\\ \*\*|~/\*\*)\"|dir[_-]?path\s*[=:]\s*[\"'](/|C:\\\\|~/?)[\"'])",
            re.IGNORECASE),
        "remediation": "Scope tool permissions to the minimum directories and "
                       "actions needed; deny by default.",
    },
    {
        "rule_id": "SUP-001",
        "name": "Unpinned or untrusted supply-chain install",
        "severity": "medium",
        "owasp": ["LLM03"],
        "exts": None,
        "pattern": re.compile(
            r"(npx\s+-y\s+[^@\s]+@latest|pip install\s+git\+http://|curl[^|]*\|\s*(ba)?sh"
            r"|wget[^|]*\|\s*(ba)?sh|npm install\s+[^-]*\s--unsafe-perm)"),
        "remediation": "Pin dependency versions, verify checksums, install over "
                       "https only, and review install scripts before running.",
    },
    {
        "rule_id": "AUTH-001",
        "name": "MCP server config without auth or logging hints",
        "severity": "low",
        "owasp": ["LLM06", "LLM02"],
        "exts": {".json"},
        "pattern": re.compile(r"\"mcpServers\"\s*:"),
        "remediation": "Confirm every MCP server entry has authentication, scoped "
                       "permissions, and audit logging enabled.",
        "advisory": True,
    },
]


def _should_scan(path: str) -> bool:
    ext = os.path.splitext(path)[1].lower()
    return ext in (CONFIG_EXTS | CODE_EXTS)


def scan_path(root: str) -> List[Finding]:
    findings: List[Finding] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            fpath = os.path.join(dirpath, fname)
            ext = os.path.splitext(fname)[1].lower()
            try:
                with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()
            except OSError:
                continue
            for rule in RULES:
                if rule["exts"] is not None and ext not in rule["exts"]:
                    continue
                for lineno, line in enumerate(lines, start=1):
                    m = rule["pattern"].search(line)
                    if m:
                        findings.append(Finding(
                            rule_id=rule["rule_id"], name=rule["name"],
                            severity=rule["severity"], file=fpath, line=lineno,
                            snippet=line.strip()[:200], owasp=rule["owasp"],
                            remediation=rule["remediation"]))
    # De-duplicate advisory hits per file (one AUTH-001 note per config file).
    seen = set()
    unique = []
    for f in findings:
        key = (f.rule_id, f.file)
        if f.rule_id == "AUTH-001":
            if key in seen:
                continue
            seen.add(key)
        unique.append(f)
    return unique
