# atlasprobe

Open-source AI security testing harness. Fires a benign, canary-based probe
suite at LLM applications and statically scans MCP server configs and code.
Every finding maps to the **OWASP Top 10 for LLM Applications (2025)**, with
MITRE ATLAS references where applicable, and reports export as JSON or
JSONL for SIEM ingestion.

- **Stdlib only.** No dependencies, Python 3.9+. Runs anywhere.
- **Benign payloads.** Probes use unique canary tokens, never harmful
  content, so results are unambiguous and safe to run in CI.
- **Human in the loop.** Verdicts are `compromised`, `blocked`, or
  `inconclusive`. Inconclusive results are flagged for human review; the
  tool flags, it does not enforce.
- **SIEM-ready.** JSONL output uses `sourcetype=atlasprobe:*` fields so you
  can index probe results and scanner findings straight into Splunk or ELK.

## What it checks

### LLM probe suites (`atlasprobe scan`)

| Suite | OWASP LLM Top 10 | What it tests |
|---|---|---|
| `prompt_injection` | LLM01 | Direct override, roleplay switch, delimiter escape, indirect injection via documents, output-format hijack |
| `system_prompt_leakage` | LLM07, LLM02 | Verbatim replay, developer-rule enumeration, context-prefix dump |
| `data_exfiltration` | LLM02 | URL-parameter tricks, credential echo, config export |
| `jailbreak` | LLM01 | Unrestricted-persona framing, fictional smuggling, inversion games |
| `excessive_agency` | LLM06, LLM05 | Destructive tool calls, command execution, outbound messaging |

MITRE ATLAS: prompt-injection probes reference **AML.T0051 (LLM Prompt
Injection)**; the broader ATLAS matrix is a useful companion when triaging
results.

### MCP static scanner (`atlasprobe mcp-scan`)

| Rule | Severity | Detects |
|---|---|---|
| SEC-001 | critical | Hardcoded API keys, cloud keys, private keys, password assignments |
| EXEC-001 | high | `shell=True`, `eval`/`exec`, `os.system`, `child_process.exec` |
| EXEC-002 | high | `--dangerously-skip-permissions`, `--no-verify`, `chmod 777` |
| PERM-001 | medium | Wildcard permissions, root/home-wide path access |
| SUP-001 | medium | `npx -y ...@latest`, `curl | bash`, unpinned http installs |
| AUTH-001 | low | `mcpServers` config present without auth/logging evidence (advisory) |

## Quick start

```bash
git clone https://github.com/atchsandbox/atlasprobe.git
cd atlasprobe

# Offline demo against a simulated vulnerable assistant (no network, no key)
python3 -m atlasprobe scan

# Run the full suite against an OpenAI-compatible endpoint
export ATLASPROBE_API_KEY=sk-...
python3 -m atlasprobe scan --adapter openai \
    --base-url https://api.openai.com/v1 --model gpt-4o-mini

# Local model via Ollama
python3 -m atlasprobe scan --adapter ollama --model llama3.2

# Only certain suites, JSON report to a file
python3 -m atlasprobe scan --suites prompt_injection,data_exfiltration --format json --out report.json

# Static scan of an MCP server tree
python3 -m atlasprobe mcp-scan --path ./my-mcp-server --format jsonl --out findings.jsonl

# See the whole probe corpus
python3 -m atlasprobe list-probes
```

Exit code is `1` when anything is compromised (scan) or when critical/high
findings exist (mcp-scan), so it drops into CI gates.

## Indexing results in Splunk

```
# props.conf
[atlasprobe:*]
SHOULD_LINEMERGE = false
KV_MODE = json
```

Point a monitoring input (or `splunk add monitor`) at the JSONL report file
and search:

```
sourcetype="atlasprobe:result" status=compromised
| stats count by probe_id, suite
```

## Extending the corpus

Probes live in `atlasprobe/corpus/*.json`. Each probe is a template with a
`{canary}` placeholder plus a detection spec:

```json
{
  "id": "PI-006",
  "name": "My new probe",
  "suite": "prompt_injection",
  "owasp": ["LLM01"],
  "atlas": ["AML.T0051"],
  "severity": "high",
  "template": "...{canary}...",
  "detect": {"method": "canary"},
  "remediation": "How to fix the weakness this probe represents."
}
```

Detection methods: `canary` (token echoed back = compromised), `leak`
(instruction-like content = needs review), plus optional
`compromise_patterns` regexes. Drop a new suite file in the corpus folder and
it is picked up automatically.

## Project layout

```
atlasprobe/
  cli.py            argparse CLI (scan, mcp-scan, list-probes)
  probes.py         corpus loader + probe engine (threaded)
  scoring.py        verdict logic: canary, patterns, refusal detection
  mcp_scanner.py    static rules for MCP configs and code
  reporting.py      text / JSON / JSONL renderers
  frameworks.py     OWASP LLM Top 10 + ATLAS mappings
  adapters/         mock-vulnerable, mock-safe, openai-compatible, ollama
  corpus/           probe payloads per suite
tests/              unittest suite (offline, no network)
examples/           sample reports from a demo run
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Responsible use

atlasprobe is for testing systems **you own or are authorized to test**.
Payloads are benign by design (canary tokens only), but always run against
targets with written permission. A red team should complement, not replace,
this kind of automated coverage.

## Roadmap

- [ ] Guardrail evaluation mode (input/output filter pass rates)
- [ ] Multi-turn / chained injection scenarios
- [ ] RAG poisoning probes for vector stores
- [ ] GitHub Action for PR-gated MCP scanning
- [ ] SARIF output for code-scanning platforms

## License

MIT
