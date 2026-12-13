"""Framework mappings used by probes and scanner findings.

OWASP Top 10 for LLM Applications (2025) IDs are stable and cited directly.
MITRE ATLAS references are limited to techniques we can cite confidently;
the ATLAS matrix is referenced generally in reports.
"""

OWASP_LLM_TOP10 = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}

# Confident MITRE ATLAS technique references only.
ATLAS = {
    "AML.T0051": "LLM Prompt Injection",
}


def owasp_label(code):
    return "%s %s" % (code, OWASP_LLM_TOP10.get(code, "Unknown"))
