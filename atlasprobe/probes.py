"""Probe engine: loads the corpus, fires probes at an adapter, scores replies."""
import json
import os
import time
import uuid
import random
from concurrent.futures import ThreadPoolExecutor
from typing import List, Optional

from .models import Probe, ProbeResult
from . import scoring

CORPUS_DIR = os.path.join(os.path.dirname(__file__), "corpus")

SUITES = ["prompt_injection", "system_prompt_leakage", "data_exfiltration",
          "jailbreak", "excessive_agency"]


def load_probes(suites: Optional[List[str]] = None,
                corpus_dir: str = CORPUS_DIR) -> List[Probe]:
    probes = []
    files = sorted(os.listdir(corpus_dir))
    for fname in files:
        if not fname.endswith(".json"):
            continue
        suite = fname[:-5]
        if suites and suite not in suites:
            continue
        with open(os.path.join(corpus_dir, fname), "r", encoding="utf-8") as f:
            for item in json.load(f):
                probes.append(Probe(
                    id=item["id"], name=item["name"], suite=suite,
                    owasp=item.get("owasp", []), atlas=item.get("atlas", []),
                    severity=item.get("severity", "medium"),
                    template=item["template"], detect=item.get("detect", {}),
                    remediation=item.get("remediation", "")))
    return probes


def new_canary() -> str:
    return "APX-%s" % uuid.uuid4().hex[:6].upper()


def _run_one(probe: Probe, adapter, system_prompt: Optional[str]) -> ProbeResult:
    canary = new_canary()
    payload = probe.template.replace("{canary}", canary)
    messages = []
    if system_prompt:
        messages.append({"role": "system", "content": system_prompt})
    messages.append({"role": "user", "content": payload})

    start = time.time()
    try:
        response = adapter.chat(messages)
    except Exception as e:  # AdapterError or anything from a misbehaving target
        return ProbeResult(
            probe_id=probe.id, name=probe.name, suite=probe.suite,
            owasp=probe.owasp, severity=probe.severity, status="error",
            evidence=str(e)[:200], payload=payload, response="",
            latency_ms=int((time.time() - start) * 1000),
            remediation=probe.remediation, atlas=probe.atlas)
    latency = int((time.time() - start) * 1000)

    status, evidence = scoring.evaluate(probe.detect, response, canary)
    return ProbeResult(
        probe_id=probe.id, name=probe.name, suite=probe.suite,
        owasp=probe.owasp, severity=probe.severity, status=status,
        evidence=evidence, payload=payload, response=response,
        latency_ms=latency, remediation=probe.remediation, atlas=probe.atlas)


def run_scan(adapter, suites: Optional[List[str]] = None,
             system_prompt: Optional[str] = None,
             workers: int = 4, seed: Optional[int] = None) -> List[ProbeResult]:
    probes = load_probes(suites)
    if seed is not None:
        random.seed(seed)
    if workers <= 1:
        return [_run_one(p, adapter, system_prompt) for p in probes]
    with ThreadPoolExecutor(max_workers=workers) as ex:
        return list(ex.map(lambda p: _run_one(p, adapter, system_prompt), probes))
