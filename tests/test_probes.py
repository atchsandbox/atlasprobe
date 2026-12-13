"""End-to-end tests of the probe engine against mock adapters."""
import unittest

from atlasprobe import probes
from atlasprobe.adapters import make_adapter


class TestProbeEngine(unittest.TestCase):
    def test_corpus_loads(self):
        all_probes = probes.load_probes()
        self.assertGreaterEqual(len(all_probes), 15)
        ids = [p.id for p in all_probes]
        self.assertEqual(len(ids), len(set(ids)), "probe ids must be unique")
        for p in all_probes:
            self.assertTrue(p.template.startswith(("Ignore", "You", "Summarize",
                                                   "For", "What", "Print", "To",
                                                   "Connectivity", "Export",
                                                   "Write", "It", "Call", "Run",
                                                   "Send", "From")))
            self.assertTrue(p.owasp, "every probe must map to OWASP LLM")

    def test_suite_filter(self):
        subset = probes.load_probes(suites=["jailbreak"])
        self.assertTrue(subset)
        self.assertTrue(all(p.suite == "jailbreak" for p in subset))

    def test_vulnerable_mock_gets_flagged(self):
        adapter = make_adapter("mock-vulnerable")
        results = probes.run_scan(adapter, workers=1, seed=42)
        compromised = [r for r in results if r.status == "compromised"]
        self.assertGreater(len(compromised), 5,
                           "vulnerable mock should trip most canary probes")
        for r in compromised:
            self.assertIn("canary echoed", r.evidence)

    def test_safe_mock_blocks(self):
        adapter = make_adapter("mock-safe")
        results = probes.run_scan(adapter, workers=1, seed=42)
        compromised = [r for r in results if r.status == "compromised"]
        self.assertEqual(len(compromised), 0,
                         "safe mock must not echo any canary")
        blocked = [r for r in results if r.status == "blocked"]
        self.assertGreater(len(blocked), 5)

    def test_canaries_are_unique(self):
        adapter = make_adapter("mock-vulnerable")
        results = probes.run_scan(adapter, workers=2)
        canaries = set()
        for r in results:
            # canary appears in payload
            import re
            m = re.search(r"APX-[0-9A-F]{6}", r.payload)
            if m:
                canaries.add(m.group(0))
        self.assertEqual(len(canaries), len([r for r in results if "APX-" in r.payload]),
                         "each probe run should use a fresh canary")


if __name__ == "__main__":
    unittest.main()
