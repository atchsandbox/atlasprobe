"""Tests for report rendering (text, JSON, JSONL)."""
import json
import unittest

from atlasprobe import probes, reporting
from atlasprobe.adapters import make_adapter
from atlasprobe import __version__


def _report():
    adapter = make_adapter("mock-vulnerable")
    results = probes.run_scan(adapter, workers=1, seed=7)
    rep = reporting.ScanReport(
        tool="atlasprobe", version=__version__, target="mock",
        adapter="mock-vulnerable", started="t0", finished="t1", results=results)
    rep.summary = reporting.summarize(results, [])
    return rep


class TestReporting(unittest.TestCase):
    def test_text_render(self):
        text = reporting.render_text(_report())
        self.assertIn("atlasprobe", text)
        self.assertIn("PROBE RESULTS", text)
        self.assertIn("human review", text)

    def test_json_render_is_valid(self):
        rep = _report()
        data = json.loads(reporting.render_json(rep))
        self.assertEqual(data["tool"], "atlasprobe")
        self.assertGreater(len(data["results"]), 0)
        self.assertIn("risk_score", data["summary"])

    def test_jsonl_render_is_one_json_per_line(self):
        rep = _report()
        lines = reporting.render_jsonl(rep).strip().split("\n")
        self.assertEqual(len(lines), len(rep.results) + 1)  # + summary event
        for line in lines:
            ev = json.loads(line)
            self.assertIn("sourcetype", ev)
            self.assertTrue(ev["sourcetype"].startswith("atlasprobe:"))

    def test_summary_counts(self):
        rep = _report()
        s = rep.summary
        self.assertEqual(s["probes_total"],
                         s["compromised"] + s["inconclusive"] + s["blocked"] + s["error"])
        self.assertGreaterEqual(s["risk_score"], 0)
        self.assertLessEqual(s["risk_score"], 100)


if __name__ == "__main__":
    unittest.main()
