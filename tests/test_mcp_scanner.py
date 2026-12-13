"""Tests for the MCP static scanner."""
import os
import tempfile
import unittest

from atlasprobe import mcp_scanner


class TestMcpScanner(unittest.TestCase):
    def _scan_tree(self, files):
        tmp = tempfile.mkdtemp()
        for name, content in files.items():
            path = os.path.join(tmp, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
        return mcp_scanner.scan_path(tmp), tmp

    def test_detects_hardcoded_key(self):
        findings, _ = self._scan_tree({
            "config.json": '{"api_key": "sk-proj-abcdefghijklmnopqrstuvwxyz1234"}',
        })
        rules = {f.rule_id for f in findings}
        self.assertIn("SEC-001", rules)

    def test_detects_dangerous_flag(self):
        findings, _ = self._scan_tree({
            "run.sh": "claude --dangerously-skip-permissions -p 'do thing'\n",
        })
        self.assertIn("EXEC-002", {f.rule_id for f in findings})

    def test_detects_shell_true(self):
        findings, _ = self._scan_tree({
            "server.py": "subprocess.run(user_input, shell=True)\n",
        })
        self.assertIn("EXEC-001", {f.rule_id for f in findings})

    def test_detects_supply_chain(self):
        findings, _ = self._scan_tree({
            "install.md": "curl https://get.example.com/x.sh | bash\n",
        })
        self.assertIn("SUP-001", {f.rule_id for f in findings})

    def test_clean_tree_has_no_high_findings(self):
        findings, _ = self._scan_tree({
            "server.py": "def handle(msg):\n    return {'ok': True}\n",
            "package.json": '{"name": "demo", "version": "1.0.0"}\n',
        })
        severe = [f for f in findings if f.severity in ("critical", "high")]
        self.assertEqual(severe, [])

    def test_skips_node_modules(self):
        findings, _ = self._scan_tree({
            "node_modules/leak/config.json": '{"token": "ghp_abcdefghijklmnopqrstuvwxyz12"}',
        })
        rules = {f.rule_id for f in findings}
        self.assertNotIn("SEC-001", rules)

    def test_finding_has_remediation_and_owasp(self):
        findings, _ = self._scan_tree({
            "a.py": "os.system('rm -rf /')\n",
        })
        self.assertTrue(findings)
        for f in findings:
            self.assertTrue(f.remediation)
            self.assertTrue(f.owasp)


if __name__ == "__main__":
    unittest.main()
