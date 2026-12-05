import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from diffguard_chain.cli import main as cli_main
from diffguard_chain.parser import parse_unified_diff
from diffguard_chain.reporters import format_markdown, format_sarif, scaffold_poc_harnesses
from diffguard_chain.rules import RULES, scan_files

FIXTURES = Path(__file__).parent / "fixtures"


class TestDiffGuardChain(unittest.TestCase):
    def test_rule_catalog_has_18_rules_across_3_packs(self):
        self.assertEqual(len(RULES), 18)
        by_pack = {}
        for r in RULES:
            by_pack[r.pack] = by_pack.get(r.pack, 0) + 1
        self.assertEqual(by_pack, {"solana": 6, "rust-crypto": 6, "evm": 6})

    def test_solana_synthetic_diff_triggers_all_6_solana_rules(self):
        diff = (FIXTURES / "synthetic_solana_vuln.diff").read_text(encoding="utf-8")
        findings = scan_files(parse_unified_diff(diff), packs={"solana"})
        ids = {f.rule_id for f in findings}
        self.assertEqual(ids, {"SOL-001", "SOL-002", "SOL-003", "SOL-004", "SOL-005", "SOL-006"})

    def test_rust_crypto_synthetic_diff_triggers_all_6_zcg_rules(self):
        diff = (FIXTURES / "synthetic_rust_crypto_vuln.diff").read_text(encoding="utf-8")
        findings = scan_files(parse_unified_diff(diff), packs={"rust-crypto"})
        ids = {f.rule_id for f in findings}
        self.assertEqual(ids, {"ZCG-001", "ZCG-002", "ZCG-003", "ZCG-004", "ZCG-005", "ZCG-006"})

    def test_evm_synthetic_diff_triggers_all_6_evm_rules(self):
        diff = (FIXTURES / "synthetic_evm_vuln.diff").read_text(encoding="utf-8")
        findings = scan_files(parse_unified_diff(diff), packs={"evm"})
        ids = {f.rule_id for f in findings}
        self.assertEqual(ids, {"EVM-001", "EVM-002", "EVM-003", "EVM-004", "EVM-005", "EVM-006"})

    def test_clean_refactor_diff_produces_zero_false_positives(self):
        diff = (FIXTURES / "synthetic_clean_refactor.diff").read_text(encoding="utf-8")
        findings = scan_files(parse_unified_diff(diff))
        self.assertEqual(findings, [])

    def test_sarif_markdown_and_poc_scaffolding(self):
        combined = "\n".join(
            (FIXTURES / name).read_text(encoding="utf-8")
            for name in ("synthetic_solana_vuln.diff", "synthetic_evm_vuln.diff")
        )
        findings = scan_files(parse_unified_diff(combined))
        md = format_markdown(findings, scanned_files=2, packs=["solana", "evm"])
        self.assertIn("[CRITICAL]", md)
        self.assertIn("SOL-001", md)
        self.assertIn("EVM-001", md)

        sarif = json.loads(format_sarif(findings))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), len(findings))

        with tempfile.TemporaryDirectory() as tmp:
            written = scaffold_poc_harnesses(findings, Path(tmp))
            self.assertIn("checklist", written)
            self.assertIn("rust_stub", written)
            self.assertIn("foundry_stub", written)
            for p in written.values():
                self.assertTrue(Path(p).exists())

    def test_live_local_git_repo_diff_and_fail_on_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "CI"], cwd=repo, check=True)
            sol = repo / "Vault.sol"
            sol.write_text("contract Vault { function withdraw() external onlyOwner {} }\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-m", "base"], cwd=repo, check=True, capture_output=True)

            # Introduce synthetic regression in PR head commit
            sol.write_text("contract Vault { function withdraw() external {} }\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-m", "pr-regression"], cwd=repo, check=True, capture_output=True)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["scan", "--repo", str(repo), "--base", "HEAD~1", "--head", "HEAD", "--fail-on", "critical", "--format", "json"])
            self.assertEqual(rc, 2)
            out = json.loads(buf.getvalue())
            self.assertEqual(out["finding_count"], 1)
            self.assertEqual(out["findings"][0]["rule_id"], "EVM-001")


if __name__ == "__main__":
    unittest.main()
