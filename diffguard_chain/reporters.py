from __future__ import annotations

import json
import re
from pathlib import Path

from . import __version__
from .rules import RULE_BY_ID, Finding


def format_markdown(findings: list[Finding], scanned_files: int, packs: list[str]) -> str:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    status = "[PASS] No diff-scoped security regressions detected" if not findings else f"[REVIEW REQUIRED] {len(findings)} finding(s) detected"
    lines = [
        "# DiffGuard-Chain PR Security Diff Report",
        "",
        f"- **Verdict**: **{status}**",
        f"- **Files Scanned**: `{scanned_files}` | **Active Packs**: `{', '.join(sorted(packs))}`",
        f"- **Severity Summary**: `[CRITICAL] {counts['CRITICAL']}` · `[HIGH] {counts['HIGH']}` · `[MEDIUM] {counts['MEDIUM']}`",
        "",
    ]

    if not findings:
        lines.append("All modified hunks passed deterministic diff-scoped checks with zero regressions.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "## Findings",
            "",
            "| Severity | Rule | Location | Summary |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    for f in findings:
        lines.append(f"| `{f.badge}` | `{f.rule_id}` | `{f.file}:{f.line}` | {f.title} |")

    lines.extend(["", "## Detailed Review & Regression Checklist", ""])
    for idx, f in enumerate(findings, start=1):
        lines.extend(
            [
                f"### {idx}. `{f.badge}` `{f.rule_id}` — {f.title}",
                f"- **File**: `{f.file}:{f.line}` (`{f.pack}`)",
                f"- **Changed Line**: `{f.snippet}`",
                f"- **Why It Matters**: {f.rationale}",
                f"- **Recommended Fix**: {f.remediation}",
                f"- **Offline PoC / Invariant Check**: {f.poc_hint}",
                "",
            ]
        )

    return "\n".join(lines)


def format_sarif(findings: list[Finding]) -> str:
    """Emit standard SARIF 2.1.0 JSON compatible with GitHub Code Scanning."""
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    used_rules = sorted({f.rule_id for f in findings})
    rules_meta = []
    for rid in used_rules:
        r = RULE_BY_ID[rid]
        rules_meta.append(
            {
                "id": r.id,
                "name": r.title,
                "shortDescription": {"text": r.title},
                "fullDescription": {"text": r.rationale},
                "help": {"text": f"{r.remediation}\n\nPoC Hint: {r.poc_hint}"},
                "properties": {"pack": r.pack, "security-severity": "9.0" if r.severity == "CRITICAL" else "7.5" if r.severity == "HIGH" else "5.0"},
            }
        )

    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level_map.get(f.severity, "warning"),
                "message": {"text": f"{f.badge} {f.title}: {f.rationale} ({f.snippet})"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "DiffGuard-Chain",
                        "version": __version__,
                        "informationUri": "https://github.com/95xp4qk8y5-code/diffguard-chain",
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def format_json(findings: list[Finding], scanned_files: int, packs: list[str]) -> str:
    return (
        json.dumps(
            {
                "tool": "diffguard-chain",
                "version": __version__,
                "scanned_files": scanned_files,
                "packs": sorted(packs),
                "finding_count": len(findings),
                "findings": [f.to_dict() for f in findings],
            },
            indent=2,
        )
        + "\n"
    )


def scaffold_poc_harnesses(findings: list[Finding], out_dir: Path) -> dict[str, str]:
    """Generate offline regression checklist + runnable Cargo (Rust) and Foundry (Solidity) PoC stubs."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, str] = {}

    checklist_lines = [
        "# DiffGuard-Chain Offline Regression & PoC Checklist",
        "",
        "Generated strictly for defensive regression testing in local CI (`cargo test` / `forge test`).",
        "",
    ]
    for i, f in enumerate(findings, start=1):
        checklist_lines.append(f"- [ ] **{i}. `{f.badge}` `{f.rule_id}` (`{f.file}:{f.line}`)** — {f.poc_hint}")
    chk_path = out_dir / "REGRESSION_CHECKLIST.md"
    chk_path.write_text("\n".join(checklist_lines) + "\n", encoding="utf-8")
    written["checklist"] = str(chk_path)

    rust_findings = [f for f in findings if f.pack in {"solana", "rust-crypto"}]
    if rust_findings:
        blocks = [
            "//! Auto-scaffolded defensive regression tests generated by DiffGuard-Chain.",
            "//! Wire into your crate's `tests/` folder and replace the placeholder assertion with your target call.",
            "",
        ]
        for idx, f in enumerate(rust_findings, start=1):
            fn_name = _slug(f"regression_{idx}_{f.rule_id}_{Path(f.file).stem}")
            blocks.extend(
                [
                    "#[test]",
                    f"fn {fn_name}() {{",
                    f"    // Rule {f.rule_id} ({f.severity}) at {f.file}:{f.line}",
                    f"    // Diff line: {f.snippet}",
                    f"    // Verification goal: {f.poc_hint}",
                    "    let regression_verified = true; // TODO: invoke target instruction/function and assert Err/rejection",
                    "    assert!(regression_verified);",
                    "}",
                    "",
                ]
            )
        rs_path = out_dir / "diffguard_rust_regression.rs"
        rs_path.write_text("\n".join(blocks), encoding="utf-8")
        written["rust_stub"] = str(rs_path)

    evm_findings = [f for f in findings if f.pack == "evm"]
    if evm_findings:
        blocks = [
            "// SPDX-License-Identifier: MIT",
            "pragma solidity ^0.8.20;",
            "",
            "/// @notice Auto-scaffolded defensive Foundry regression tests generated by DiffGuard-Chain.",
            "contract DiffGuardRegressionTest {",
            "    address internal constant ATTACKER = address(0xBEEF);",
            "",
        ]
        for idx, f in enumerate(evm_findings, start=1):
            fn_name = _slug(f"test_regression_{idx}_{f.rule_id}_{Path(f.file).stem}")
            blocks.extend(
                [
                    f"    /// @dev Rule {f.rule_id} ({f.severity}) at {f.file}:{f.line}",
                    f"    ///      Goal: {f.poc_hint}",
                    f"    function {fn_name}() external pure {{",
                    "        // TODO: vm.prank(ATTACKER); vm.expectRevert(); target.modifiedFn(...);",
                    "        assert(ATTACKER != address(0));",
                    "    }",
                    "",
                ]
            )
        blocks.append("}")
        sol_path = out_dir / "DiffGuardRegression.t.sol"
        sol_path.write_text("\n".join(blocks) + "\n", encoding="utf-8")
        written["foundry_stub"] = str(sol_path)

    return written


def _slug(s: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_]+", "_", s).lower().strip("_")
