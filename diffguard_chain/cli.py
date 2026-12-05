from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .parser import parse_unified_diff, run_git_diff
from .reporters import format_json, format_markdown, format_sarif, scaffold_poc_harnesses
from .rules import RULES, SEVERITY_ORDER, scan_files


def _resolve_packs(raw: str) -> set[str]:
    if raw.strip().lower() == "all":
        return {"solana", "rust-crypto", "evm"}
    return {p.strip().lower() for p in raw.split(",") if p.strip()}


def _load_diff_text(args: argparse.Namespace) -> str:
    if getattr(args, "diff_file", None):
        if args.diff_file == "-":
            return sys.stdin.read()
        return Path(args.diff_file).read_text(encoding="utf-8")
    return run_git_diff(args.repo, args.base, args.head)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="diffguard",
        description="DiffGuard-Chain — Offline-first PR-Diff Security & Invariant PoC Harness for Solana, Rust Crypto & EVM.",
    )
    parser.add_argument("--version", action="version", version=f"diffguard-chain {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Scan a git commit range or unified diff file")
    p_scan.add_argument("--repo", default=".", help="Path to local git repository (default: .)")
    p_scan.add_argument("--base", default="HEAD~1", help="Base git ref (default: HEAD~1)")
    p_scan.add_argument("--head", default="HEAD", help="Head git ref (default: HEAD)")
    p_scan.add_argument("--diff-file", default=None, help="Read unified diff from file (or '-' for stdin)")
    p_scan.add_argument("--packs", default="all", help="Comma-separated packs: all | solana,rust-crypto,evm")
    p_scan.add_argument("--format", choices=["markdown", "sarif", "json"], default="markdown")
    p_scan.add_argument("--out", default=None, help="Optional output file path")
    p_scan.add_argument("--include-tests", action="store_true", help="Also scan modified test files")
    p_scan.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "never"],
        default="never",
        help="Return non-zero exit code if any finding meets or exceeds severity threshold",
    )

    p_poc = sub.add_parser("scaffold-poc", help="Generate offline Rust/Foundry regression stubs & checklist from diff")
    p_poc.add_argument("--repo", default=".")
    p_poc.add_argument("--base", default="HEAD~1")
    p_poc.add_argument("--head", default="HEAD")
    p_poc.add_argument("--diff-file", default=None)
    p_poc.add_argument("--packs", default="all")
    p_poc.add_argument("--out", default="poc-out", help="Output directory for generated stubs")

    p_rules = sub.add_parser("rules", help="List all deterministic diff-scoped security rules")
    p_rules.add_argument("--pack", default="all", help="Filter by pack: all | solana | rust-crypto | evm")

    args = parser.parse_args(argv)

    if args.cmd == "rules":
        packs = _resolve_packs(args.pack)
        for r in RULES:
            if r.pack in packs:
                print(f"{r.id:<8} [{r.severity:<8}] ({r.pack:<11}) {r.title}")
        return 0

    diff_text = _load_diff_text(args)
    files = parse_unified_diff(diff_text)
    packs = _resolve_packs(args.packs)
    findings = scan_files(files, packs=packs, include_tests=getattr(args, "include_tests", False))

    if args.cmd == "scaffold-poc":
        written = scaffold_poc_harnesses(findings, Path(args.out))
        print(json.dumps({"findings": len(findings), "generated_files": written}, indent=2))
        return 0

    if args.format == "sarif":
        rendered = format_sarif(findings)
    elif args.format == "json":
        rendered = format_json(findings, scanned_files=len(files), packs=sorted(packs))
    else:
        rendered = format_markdown(findings, scanned_files=len(files), packs=sorted(packs))

    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")

    if args.fail_on != "never":
        threshold = SEVERITY_ORDER[args.fail_on.upper()]
        if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
