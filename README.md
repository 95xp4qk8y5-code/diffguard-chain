# DiffGuard-Chain (`v0.1.0`)

> **Offline-first, zero-dependency, deterministic PR-Diff Security & Invariant PoC Harness for Solana/Anchor, Rust Cryptography (`librustzcash`/Zebra), and EVM/Solidity repositories.**

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-blue.svg)](LICENSE)
[![Python >= 3.10](https://img.shields.io/badge/Python-%3E%3D3.10-3776AB.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Runtime%20Deps-0%20(Offline%20Stdlib)-10B981.svg)](pyproject.toml)
[![SARIF 2.1.0](https://img.shields.io/badge/Output-SARIF%202.1.0%20%7C%20Markdown%20%7C%20JSON-F59E0B.svg)](diffguard_chain/reporters.py)

---

## Why DiffGuard-Chain?

High-severity blockchain regressions rarely appear during greenfield launches—they slip into routine pull requests, refactors, and upgrades long after a point-in-time audit. Whole-repository static scanners overwhelm reviewers with historical noise, while pure LLM review comments often hallucinate unreachable paths.

**DiffGuard-Chain** inspects **strictly the modified hunks in `git diff <base>..<head>`** across Rust and Solidity, applies **18 deterministic diff-scoped security rules**, emits **Markdown / SARIF 2.1.0 / JSON** reports, and auto-scaffolds **offline Cargo (`#[test]`) and Foundry (`forge test`) regression test stubs** for immediate CI verification.

- **100% Offline & Zero Telemetry**: Zero external API calls, zero runtime dependencies, zero cloud lock-in.
- **Diff-Scoped Signal-to-Noise**: Evaluates hunk deltas (e.g., flags removed `Signer<'info>` or `onlyOwner` guards only when not replaced in the same hunk; ignores safe refactors).
- **Accessible Severity Signalling**: Every finding carries explicit text tags (`[CRITICAL]`, `[HIGH]`, `[MEDIUM]`, `[INFO]`) rather than color-only output.

---

## Built-In Rule Packs (18 Deterministic Rules in `v0.1.0`)

### 1. Solana / Anchor Rust Pack (`--packs solana`)
| Rule | Severity | What the Diff Check Catches |
| :--- | :---: | :--- |
| `SOL-001` | `[CRITICAL]` | Removal of `Signer<'info>`, `is_signer`, `has_one`, or authority/owner constraints |
| `SOL-002` | `[HIGH]` | Modification to PDA `seeds = [...]` or `find_program_address` derivation |
| `SOL-003` | `[HIGH]` | Introduction of `init_if_needed` (re-initialization hazard) |
| `SOL-004` | `[HIGH]` | Raw CPI `invoke`/`invoke_signed` added without explicit program ID guard |
| `SOL-005` | `[MEDIUM]` | Replacement of `checked_*` arithmetic with `wrapping_*`, raw operators, or narrowing casts |
| `SOL-006` | `[HIGH]` | Weakening or removal of account `close = ...` / discriminator zeroing guards |

### 2. Rust Cryptography & Consensus Pack (`--packs rust-crypto`, tailored for `librustzcash` / Zebra)
| Rule | Severity | What the Diff Check Catches |
| :--- | :---: | :--- |
| `ZCG-001` | `[CRITICAL]` | Introduction of new `unsafe` blocks/functions |
| `ZCG-002` | `[HIGH]` | Replacement of constant-time `ct_eq` / `ConstantTimeEq` with `==` / `!=` |
| `ZCG-003` | `[HIGH]` | Mutation of cryptographic domain separator / personalization / transcript labels |
| `ZCG-004` | `[MEDIUM]` | Introduction of panic-prone `.unwrap()`, `.expect()`, or `.unwrap_or_default()` |
| `ZCG-005` | `[HIGH]` | Silent discarding (`let _ =`) of verification, validation, or decode results |
| `ZCG-006` | `[MEDIUM]` | Unchecked slice indexing (`[a..b]`) or `split_at` added on untrusted payloads |

### 3. EVM / Solidity Foundry Pack (`--packs evm`)
| Rule | Severity | What the Diff Check Catches |
| :--- | :---: | :--- |
| `EVM-001` | `[CRITICAL]` | Removal of `onlyOwner`, `onlyRole`, `onlyAdmin`, `onlyGovernance`, or `msg.sender` guards |
| `EVM-002` | `[CRITICAL]` | Introduction of `delegatecall` or `selfdestruct` |
| `EVM-003` | `[HIGH]` | Low-level external `.call{value:` added without `nonReentrant` guard |
| `EVM-004` | `[HIGH]` | Introduction of `unchecked { ... }` arithmetic blocks |
| `EVM-005` | `[HIGH]` | Removal of signature replay guards (`nonces`, `DOMAIN_SEPARATOR`, `block.chainid`, `address(0)`) |
| `EVM-006` | `[MEDIUM]` | Removal or weakening of slippage/deadline/rounding guards (`minAmountOut`, `deadline`, `mulDivUp/Down`) |

---

## Quickstart (Zero Install Required)

```bash
git clone https://github.com/95xp4qk8y5-code/diffguard-chain.git
cd diffguard-chain

# 1. Run full paired synthetic benchmark test suite (true positives + zero false positives + real git diff E2E)
python3 -m unittest discover -s tests -v

# 2. List all 18 deterministic rules
python3 -m diffguard_chain rules

# 3. Scan any local git repository's latest PR/commit diff
python3 -m diffguard_chain scan --repo /path/to/repo --base main --head HEAD --fail-on high

# 4. Scan a synthetic fixture diff and output Markdown, SARIF 2.1.0, or JSON
python3 -m diffguard_chain scan --diff-file tests/fixtures/synthetic_rust_crypto_vuln.diff --format markdown
python3 -m diffguard_chain scan --diff-file tests/fixtures/synthetic_solana_vuln.diff --format sarif --out report.sarif

# 5. Auto-scaffold offline Rust & Foundry regression stubs + reviewer checklist
python3 -m diffguard_chain scaffold-poc --diff-file tests/fixtures/synthetic_evm_vuln.diff --out poc-out
```

---

## Benchmarks & Contributing

All test fixtures in `tests/fixtures/` are **100% synthetic educational samples** containing zero proprietary code or undisclosed third-party vulnerabilities. On the v0.1.0 synthetic paired suite:
- **Recall**: `18 / 18` (`100%`) across Solana/Anchor, Rust Crypto/Zcash, and EVM packs.
- **False Positives on Clean Refactors**: `0 / 18` (`0%`).
- **Execution Time**: `< 50 ms` per diff scan, 100% offline.

See [CONTRIBUTING.md](CONTRIBUTING.md) for rule contribution guidelines modeled on `librustzcash` engineering standards.

## License

Dual-licensed under MIT or Apache-2.0 — see [LICENSE](LICENSE).
