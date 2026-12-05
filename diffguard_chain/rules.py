from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Callable

from .parser import DiffHunk, DiffLine, FileDiff

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEVERITY_BADGE = {
    "CRITICAL": "[CRITICAL]",
    "HIGH": "[HIGH]",
    "MEDIUM": "[MEDIUM]",
    "LOW": "[LOW]",
    "INFO": "[INFO]",
}


@dataclass(frozen=True)
class SecurityRule:
    id: str
    pack: str  # "solana" | "rust-crypto" | "evm"
    language: str  # "rust" | "solidity"
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM"
    title: str
    rationale: str
    remediation: str
    poc_hint: str


@dataclass
class Finding:
    rule_id: str
    pack: str
    severity: str
    badge: str
    title: str
    file: str
    line: int
    hunk_header: str
    snippet: str
    rationale: str
    remediation: str
    poc_hint: str

    def to_dict(self) -> dict:
        return asdict(self)


def _strip_comment(line: str, lang: str) -> str:
    s = line.strip()
    if s.startswith("//") or s.startswith("/*") or s.startswith("*"):
        return ""
    idx = line.find("//")
    return line[:idx] if idx >= 0 else line


def _code_lines(lines: list[DiffLine], lang: str) -> list[tuple[DiffLine, str]]:
    out: list[tuple[DiffLine, str]] = []
    for ln in lines:
        cleaned = _strip_comment(ln.content, lang).strip()
        if cleaned:
            out.append((ln, cleaned))
    return out


def _first_match(lines: list[tuple[DiffLine, str]], pattern: re.Pattern[str]) -> DiffLine | None:
    for ln, txt in lines:
        if pattern.search(txt):
            return ln
    return None


def _any_match(lines: list[tuple[DiffLine, str]], pattern: re.Pattern[str]) -> bool:
    return _first_match(lines, pattern) is not None


# ---------- Rule Catalog (18 Deterministic Diff-Scoped Rules) ----------

RULES: list[SecurityRule] = [
    # Solana / Anchor Pack (6)
    SecurityRule(
        id="SOL-001",
        pack="solana",
        language="rust",
        severity="CRITICAL",
        title="Signer or Account Authority Constraint Removed",
        rationale="Removing Signer<'info>, is_signer, has_one, or owner/authority constraints in a PR diff can expose privileged Solana instructions to unauthorized callers.",
        remediation="Restore explicit Signer<'info> / has_one / authority constraint and add a negative regression test proving an unauthorized signer fails.",
        poc_hint="Invoke the modified instruction with an attacker Keypair that is not the expected authority and assert transaction rejection.",
    ),
    SecurityRule(
        id="SOL-002",
        pack="solana",
        language="rust",
        severity="HIGH",
        title="PDA Seed or Bump Derivation Modified",
        rationale="Altering PDA seeds, bump constraints, or find_program_address inputs can break account namespace isolation or orphan existing state.",
        remediation="Verify seed canonicalization, bump validation, and uniqueness across all instruction contexts using this PDA.",
        poc_hint="Test PDA collision / cross-user derivation with distinct seed inputs and verify non-canonical bump rejection.",
    ),
    SecurityRule(
        id="SOL-003",
        pack="solana",
        language="rust",
        severity="HIGH",
        title="init_if_needed Introduced in Anchor Account Context",
        rationale="init_if_needed can permit re-initialization attacks if instruction handlers fail to guard already-initialized fields.",
        remediation="Prefer explicit separate init instruction or enforce an explicit `is_initialized` guard before mutating account fields.",
        poc_hint="Call the instruction twice on an already-initialized account and verify authority/balances cannot be overwritten.",
    ),
    SecurityRule(
        id="SOL-004",
        pack="solana",
        language="rust",
        severity="HIGH",
        title="Raw CPI invoke/invoke_signed Added Without Explicit Program Guard",
        rationale="Raw cross-program invocations without verifying target program_id against a hardcoded constant enable arbitrary CPI substitution.",
        remediation="Use typed Anchor Program<'info, T> or assert `target_program.key() == expected_id` directly before invoke/invoke_signed.",
        poc_hint="Supply a mock/malicious program ID to the CPI account slot and assert the instruction rejects it.",
    ),
    SecurityRule(
        id="SOL-005",
        pack="solana",
        language="rust",
        severity="MEDIUM",
        title="Checked Arithmetic Replaced with Unchecked/Wrapping Math or Narrowing Cast",
        rationale="Replacing checked_add/sub/mul/div with wrapping_*, raw operators, or narrowing `as u64/u32` casts can silently overflow or truncate token amounts.",
        remediation="Use checked_* arithmetic with explicit error propagation and TryFrom instead of lossy `as` casts.",
        poc_hint="Fuzz boundary inputs (0, 1, u64::MAX, u128::MAX) to confirm overflow returns Err rather than wrapping.",
    ),
    SecurityRule(
        id="SOL-006",
        pack="solana",
        language="rust",
        severity="HIGH",
        title="Account Close / Revival Guard Weakened",
        rationale="Removing Anchor `close = ...` constraints, discriminator zeroing, or lamport-drain checks can enable same-slot account revival.",
        remediation="Use Anchor's `close` constraint or zero account data + set CLOSED_ACCOUNT_DISCRIMINATOR upon closing.",
        poc_hint="Attempt to close and refund/reuse the account within a single multi-instruction transaction.",
    ),
    # Zcash / Rust Consensus & Crypto Pack (6)
    SecurityRule(
        id="ZCG-001",
        pack="rust-crypto",
        language="rust",
        severity="CRITICAL",
        title="New unsafe Block Introduced in Rust Code",
        rationale="Introducing `unsafe` in consensus, wallet, or cryptographic crates risks memory corruption, UB, or consensus divergence.",
        remediation="Eliminate `unsafe` where safe Rust suffices; if strictly required, document soundness invariants (`// SAFETY:`) and fuzz with Miri/ASAN.",
        poc_hint="Run `cargo +nightly miri test` and boundary fuzzing over the modified function.",
    ),
    SecurityRule(
        id="ZCG-002",
        pack="rust-crypto",
        language="rust",
        severity="HIGH",
        title="Constant-Time Comparison Replaced with Non-Constant-Time Equality",
        rationale="Replacing `ct_eq` / `ConstantTimeEq` with `==` or `!=` on MACs, tags, or secret material introduces timing side channels.",
        remediation="Restore `subtle::ConstantTimeEq::ct_eq` (returning `Choice`) for all secret-dependent comparisons.",
        poc_hint="Verify cryptographic tag/key comparisons use `ct_eq` and reject 1-bit flipped digests.",
    ),
    SecurityRule(
        id="ZCG-003",
        pack="rust-crypto",
        language="rust",
        severity="HIGH",
        title="Cryptographic Domain Separator or Personalization Modified",
        rationale="Altering hash personalization, domain separator strings, or transcript labels can break cross-protocol domain separation or consensus compatibility.",
        remediation="Confirm the domain-separator change matches the formal ZIP/protocol specification and update golden test vectors.",
        poc_hint="Assert known-answer test vectors (KATs) against reference transcript/digest outputs.",
    ),
    SecurityRule(
        id="ZCG-004",
        pack="rust-crypto",
        language="rust",
        severity="MEDIUM",
        title="Panic-Prone unwrap()/expect() Introduced in Added Rust Code",
        rationale="Adding `.unwrap()`, `.expect()`, or `.unwrap_or_default()` on untrusted network/block/transaction inputs can crash nodes (DoS) or mask parse errors.",
        remediation="Propagate typed errors via `?` and `Result<T, E>` instead of panicking or defaulting silently.",
        poc_hint="Pass malformed/empty byte slices to the modified parser and assert graceful `Err(...)` without panic.",
    ),
    SecurityRule(
        id="ZCG-005",
        pack="rust-crypto",
        language="rust",
        severity="HIGH",
        title="Verification or Parsing Result Silently Discarded (`let _ =`)",
        rationale="Ignoring the return value of verify/validate/check/decode/sign calls via `let _ = ...` can silently accept invalid proofs or signatures.",
        remediation="Handle or propagate the returned `Result`/`bool` explicitly with `?`.",
        poc_hint="Pass an invalid signature/proof into the modified path and assert the function returns Err.",
    ),
    SecurityRule(
        id="ZCG-006",
        pack="rust-crypto",
        language="rust",
        severity="MEDIUM",
        title="Unchecked Slice Indexing or split_at Added",
        rationale="Direct byte-slice indexing (`buf[a..b]`) or `split_at` panics on truncated wire payloads from untrusted peers.",
        remediation="Use `.get(a..b).ok_or(...)?` or `split_at_checked` for all length-dependent slicing.",
        poc_hint="Feed 0-byte, 1-byte, and boundary-minus-1 payloads to verify no panic occurs.",
    ),
    # EVM / Solidity Foundry Pack (6)
    SecurityRule(
        id="EVM-001",
        pack="evm",
        language="solidity",
        severity="CRITICAL",
        title="Access-Control Modifier or msg.sender Guard Removed",
        rationale="Removing `onlyOwner`, `onlyRole`, `onlyAdmin`, `onlyGovernance`, or `msg.sender` checks exposes state-changing functions to arbitrary callers.",
        remediation="Restore explicit role/owner enforcement and add a Foundry `vm.prank(attacker); vm.expectRevert();` regression test.",
        poc_hint="Call the modified function via `vm.prank(address(0xBEEF))` in Foundry and assert revert.",
    ),
    SecurityRule(
        id="EVM-002",
        pack="evm",
        language="solidity",
        severity="CRITICAL",
        title="delegatecall or selfdestruct Introduced",
        rationale="Unrestricted `delegatecall` allows arbitrary storage overwrite in the caller context; `selfdestruct` can permanently disable or drain contracts.",
        remediation="Ensure delegatecall targets are immutable/governance-whitelisted and storage layouts are strictly verified.",
        poc_hint="Attempt passing an attacker-controlled target address to verify delegatecall target validation.",
    ),
    SecurityRule(
        id="EVM-003",
        pack="evm",
        language="solidity",
        severity="HIGH",
        title="Low-Level External .call Added (Reentrancy / CEI Review Required)",
        rationale="Introducing `.call{value:` transfers control flow to external contracts; if state updates happen afterward, reentrancy can drain balances.",
        remediation="Apply Checks-Effects-Interactions (CEI) ordering and/or `nonReentrant` guard around external value calls.",
        poc_hint="Deploy a reentrant receiver contract in Foundry and assert second entry reverts or cannot double-withdraw.",
    ),
    SecurityRule(
        id="EVM-004",
        pack="evm",
        language="solidity",
        severity="HIGH",
        title="unchecked { ... } Arithmetic Block Introduced",
        rationale="Wrapping balance, fee, or share accounting inside `unchecked` disables Solidity 0.8+ overflow/underflow reverts.",
        remediation="Keep accounting math checked unless strict mathematical bounds are proven directly above the block.",
        poc_hint="Fuzz edge amounts (`type(uint256).max`, `balance + 1`) in Foundry to verify no underflow wrap.",
    ),
    SecurityRule(
        id="EVM-005",
        pack="evm",
        language="solidity",
        severity="HIGH",
        title="Signature Replay or ecrecover Zero-Address Guard Removed",
        rationale="Removing nonce increments, `block.chainid`, `DOMAIN_SEPARATOR`, or `signer != address(0)` checks enables cross-chain or same-chain replay.",
        remediation="Keep EIP-712 domain separation (`chainid` + `address(this)`), monotonic nonces, and `recovered != address(0)` checks.",
        poc_hint="Replay the same valid signature twice in Foundry and submit an invalid signature yielding `address(0)`.",
    ),
    SecurityRule(
        id="EVM-006",
        pack="evm",
        language="solidity",
        severity="MEDIUM",
        title="Slippage, Deadline, or Rounding-Direction Guard Weakened",
        rationale="Removing `minAmountOut`, `deadline`, or switching `mulDivUp`/`mulDivDown` in vaults/AMMs enables sandwich extraction or 1-wei rounding drains.",
        remediation="Enforce user-supplied slippage/deadline bounds and ensure vault math rounds in favor of the protocol.",
        poc_hint="Test deposit-then-redeem round-trip invariant in Foundry asserting `assetsOut <= assetsIn`.",
    ),
]

RULE_BY_ID = {r.id: r for r in RULES}

# ---------- Hunk Evaluators ----------

RE_SOL_AUTH = re.compile(r"\b(?:Signer<|is_signer|has_one\s*=|authority|owner\s*==|constraint\s*=)")
RE_SOL_SEEDS = re.compile(r"\b(?:seeds\s*=|find_program_address|create_program_address)\b")
RE_SOL_INIT_NEEDED = re.compile(r"\binit_if_needed\b")
RE_SOL_CPI = re.compile(r"\b(?:invoke_signed|invoke)\s*\(")
RE_SOL_CPI_GUARD = re.compile(r"(?:==\s*spl_token::ID|==\s*system_program::ID|Program<'|check_program_account|program\.key\(\)\s*==)")
RE_SOL_CHECKED = re.compile(r"\bchecked_(?:add|sub|mul|div)\b")
RE_SOL_UNCHECKED_MATH = re.compile(r"(?:\bwrapping_(?:add|sub|mul)\b|\bas\s+u(?:8|16|32|64)\b|(?<![=!<>])[+\-*/](?!=))")
RE_SOL_CLOSE = re.compile(r"(?:\bclose\s*=|CLOSED_ACCOUNT_DISCRIMINATOR|lamports\.borrow_mut)")

RE_ZCG_UNSAFE = re.compile(r"\bunsafe\s*(?:\{|fn\b|impl\b)")
RE_ZCG_CTEQ = re.compile(r"\b(?:ct_eq|ConstantTimeEq)\b")
RE_ZCG_EQ = re.compile(r"(?:==|!=)")
RE_ZCG_DOMAIN = re.compile(r"(?:PERSONALIZATION|DOMAIN_SEP|domain_separator|personal\(|append_message\(|b\"Zcash)")
RE_ZCG_UNWRAP = re.compile(r"\.(?:unwrap|expect|unwrap_or_default)\s*\(")
RE_ZCG_IGNORE = re.compile(r"\blet\s+_\s*=\s*.*(?:verify|validate|check|decode|parse|sign|decrypt|open)")
RE_ZCG_SLICE = re.compile(r"(?:\.split_at\s*\(|\[[^\]]*\.\.[^\]]*\])")

RE_EVM_ACCESS = re.compile(r"(?:\bonlyOwner\b|\bonlyRole\b|\bonlyAdmin\b|\bonlyGovernance\b|\bmsg\.sender\s*==|\b_checkRole\b)")
RE_EVM_DELEGATE = re.compile(r"\b(?:delegatecall|selfdestruct)\b")
RE_EVM_CALL = re.compile(r"\.call\s*(?:\{|\()")
RE_EVM_REENT = re.compile(r"\bnonReentrant\b")
RE_EVM_UNCHECKED = re.compile(r"\bunchecked\s*\{")
RE_EVM_REPLAY = re.compile(r"\b(?:nonces?|DOMAIN_SEPARATOR|block\.chainid|ecrecover|address\(0\))\b")
RE_EVM_SLIP = re.compile(r"\b(?:minAmountOut|amountOutMin|minOut|deadline|block\.timestamp|mulDivUp|mulDivDown)\b")


def _emit(rule_id: str, fdiff: FileDiff, hunk: DiffHunk, line: DiffLine) -> Finding:
    r = RULE_BY_ID[rule_id]
    lineno = line.new_line if line.new_line is not None else (line.old_line or hunk.new_start)
    prefix = "+" if line.kind == "add" else "-"
    return Finding(
        rule_id=r.id,
        pack=r.pack,
        severity=r.severity,
        badge=SEVERITY_BADGE[r.severity],
        title=r.title,
        file=fdiff.path,
        line=lineno,
        hunk_header=hunk.header,
        snippet=f"{prefix} {line.content.strip()}"[:140],
        rationale=r.rationale,
        remediation=r.remediation,
        poc_hint=r.poc_hint,
    )


def evaluate_hunk(fdiff: FileDiff, hunk: DiffHunk, enabled_packs: set[str]) -> list[Finding]:
    findings: list[Finding] = []
    added = _code_lines(hunk.added_lines, fdiff.language)
    removed = _code_lines(hunk.removed_lines, fdiff.language)

    if fdiff.language == "rust":
        if "solana" in enabled_packs:
            m = _first_match(removed, RE_SOL_AUTH)
            if m and not _any_match(added, RE_SOL_AUTH):
                findings.append(_emit("SOL-001", fdiff, hunk, m))

            m = _first_match(added, RE_SOL_SEEDS)
            if m and _any_match(removed, RE_SOL_SEEDS):
                findings.append(_emit("SOL-002", fdiff, hunk, m))

            m = _first_match(added, RE_SOL_INIT_NEEDED)
            if m and not _any_match(removed, RE_SOL_INIT_NEEDED):
                findings.append(_emit("SOL-003", fdiff, hunk, m))

            m = _first_match(added, RE_SOL_CPI)
            if m and not _any_match(added, RE_SOL_CPI_GUARD):
                findings.append(_emit("SOL-004", fdiff, hunk, m))

            m_rem = _first_match(removed, RE_SOL_CHECKED)
            m_add = _first_match(added, RE_SOL_UNCHECKED_MATH)
            if m_rem and m_add and not _any_match(added, RE_SOL_CHECKED):
                findings.append(_emit("SOL-005", fdiff, hunk, m_add))

            m = _first_match(removed, RE_SOL_CLOSE)
            if m and not _any_match(added, RE_SOL_CLOSE):
                findings.append(_emit("SOL-006", fdiff, hunk, m))

        if "rust-crypto" in enabled_packs:
            m = _first_match(added, RE_ZCG_UNSAFE)
            if m:
                findings.append(_emit("ZCG-001", fdiff, hunk, m))

            m_rem = _first_match(removed, RE_ZCG_CTEQ)
            m_add = _first_match(added, RE_ZCG_EQ)
            if m_rem and m_add and not _any_match(added, RE_ZCG_CTEQ):
                findings.append(_emit("ZCG-002", fdiff, hunk, m_add))

            m = _first_match(added, RE_ZCG_DOMAIN)
            if m and _any_match(removed, RE_ZCG_DOMAIN):
                findings.append(_emit("ZCG-003", fdiff, hunk, m))

            m = _first_match(added, RE_ZCG_UNWRAP)
            if m and not _any_match(removed, RE_ZCG_UNWRAP):
                findings.append(_emit("ZCG-004", fdiff, hunk, m))

            m = _first_match(added, RE_ZCG_IGNORE)
            if m:
                findings.append(_emit("ZCG-005", fdiff, hunk, m))

            m = _first_match(added, RE_ZCG_SLICE)
            if m and not _any_match(removed, RE_ZCG_SLICE):
                findings.append(_emit("ZCG-006", fdiff, hunk, m))

    elif fdiff.language == "solidity" and "evm" in enabled_packs:
        m = _first_match(removed, RE_EVM_ACCESS)
        if m and not _any_match(added, RE_EVM_ACCESS):
            findings.append(_emit("EVM-001", fdiff, hunk, m))

        m = _first_match(added, RE_EVM_DELEGATE)
        if m and not _any_match(removed, RE_EVM_DELEGATE):
            findings.append(_emit("EVM-002", fdiff, hunk, m))

        m = _first_match(added, RE_EVM_CALL)
        if m and not _any_match(added, RE_EVM_REENT) and not _any_match(removed, RE_EVM_CALL):
            findings.append(_emit("EVM-003", fdiff, hunk, m))

        m = _first_match(added, RE_EVM_UNCHECKED)
        if m and not _any_match(removed, RE_EVM_UNCHECKED):
            findings.append(_emit("EVM-004", fdiff, hunk, m))

        m = _first_match(removed, RE_EVM_REPLAY)
        if m and not _any_match(added, RE_EVM_REPLAY):
            findings.append(_emit("EVM-005", fdiff, hunk, m))

        m = _first_match(removed, RE_EVM_SLIP)
        if m and not _any_match(added, RE_EVM_SLIP):
            findings.append(_emit("EVM-006", fdiff, hunk, m))

    return findings


def scan_files(
    files: list[FileDiff],
    packs: set[str] | None = None,
    include_tests: bool = False,
) -> list[Finding]:
    enabled = packs or {"solana", "rust-crypto", "evm"}
    all_findings: list[Finding] = []
    for fdiff in files:
        if fdiff.is_test_file and not include_tests:
            continue
        for hunk in fdiff.hunks:
            all_findings.extend(evaluate_hunk(fdiff, hunk, enabled))

    all_findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file, f.line, f.rule_id))
    return all_findings
