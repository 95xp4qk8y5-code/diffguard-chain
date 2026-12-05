# Contributing to DiffGuard-Chain

We welcome contributions of deterministic diff-scoped security rules, synthetic benchmark fixtures, and test harness templates.

## Engineering & Security Standards
Inspired by `librustzcash` and defensive blockchain security conventions:
1. **Strictly Defensive & Sanitized Fixtures Only**: Never commit proprietary code, undisclosed vulnerability proofs, or target-specific exploit scripts. Every rule fixture in `tests/fixtures/` must be a minimal, 100% synthetic educational example.
2. **Paired Positive & Negative Regression Tests**: Every new security rule MUST include both:
   - A synthetic vulnerable diff proving the rule triggers (`true positive`), and
   - A benign refactor diff proving the rule does not spam false positives (`true negative`).
3. **Zero Telemetry & Offline First**: The core scanner must run 100% offline with zero network calls and zero external runtime dependencies.
4. **Pull Request Hygiene**:
   - Keep commits atomic with conventional prefixes (`feat:`, `fix:`, `test:`, `docs:`).
   - Run `python3 -m unittest discover -s tests -v` before opening a PR.
   - Maintain clear severity badges (`[CRITICAL]`, `[HIGH]`, `[MEDIUM]`, `[INFO]`) so CLI & Markdown outputs remain accessible without relying on color alone.
