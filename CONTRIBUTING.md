# Contributing

Thanks for improving FurryMCP. Contributions should make authorized security review more reliable without turning heuristic output into unsubstantiated vulnerability claims.

## Development setup

1. Install stable Rust (1.89+) with `rustfmt` and `clippy`.
2. Install Python 3 for installer, OpenCode configurator, and ZIION catalog checks.
3. Install Node.js 20+ for standalone recon checks.
4. Run `cargo test --locked --all-targets` and `python3 scripts/test_installer.py`.
5. Optionally install Slither, Mythril, Foundry, Anchor, Sui, Aptos, or a specific ZIION adapter for integration work.
6. Use only local fixtures or explicitly authorized targets.

## Before opening a pull request

```bash
cargo fmt --all
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --locked --release
python3 scripts/test_installer.py
python3 -m py_compile scripts/configure_client.py scripts/test_installer.py
python3 -m json.tool references/ziion-inventory.json > /dev/null
bash -n install.sh
node --check scripts/recon.js
node scripts/recon.js examples > /tmp/furrymcp-recon.md
```

Update `Cargo.lock` for intentional dependency changes and explain the update. Keep README, `docs/TOOLS.md`, `docs/AGENT_MEMORY.md`, `docs/ZIION.md`, schemas, tool count, and integration tests synchronized. Test the real installer and both generic/OpenCode configuration paths when changing setup code.

## Design expectations

- Preserve allowed-root confinement, no-walk-symlink behavior, non-overwriting outputs, and bounded reads.
- Never interpolate tool input into a shell command.
- Add RPC methods only after confirming they are read-only; never add signing or transaction submission.
- Keep Foundry validation local/fork-only and Anchor validation localnet-only. Do not add public-network exploit runners.
- Bound subprocess duration/output, network responses, file sizes, report collections, and source collections.
- Do not log RPC URLs, credentials, source secrets, or stdio protocol messages.
- Distinguish review signals, confirmed candidates, executed proofs, unexecuted scaffolds, and failed tests in names/descriptions/output.
- Add regression tests for bug fixes and new detectors, including comments/strings and malicious configuration cases where relevant.
- Keep third-party execution optional and report missing executables as coverage gaps, not clean scans.
- Preserve ZIION integration boundaries: catalog entries are not arbitrary executables, and guided network tools must not become unrestricted scanners.
- Keep local retrieval lexical and honest; do not describe it as embeddings or semantic search unless a real implementation and tests are added.
- Preserve exact citations, current/archived evidence distinctions, and explicit graph provenance. Never infer a missing graph relationship or promote reviewer assertions to verified facts.
- Keep authorization gates conservative: unlisted assets remain unknown, known-issue review is mandatory for activation, and cross-program task/finding references are rejected.
- Preserve task dependency integrity, report-compatible finding schemas, and submission-readiness checks. Evidence recording must never automatically upgrade a PoC to executed or passing.
- Keep `.furrymcp/` plaintext state out of fixtures and commits. Retain schema checks, interprocess locking, atomic replacement, size limits, and restrictive permissions; document backup and privacy effects.
- Extend the live MCP restart test for state/handoff changes and `scripts/test_installer.py` for client/catalog changes.
- Do not silently replace the official OWASP Smart Contract Top 10 2026 mapping with an older edition.

## Adding a built-in detector

1. Add a narrowly scoped rule in `src/analysis.rs` or an ecosystem-aware recon lead in `src/recon.rs`.
2. Document the security assumption and manual verification steps.
3. Choose confidence independently from severity.
4. Add positive and negative tests.
5. Document the rule in `docs/TOOLS.md` and the relevant reference guide.

For protocol-level changes, extend `tests/mcp_stdio.rs` so discovery and invocation remain covered. For new PoC ecosystems, preserve deliberately failing scaffolds and prove that untouched templates cannot pass.
