# Contributing

Thanks for improving FurryMCP. Contributions should make authorized security review more reliable without turning heuristic output into unsubstantiated vulnerability claims.

## Development setup

1. Install stable Rust (1.89+) with `rustfmt` and `clippy`.
2. Install Node.js 20+ for standalone recon checks.
3. Run `cargo test --locked --all-targets`.
4. Optionally install Slither, Mythril, Foundry, Anchor, Sui, or Aptos for integration work.
5. Use only local fixtures or explicitly authorized targets.

## Before opening a pull request

```bash
cargo fmt --all
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --locked --release
node --check scripts/recon.js
node scripts/recon.js examples > /tmp/furrymcp-recon.md
bash -n install.sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

Update `Cargo.lock` for intentional dependency changes and explain the update. Keep README, `docs/TOOLS.md`, schemas, tool count, and integration tests synchronized.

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
- For ZIION changes, preserve an explicit status for every official entry, keep the JSON and docs counts synchronized, and never relabel a GUI/service/external tool as safely executable without a typed adapter and tests.
- Do not silently replace the official OWASP Smart Contract Top 10 2026 mapping with an older edition.

## Adding a built-in detector

1. Add a narrowly scoped rule in `src/analysis.rs` or an ecosystem-aware recon lead in `src/recon.rs`.
2. Document the security assumption and manual verification steps.
3. Choose confidence independently from severity.
4. Add positive and negative tests.
5. Document the rule in `docs/TOOLS.md` and the relevant reference guide.

For protocol-level changes, extend `tests/mcp_stdio.rs` so discovery and invocation remain covered. For new PoC ecosystems, preserve deliberately failing scaffolds and prove that untouched templates cannot pass.
