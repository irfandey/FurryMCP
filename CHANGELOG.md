# Changelog

All notable changes to this project are documented here. The format is based on Keep a Changelog and the project follows Semantic Versioning.

## [0.2.0] - 2026-12-11

### Added

- Verified ZIION 23.2 documentation snapshot with **143 entries across 14 categories**, embedded in the server and stored in `references/ziion-inventory.json`.
- Four MCP tools: `ziion_inventory`, `ziion_tool_info`, `ziion_doctor`, and `ziion_run`, bringing the server to **31 tools**.
- Explicit integration status for every ZIION entry: 4 native, 18 safe-CLI, 87 guided, 13 environment, and 21 IDE-extension entries.
- Bounded local adapters for Manticore, Solgraph, Echidna, selected Cargo checks, and seven Go analysis tools; no arbitrary flags, shell commands, URLs, or remote targets.
- Unique confined artifact directories for Manticore and Echidna and explicit project-code acknowledgement for Clippy.
- One-command Linux/ZIION/macOS installer with optional dependency setup, user-local binary installation, tests, generic MCP JSON, and backup-preserving OpenCode configuration.
- ZIION integration guide, updated beginner README, tool reference, installer validation, and expanded live MCP stdio coverage.

### Changed

- Package and MCP server version updated to 0.2.0.
- `workspace_status` now includes ZIION catalog metadata and discovery next steps.

## [0.1.0] - 2026-12-07

### Added

- FurryMCP Rust stdio server with **27 tools** using the official `rmcp` SDK.
- Six-phase evidence-driven workflow: scope/recon, analyzer triage, manual hunting, local PoC validation, severity/validity review, and private reporting.
- Solidity, Vyper, Solana Anchor/native Rust, Sui Move, and Aptos Move source discovery and line-numbered reads.
- Native and dependency-free Node recon with nSLOC, entry points, privilege/account patterns, risky-pattern leads, and coverage gaps.
- Slither, existing-Aderyn, and bounded Mythril execution with normalized candidates and explicit unavailable/error states.
- Mandatory Medium/High/Critical triage with confirmed/dismissed status and one-line evidence.
- Manual playbooks for all requested EVM, DeFi, Solana, and Move vulnerability classes.
- Official OWASP Smart Contract Top 10 **2026** mappings and evidence-based coverage gaps; reviewer-controlled SCWE notes.
- Deliberately failing Foundry, Anchor, Sui, and Aptos PoC scaffolds and bounded local runners with honest execution status.
- Platform-aware multi-finding `audit-report.md` with severity/validity, PoC economics, triage, fix diffs, running checklist, OWASP coverage, and concise chat summary.
- Read-only EVM RPC allowlist, EIP-1967 inspection, bounded disassembly, selectors, and event topics.
- Detailed README, tool/reference documentation, running checklist, multichain insecure fixtures, CI, unit tests, and live MCP stdio integration coverage.
