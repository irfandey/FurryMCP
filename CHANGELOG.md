# Changelog

All notable changes to this project are documented here. The format is based on Keep a Changelog and the project follows Semantic Versioning.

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
