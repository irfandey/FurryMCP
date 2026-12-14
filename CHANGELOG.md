# Changelog

All notable changes to this project are documented here. The format is based on Keep a Changelog and the project follows Semantic Versioning.

## [0.3.0] - 2026-12-13

### Added

- Sixteen persistent agent-support tools: four cited-retrieval tools, three provenance-graph tools, and nine program/task/finding/handoff management tools, bringing the server to **47 tools**.
- Local BM25-style lexical RAG over authorized UTF-8 source, policies, reports, and configuration with exact path, line, source, chunk, and content-hash citations. No external vector database, embedding service, or AI call is required.
- Current-versus-archived evidence handling: referenced old chunks remain fetchable for historical provenance, while unreferenced obsolete chunks are pruned and direct search uses current chunks only.
- Typed knowledge-graph nodes and edges with reviewer-supplied provenance, bounded neighbor traversal, and shortest-path queries. Missing provenance remains an explicit reviewer assertion.
- Program activation gates for explicit authorization, known-issue review, and exact in-scope assets; exact asset classification never treats an unlisted asset as authorized.
- Audit task dependencies, cycle rejection, priorities, assignees, blocked/ready queues, and concrete next actions.
- Report-compatible finding lifecycles, separate evidence records, and submission-readiness checks that require real executed local-PoC evidence for Critical/High/disputed Medium findings.
- Resumable cited agent handoffs that survive MCP server restarts.
- Schema-versioned local JSON state with interprocess locking, atomic replacement, size limits, restrictive Unix permissions, and rejection of obvious labeled private keys, mnemonics, PEM private keys, and URL password credentials.
- Detailed agent-memory guide and live MCP tests for citations, graph expansion, management controls, restart recovery, and archived provenance.

### Changed

- Expanded `FindingInput` and `PocEvidence` reuse so managed findings feed directly into `create_audit_report` without a second report schema.
- Added `--max-knowledge-bytes` and bounded document ingestion alongside existing source and process limits.

## [0.2.0] - 2026-12-13

### Added

- Embedded **143-entry** ZIION catalog derived from the official documentation index and 14 category pages.
- Four ZIION tools: `ziion_inventory`, `ziion_tool_info`, `ziion_doctor`, and `ziion_run`.
- Explicit `native`, `safe_cli`, `guided`, `environment`, and `ide_extension` integration modes, with 18 bounded local CLI adapters and no arbitrary shell or unrestricted network-scanner wrapper.
- Easy `install.sh` workflow with optional dependency setup, release build, tests, and OpenCode/generic/none client modes.
- OpenCode 2 JSON/JSONC configuration with backups, unrelated-setting preservation, paths-with-spaces support, and invalid-configuration refusal.
- ZIION integration guide, installer/catalog tests, and GitHub upload instructions.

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
