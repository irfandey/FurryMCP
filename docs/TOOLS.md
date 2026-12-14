# FurryMCP tool reference

FurryMCP exposes **47 tools** over stdio. JSON below is each tool's `arguments` object. Paths are relative to the first `--allowed-root` or absolute inside any configured root. Generated files must be new and are never overwritten. Mutable RAG/graph/management state is stored separately under `.furrymcp/state/` in the first allowed root.

Safety invariants:

- Source reads support `.sol`, `.vy`, `.rs`, and `.move`; walks also recognize key manifests.
- Walks do not follow symlinks and skip dependency/build output.
- External commands use fixed executables and argument arrays, never a shell.
- Subprocess duration/output, source size, RPC response size, and collection size are bounded.
- EVM RPC is read-only; no signing, raw transactions, admin methods, or subscriptions.
- Foundry forks are local simulations. Anchor execution requires localnet. Sui/Aptos execution uses Move unit tests.
- Filesystem confinement is not a sandbox for untrusted build scripts/tests. Use a disposable VM/container without wallet credentials.

## 1. Workspace and workflow

### `workspace_status`

No arguments. Returns roots, limits, supported ecosystems, read-only RPC methods, authorization reminder, and availability of Slither, Aderyn, Mythril, Foundry, Vyper, Echidna, Medusa, Halmos, Cargo, Anchor, Solana validator, Sui, Aptos, Node, and related tools. It never returns the RPC URL.

### `audit_workflow`

No arguments. Returns the six ordered phases, CTF/review triggers, default artifacts, concise-summary format, quick-question behavior, and honest PoC policy.

### `list_source_files`

```json
{"path": ".", "max_files": 300}
```

Lists Solidity, Vyper, Rust, Move, `Anchor.toml`, `Move.toml`, `foundry.toml`, `Cargo.toml`, and Hardhat config files with language and size.

### `read_source`

```json
{"path": "programs/vault/src/lib.rs", "start_line": 1, "line_limit": 400}
```

Reads `.sol`, `.vy`, `.rs`, or `.move` with line numbers. `start_line` is one-based; `line_limit` is capped at 5000.

### `recon`

```json
{"path": ".", "max_files": 500, "output_path": "recon.md"}
```

`output_path` is optional. Detects ecosystems and returns per-file nSLOC, entry points, privilege/account patterns, risky-pattern leads with OWASP 2026 hints, skipped files, truncation, and coverage gaps. This is lexical prioritization, not proof.

Standalone equivalent:

```bash
node scripts/recon.js /path/to/repo > recon.md
```

## 2. Solidity source and heuristics

### `list_solidity_files`

```json
{"path": "src", "max_files": 200}
```

Compatibility tool equivalent to Solidity-only source enumeration.

### `read_solidity`

```json
{"path": "src/Vault.sol", "start_line": 1, "line_limit": 400}
```

Solidity-only compatibility reader. Use `read_source` for other ecosystems.

### `solidity_scan`

```json
{"path": "src", "max_files": 200}
```

Returns built-in heuristic leads with file, line, snippet, severity, confidence, explanation, and remediation. Comments/strings are sanitized for code rules while preserving offsets.

| ID | Signal |
|---|---|
| WA001 | `tx.origin` dependency |
| WA002 | Delegatecall |
| WA003 | Selfdestruct |
| WA004 | Low-level `.call` |
| WA005 | Floating compiler pragma |
| WA006 | Block timestamp dependency |
| WA007 | Inline assembly |
| WA008 | `ecrecover` usage |
| WA009 | `abi.encodePacked` usage |
| WA010 | Possible hardcoded secret; source line redacted |

These are unconfirmed leads. `WA010` intentionally checks raw source because secrets in comments still matter.

### `solidity_outline`

```json
{"path": "src", "max_files": 200}
```

Extracts contracts/interfaces/libraries, inheritance, named/special functions, parameters, visibility, mutability, and attributes. Verify unusual syntax with the actual compiler.

## 3. Static analysis and mandatory triage

### `static_analysis`

```json
{"path": ".", "analyzers": ["slither", "aderyn", "mythril"]}
```

`analyzers` may contain one to three entries; an omitted/empty list selects all three. Runs sequentially so a missing/failing analyzer does not block the others. Returns per-analyzer process/error/recovery information plus normalized candidates:

```text
candidate_id, analyzer, detector, title, severity, confidence,
file, line, description, swc_id, suggested_owasp
```

Candidates are not confirmed vulnerabilities. Aderyn supports an existing historical installation only because it is retired upstream. Mythril uses `--no-onchain-data`, bounded execution time, and two transactions. Timeouts and compilation failures remain visible.

### `slither_scan`, `aderyn_scan`, `mythril_scan`

```json
{"path": "."}
```

Single-analyzer convenience wrappers returning the same normalized report shape as `static_analysis`.

Equivalent process invocations:

```text
slither <canonical-target> --json -
aderyn <canonical-target> --stdout --output report.json --no-snippets --skip-update-check
myth analyze <canonical-target> --outform json --no-onchain-data --execution-timeout <bounded-seconds> --transaction-count 2
```

### `triage_findings`

```json
{
  "findings": [
    {
      "candidate_id": "SA-001",
      "source": "slither",
      "title": "Reentrancy in withdraw",
      "severity": "High",
      "location": "src/Vault.sol:42",
      "status": "confirmed",
      "reason": "The attacker callback re-enters before debt is reduced and can withdraw twice.",
      "owasp": ["SC08:2026"],
      "poc": "test/poc/f_001.t.sol"
    },
    {
      "candidate_id": "SA-002",
      "source": "aderyn",
      "title": "Floating pragma",
      "severity": "Medium",
      "location": "src/Vault.sol:1",
      "status": "dismissed",
      "reason": "Deployment metadata pins the compiler and no security impact was identified.",
      "owasp": []
    }
  ],
  "output_path": "triage.md"
}
```

Status must be `confirmed` or `dismissed`; pending Medium/High/Critical items are rejected. Reasons must be substantive single lines. Confirmed Critical/High/Medium IDs appear in `poc_required`. `output_path` is optional.

## 4. Manual playbooks and coverage

### `vulnerability_playbook`

```json
{"class": "flash-loan", "ecosystem": "evm"}
```

Both fields are optional; omitting `class` returns all matching classes. IDs/aliases cover:

- `reentrancy`
- `access-control`
- `oracle-manipulation` / `oracle`
- `flash-loan-amplification` / `flash-loan`
- `rounding-precision` / `rounding`
- `erc4626-inflation` / `erc4626`
- `signature-replay`
- `proxy-upgrade` / `proxy`
- `solana-signer-owner` / `missing-signer`
- `solana-pda-account-confusion` / `pda`
- `move-object-capability` / `move-capability`

Each playbook contains root cause, hunt steps, invariants, PoC requirements, dismissal/downgrade criteria, ecosystems, and official OWASP 2026 IDs.

### `owasp_coverage`

```json
{
  "reviewed_ids": ["SC08:2026"],
  "evidence": ["SC08:2026 = Tested nested withdrawal locally; trace and negative control recorded"]
}
```

Returns all ten official 2026 categories and their required checks. An ID without both review marking and evidence remains `gap`. Optional SCWE mappings are reviewer-supplied in reports, never invented automatically.

### `audit_checklist`

No arguments. Returns 15 categories covering EVM/DeFi, Solana, Move, Web3, and protocol invariants with checks and allowed statuses. Use these as running evidence, not a claim that every item was reviewed.

## 5. PoC generation and local execution

### `scaffold_poc`

```json
{
  "ecosystem": "foundry",
  "project_path": ".",
  "finding_id": "F-001",
  "title": "Reentrant withdrawal",
  "severity": "High",
  "output_path": "test/poc/f_001.t.sol"
}
```

Ecosystem aliases: `foundry`/`forge`/`evm`/`solidity`, `anchor`/`solana`, `sui`, and `aptos`. `output_path` is optional. Defaults:

| Ecosystem | Default |
|---|---|
| Foundry | `test/poc/<finding>.t.sol` |
| Anchor | `tests/poc/<finding>.ts` |
| Sui/Aptos | `tests/<finding>.move` |

Returns `not_executed`, `adaptation_required: true`, and an exact command. Foundry tests deliberately revert, Anchor tests deliberately throw, and Move tests deliberately abort until adapted.

### `run_poc`

Foundry local/fork example:

```json
{
  "ecosystem": "foundry",
  "project_path": ".",
  "poc_path": "test/poc/f_001.t.sol",
  "match_test": "test_f_001_reentrant_withdrawal",
  "use_configured_fork": true,
  "fork_block_number": 12345678
}
```

Use `fork_url` instead of `use_configured_fork` for an explicit HTTP(S) endpoint. Configured fork use defaults to false. RPC arguments are redacted in returned process metadata.

Anchor:

```json
{"ecosystem": "anchor", "project_path": ".", "poc_path": "tests/poc/f_001.ts"}
```

Sui/Aptos:

```json
{"ecosystem": "sui", "project_path": ".", "match_test": "test_f_001"}
```

Returns `executed_passed`, `executed_failed`, or `not_executed` plus process output and exact command. `executed_passed` only describes the process exit; auditors must still verify meaningful assertions.

### `foundry_test`

```json
{"path": ".", "match_contract": "VaultTest", "match_test": "testWithdraw", "fuzz_runs": 10000}
```

Compatibility runner for existing local Forge tests. Filters are optional; fuzz runs are 1–1,000,000. This tool does not configure a fork. Use `run_poc` for PoC evidence and fork controls.

## 6. Severity and reporting

### `assess_severity`

```json
{
  "in_scope": true,
  "known_or_acknowledged_issue": false,
  "direct_protocol_or_user_loss": true,
  "permanent_freeze_takeover_or_insolvency": false,
  "temporary_liveness_or_bounded_griefing": false,
  "requires_only_unprivileged_attacker": true,
  "has_speculative_external_preconditions": false,
  "poc_status": "executed",
  "impact": "An attacker can withdraw 10 ETH from the vault",
  "likelihood_and_preconditions": "Permissionless call with no special timing"
}
```

Returns eligibility, a conservative starting point, evidence confidence, and downgrade/invalidation checks. It is not a platform verdict.

### `create_audit_report`

Writes `audit-report.md` by default and never overwrites. Required top-level fields:

```text
target, platform, commit_or_deployment, authorization,
known_issues_reviewed, executive_summary
```

`platform`: `immunefi`, `sherlock`, `cantina`, `hackenproof`, `code4rena_legacy`, or `generic`.

Optional arrays/objects: `program_url`, `scope`, `out_of_scope`, `findings`, `triage_markdown`, `checklist`, `coverage_gaps`, `unexplored_leads`, `output_path`.

Each finding requires:

```text
id, title, severity, root_cause, impact, affected_location,
validity_statement, severity_rationale, reproduction_steps, recommendation
```

Optional finding evidence: `preconditions`, `poc`, `language`, `affected_code`, `fix_diff`, `references`, `owasp`, `scwe`, `disputed`.

PoC object:

```json
{
  "path": "test/poc/f_001.t.sol",
  "status": "not_executed",
  "command": "forge test --root . --match-path test/poc/f_001.t.sol -vvvv",
  "not_executed_reason": "Forge is unavailable in this environment",
  "profit_and_loss": "Not measured"
}
```

Critical/High and disputed Medium findings require a PoC object and cannot use `not_required`. `executed` requires `observed_result`; `not_executed` requires `not_executed_reason`. The tool returns output path, concise chat summary, platform guidance, and automatic coverage gaps. See the complete example in `README.md`.

### `create_report_template`

Legacy single-finding Markdown renderer:

```json
{
  "title": "Incorrect withdrawal accounting",
  "target": "Example protocol, Vault.sol, commit abc123, local validation",
  "severity": "High",
  "summary": "Explain the root cause and vulnerable state transition.",
  "impact": "State concrete loss, liveness, or integrity impact with preconditions.",
  "reproduction_steps": ["Run the minimal local regression test."],
  "recommendation": "Update accounting atomically and add invariant tests.",
  "affected_code": "function withdraw() external { /* minimal excerpt */ }",
  "references": ["https://example.invalid/program-policy"]
}
```

Returns Markdown directly. Use `create_audit_report` for full audits.

## 7. Read-only EVM utilities

### `evm_rpc`

```json
{"method": "eth_getCode", "params": ["0x0000000000000000000000000000000000000000", "latest"]}
```

`rpc_url` is optional with `FURRYMCP_RPC_URL` or `--rpc-url`. Parameters must be a JSON array. Allowlist:

```text
eth_blockNumber                  eth_call
eth_chainId                      eth_estimateGas
eth_feeHistory                   eth_getBalance
eth_getBlockByHash               eth_getBlockByNumber
eth_getCode                      eth_getLogs
eth_getProof                     eth_getStorageAt
eth_getTransactionByHash         eth_getTransactionCount
eth_getTransactionReceipt        eth_maxPriorityFeePerGas
eth_syncing                      net_version
web3_clientVersion
```

All other methods, including signing, sending raw transactions, admin, and subscriptions, are rejected.

### `inspect_contract`

```json
{"address": "0x0000000000000000000000000000000000000000", "block": "latest"}
```

Returns chain ID, runtime code size, balance, and EIP-1967 implementation/admin/beacon slots through parallel read-only calls. Non-empty slots are clues, not proof of a proxy.

### `evm_disassemble`

```json
{"bytecode": "0x5f63a9059cbbf100", "max_instructions": 2000}
```

Accepts at most 100,000 bytes and returns at most 10,000 instructions. `push4_selectors` contains literal PUSH4 values that may include non-selector constants.

### `evm_selector`

```json
{"signature": "transfer(address,uint256)"}
```

Returns `0xa9059cbb` and the full Keccak-256 digest. For an event signature, the full digest is the event topic. Canonical signatures contain no whitespace.

## 8. ZIION catalog and bounded local adapters

The catalog has 143 entries from ZIION's official documentation index and 14 category pages. Every entry has one integration mode: 4 `native`, 18 `safe_cli`, 87 `guided`, 13 `environment`, and 21 `ide_extension`. Catalog coverage does not mean arbitrary execution. See `docs/ZIION.md` for all adapter behaviors and safety notes.

### `ziion_inventory`

```json
{"query": "rust", "category": "Rust Automated Tools", "integration": "safe_cli", "limit": 50}
```

All fields are optional. `query` searches ID, name, category, and description case-insensitively. `category` must match exactly after case folding. `integration` is one of the five modes above. `limit` defaults to 50 and is capped at 200. Returns official details, source pages, executable probes, integration boundaries, match totals, and truncation.

### `ziion_tool_info`

```json
{"tool": "tree"}
```

Accepts a ZIION tool ID or exact name. Returns official details, PATH health, any native FurryMCP workflow, and the execution boundary. PATH detection does not prove correct configuration.

### `ziion_doctor`

```json
{"integration": "safe_cli"}
```

Accepts the same optional `query`, `category`, and `integration` filters as inventory. Checks executable detection without running analyzers or changing the host. Cargo plugin probes check the plugin executable rather than assuming base `cargo` provides the plugin.

### `ziion_run`

```json
{
  "tool": "tree",
  "path": ".",
  "execute_project_code": false
}
```

Runs only one of the 18 named `safe_cli` adapters with fixed arguments and allowed-root confinement. `contract` and `runs` are optional and accepted only for Echidna; `runs` is 1–1,000,000. Profiles that may execute project build code require `execute_project_code: true`; use that acknowledgement only in disposable isolation without credentials.

The adapters are Manticore, Solgraph, Echidna, Clippy, Fmt, Audit, Deny, DepGraph, Geiger, Outdated, Tree, ErrCheck, Go-Geiger, Golangci-lint, GoSec, Nancy, StaticCheck, and Unconvert. Rust project adapters require `Cargo.toml`; Go adapters require a project directory. Missing executables and nonzero exits remain explicit results. Guided tools such as Nmap are rejected.

A local target does not guarantee offline behavior: dependency and advisory tools may use networks. Apply suitable egress controls for confidential targets.

## 9. Cited local retrieval (RAG)

These tools provide retrieval for the connected agent's generation. They use local BM25-style lexical ranking, not embeddings, and make no external AI or vector-database calls. State is plain JSON under `.furrymcp/state/` in the first allowed root; it is not encrypted.

### `knowledge_ingest`

```json
{"path": ".", "max_files": 100}
```

Ingests a UTF-8 file or directory. `max_files` defaults to 100 and is capped at 500. Supported extensions are `.sol`, `.vy`, `.rs`, `.move`, `.md`, `.markdown`, `.txt`, `.json`, `.jsonl`, `.toml`, `.yaml`, and `.yml`. Walks skip state, dependencies, caches, and build output and do not follow symlinks. Extract PDF/DOCX content to reviewed UTF-8 text first.

Chunks are at most 5,000 bytes and 80 lines, with exact one-based line ranges. Returns source/chunk IDs, content hashes, current/unchanged status, skipped files, truncation, and archive/prune accounting. Unchanged files are skipped. After changes, referenced old chunks become archived; unreferenced obsolete chunks are pruned. Direct search uses current chunks only.

Obvious labeled private keys, mnemonics, PEM private keys, and URL password credentials are rejected, but this is not complete secret detection. Never ingest secrets.

### `knowledge_search`

```json
{
  "query": "withdrawal reentrancy scope known issue",
  "limit": 8,
  "path_prefix": "src/",
  "graph_expansion": true,
  "graph_depth": 1,
  "max_chunk_chars": 2400
}
```

`query` is required. `limit` defaults to 8 and accepts 1–50 direct results. `path_prefix` is optional. Graph expansion defaults to true; depth defaults to 1 and accepts 1–2. The excerpt bound defaults to 2,400 and accepts 200–5,000. Results include exact path/lines, source/chunk IDs, hashes, lexical score, current/archived status, excerpt truncation, optional graph context, and a citation contract for the agent.

### `knowledge_fetch`

```json
{"chunk_ids": ["chunk:PASTE_REAL_ID_FROM_SEARCH"]}
```

Fetches up to 20 complete chunks by exact ID. Archived chunks remain available when retained for provenance and are marked `archived: true`. The placeholder above is not a real citation.

### `knowledge_status`

No arguments. Returns schema/revision, state location and limits, current source/chunk counts, archived evidence, graph and management counts, and privacy warnings. Corrupt or unsupported state is rejected rather than overwritten.

For the generation contract and re-ingestion examples, see `docs/AGENT_MEMORY.md`.

## 10. Provenance-aware knowledge graph

Provenance entries support optional `source_id`, `chunk_id`, `reference`, and `note` fields. A chunk must exist; archived chunks are clearly historical. Missing provenance remains a reviewer assertion, not an automatically verified fact.

### `graph_update`

```json
{
  "nodes": [
    {
      "id": "asset:vault",
      "kind": "asset",
      "label": "Vault withdrawal",
      "summary": "Withdrawal path selected for manual review",
      "properties": {"commit": "REVIEWED_COMMIT"},
      "provenance": [{"reference": "Reviewer source map at REVIEWED_COMMIT"}],
      "status": "current"
    },
    {
      "id": "reference:inv-001",
      "kind": "reference",
      "label": "Withdrawal solvency invariant",
      "summary": "Withdrawals cannot exceed entitled assets",
      "provenance": [{"reference": "Internal reviewed invariant INV-001"}]
    }
  ],
  "edges": [
    {
      "source": "asset:vault",
      "target": "reference:inv-001",
      "kind": "references",
      "note": "Manual review relationship",
      "provenance": [{"reference": "Reviewer note at REVIEWED_COMMIT"}]
    }
  ]
}
```

Atomically upserts up to 200 nodes and 400 edges. Edge IDs are optional; otherwise a stable ID is derived from source, target, and kind. Endpoints must exist in state or the same update. Self-edges are rejected. `source:` nodes are reserved for `knowledge_ingest`.

Node kinds: `agent`, `asset`, `contract`, `evidence`, `exclusion`, `finding`, `function`, `handoff`, `known_issue`, `poc`, `program`, `reference`, `report`, `scope`, `source`, `task`, `tool`, `other`.

Edge kinds: `affects`, `blocks`, `contains`, `depends_on`, `derived_from`, `disproves`, `duplicates`, `excludes`, `handoff_to`, `mitigates`, `owns`, `proves`, `references`, `related_to`, `reports`, `supports`.

### `graph_query`

```json
{"id": "asset:vault", "depth": 2, "limit": 50}
```

With `id`, traverses bounded neighbors and relationships. Depth defaults to 1 and accepts 1–3; limit defaults to 50 and accepts 1–200 nodes. Without `id`, optional `kind` and case-insensitive `query` filter the node list. Returns provenance with every node/edge.

### `graph_path`

```json
{
  "source": "finding:F-001",
  "target": "asset:vault",
  "max_depth": 6,
  "directed": false
}
```

Finds a bounded shortest path and returns all nodes/edges for inspection. `max_depth` defaults to 6 and accepts 1–8. `directed` defaults to false. No returned path means no path in the recorded bounded graph, not proof that no relationship exists.

## 11. Program, task, finding, and handoff management

Management upserts also synchronize their corresponding graph nodes/edges. They use the same locked, atomically replaced local state as retrieval. Upserting a full record replaces its current mutable fields; reread state before updating from an agent's old snapshot.

### `program_upsert`

```json
{
  "id": "program:example",
  "name": "Example private program",
  "platform": "generic",
  "url": "https://example.com/program",
  "authorization": "Authorized only under the current private rules reviewed on 2026-12-13.",
  "authorization_confirmed": true,
  "status": "active",
  "scope": [
    {
      "id": "reviewed-source",
      "kind": "repository",
      "locator": "https://github.com/example/vault/tree/REVIEWED_COMMIT",
      "status": "in_scope",
      "provenance": [{"reference": "Current program scope page"}]
    }
  ],
  "known_issues": [],
  "known_issues_reviewed": true,
  "notes": "Local source review and local PoCs only. Recheck rules before submission."
}
```

Program status is `draft`, `active`, `paused`, or `completed`. Active requires confirmed authorization, reviewed known issues, and at least one exact `in_scope` item. Scope kinds are `asset`, `repository`, `contract`, `account`, `object`, `url`, and `other`; statuses are `in_scope`, `out_of_scope`, `conditional`, and `known_issue`. Conditional scope requires `conditions`.

Each known issue has `id`, `title`, `reason`, optional `locator`, and optional `references`. FurryMCP records the reviewer's authorization statement; it cannot independently verify legal permission. URLs containing password credentials are rejected.

### `program_status`

```json
{"program_id": "program:example", "asset": "0xREVIEWED_ADDRESS"}
```

`program_id` can be omitted only when exactly one program exists. `asset` is optional. Returns authorization/review gates, scope, known issues, task/finding summaries, next actions, and exact-locator classification: `in_scope`, `out_of_scope`, `conditional`, `known_issue`, `conflicting_scope_entries`, or `unknown_not_listed`. Unknown is never authorization.

### `task_upsert`

```json
{
  "id": "task:withdrawal-review",
  "program_id": "program:example",
  "title": "Review withdrawal accounting and callbacks",
  "phase": "manual_hunting",
  "status": "backlog",
  "priority": "high",
  "depends_on": ["task:scope-recon"],
  "assigned_agent": "reviewer-a",
  "next_action": "Trace every withdrawal state change and external call; cite each reviewed path.",
  "notes": "Dismiss only with concrete evidence."
}
```

Statuses: `backlog`, `in_progress`, `blocked`, `done`, `cancelled`. Phases: `scope_recon`, `static_triage`, `manual_hunting`, `poc_validation`, `severity_validity`, `private_reporting`, `other`. Priorities: `low`, `medium`, `high`, `critical`.

Dependencies must exist in the same program. Cycles and cross-program task moves are rejected. A task cannot become `done` before every dependency is done.

### `task_list`

```json
{
  "program_id": "program:example",
  "status": "backlog",
  "assigned_agent": "reviewer-a",
  "ready_only": true,
  "limit": 50
}
```

All fields are optional. `ready_only` returns unblocked backlog tasks. Limit defaults to 100 and accepts 1–200. Returns computed `blocked_by`, ready next actions, match totals, and truncation.

### `finding_upsert`

```json
{
  "program_id": "program:example",
  "lifecycle": "confirmed",
  "triage_reason": "Manual review confirmed the stale-accounting path; local impact validation is still pending.",
  "finding": {
    "id": "finding:F-001",
    "title": "Withdrawal uses stale accounting",
    "severity": "High",
    "root_cause": "Explain the exact vulnerable state transition after reviewing the code.",
    "impact": "State the concrete loss or invariant violation and its preconditions.",
    "affected_location": "src/Vault.sol:42",
    "validity_statement": "The reviewed commit is explicitly in scope and this is not a recorded known issue.",
    "severity_rationale": "Potential direct loss by an unprivileged caller; severity remains provisional until local impact proof.",
    "preconditions": ["List realistic preconditions."],
    "reproduction_steps": ["Adapt and run the local PoC with an unprivileged attacker."],
    "poc": {
      "path": "test/poc/f_001.t.sol",
      "status": "not_executed",
      "command": "forge test --match-path test/poc/f_001.t.sol -vvvv",
      "not_executed_reason": "The scaffold has not yet been adapted and executed locally.",
      "profit_and_loss": "Not measured; no execution has occurred."
    },
    "recommendation": "Update accounting before external interaction and add regression/invariant tests.",
    "language": "solidity",
    "references": ["Current program scope URL"],
    "owasp": ["SC08:2026"],
    "disputed": false
  }
}
```

The `finding` object is exactly the `FindingInput`/`PocEvidence` schema used by `create_audit_report`; see section 6 for all optional fields. Lifecycle is `lead`, `confirmed`, `dismissed`, `submitted`, `resolved`, `duplicate`, `out_of_scope`, or `known_issue`. Non-lead states need a substantive triage reason. Findings cannot move between programs. `submitted` and `resolved` are rejected while authorization or submission gaps remain.

The example is deliberately `not_executed` and is not submission-ready. Never paste illustrative impact or output into a real finding without reviewing and observing it.

### `finding_add_evidence`

```json
{
  "id": "evidence:F-001-poc",
  "finding_id": "finding:F-001",
  "kind": "local_poc",
  "path": "test/poc/f_001.t.sol",
  "execution_status": "not_executed",
  "command": "forge test --match-path test/poc/f_001.t.sol -vvvv",
  "not_executed_reason": "Forge is unavailable in this isolated environment.",
  "notes": "Adapted PoC awaits local execution; no passing claim is made.",
  "provenance": [{"reference": "Local PoC file at REVIEWED_COMMIT"}]
}
```

Evidence kinds: `source_review`, `static_analysis`, `local_poc`, `balance_trace`, `negative_control`, `external_reference`, `other`. Execution statuses: `executed_passed`, `executed_failed`, `not_executed`, `not_required`. Local-PoC evidence requires `path`; executed evidence requires exact `command` and real `observed_result`; unexecuted evidence requires `not_executed_reason`. IDs are optional and generated when omitted.

Appending evidence never changes `FindingInput.poc`. Update the finding separately only with the exact observed report status.

### `finding_list`

```json
{
  "program_id": "program:example",
  "lifecycle": "confirmed",
  "severity": "High",
  "submission_ready_only": false,
  "limit": 100
}
```

All fields are optional. Limit accepts 1–200 and defaults to 100. Returns managed findings, evidence, `submission_gaps`, and `report_findings` compatible with `create_audit_report`.

Submission readiness requires an active authorized program with known issues reviewed, eligible lifecycle, valid report schema, and—for Critical/High/disputed Medium—both an `executed` report PoC and matching `executed_passed` `local_poc` evidence. Unexecuted and failed work remains visible rather than being silently discarded.

### `handoff_save`

```json
{
  "id": "handoff:reviewer-a-001",
  "program_id": "program:example",
  "from_agent": "reviewer-a",
  "to_agent": "reviewer-b",
  "summary": "Scope and source map complete; withdrawal review is in progress.",
  "completed": ["Checked current scope and known issues", "Triaged analyzer output"],
  "next_actions": ["Complete task:withdrawal-review", "Run the adapted PoC locally"],
  "open_questions": ["Can a callback observe stale accounting during withdrawal?"],
  "task_ids": ["task:withdrawal-review"],
  "finding_ids": ["finding:F-001"],
  "provenance": [{"reference": "Private reviewer notes at REVIEWED_COMMIT"}]
}
```

Task and finding IDs must exist in the same program. Arrays of completed work, next actions, open questions, and provenance make the next session resumable without relying on chat history.

### `handoff_resume`

```json
{"program_id": "program:example"}
```

Use `handoff_id` for an exact handoff, or `program_id` for its latest handoff. With no handoff, a current program resume packet is still produced when the program can be selected. Returns authorization gaps, open/ready tasks, finding PoC/submission gaps, cited current/archived chunks, and graph counts. Recheck current program rules after every long pause.
