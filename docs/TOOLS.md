# FurryMCP tool reference

FurryMCP exposes **31 tools** over stdio. JSON below is each tool's `arguments` object. Paths are relative to the first `--allowed-root` or absolute inside any configured root. Generated files must be new and are never overwritten.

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


## 8. ZIION catalog and safe local adapters

FurryMCP embeds all **143 official ZIION documentation entries** across 14 categories. See [`ZIION.md`](ZIION.md) for the full integration matrix and [`../references/ziion-inventory.json`](../references/ziion-inventory.json) for machine-readable details.

### `ziion_inventory`

```json
{"query": "rust", "category": "rust-automated-tools", "integration": "safe_cli", "limit": 200}
```

All filters are optional. `query` searches IDs, names, descriptions, and official commands. `category` accepts a category ID or exact name. `integration` accepts `native`, `safe_cli`, `guided`, `environment`, or `ide_extension`. The result contains summaries and counts; use `ziion_tool_info` for full records.

### `ziion_tool_info`

```json
{"tool": "go-tools-gosec"}
```

Accepts an exact tool ID or case-insensitive official name. Returns official commands as documentation, platform labels, notes, source page, integration boundary, and PATH detection. It does not execute the official command strings.

### `ziion_doctor`

```json
{"category": "go-tools"}
```

Filters are the same as inventory filters except `limit`. Searches `PATH` without running the detected tools. Returns `detected`, `partially_detected`, `not_detected`, or `manual_check_required`. Detection is not proof of configuration or version compatibility.

### `ziion_run`

```json
{"tool": "go-tools-gosec", "path": "."}
```

Runs one of 18 fixed safe-CLI profiles. Echidna additionally accepts `contract` and `runs`:

```json
{"tool": "evm-fuzzers-echidna", "path": "src/Vault.sol", "contract": "Vault", "runs": 50000}
```

Clippy requires explicit acknowledgement because project compilation may execute build scripts:

```json
{"tool": "rust-tools-clippy", "path": ".", "execute_project_code": true}
```

No arbitrary flags, shell input, URLs, remote targets, signing, or broadcast options are accepted. Execution states are `not_executed`, `timed_out`, and `executed`. Process success is not a safety verdict or a passing PoC claim; triage important output and preserve failures as coverage gaps.
