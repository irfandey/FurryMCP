# ZIION integration

FurryMCP embeds a 143-entry catalog generated from ZIION's official documentation index and its 14 tool-category pages. The catalog preserves names, descriptions, official websites/commands, platforms, notes, source pages, executable probes, and an explicit integration boundary.

## Coverage is not arbitrary execution

| Integration | Entries | Meaning |
|---|---:|---|
| `native` | 4 | Existing FurryMCP workflows: Foundry, Solana CLI, Slither, and Mythril |
| `safe_cli` | 18 | Named, bounded, fixed-argument local source/project adapters through `ziion_run` |
| `guided` | 87 | Official details and manual workflow only; includes GUI, web/cloud/IoT, and network tools |
| `environment` | 13 | Runtimes, nodes, chain services, Docker components, and environment tooling |
| `ide_extension` | 21 | VSCodium extensions used through the IDE |
| **Total** | **143** | **Every catalog entry has an explicit status** |

> “Every ZIION tool is represented” does not mean “every tool can be executed through MCP.” FurryMCP deliberately provides no arbitrary shell, unrestricted remote scanner, transaction signer, or broadcaster.

## Discover tools

All entries:

```json
{"limit": 200}
```

through `ziion_inventory`. Filter for local adapters:

```json
{"integration": "safe_cli", "limit": 200}
```

Search by text/category:

```json
{"query": "rust", "category": "Rust Automated Tools", "limit": 50}
```

Inspect one tool and PATH health:

```json
{"tool": "echidna"}
```

through `ziion_tool_info`. Run diagnostics without executing analyzers:

```json
{"integration": "safe_cli"}
```

through `ziion_doctor`. PATH detection is not a configuration guarantee. Cargo plugin probes distinguish plugin executables from the built-in `cargo` command.

## Native workflows

| ZIION entry | Use instead of `ziion_run` |
|---|---|
| Foundry | `scaffold_poc`, `run_poc`, `foundry_test` |
| Solana-cli | Anchor localnet workflow through `run_poc`; no public deployment transactions |
| Slither | `static_analysis` or `slither_scan` |
| Mythril | `static_analysis` or `mythril_scan`, with on-chain data loading disabled |

## Eighteen bounded local adapters

| ZIION catalog entry | Adapter behavior |
|---|---|
| Manticore | Analyze one local source file |
| Solgraph | Generate a graph from one local Solidity file |
| Echidna | Fuzz one local file; optional validated contract name and test limit |
| Clippy | Cargo Clippy across targets; requires project-code acknowledgement |
| Fmt | Check Cargo formatting without changing files |
| Audit | Audit an existing `Cargo.lock` |
| Deny | Run Cargo Deny checks for a project |
| DepGraph | Generate Cargo dependency graph output |
| Geiger | Run Cargo Geiger; requires project-code acknowledgement |
| Outdated | Inspect outdated Cargo dependencies |
| Tree | Inspect normal/build/dev Cargo dependency tree |
| ErrCheck | Run ErrCheck on `./...` in a local Go project |
| Go-Geiger | Run Go-Geiger on `./...` |
| Golangci-lint | Run Golangci-lint; requires project-code acknowledgement |
| GoSec | Run GoSec on `./...` |
| Nancy | Inspect a Go project's existing `go.sum` |
| StaticCheck | Run StaticCheck on `./...` |
| Unconvert | Run Unconvert on `./...` |

Example:

```json
{
  "tool": "tree",
  "path": "/full/path/to/authorized/rust-project",
  "execute_project_code": false
}
```

Echidna example:

```json
{
  "tool": "echidna",
  "path": "/full/path/to/authorized/project/src/Vault.sol",
  "contract": "Vault",
  "runs": 10000,
  "execute_project_code": false
}
```

Clippy requires an explicit acknowledgement because compilation can execute build scripts:

```json
{
  "tool": "clippy",
  "path": "/full/path/to/authorized/rust-project",
  "execute_project_code": true
}
```

Use that acknowledgement only in a disposable VM/container without wallet keys or private credentials. FurryMCP's allowed-root confinement is not a sandbox for compiler/build code.

## Safety and network behavior

- Tool names resolve to catalog entries; arbitrary executables and flags are not accepted.
- Arguments are fixed arrays with no shell interpolation.
- Targets must resolve inside an allowed root.
- Contract/run options are validated and restricted to Echidna.
- Timeouts and combined output limits apply.
- Missing executables, nonzero exits, and timeouts remain visible evidence states.
- Output is untriaged analyzer evidence, never an automatically confirmed finding or passing PoC.
- Guided web/cloud/IoT/network tools such as Nmap are rejected by `ziion_run`.

A local path does **not** imply offline behavior. Dependency resolution, package loading, and advisory tools may contact package registries or advisory services. Apply appropriate network egress controls for confidential targets.

## Anchor naming warning

ZIION's `Anchor-cli` entry links the Terra Anchor Protocol CLI (`Anchor-Protocol/anchorcli`). It remains `guided` and is not silently mapped to Solana Anchor. Solana Anchor PoCs use FurryMCP's separate enforced-localnet workflow.

## Rebuilding or reviewing the catalog

The embedded data is `references/ziion-inventory.json`; the official entry point is recorded inside it. Review changes against the official documentation rather than guessing package names. Run:

```bash
python3 scripts/test_installer.py
cargo test --locked ziion::tests
```

The tests verify 143 entries, all integration totals, 18 unique safe adapters, the Anchor identity warning, and rejection of guided network-scanner execution.
