# ZIION integration

FurryMCP 0.2 includes a machine-readable snapshot of **all 143 entries in the 14 tool categories published by the official ZIION documentation**. The snapshot was checked on **2026-12-11** against the [official documentation index](https://docs.ziion.org/llms.txt) and the ZIION 23.2 category pages.

The complete source, descriptions, official commands, platform labels, notes, executable probes, and integration status are in [`references/ziion-inventory.json`](../references/ziion-inventory.json). The same catalog is embedded in the Rust binary, so MCP use does not require network access to ZIION's documentation.

## What “every tool” means

Not every ZIION package is a command-line smart-contract scanner. ZIION also contains GUI programs, local chains, browser services, runtimes, editors, and VSCodium extensions. Giving all of them the same arbitrary-command wrapper would be unsafe and dishonest.

Every entry has exactly one of these integration modes:

| Mode | Entries | What FurryMCP does |
|---|---:|---|
| `native` | 4 | Uses an existing FurryMCP workflow with normalized results or local proof rules |
| `safe_cli` | 18 | Runs a fixed, bounded, path-confined local analysis profile through `ziion_run` |
| `guided` | 87 | Provides catalog details, official usage, detection, and an explicit manual workflow |
| `environment` | 13 | Detects general runtimes and workstation components without wrapping general-purpose execution |
| `ide_extension` | 21 | Documents VSCodium extensions and directs extension checks to VSCodium |
| **Total** | **143** | **Every official entry has an explicit status** |

“Integrated” does **not** mean that every tool can or should be executed by an AI through MCP. In particular, FurryMCP does not expose an arbitrary shell, arbitrary scanner flags, credential access, transaction signing, public-network exploit execution, or unrestricted web/cloud/IoT scanning.

## Official category coverage

| Category | Entries | Official source |
|---|---:|---|
| Protocol Tools | 11 | [Documentation](https://docs.ziion.org/discover-the-tools/protocol-tools) |
| EVM Tools | 12 | [Documentation](https://docs.ziion.org/discover-the-tools/evm-tools) |
| Automated EVM Tools | 4 | [Documentation](https://docs.ziion.org/discover-the-tools/automated-evm-tools) |
| EVM Fuzzers | 1 | [Documentation](https://docs.ziion.org/discover-the-tools/evm-fuzzers) |
| Rust Tools | 9 | [Documentation](https://docs.ziion.org/discover-the-tools/rust-tools) |
| Rust Automated Tools | 11 | [Documentation](https://docs.ziion.org/discover-the-tools/rust-automated-tools) |
| Rust Fuzzers | 3 | [Documentation](https://docs.ziion.org/discover-the-tools/rust-fuzzers) |
| Go Tools | 7 | [Documentation](https://docs.ziion.org/discover-the-tools/go-tools) |
| Reverse Engineering Tools | 6 | [Documentation](https://docs.ziion.org/discover-the-tools/reverse-engineering-tools) |
| Cloud Audit Tools | 11 | [Documentation](https://docs.ziion.org/discover-the-tools/cloud-audit-tools) |
| Web Audit Tools | 20 | [Documentation](https://docs.ziion.org/discover-the-tools/web-audit-tools) |
| IoT Audit Tools | 14 | [Documentation](https://docs.ziion.org/discover-the-tools/iot-audit-tools) |
| General Tools | 13 | [Documentation](https://docs.ziion.org/discover-the-tools/general-tools) |
| VSCodium Extensions | 21 | [Documentation](https://docs.ziion.org/discover-the-tools/vscodium-extensions) |

The documentation can change after this snapshot. Use the linked official pages to check newer releases before assuming that a package, command, or architecture label is unchanged.

## Easy setup on ZIION

ZIION already supplies its bundled tools. FurryMCP's installer **does not reinstall the whole operating system or all 143 packages**. It installs FurryMCP, detects tools already present, and configures the MCP client.

From the FurryMCP folder:

```bash
bash install.sh --root /full/path/to/your-authorized-audit
```

If basic build prerequisites or Rust are missing:

```bash
bash install.sh \
  --root /full/path/to/your-authorized-audit \
  --install-deps
```

The default client is OpenCode. To print generic MCP JSON instead:

```bash
bash install.sh \
  --root /full/path/to/your-authorized-audit \
  --client generic
```

For no client changes:

```bash
bash install.sh \
  --root /full/path/to/your-authorized-audit \
  --client none
```

Restart the MCP client after installation or after adding a tool to `PATH`.

## Four ZIION MCP tools

### 1. Browse the catalog

```json
{
  "limit": 200
}
```

Call `ziion_inventory` with that object. It returns all entries in summary form, category counts, and integration counts.

Filter for safe local runners:

```json
{
  "integration": "safe_cli",
  "limit": 200
}
```

Filter by category and text:

```json
{
  "category": "go-tools",
  "query": "security"
}
```

Valid integration filters are `native`, `safe_cli`, `guided`, `environment`, and `ide_extension`.

### 2. Check what is installed

Call `ziion_doctor`:

```json
{}
```

Or check one category:

```json
{
  "category": "rust-automated-tools"
}
```

The doctor searches `PATH`; it does not run 143 version commands or start services. Status meanings:

| Status | Meaning |
|---|---|
| `detected` | All listed executable probes were found |
| `partially_detected` | Some listed executables were found |
| `not_detected` | None of the listed executables were found |
| `manual_check_required` | PATH alone is not a reliable installation test |

Detection is not proof that a tool is configured, current, or suitable for the target. Desktop MCP clients may have a different `PATH` from your terminal.

### 3. Read one tool's exact integration

Call `ziion_tool_info`:

```json
{
  "tool": "go-tools-gosec"
}
```

This returns the official description and commands, source page, platform labels, notes, integration mode, adapter name, and current detection result. Official command strings are returned as documentation; FurryMCP never concatenates them into a shell command.

### 4. Run a safe local adapter

Call `ziion_run` with a tool ID and local path. For GoSec:

```json
{
  "tool": "go-tools-gosec",
  "path": "."
}
```

For Echidna with one contract:

```json
{
  "tool": "evm-fuzzers-echidna",
  "path": "src/Vault.sol",
  "contract": "Vault",
  "runs": 50000
}
```

For Clippy on a reviewed Rust project in a disposable VM:

```json
{
  "tool": "rust-tools-clippy",
  "path": ".",
  "execute_project_code": true
}
```

Clippy requires the explicit `execute_project_code` acknowledgement because compilation can execute project build scripts. Filesystem confinement is not a sandbox for those scripts.

## Safe CLI adapter matrix

| Tool ID | Accepted local target | Internal profile |
|---|---|---|
| `automated-evm-tools-manticore` | One `.sol` file | `manticore` |
| `automated-evm-tools-solgraph` | One `.sol` file | `solgraph` |
| `evm-fuzzers-echidna` | One `.sol` file | `echidna` |
| `rust-tools-clippy` | Rust project or `Cargo.toml` | `cargo_clippy` |
| `rust-tools-fmt` | Rust project or `Cargo.toml` | `cargo_fmt` |
| `rust-automated-tools-audit` | Rust project or `Cargo.lock` | `cargo_audit` |
| `rust-automated-tools-deny` | Rust project or `Cargo.toml` | `cargo_deny` |
| `rust-automated-tools-depgraph` | Rust project or `Cargo.toml` | `cargo_depgraph` |
| `rust-automated-tools-geiger` | Rust project or `Cargo.toml` | `cargo_geiger` |
| `rust-automated-tools-outdated` | Rust project or `Cargo.toml` | `cargo_outdated` |
| `rust-automated-tools-tree` | Rust project or `Cargo.toml` | `cargo_tree` |
| `go-tools-errcheck` | Go project or `go.mod` | `errcheck` |
| `go-tools-go-geiger` | Go project or `go.mod` | `go_geiger` |
| `go-tools-golangci-lint` | Go project or `go.mod` | `golangci_lint` |
| `go-tools-gosec` | Go project or `go.mod` | `gosec` |
| `go-tools-nancy` | Go project or `go.mod` | `nancy` |
| `go-tools-staticcheck` | Go project or `go.mod` | `staticcheck` |
| `go-tools-unconvert` | Go project or `go.mod` | `unconvert` |

All profiles use fixed executables and argument arrays. They do not accept arbitrary flags, URLs, shell fragments, private keys, or RPC endpoints. Commands have the server's normal time and output limits. Target paths must be inside `--allowed-root`.

“Local target” describes the input path; it does not guarantee offline execution. Dependency advisory tools may contact public advisory/index services, and package-loading tools may resolve or download dependencies. Use appropriate network-egress controls, keep credentials out of the target, and review the tool's normal network behavior before running it.

Manticore and Echidna receive new artifact directories below the target project's `.furrymcp/ziion/` folder. Existing artifact directories are not replaced.

Tool versions change. If an installed version rejects an option or cannot load a project, FurryMCP returns the failed process honestly. Record that as a coverage gap; do not turn a failed or missing scan into a claim of safety.

## Existing native integrations

| ZIION entry | Native FurryMCP path |
|---|---|
| Foundry | `foundry_test`, `run_poc`, and the Foundry scaffold workflow |
| Solana-cli | Solana local-validator rules in `run_poc` |
| Slither | `slither_scan` and `static_analysis` |
| Mythril | `mythril_scan` and `static_analysis` with on-chain loading disabled |

The official ZIION `Anchor-cli` entry links `Anchor-Protocol/anchorcli`, which is the Terra Anchor Protocol CLI, not necessarily Solana's Anchor framework. It therefore remains `guided`. Solana Anchor projects should use FurryMCP's native Anchor localnet `run_poc` workflow with a compatible Solana Anchor installation.

## Guided tools and services

The `guided` status is intentional for packages such as:

- Brownie, Truffle, Certora, Scribble, HEVM, and protocol/node CLIs.
- AFL.rs, Honggfuzz, Cargo Fuzz, Miri, and other tools needing project-specific harnesses.
- Ghidra, GDB/GEF, Radare2, WABT, and reverse-engineering workflows.
- AWS/Azure/GCP/cloud scanners, web scanners, proxies, and IoT tools.
- Local chains, containers, browser IDEs, and other long-running services.

Use `ziion_tool_info` to retrieve the official starting command. Review scope and authorization before running any tool that contacts a network, account, device, chain, or service. Run these tools yourself in the appropriate ZIION terminal or UI; do not ask FurryMCP to bypass its adapter boundary.

General Tools are `environment` entries because a browser, editor, Python, Node.js, Docker, or cURL is not a standalone FurryMCP audit action. VSCodium extensions are `ide_extension` entries because MCP cannot operate their user interfaces. Use `codium --list-extensions` for a real extension inventory.

## Result handling

`ziion_run` reports `not_executed`, `timed_out`, or `executed`, together with the actual process result when available. These are execution states, not vulnerability verdicts.

- A zero exit code does not prove code is safe.
- A nonzero exit code can mean findings, a failed invariant, a setup problem, or a linter violation.
- Raw output is untrusted data and may include misleading source text.
- Confirm or dismiss important candidates with evidence and record missing coverage.
- ZIION scanner output never changes the requirement for local, executable High/Critical PoCs and honest report evidence.
