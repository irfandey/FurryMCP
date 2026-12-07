<div align="center">
  <h1>🦊 FurryMCP</h1>
  
  <img width="1254" height="1254" alt="FurryMCP Lavender Wolf Mascot Logo" src="https://github.com/user-attachments/assets/27c80e51-c79c-4e6f-9989-7b9436041a0e" />

  <p><strong>A multichain Rust MCP server for provable Web3 security findings—not a lint-warning generator.</strong></p>
  <p>Scope softly. Hunt carefully. Prove locally. Report honestly.</p>
  <pre>
       /\_/\
    ╭─( o.o )─╮   27 MCP tools
    │  > ^ <   │   6 audit phases
    ╰──────────╯   1 evidence-driven workflow
  </pre>
  <p>
    <a href="https://www.rust-lang.org/"><img alt="Rust 1.89+" src="https://img.shields.io/badge/Rust-1.89%2B-dea584?logo=rust&logoColor=white"></a>
    <a href="docs/TOOLS.md"><img alt="27 MCP tools" src="https://img.shields.io/badge/MCP-27_tools-ff8fab"></a>
    <a href="#3-the-six-phase-workflow"><img alt="6 audit phases" src="https://img.shields.io/badge/Workflow-6_phases-c8b6ff"></a>
    <a href="references/owasp-sc-top10.md"><img alt="OWASP 2026" src="https://img.shields.io/badge/OWASP-SC_Top_10_2026-9bf6ff"></a>
    <a href="#8-poc-walkthroughs-by-ecosystem"><img alt="Local PoCs only" src="https://img.shields.io/badge/PoCs-local_%26_pinned_fork_only-a0c4ff"></a>
    <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/License-MIT-bdb2ff"></a>
  </p>
  <p>
    <a href="#4-choose-your-adventure">🗺️ Choose your path</a> ·
    <a href="#5-quick-start-from-zero">🚀 Quick start</a> ·
    <a href="#6-connect-an-mcp-client">🔌 Connect a client</a> ·
    <a href="#7-your-first-full-audit">🔎 First audit</a> ·
    <a href="#14-troubleshooting">🛠️ Troubleshooting</a>
  </p>
</div>

FurryMCP gives an MCP-compatible AI assistant **27 evidence-driven tools** for authorized smart-contract audits, Web3 penetration tests, bug bounties, audit contests, CTFs, and coordinated disclosure. It covers EVM/Solidity, Vyper, Solana Anchor/native Rust, Sui Move, and Aptos Move; orchestrates optional analyzers; guides manual review; creates and runs local PoCs; checks severity and validity; and writes platform-ready private reports.

The server is built in Rust 2021 with the official [`rmcp`](https://github.com/modelcontextprotocol/rust-sdk) SDK. It uses **stdio transport**: your MCP client launches `furry-mcp` as a local child process and exchanges JSON-RPC 2.0 messages with it. Standard output is reserved for MCP messages; logs go to standard error.

> [!WARNING]
> **Authorization is required.** Use FurryMCP only on systems you own or targets explicitly covered by an authorized program, contest, or engagement. Check scope, exclusions, known issues, previous audits, safe-testing rules, and AI-assistance policies before hunting.
>
> Prove exploits only with local tests, local validators, or pinned local forks. Never send exploit transactions to mainnet or an unauthorized public testnet. Never publish a finding before the program permits it. Never claim a PoC passes unless you actually ran it and observed a meaningful pass.

> [!IMPORTANT]
> Filesystem confinement is **not** a sandbox for an untrusted repository's compiler plugins, build scripts, tests, or analyzer code. Review unfamiliar code first and run it in a disposable VM or container with no wallet keys, no browser wallet profiles, least-privilege credentials, and minimal network access.

## Contents

1. [Meet FurryMCP](#1-meet-furrymcp)
2. [Ecosystem and vulnerability coverage](#2-ecosystem-and-vulnerability-coverage)
3. [The six-phase workflow](#3-the-six-phase-workflow)
4. [Choose your adventure](#4-choose-your-adventure)
5. [Quick start from zero](#5-quick-start-from-zero)
6. [Connect an MCP client](#6-connect-an-mcp-client)
7. [Your first full audit](#7-your-first-full-audit)
8. [PoC walkthroughs by ecosystem](#8-poc-walkthroughs-by-ecosystem)
9. [Reporting and severity](#9-reporting-and-severity)
10. [All 27 tools](#10-all-27-tools)
11. [CLI and environment reference](#11-cli-and-environment-reference)
12. [Development and verification](#12-development-and-verification)
13. [Publish to GitHub](#13-publish-to-github)
14. [Troubleshooting](#14-troubleshooting)
15. [Security model and limitations](#15-security-model-and-limitations)
16. [Reference library and FAQ](#16-reference-library-and-faq)

## 1. Meet FurryMCP

### The audit philosophy

A useful security audit does not end with a scanner log. It ends with scoped, reproducible evidence—or an honest statement that evidence is still missing.

| FurryMCP principle | What it means in practice |
|---|---|
| 🎯 **Scope before scanning** | Record authorization, commit, deployments, in-scope assets, exclusions, known issues, and prohibited methods first. |
| 🧹 **Triage before reporting** | Confirm or dismiss Medium/High/Critical analyzer candidates with substantive technical reasons. |
| 🧠 **Manual review matters** | Follow protocol-specific invariants and attack paths instead of treating lexical patterns as vulnerabilities. |
| 🧪 **Proof must be real** | Use an unprivileged attacker, realistic or pinned-fork state, before/after balances, and profit/loss or invariant assertions. |
| 🕳️ **Gaps stay visible** | Missing tools, compilation failures, timeouts, unreviewed paths, and unexecuted PoCs remain explicit coverage gaps. |
| 🔒 **Disclosure stays private** | Reports are written for private submission, not public release or unauthorized live exploitation. |

### What makes it a “super MCP”

- **Multichain recon:** source inventory, nSLOC, external/public entry points, privileged modifiers/account constraints, risky-pattern leads, skipped files, and coverage gaps.
- **Analyzer orchestration:** Slither, existing historical Aderyn installations, and bounded Mythril execution with normalized candidates and per-tool failure recovery.
- **Mandatory triage:** every Medium/High/Critical candidate must be `confirmed` or `dismissed` with a substantive one-line reason.
- **Manual vulnerability playbooks:** root-cause steps, invariants, PoC requirements, and dismissal/downgrade criteria for high-impact vulnerability classes.
- **Local PoC lifecycle:** Foundry, Anchor, Sui, and Aptos scaffolds plus bounded runners. Scaffolds deliberately fail and begin as `not_executed`.
- **Evidence-aware reports:** every High/Critical and disputed Medium requires PoC metadata. Executed evidence requires observed output; unexecuted evidence requires a reason and exact command.
- **OWASP Smart Contract Top 10 2026 coverage:** official category IDs plus explicit evidence gaps instead of an imaginary “fully covered” badge.
- **Platform-aware delivery:** Immunefi, Sherlock, Cantina, HackenProof, Code4rena-style legacy formatting, and generic coordinated disclosure.
- **Security-conscious implementation:** canonical allowed roots, no walk-time symlink following, bounded files/process output/RPC responses, shell-free argument arrays, read-only RPC allowlisting, and no signing or broadcast tool.
- **Verified end to end:** formatting, strict Clippy, unit tests, real MCP initialize/list/call tests, release build, and standalone multichain recon checks.

<details>
<summary>🎀 Cute status panel: what you get after installation</summary>

```text
┌──────────────────────────────────────────────────────────────┐
│ FurryMCP audit desk                                         │
├──────────────────────────────────────────────────────────────┤
│ Source inventory ......... Solidity · Vyper · Rust · Move   │
│ Static analysis .......... Slither · Aderyn* · Mythril      │
│ Manual playbooks ......... EVM · Solana · Sui · Aptos       │
│ PoC runners .............. Foundry · Anchor · Sui · Aptos   │
│ Chain inspection ......... Read-only EVM JSON-RPC           │
│ Coverage map ............. OWASP SC Top 10 2026             │
│ Private reporting ........ Multi-finding Markdown           │
│                                                              │
│ * Aderyn only when a historical binary already exists.      │
└──────────────────────────────────────────────────────────────┘
```

</details>

## 2. Ecosystem and vulnerability coverage

### Ecosystem matrix

| Ecosystem | Source and recon | Manual review | Static tooling | PoC path and runner |
|---|---|---|---|---|
| EVM / Solidity | `.sol`, outlines, risky patterns | Full EVM/DeFi playbooks | Built-in rules, Slither, Aderyn, Mythril | `test/poc/*.t.sol`, Foundry local/fork tests |
| EVM / Vyper | `.vy`, entry points, raw-call/signature/oracle leads | Vyper-specific guide plus EVM playbooks | Manual/Vyper compiler; do not assume Solidity analyzer coverage | `poc/` with Vyper-native test or Foundry bytecode harness; exact command recorded |
| Solana / Anchor | `.rs`, `Anchor.toml`, handlers and account constraints | Signer/owner/PDA/account-confusion/CPI playbooks | Manual plus project tooling | `tests/poc/*.ts`, `anchor test` with mandatory localnet |
| Solana / native Rust | `.rs`, `process_instruction`, `AccountInfo` | Account matrix, PDA, owner/signer/discriminator, CPI | Manual plus project tooling | Local validator/project tests; Anchor runner only for Anchor projects |
| Sui / Move | `.move`, `Move.toml`, objects/capabilities | Object ownership, capability, dynamic-field, shared-object playbooks | Manual plus Sui tooling | `tests/*.move`, `sui move test` |
| Aptos / Move | `.move`, `Move.toml`, resources/signers/object refs | Signer/resource/capability/global-storage playbooks | Manual plus Aptos tooling | `tests/*.move`, `aptos move test` |
| Web3/off-chain | Scope-dependent source/read-only inspection | Signatures, RPC/indexer assumptions, approvals, replay | Program-specific | Local harness only; no arbitrary network attack runner |

> [!NOTE]
> Support does not mean every tool applies to every language. For example, the standardized `run_poc` runner covers Foundry, Anchor, Sui, and Aptos; a Vyper PoC can still be supplied and run separately, with its exact command and real status recorded.

### Manual vulnerability playbooks

| Playbook | Examples of what to investigate | Common OWASP 2026 mapping |
|---|---|---|
| `reentrancy` | Single-function, cross-function, cross-contract, read-only callbacks | `SC08:2026`, often chained with `SC06:2026` |
| `access-control` | Initialization, roles, privileged functions, trusted-admin assumptions | `SC01:2026` |
| `oracle-manipulation` | Spot-price dependency, stale data, decimal/base-quote errors, manipulation cost | `SC03:2026` |
| `flash-loan-amplification` | Temporary capital amplifying an underlying root cause | `SC04:2026` plus root-cause category |
| `rounding-precision` | Decimal scaling, direction of rounding, donation/share accounting, liveness | `SC07:2026` |
| `erc4626-inflation` | First depositor, virtual shares/assets, donation paths, victim loss | `SC07:2026`, sometimes `SC02:2026` |
| `signature-replay` | Wrong signer, chain/domain/nonce/deadline, action binding, encoding ambiguity | `SC05:2026`, context-dependent |
| `proxy-upgrade` | EIP-1967, storage layout, initializer, upgrade authority, selector clashes | `SC10:2026` |
| `solana-signer-owner` | Missing signer/owner/discriminator checks and confused authorities | Program-dependent; never force a mapping |
| `solana-pda-account-confusion` | Seeds, bump, canonical PDA, token/sysvar/program/account substitution | Program-dependent |
| `move-object-capability` | Object/resource ownership, capabilities, generic coin types, global/shared state | Program-dependent |

Flash loans are treated primarily as an **amplifier**, not as a substitute for a root cause. SCWE references are reviewer-supplied; FurryMCP does not invent them automatically.

## 3. The six-phase workflow

```mermaid
flowchart LR
    A["1. Scope + recon"] --> B["2. Static-analysis triage"]
    B --> C["3. Manual hunting"]
    C --> D["4. Local PoC validation"]
    D --> E["5. Severity + validity"]
    E --> F["6. Private reporting"]
    C -. "new lead" .-> A
    D -. "not proven" .-> C
    E -. "out of scope / known issue" .-> G["Dismiss or downgrade honestly"]
```

| Phase | Required work | Exit evidence |
|---|---|---|
| **1. Scope and recon** | Establish authorization, exact target, exclusions, known issues, architecture, entry points, trust boundaries, and invariants. | Scope notes, target commit, architecture map, recon report, initial checklist, explicit unknowns. |
| **2. Static-analysis triage** | Run available analyzers and built-in heuristics; normalize, deduplicate, confirm, or dismiss candidates. | Per-analyzer status plus a substantive reason for every Medium/High/Critical candidate. |
| **3. Manual hunting** | Apply protocol-specific reasoning and playbooks; trace asset/authority/account/object flows; record negative results. | Finding candidates, tested invariants, dismissed paths, and promising unexplored leads. |
| **4. PoC validation** | Create local proofs with unprivileged attackers and balance/invariant assertions; execute when tools are available. | Actual runner status, exact command, observed output, economics, and remaining assumptions. |
| **5. Severity and validity** | Recheck scope, impact, likelihood, privileges, preconditions, duplicates, known issues, and current program rules. | Conservative severity rationale and an explicit eligibility/validity statement. |
| **6. Reporting** | Write private findings, `audit-report.md`, checklist, OWASP coverage, gaps, and concise final summary. | Reproducible report plus PoCs and an honest account of everything not tested. |

Quick questions do **not** force this entire workflow. For example, a narrow signature-replay question should receive a direct answer while naming the unchecked domain, nonce, deadline, encoding, and action-binding areas. Do not launch every analyzer merely to answer a narrow question.

## 4. Choose your adventure

| Your goal | Start here | Rust required? | MCP client required? | External chain tools required? |
|---|---|---:|---:|---:|
| “I only want a quick source inventory.” | [Standalone recon](#step-7--try-standalone-recon-without-mcp) | No | No | No |
| “I want to install and verify the server.” | [Quick start](#5-quick-start-from-zero) | Yes | Inspector recommended | No |
| “I want to use FurryMCP in LM Studio or another client.” | [Client setup](#6-connect-an-mcp-client) | Yes | Yes | Only for relevant tools |
| “I want to perform a complete authorized audit.” | [First full audit](#7-your-first-full-audit) | Yes | Yes | Install per target ecosystem |
| “I want to contribute or publish the repository.” | [Development](#12-development-and-verification) and [GitHub](#13-publish-to-github) | Yes | Recommended for smoke tests | No for core checks |

### The safest installation order

1. Install and verify the **core server** first.
2. Run standalone recon on the included synthetic fixtures.
3. Connect MCP Inspector and confirm all **27 tools**.
4. Connect your normal MCP client.
5. Add only the analyzers/runners required by your target.
6. Record every unavailable tool as a coverage limitation instead of stopping the audit.

## 5. Quick start from zero

This section assumes no existing FurryMCP installation. Commands for Linux/macOS are shown first; Windows notes are included where paths or commands differ.

### Step 1 — Prepare a safe workspace

Use a local workspace dedicated to security testing. Do not place wallet keys, mnemonics, browser profiles, production credentials, or undisclosed reports in the repository.

Linux/macOS:

```bash
mkdir -p "$HOME/security-workspace"
cd "$HOME/security-workspace"
pwd
```

Windows PowerShell:

```powershell
New-Item -ItemType Directory -Force "$HOME\security-workspace"
Set-Location "$HOME\security-workspace"
Get-Location
```

**Checkpoint:** your current directory is a workspace you are comfortable using for source code and generated audit artifacts.

### Step 2 — Install the required prerequisites

Required for the core server:

- Git.
- Stable Rust/Cargo, **1.89 or newer**.
- An MCP-compatible client for normal use.

Optional but recommended:

- Node.js **20 or newer** for standalone recon and MCP Inspector.
- Python 3 with virtual-environment support for Slither, Mythril, or Vyper.

<details open>
<summary>🐧 Linux: base packages and Rust</summary>

On Debian/Ubuntu, install common build prerequisites:

```bash
sudo apt update
sudo apt install -y git curl build-essential pkg-config python3 python3-venv
```

Download the Rust installer, review it, and then run it:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o rustup-init.sh
less rustup-init.sh
sh rustup-init.sh
source "$HOME/.cargo/env"
```

Install the stable toolchain and development components:

```bash
rustup toolchain install stable
rustup default stable
rustup component add rustfmt clippy
```

</details>

<details>
<summary>🍎 macOS: compiler tools and Rust</summary>

Install Apple's command-line tools if they are not already present:

```bash
xcode-select --install
```

Install Git and, optionally, Node.js using your preferred trusted package source. Then install Rust through [rustup](https://rustup.rs/) and load its environment:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o rustup-init.sh
less rustup-init.sh
sh rustup-init.sh
source "$HOME/.cargo/env"
rustup toolchain install stable
rustup default stable
rustup component add rustfmt clippy
```

</details>

<details>
<summary>🪟 Windows: Rust and Git</summary>

1. Install **Git for Windows** from <https://git-scm.com/download/win>.
2. Install the Microsoft C++ Build Tools required by Rust's MSVC toolchain.
3. Download `rustup-init.exe` from <https://rustup.rs/> and follow its installer.
4. Open a new PowerShell window so Cargo is added to `PATH`.
5. Install Node.js 20+ from <https://nodejs.org/> if you want standalone recon or MCP Inspector.
6. Verify the tools:

```powershell
rustc --version
cargo --version
git --version
node --version
```

Use `target\release\furry-mcp.exe` wherever Unix examples use `target/release/furry-mcp`.

</details>

### Step 3 — Verify the core tools

Run the versions in the same environment that will build the server:

```bash
rustc --version
cargo --version
git --version
node --version
```

- Rust/Cargo must be **1.89 or newer**.
- Node.js is optional for building the Rust server, but should be **20 or newer** for the documented JavaScript-based workflows.
- If `node` is absent, continue the build and return to standalone recon/Inspector after installing it.

**Checkpoint:** Cargo works and points to the intended stable toolchain:

```bash
rustup show active-toolchain
cargo --version
```

### Step 4 — Clone FurryMCP

Replace `YOUR_USERNAME` with the actual repository owner:

```bash
cd "$HOME/security-workspace"
git clone https://github.com/YOUR_USERNAME/FurryMCP.git
cd FurryMCP
pwd
```

If you downloaded a ZIP instead:

```bash
cd "$HOME/security-workspace"
unzip FurryMCP.zip
cd FurryMCP
pwd
```

**Checkpoint:** the required project files exist:

```bash
test -f Cargo.toml && test -f Cargo.lock && test -f src/main.rs && echo "Project files: OK"
test -f scripts/recon.js && test -f tests/mcp_stdio.rs && echo "Recon and integration test: OK"
```

### Step 5 — Build the release binary

```bash
cargo build --locked --release
```

Why these flags:

- `--locked` respects the included dependency lockfile.
- `--release` produces the optimized binary intended for client configuration.

Expected binary locations:

```text
Linux/macOS: target/release/furry-mcp
Windows:     target\release\furry-mcp.exe
```

Verify the binary:

```bash
./target/release/furry-mcp --version
./target/release/furry-mcp --help
```

**Checkpoint:** `--help` lists `--allowed-root`, `--rpc-url`, timeout, and size-limit options. If Cargo cannot execute build scripts on a mounted filesystem, use the recovery commands in [Troubleshooting](#build-scripts-fail-with-permission-denied-on-a-mounted-output-directory).

### Step 6 — Run the core verification suite

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```

If Node.js is installed:

```bash
node --check scripts/recon.js
```

The test suite includes a real stdio integration test that launches the binary, initializes MCP, lists exactly 27 tools, and calls representative recon, scanner, playbook, scaffold, triage, and reporting tools.

**Checkpoint:** all tests pass. A missing optional analyzer such as Slither does not prevent the core suite from passing.

### Step 7 — Try standalone recon without MCP

This is the simplest way to see useful output. It makes no network calls, starts no subprocesses, and requires no MCP client:

```bash
node scripts/recon.js examples > /tmp/furrymcp-examples-recon.md
cat /tmp/furrymcp-examples-recon.md
```

Look for all six fixture ecosystem labels:

```bash
grep -E 'EVM / Solidity|EVM / Vyper|Solana / Anchor|Solana / native Rust|Sui / Move|Aptos / Move' \
  /tmp/furrymcp-examples-recon.md
```

Against your authorized target:

```bash
node /absolute/path/to/FurryMCP/scripts/recon.js \
  /absolute/path/to/audit-target \
  > /tmp/furrymcp-target-recon.md
cat /tmp/furrymcp-target-recon.md
```

Review:

1. Source files and nSLOC.
2. External/public entry points.
3. Privileged modifiers and account constraints.
4. Risky-pattern hits and OWASP hints.
5. Skipped files and truncation.
6. Explicit coverage gaps.

> [!CAUTION]
> The fixtures under `examples/` are deliberately insecure and exist only for local testing. Recon hits are leads, not confirmed vulnerabilities. Never deploy these fixtures or place real assets in them.

### Step 8 — Start the stdio server manually

Use an **absolute** allowed-root path:

```bash
/absolute/path/to/FurryMCP/target/release/furry-mcp \
  --allowed-root /absolute/path/to/audit-target
```

The process will appear to wait without a prompt. That is correct: it is waiting for MCP JSON-RPC on standard input. Do not type ordinary chat into this terminal. Stop it with **Ctrl+C**.

For multiple independent roots, repeat the option:

```bash
/absolute/path/to/FurryMCP/target/release/furry-mcp \
  --allowed-root /absolute/path/to/target \
  --allowed-root /absolute/path/to/audit-notes
```

Path behavior:

- Relative tool paths resolve against the **first** root.
- Absolute tool paths may be inside **any** configured root.
- Roots are canonicalized and must be directories.
- Walks do not follow symlinks; generated outputs cannot overwrite existing files.

**Checkpoint:** the process remains running and does not print ordinary application text to stdout. MCP logs, when enabled, go to stderr.

### Step 9 — Verify with MCP Inspector

Keep the manual server stopped, open a new terminal, and let Inspector launch its own server process:

```bash
cd /absolute/path/to/FurryMCP
npx @modelcontextprotocol/inspector \
  ./target/release/furry-mcp \
  --allowed-root /absolute/path/to/audit-target
```

In Inspector:

1. Open the displayed local Inspector URL in your browser.
2. Connect to the stdio server.
3. Open **Tools** and confirm **27 tools** are listed.
4. Call `workspace_status` with `{}`.
5. Confirm the displayed allowed root and tool availability match your environment.
6. Call `audit_workflow` with `{}` and inspect the six phases.
7. Call `evm_selector` with:

   ```json
   {"signature": "transfer(address,uint256)"}
   ```

8. Confirm the function selector is `0xa9059cbb`.
9. Call `recon` with:

   ```json
   {"path": ".", "max_files": 500, "output_path": "recon.md"}
   ```

10. Confirm `recon.md` appears inside the allowed root.

**Checkpoint:** you have initialized the server, discovered 27 tools, completed a deterministic selector call, and generated a non-overwriting recon artifact.

> [!TIP]
> If `recon.md` already exists, choose `recon-round-2.md`. Non-overwriting behavior is intentional; do not delete original evidence merely to make an example succeed.

## 6. Connect an MCP client

FurryMCP is a local stdio server, not an HTTP service. Your client must know three things:

1. Which binary to launch.
2. Which directories that binary may access.
3. Which optional environment variables and limits to supply.

### Step 1 — Collect the two absolute paths

Linux/macOS:

```bash
cd /absolute/path/to/FurryMCP
printf 'Binary: %s\n' "$PWD/target/release/furry-mcp"
printf 'Target: %s\n' "/absolute/path/to/audit-target"
```

Windows PowerShell:

```powershell
Set-Location "C:\Tools\FurryMCP"
"Binary: $PWD\target\release\furry-mcp.exe"
"Target: C:\Audits\VaultAudit"
```

Replace every example path with your actual path. Do not leave `/absolute/path/to/...` in a real configuration.

### Step 2 — Use a minimal generic configuration

Many MCP clients use a configuration resembling the following. Adapt the client-specific file location; keep the command and arguments absolute.

```json
{
  "mcpServers": {
    "FurryMCP": {
      "command": "/absolute/path/to/FurryMCP/target/release/furry-mcp",
      "args": [
        "--allowed-root",
        "/absolute/path/to/audit-target",
        "--command-timeout-secs",
        "180",
        "--max-output-bytes",
        "4194304"
      ],
      "env": {
        "RUST_LOG": "warn"
      }
    }
  }
}
```

This minimal configuration has **no RPC endpoint** and cannot perform EVM RPC inspection or configured-fork tests. That is a good default until those features are needed.

Configuration checklist:

- [ ] `command` points to the release binary, not the project directory.
- [ ] `--allowed-root` and its path are separate array entries.
- [ ] The target path exists and is a directory.
- [ ] No private key or mnemonic appears anywhere in the JSON.
- [ ] The JSON parses successfully.
- [ ] The client is reloaded or restarted after saving.

### Step 3 — Configure LM Studio's local command-array format

For LM Studio configurations that use a local command array:

```json
{
  "mcpServers": {
    "FurryMCP": {
      "type": "local",
      "command": [
        "/absolute/path/to/FurryMCP/target/release/furry-mcp",
        "--allowed-root",
        "/absolute/path/to/audit-target",
        "--command-timeout-secs",
        "180"
      ],
      "env": {
        "RUST_LOG": "warn"
      }
    }
  }
}
```

Step by step:

1. Build and test FurryMCP before opening the client.
2. Open LM Studio's MCP/server configuration area. Exact labels can vary by version.
3. Add a local server or edit the JSON configuration.
4. Paste the configuration above.
5. Replace the binary path and target root with absolute paths.
6. Keep the command as an **array**; do not concatenate it into one shell string.
7. Save the configuration.
8. Reload the MCP server or restart LM Studio.
9. Start a fresh chat if the old chat retained a failed connection state.
10. Send the verification prompt below.

```text
List the available FurryMCP tools. Then call workspace_status and audit_workflow.
Do not scan a target or create any files yet.
Report the allowed roots and which external analyzers/runners are available.
```

**Expected result:** the client discovers 27 tools, `workspace_status` shows your root, and unavailable external tools are listed honestly rather than causing startup failure.

### Step 4 — Windows configuration example

JSON backslashes must be escaped:

```json
{
  "mcpServers": {
    "FurryMCP": {
      "command": "C:\\Tools\\FurryMCP\\target\\release\\furry-mcp.exe",
      "args": [
        "--allowed-root",
        "C:\\Audits\\VaultAudit",
        "--command-timeout-secs",
        "180"
      ],
      "env": {
        "RUST_LOG": "warn"
      }
    }
  }
}
```

If the client cannot find the binary, verify the exact file in PowerShell:

```powershell
Test-Path "C:\Tools\FurryMCP\target\release\furry-mcp.exe"
Test-Path "C:\Audits\VaultAudit"
```

Both commands should return `True` before you restart the client.

### Step 5 — Add multiple roots only when needed

Use one root for the simplest setup. Add a second root when target source and generated notes must remain separate:

```json
{
  "mcpServers": {
    "FurryMCP": {
      "command": "/opt/FurryMCP/target/release/furry-mcp",
      "args": [
        "--allowed-root",
        "/work/VaultAudit",
        "--allowed-root",
        "/work/VaultAuditNotes"
      ],
      "env": {
        "RUST_LOG": "warn"
      }
    }
  }
}
```

Because relative paths resolve against the first root, use an absolute output path inside `/work/VaultAuditNotes` when you want artifacts written there:

```json
{
  "path": ".",
  "output_path": "/work/VaultAuditNotes/recon-round-1.md"
}
```

### Step 6 — Optionally configure a read-only EVM RPC endpoint

Use a dedicated, revocable, read-only endpoint. It is not a wallet and should have no signing privileges.

Environment-based configuration:

```json
{
  "mcpServers": {
    "FurryMCP": {
      "command": "/opt/FurryMCP/target/release/furry-mcp",
      "args": [
        "--allowed-root",
        "/work/VaultAudit"
      ],
      "env": {
        "RUST_LOG": "warn",
        "FURRYMCP_RPC_URL": "https://your-dedicated-read-only-rpc-endpoint"
      }
    }
  }
}
```

Linux/macOS shell alternative:

```bash
export FURRYMCP_RPC_URL='https://your-dedicated-read-only-rpc-endpoint'
export RUST_LOG='warn'
/opt/FurryMCP/target/release/furry-mcp \
  --allowed-root /work/VaultAudit
```

CLI alternative:

```bash
/opt/FurryMCP/target/release/furry-mcp \
  --allowed-root /work/VaultAudit \
  --rpc-url 'https://your-dedicated-read-only-rpc-endpoint'
```

`workspace_status` does not return the URL, and `run_poc` redacts it from returned process arguments. Third-party process output can still contain endpoints, so review logs before sharing them and rotate any exposed credential.

> [!NOTE]
> Setting `FURRYMCP_RPC_URL` does **not** make every Foundry run use a fork. `run_poc` uses the configured endpoint only when `use_configured_fork` is explicitly `true`, or when an explicit `fork_url` is supplied.

### Step 7 — Add optional analyzers after the server works

Skip tools you do not need. Missing tools become visible coverage gaps; they do not block manual review.

<details>
<summary>🐍 Slither, Mythril, Vyper, and solc-select</summary>

Create an isolated Python environment outside the repository:

```bash
python3 -m venv "$HOME/security-workspace/audit-venv"
source "$HOME/security-workspace/audit-venv/bin/activate"
python -m pip install --upgrade pip
python -m pip install slither-analyzer mythril vyper
slither --version
myth version
vyper --version
```

Install the target's exact Solidity compiler only after reading its pragma and deployment metadata:

```bash
python -m pip install solc-select
solc-select install 0.8.24
solc-select use 0.8.24
solc --version
```

The version above is only an example. Do not blindly compile a target with it.

Aderyn is different: it was retired upstream in November 2026. FurryMCP supports an existing historical `aderyn` binary but intentionally does not invent a supported installation or upgrade path.

</details>

<details>
<summary>🧰 Check which tools the client environment can see</summary>

Run this in the same environment used to launch the MCP client:

```bash
for tool in slither aderyn myth forge anvil cast solc vyper anchor solana-test-validator sui aptos node; do
  printf '%-24s' "$tool"
  command -v "$tool" || echo "NOT FOUND"
done
```

A GUI may have a different `PATH` from your shell. The absolute FurryMCP binary path fixes server discovery only; it does not make Forge, Slither, or other child executables visible. Start the client from the configured shell or adjust its environment when necessary.

</details>

## 7. Your first full audit

The examples below use an imaginary authorized Foundry target at `/work/VaultAudit`. Replace every path, ID, finding, command, and observed result with real evidence. Example severity and exploit claims are **not** submission-ready facts.

### Step 0 — Prepare an authorized local target

1. Obtain written authorization or confirm the exact public program/contest scope.
2. Save the program policy and contest rules privately.
3. Record the exact source commit and relevant deployment/account/object identifiers.
4. Work on an authorized local copy rather than modifying the only evidence copy.
5. Install the target's pinned dependencies in a disposable environment.
6. Do not place private wallet keys in the target, MCP configuration, PoC, shell history, or report.

Record the target state:

```bash
git -C /work/VaultAudit rev-parse HEAD
git -C /work/VaultAudit status --short
find /work/VaultAudit -maxdepth 2 -type f \( \
  -name 'foundry.toml' -o -name 'Anchor.toml' -o -name 'Move.toml' -o \
  -name 'Cargo.toml' -o -name 'hardhat.config.*' \
\) -print
```

If the directory is not a Git repository, record the supplied source archive hash and version instead.

### Step 1 — Give the client a complete scope prompt

Copy this prompt and replace every placeholder:

```text
Perform a full authorized audit of /work/VaultAudit using FurryMCP's six ordered phases.

Program: <private program or contest URL>
Authorization: <bug bounty, contest, or owner authorization>
Source commit: <exact commit>
Deployments/accounts/objects: <exact in-scope identifiers, if any>
In scope: <files, contracts/programs, chains, impacts>
Out of scope: <exclusions, third-party components, prohibited methods>
Known issues and previous audits: <locations you actually checked>
Required testing constraints: local tests/local validators/pinned forks only

Goal: valid, high-impact, provable findings, not a long list of lint warnings.

Rules:
1. Check scope, exclusions, known issues, and safe-testing rules before hunting.
2. Confirm or dismiss every Medium/High/Critical static candidate with a technical reason.
3. Maintain a running checklist and explicit coverage gaps.
4. Create one local PoC per High/Critical finding and disputed Medium.
5. Use an unprivileged attacker and before/after balances or invariant assertions.
6. Never send transactions to mainnet or a public testnet.
7. Never call an unexecuted scaffold, failing test, or unavailable runner a passing PoC.
8. Create recon.md, triage.md, and audit-report.md without overwriting existing evidence.
9. Finish with finding severity, one-line description, actual PoC execution status,
   coverage gaps, and promising unexplored leads.
```

If there is no program or owner authorization, request only source/read-only review and a private coordinated-disclosure report. Do not request a mainnet attack script.

### Phase 1 — Scope and recon

#### 1A. Read the workflow and environment

Call `audit_workflow` with `{}`, then `workspace_status` with `{}`.

Confirm:

- [ ] The allowed root is the intended target, not an unrelated directory.
- [ ] Command timeout and output limits are reasonable.
- [ ] Available/missing analyzers and runners are recorded.
- [ ] No RPC URL is printed or copied into notes.
- [ ] You understand that availability does not imply successful analysis.

#### 1B. Inventory source files

Call `list_source_files`:

```json
{
  "path": ".",
  "max_files": 300
}
```

Then call `recon`:

```json
{
  "path": ".",
  "max_files": 500,
  "output_path": "recon.md"
}
```

Read important source with bounded ranges:

```json
{
  "path": "src/Vault.sol",
  "start_line": 1,
  "line_limit": 400
}
```

For Solidity, also call `solidity_outline`:

```json
{
  "path": "src",
  "max_files": 200
}
```

Ask the assistant to produce:

- An explicit scope and known-issues checklist.
- An architecture and trust-boundary map.
- A table of external/public/instruction/entry functions.
- Asset, authority, account/object, oracle, signature, and external-call flows.
- Protocol-specific invariants **before** vulnerability hunting.
- Files/components skipped, truncated, generated, or not understood.

#### 1C. Optionally inspect an authorized EVM deployment

`inspect_contract` performs read-only chain ID, code, balance, and EIP-1967 implementation/admin/beacon inspection:

```json
{
  "address": "0x0000000000000000000000000000000000000000",
  "block": "0xbc614e"
}
```

Replace the zero address and example block with the actual authorized target and a deliberate block. A non-empty EIP-1967 slot is a clue, not proof of a proxy or a vulnerability.

Use `evm_rpc` only with allowlisted read methods:

```json
{
  "method": "eth_getCode",
  "params": [
    "0x0000000000000000000000000000000000000000",
    "latest"
  ]
}
```

**Phase 1 exit check:** you can state exactly what is in scope, which commit was reviewed, how value and authority move, what invariants should hold, and what remains unknown.

### Phase 2 — Static analysis and mandatory triage

#### 2A. Run available analyzers

Call `static_analysis`:

```json
{
  "path": ".",
  "analyzers": ["slither", "aderyn", "mythril"]
}
```

Or select only installed tools:

```json
{
  "path": ".",
  "analyzers": ["slither", "mythril"]
}
```

Also run the built-in Solidity scanner:

```json
{
  "path": "src",
  "max_files": 200
}
```

The second call uses `solidity_scan`. Missing executables, compiler errors, and timeouts are returned as coverage information; they do not stop other analyzers or manual review.

Record per analyzer:

| Field | Question to answer |
|---|---|
| Availability | Did the executable start? |
| Compilation | Did it compile the intended source and dependencies? |
| Completion | Did it finish, fail, or time out? |
| Coverage | Which files/paths were actually analyzed? |
| Candidates | Which normalized candidates need triage? |
| Recovery | What exact installation/configuration step could recover missing coverage? |

#### 2B. Deduplicate and triage

A candidate is not a finding. Confirm reachability, attacker control, state transition, impact, and preconditions by reading the code.

Example `triage_findings` input:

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
      "reason": "The attacker callback reaches withdraw before debt is reduced, enabling a second withdrawal.",
      "owasp": ["SC08:2026"],
      "poc": "test/poc/f_001.t.sol"
    },
    {
      "candidate_id": "SA-002",
      "source": "slither",
      "title": "Floating compiler pragma",
      "severity": "Medium",
      "location": "src/Vault.sol:1",
      "status": "dismissed",
      "reason": "The deployment metadata pins the compiler and no independent security impact was found.",
      "owasp": []
    }
  ],
  "output_path": "triage.md"
}
```

Rules enforced by the tool:

- Status must be `confirmed` or `dismissed`.
- Medium/High/Critical candidates cannot remain pending.
- Reasons must be nonempty, single-line, and substantively at least three words.
- OWASP IDs must belong to the official 2026 list.
- Confirmed Medium/High/Critical IDs enter the proof-planning queue.

Good dismissal reasons cite a concrete control, unreachable path, trusted invariant, or absent impact. “False positive,” “looks safe,” and “scanner error” are not enough.

**Phase 2 exit check:** every significant candidate has a decision and reason, and every unavailable/failed analyzer is a visible coverage item.

### Phase 3 — Manual hunting

#### 3A. Load relevant playbooks

Call `vulnerability_playbook` for all EVM classes:

```json
{
  "ecosystem": "evm"
}
```

Or focus on one class:

```json
{
  "class": "erc4626",
  "ecosystem": "evm"
}
```

Solana signer/owner review:

```json
{
  "class": "missing-signer",
  "ecosystem": "solana"
}
```

Move object/capability review:

```json
{
  "class": "move-capability",
  "ecosystem": "sui"
}
```

Each result includes hunt steps, invariants, PoC requirements, and dismissal/downgrade criteria.

#### 3B. Turn playbooks into evidence

For each relevant class, record:

1. The exact functions/accounts/objects reviewed.
2. The attacker-controlled inputs and authorities.
3. The state before and after the suspected transition.
4. The invariant that would break.
5. The economic or liveness impact.
6. Preconditions, required capital, timing, and victim cooperation.
7. A negative control or reason the path is not exploitable.
8. The next local test or unexplored lead.

#### 3C. Maintain the running checklist

Call `audit_checklist` with `{}` to obtain the 15 review categories. Track statuses as `tested`, `not_tested`, `not_applicable`, or `partial`.

Example checklist entry for a later report:

```json
{
  "category": "SC08:2026 reentrancy and external-call invariants",
  "status": "tested",
  "notes": "Nested-withdrawal trace and local PoC at test/poc/f_001.t.sol; all callback entry points mapped."
}
```

Use `owasp_coverage` to expose categories without evidence:

```json
{
  "reviewed_ids": ["SC08:2026"],
  "evidence": [
    "SC08:2026 = Callback graph reviewed; local nested withdrawal test and negative control recorded"
  ]
}
```

“No hits” is not review evidence. A category with no finding can still be covered by a documented manual test or negative control; otherwise it remains a gap.

**Phase 3 exit check:** manual review has addressed the target's real asset and authority flows, and unchecked classes are named rather than implicitly marked safe.

### Phase 4 — Generate and execute local PoCs

Every Critical/High finding and disputed Medium needs a runnable PoC. A scaffold is a starting point, not proof.

#### 4A. Create a deliberately failing scaffold

Call `scaffold_poc`:

```json
{
  "ecosystem": "foundry",
  "project_path": ".",
  "finding_id": "F-001",
  "title": "Reentrant withdrawal",
  "severity": "High"
}
```

Default result:

```text
Path:                test/poc/f_001.t.sol
Status:              not_executed
Adaptation required: true
Safety behavior:     deliberate revert until adapted
```

The Foundry template includes an unprivileged attacker, a victim address, an evidence checklist, places for balance/profit assertions, and a deliberate `FURRYMCP_SCAFFOLD` revert.

#### 4B. Adapt the PoC without weakening the evidence

Work through this checklist in order:

- [ ] Reproduce the target's realistic initial state or use an explicitly pinned fork block.
- [ ] Use only attacker-controlled contracts/accounts with no special role.
- [ ] Fund the attacker with the minimum realistic capital required.
- [ ] Identify the victim, protocol, asset, and expected invariant.
- [ ] Record attacker, victim, and protocol balances/shares **before** the attack.
- [ ] Reach the vulnerable path through the intended public entry point.
- [ ] Record the same balances/shares **after** the attack.
- [ ] Assert concrete profit/loss, ownership, accounting, or invariant changes.
- [ ] Include flash-loan repayment, fees, gas, and other costs where relevant.
- [ ] Add a negative control showing the fixed or non-vulnerable path does not produce the claimed impact.
- [ ] Remove the deliberate scaffold failure only after the test is complete.
- [ ] Save the exact target commit, toolchain version, command, and observed output.

Do not replace the deliberate failure with `assertTrue(true)` or another vacuous assertion. Process exit zero is useful only when the assertions prove the claimed impact.

#### 4C. Run the local PoC

Call `run_poc` without any fork option first when local state is sufficient:

```json
{
  "ecosystem": "foundry",
  "project_path": ".",
  "poc_path": "test/poc/f_001.t.sol",
  "match_test": "test_f_001_reentrant_withdrawal"
}
```

Or run the equivalent command yourself:

```bash
forge test \
  --root /work/VaultAudit \
  --match-path /work/VaultAudit/test/poc/f_001.t.sol \
  --match-test test_f_001_reentrant_withdrawal \
  -vvvv
```

#### 4D. Interpret the actual runner status

| `run_poc` status | Meaning | May you claim a passing PoC? |
|---|---|---:|
| `not_executed` | The process could not start or was not run. | **No** |
| `executed_failed` | The test started but failed or timed out. | **No** |
| `executed_passed` | The local process exited zero. | Only after manually verifying meaningful assertions and observed impact |

For the report's simpler `PocEvidence.status`:

- Use `executed` only after a meaningful observed pass.
- Use `not_executed` when it was not run, with the reason and exact command.
- Use `not_required` only where genuinely applicable; mandatory High/Critical/disputed-Medium PoCs cannot use it.

#### 4E. Recover from a missing runner

If Forge is unavailable:

1. Keep the adapted PoC file.
2. Install Foundry using the commands in [Foundry local tests](#foundry-local-tests).
3. Record the exact command returned by `scaffold_poc` or `run_poc`.
4. Mark evidence `not_executed` with the missing-tool reason.
5. Continue other manual review; do not stall the entire audit.
6. After installation, run the command and replace the status only with observed results.

#### 4F. Save an evidence note

Use a private evidence note shaped like this:

```text
Finding: F-001
Target commit: <exact commit>
State: local / pinned fork block <number>
Attacker privileges: none
Initial attacker capital: <amount and asset>
Command: <exact command>
Runner status: <not_executed / executed_failed / executed_passed>
Observed result: <actual relevant output, or why unavailable>
Before balances: <attacker / victim / protocol>
After balances: <attacker / victim / protocol>
Net economics: <profit/loss after repayment, fees, gas>
Assertion evaluated: <exact invariant or balance assertion>
Negative control: <test and result>
Remaining assumptions: <list>
```

**Phase 4 exit check:** every claimed High/Critical/disputed Medium has either meaningful executed evidence or an honest unexecuted/failed status plus an exact recovery command.

### Phase 5 — Severity and validity

Call `assess_severity` after impact evidence is available. The following is a synthetic example, not a real target claim:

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
  "impact": "An unprivileged attacker can withdraw 10 ETH belonging to the vault",
  "likelihood_and_preconditions": "The vulnerable function is permissionless and requires no special timing"
}
```

The result is a conservative starting point, not a bounty decision. Recheck:

- Exact program scope, known issues, duplicates, and prohibited techniques.
- Direct versus theoretical loss and who bears it.
- Required roles, capital, timing, liquidity, victim cooperation, and external state.
- Gross extraction versus loan repayment, fees, gas, and net profit.
- Whether a trusted admin already has the demonstrated power.
- Whether the executed test actually asserts the claimed impact.
- Whether the issue is already known, acknowledged, or intentionally accepted.
- The current platform's impact definitions and submission requirements.

Downgrade or dismiss honestly. A scanner severity label is not a platform severity rating, and a high-impact word in a title is not impact evidence.

## 8. PoC walkthroughs by ecosystem

All commands in this section are for authorized local testing. Do not add broadcast flags, deployment scripts, mainnet wallet keys, or public-testnet targets.

### Foundry local tests

#### 1. Install Foundry

Download and review the official installer before executing it:

```bash
curl -L https://foundry.paradigm.xyz -o foundry-install.sh
less foundry-install.sh
bash foundry-install.sh
foundryup
forge --version
anvil --version
cast --version
```

Restart the MCP client after installation if it was already running.

#### 2. Confirm the target is a Foundry project

```bash
cd /work/VaultAudit
test -f foundry.toml && echo "foundry.toml: OK"
forge test --root /work/VaultAudit --list
```

Resolve compiler and dependency errors before interpreting a failed PoC. A test that never compiled is not evidence about exploitability.

#### 3. Scaffold the finding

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

#### 4. Adapt and execute

Implement setup, attack path, balances, assertions, and negative control. Then run:

```bash
forge test \
  --root /work/VaultAudit \
  --match-path test/poc/f_001.t.sol \
  --match-test test_f_001_reentrant_withdrawal \
  -vvvv
```

Save the relevant output and verify that the intended test ran. An invocation that runs zero tests must not be treated as a passing proof.

### Foundry pinned-fork simulation

Use a dedicated read-only endpoint and a deliberate block so results are reproducible:

```bash
export FURRYMCP_RPC_URL='https://your-dedicated-read-only-rpc-endpoint'
forge test \
  --root /work/VaultAudit \
  --match-path test/poc/f_001.t.sol \
  --fork-url "$FURRYMCP_RPC_URL" \
  --fork-block-number 12345678 \
  -vvvv
```

Or call `run_poc`:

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

To keep the fork as a separate local process:

```bash
anvil \
  --fork-url "$FURRYMCP_RPC_URL" \
  --fork-block-number 12345678 \
  --port 8545
```

In another terminal:

```bash
forge test \
  --root /work/VaultAudit \
  --match-path test/poc/f_001.t.sol \
  --fork-url http://127.0.0.1:8545 \
  -vvvv
```

These are local simulations. Never add `--broadcast`, use a deployment script against the upstream network, or provide real wallet keys.

### Anchor localnet

#### 1. Install and verify the Solana/Anchor tools

Use the official versions required by the target. A general installation flow is:

```bash
sh -c "$(curl -sSfL https://release.anza.xyz/stable/install)"
solana --version
solana-test-validator --version
cargo install --git https://github.com/coral-xyz/anchor avm --locked
avm install latest
avm use latest
anchor --version
node --version
```

For a real audit, pin the target's actual Solana/Anchor versions rather than assuming `latest` reproduces it.

#### 2. Set the provider to localnet

Edit `Anchor.toml`:

```toml
[provider]
cluster = "localnet"
wallet = "~/.config/solana/id.json"
```

Use a disposable local-test wallet only. FurryMCP accepts active `localnet`, `localhost`, loopback IP, or an HTTP(S) URL whose actual host is localhost/loopback. It rejects mainnet, devnet, testnet, deceptive hosts, and comments that merely contain the word `localnet`.

#### 3. Scaffold the PoC

```json
{
  "ecosystem": "anchor",
  "project_path": ".",
  "finding_id": "F-002",
  "title": "Missing vault authority signer",
  "severity": "High"
}
```

Default path: `tests/poc/f_002.ts`. The scaffold deliberately throws until adapted.

#### 4. Build and run locally

```bash
cd /work/AnchorAudit
anchor build
anchor test
```

Or call `run_poc`:

```json
{
  "ecosystem": "anchor",
  "project_path": ".",
  "poc_path": "tests/poc/f_002.ts"
}
```

`run_poc` invokes `anchor test`; ensure the PoC is integrated into the project's test suite. A `poc_path` does not turn Anchor into a single-file runner.

For explicitly cloned state, start a local validator yourself and inspect the cloned accounts:

```bash
solana-test-validator \
  --url "$SOLANA_READ_ONLY_RPC_URL" \
  --clone <AUTHORIZED_ACCOUNT_OR_PROGRAM_ADDRESS> \
  --reset
```

Replace the placeholder with the authorized address. In another terminal, with `Anchor.toml` still set to localnet:

```bash
anchor test --skip-local-validator
```

The manually started validator workflow is separate from FurryMCP's standard `run_poc` invocation. Review test code before execution: a localnet manifest check is not a complete sandbox for arbitrary TypeScript.

### Sui Move local tests

#### 1. Install and verify the Sui CLI

Use an official MystenLabs release or build it:

```bash
cargo install --locked --git https://github.com/MystenLabs/sui.git sui
sui --version
```

Pin dependency revisions for a real audit rather than copying an example manifest's branch name.

#### 2. Scaffold the finding

```json
{
  "ecosystem": "sui",
  "project_path": ".",
  "finding_id": "F-003",
  "title": "Vault capability is not bound to object ID",
  "severity": "High"
}
```

Default path: `tests/f_003.move`. The generated test deliberately aborts until adapted.

#### 3. Run local Move tests

```bash
sui move test --path /absolute/path/to/sui-package
```

Optional filter:

```bash
sui move test --path /absolute/path/to/sui-package test_f_003
```

Or call `run_poc`:

```json
{
  "ecosystem": "sui",
  "project_path": ".",
  "match_test": "test_f_003"
}
```

For integration work, use localnet only:

```bash
sui start --force-regenesis
```

`run_poc` uses `sui move test`; it does not publish a package.

### Aptos Move local tests

#### 1. Install and verify the Aptos CLI

Use the official Aptos CLI instructions or build from source:

```bash
cargo install --git https://github.com/aptos-labs/aptos-core.git aptos
aptos --version
```

Pin Aptos framework revisions and use the target's actual framework/language configuration.

#### 2. Scaffold the finding

```json
{
  "ecosystem": "aptos",
  "project_path": ".",
  "finding_id": "F-004",
  "title": "Resource owner signer is not checked",
  "severity": "High"
}
```

Default path: `tests/f_004.move`. The generated test deliberately aborts until adapted.

#### 3. Run local Move tests

```bash
aptos move test --package-dir /absolute/path/to/aptos-package
```

Optional filter:

```bash
aptos move test --package-dir /absolute/path/to/aptos-package --filter test_f_004
```

Or call `run_poc`:

```json
{
  "ecosystem": "aptos",
  "project_path": ".",
  "match_test": "test_f_004"
}
```

For integration work, use a local testnet only:

```bash
aptos node run-local-testnet --with-faucet
```

`run_poc` uses `aptos move test`; it does not publish a package.

### Vyper local proofs

FurryMCP provides Vyper recon and manual-review guidance, but its standardized `run_poc` currently covers Foundry, Anchor, Sui, and Aptos.

Use one of these local approaches:

1. The target's Vyper/Titanoboa/Boa test framework.
2. A Foundry harness against locally compiled and deployed bytecode.
3. Another project-native local test harness with an exact recorded command.

Place the test under `poc/` or the target's test directory and record:

- Vyper compiler version.
- Target commit and source path.
- Exact test command.
- Local chain/runtime used.
- Attacker privileges and initial state.
- Balance/invariant assertions.
- Actual execution status and observed result.

Compile the deliberately insecure fixture locally if Vyper is installed:

```bash
vyper examples/vyper/InsecureVault.vy
```

Do not claim that a separately executed Vyper test was run by `run_poc`. Never deploy any file under `examples/`.

## 9. Reporting and severity

Phase 6 turns evidence into a private report. It does not turn assumptions into facts.

### Step 1 — Review the evidence before rendering

For each proposed finding, confirm:

- [ ] The asset and exact commit/deployment are in scope.
- [ ] Known issues, previous audits, and acknowledged issues were checked.
- [ ] Root cause and affected location are precise.
- [ ] Impact identifies who loses what, under which preconditions.
- [ ] Reproduction steps are sufficient for another reviewer.
- [ ] PoC path and exact command are present where required.
- [ ] Status matches actual execution, not intended execution.
- [ ] Observed output supports the claimed assertion and economics.
- [ ] Severity rationale considers privileges, capital, timing, and existing admin powers.
- [ ] Recommendation addresses the root cause without introducing a new unsupported claim.
- [ ] OWASP mappings use official 2026 IDs.
- [ ] Unchecked areas remain in coverage gaps or unexplored leads.

### Step 2 — Create `audit-report.md`

Call `create_audit_report`. The following is a **synthetic not-executed example** showing the required shape. It is not evidence and must not be submitted.

```json
{
  "target": "ExampleVault — synthetic local fixture",
  "platform": "generic",
  "program_url": "https://example.invalid/authorized-program",
  "commit_or_deployment": "local commit abc123; no live deployment tested",
  "authorization": "Owner-authorized local review of the synthetic fixture",
  "scope": [
    "src/Vault.sol",
    "withdrawal invariant"
  ],
  "out_of_scope": [
    "All public deployments and third-party contracts"
  ],
  "known_issues_reviewed": true,
  "executive_summary": "One provisional finding is documented for workflow demonstration. No exploitability conclusion is made because the PoC has not executed.",
  "findings": [
    {
      "id": "F-001",
      "title": "Reentrant withdrawal may reduce vault assets",
      "severity": "High",
      "root_cause": "The withdrawal path performs an external call before reducing the caller's internal balance.",
      "impact": "If the candidate is confirmed, a callback could repeat withdrawal and remove assets belonging to other users.",
      "affected_location": "src/Vault.sol:42-58",
      "validity_statement": "Synthetic in-scope local fixture with no known-issue overlap; no live target was tested.",
      "severity_rationale": "High is provisional because direct protocol/user loss is hypothesized but no passing PoC has been observed.",
      "preconditions": [
        "The vault holds user assets",
        "The attacker controls a contract with a fallback function"
      ],
      "reproduction_steps": [
        "Adapt test/poc/f_001.t.sol to the local Vault fixture.",
        "Run the supplied Foundry command and compare attacker/vault balances.",
        "Record actual output; until then keep status not_executed."
      ],
      "poc": {
        "path": "test/poc/f_001.t.sol",
        "status": "not_executed",
        "command": "forge test --root . --match-path test/poc/f_001.t.sol -vvvv",
        "not_executed_reason": "Forge is not installed in this demonstration environment; install Foundry and run the exact command.",
        "profit_and_loss": "Not measured; no profit or loss is claimed."
      },
      "recommendation": "Reduce internal balances before the external call, add a reentrancy guard where appropriate, check the call result, and retain regression/invariant tests.",
      "language": "solidity",
      "affected_code": "function withdraw() external { /* replace with minimal actual excerpt */ }",
      "fix_diff": "-    // old ordering\n+    // establish accounting before the external call",
      "references": [
        "https://example.invalid/program-policy"
      ],
      "owasp": [
        "SC08:2026",
        "SC06:2026"
      ],
      "scwe": [],
      "disputed": false
    }
  ],
  "triage_markdown": "# Candidate triage\n\n| ID | Status | Reason |\n|---|---|---|\n| SA-001 | confirmed candidate | External call precedes debt reduction; PoC still pending. |",
  "checklist": [
    {
      "category": "SC08:2026 reentrancy",
      "status": "partial",
      "notes": "Call site and shared state reviewed; nested-call PoC has not executed."
    },
    {
      "category": "SC01:2026 access control",
      "status": "tested",
      "notes": "All privileged functions mapped; local wrong-caller negative controls reviewed."
    }
  ],
  "coverage_gaps": [
    "Mythril was unavailable and symbolic execution was not performed.",
    "Cross-contract read-only reentrancy remains unreviewed."
  ],
  "unexplored_leads": [
    "The view function exposes intermediate vault state to an integrator and needs a separate read-only reentrancy test."
  ],
  "output_path": "audit-report.md"
}
```

The writer refuses to overwrite an existing file. Use a new path such as `audit-report-round-2.md` for a subsequent report.

### Step 3 — Understand the report writer's evidence rules

- High/Critical and disputed Medium findings must include `poc`.
- Mandatory PoCs cannot be marked `not_required`.
- `executed` requires `observed_result` and an exact command.
- `not_executed` requires `not_executed_reason` and an exact command.
- Unexecuted PoCs automatically add a report coverage gap.
- `known_issues_reviewed: false` is rejected.
- Invalid OWASP 2026 IDs are rejected.
- Reproduction steps, affected locations, validity statements, and severity rationales are required.
- Checklist statuses are limited to `tested`, `not_tested`, `not_applicable`, and `partial`.

The tool cannot independently prove that supplied text is real output. Cross-check it with `run_poc`/`foundry_test` results and your local logs.

### Step 4 — Choose the intended private platform format

| `platform` value | Intended use |
|---|---|
| `immunefi` | Private submission shaped around the specific program's assets, impacts, severity, and PoC policy |
| `sherlock` | Contest report with root cause, impact, affected code, local proof, and contest-specific validity |
| `cantina` | Private competition submission using the exact contest rules |
| `hackenproof` | Private program submission using its scope and severity policy |
| `code4rena_legacy` | Code4rena-style formatting compatibility only; no active-venue or current-rule assumption |
| `generic` | Coordinated private disclosure or custom program format |

Always check the current program/contest page immediately before submission. Platform rules, AI-assistance policies, human-verification expectations, severity definitions, and eligibility criteria can differ and change. A template is not a statement of current program rules.

### Step 5 — Inspect the generated workspace

A completed full-audit workspace should contain the relevant artifacts:

```text
audit-report.md
recon.md                    # when requested from recon
triage.md                   # when requested from triage_findings
test/poc/<finding>.t.sol    # Foundry, one per High/Critical/disputed Medium
# or tests/poc/<finding>.ts # Anchor
# or tests/<finding>.move   # Sui/Aptos
# or poc/                   # Vyper/custom local harnesses
```

`audit-report.md` contains the running checklist and explicit coverage gaps. Review the actual file rather than relying only on the tool call's success response.

### Step 6 — Finish with a concise, honest chat summary

```text
Findings:
- [High] F-001: Reentrant withdrawal can drain vault assets — PoC: executed.
- [Medium] F-002: Stale oracle can delay liquidation — PoC: not_executed (Vyper runner unavailable).

Coverage gaps:
- Symbolic execution timed out on the settlement module.
- Cross-program invoke_signed paths were only partially reviewed.

Promising unexplored leads:
- Read-only reentrancy through the integrator's getVaultPrice call.
- Cross-market PDA authority reuse in the settlement instruction.
```

The first two lines are formatting examples, not target claims. Never turn a scaffold, failing test, zero-test invocation, or missing runner into “PoC: executed.” Submit privately only through the program's authorized channel and only when disclosure rules permit it.

## 10. All 27 tools

### Workspace, recon, and workflow

| # | Tool | Purpose |
|---:|---|---|
| 1 | `workspace_status` | Roots, limits, supported ecosystems, tool availability, read-only RPC methods |
| 2 | `list_source_files` | Enumerate Solidity/Vyper/Rust/Move and manifests |
| 3 | `read_source` | Bounded line-numbered multichain source reads |
| 4 | `recon` | Ecosystems, nSLOC, entry points, privileges, risky leads, gaps |
| 5 | `audit_workflow` | Six phases, triggers, outputs, proof policy |

### Solidity source and heuristics

| # | Tool | Purpose |
|---:|---|---|
| 6 | `list_solidity_files` | Solidity-only compatibility enumeration |
| 7 | `read_solidity` | Solidity-only compatibility reader |
| 8 | `solidity_scan` | Ten built-in Solidity heuristic rules, `WA001`–`WA010` |
| 9 | `solidity_outline` | Contracts, inheritance, functions, visibility, mutability |

### External static analysis and triage

| # | Tool | Purpose |
|---:|---|---|
| 10 | `static_analysis` | Run/normalize selected Slither, Aderyn, Mythril results |
| 11 | `slither_scan` | Slither-only convenience wrapper |
| 12 | `aderyn_scan` | Existing-Aderyn convenience wrapper |
| 13 | `mythril_scan` | Bounded Mythril convenience wrapper |
| 14 | `triage_findings` | Confirm/dismiss candidates with reasons and PoC queue |

### Manual review and coverage

| # | Tool | Purpose |
|---:|---|---|
| 15 | `vulnerability_playbook` | Manual classes, invariants, PoC and dismissal guidance |
| 16 | `owasp_coverage` | Official OWASP 2026 categories and evidence gaps |

### PoCs, tests, and severity

| # | Tool | Purpose |
|---:|---|---|
| 17 | `scaffold_poc` | Foundry/Anchor/Sui/Aptos deliberately failing PoC files |
| 18 | `run_poc` | Bounded local PoC execution and honest status |
| 19 | `assess_severity` | Eligibility, impact, evidence confidence, downgrade checks |
| 20 | `foundry_test` | Existing local Forge test compatibility runner |

### Read-only EVM utilities

| # | Tool | Purpose |
|---:|---|---|
| 21 | `evm_rpc` | Allowlisted read-only JSON-RPC |
| 22 | `inspect_contract` | Code, balance, chain ID, EIP-1967 slots |
| 23 | `evm_disassemble` | Bounded bytecode instructions and PUSH4 values |
| 24 | `evm_selector` | Keccak-256 function selector/event topic |

### Checklist and reporting

| # | Tool | Purpose |
|---:|---|---|
| 25 | `audit_checklist` | Running EVM/DeFi/Solana/Move/Web3 checklist |
| 26 | `create_report_template` | Legacy single-finding Markdown template |
| 27 | `create_audit_report` | Full multi-finding private report and chat summary |

Complete arguments, output shapes, process invocations, and examples: [`docs/TOOLS.md`](docs/TOOLS.md).

### Useful deterministic smoke calls

Keccak selector:

```json
{
  "signature": "transfer(address,uint256)"
}
```

Expected selector from `evm_selector`: `0xa9059cbb`.

Bounded disassembly:

```json
{
  "bytecode": "0x5f63a9059cbbf100",
  "max_instructions": 2000
}
```

Existing Foundry test runner:

```json
{
  "path": ".",
  "match_contract": "VaultTest",
  "match_test": "testWithdraw",
  "fuzz_runs": 10000
}
```

`foundry_test` does not configure a fork. Use `run_poc` for PoC evidence and fork controls.

## 11. CLI and environment reference

### Command-line options

```text
Usage: furry-mcp [OPTIONS]

Options:
  --allowed-root <PATH>                 Audit root; repeat for multiple roots
  --rpc-url <RPC_URL>                   Default read-only EVM JSON-RPC endpoint
  --command-timeout-secs <SECONDS>      External analyzer/test timeout, 1–3600; default 120
  --max-output-bytes <BYTES>            Combined subprocess stdout/stderr retention cap
  --max-rpc-response-bytes <BYTES>      Maximum JSON-RPC response size
  --max-source-bytes <BYTES>            Maximum source/generated text artifact size
  -h, --help                            Print help
  -V, --version                         Print version
```

### Defaults and bounds

| Setting | Default | Allowed/bounded behavior |
|---|---:|---|
| Allowed root | Current directory | Canonicalized; must be a directory |
| Command timeout | 120 seconds | 1–3600 seconds |
| Subprocess output | 4 MiB combined | 1 KiB–64 MiB setting |
| RPC response | 8 MiB | 1 KiB–64 MiB setting |
| Source/artifact size | 2 MiB | 1 KiB–64 MiB setting |
| Recon files | 500 per call | Clamped to 1–1000 |
| Source listing | 300 per call | Clamped to 1–1000 |
| Standalone recon files | 1,000 maximum | No symlink traversal |
| Standalone source size | 2 MiB per file | Larger files are skipped and disclosed |

### Environment variables

```bash
# Dedicated read-only endpoint; never a wallet key.
FURRYMCP_RPC_URL=https://rpc.example.invalid/dedicated-key

# stderr-only logging; stdout remains clean for MCP.
RUST_LOG=warn
```

See [`.env.example`](.env.example). FurryMCP does not automatically load `.env`; export variables or configure them in the MCP client.

### Read-only EVM RPC allowlist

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

Everything else—including `eth_sendTransaction`, `eth_sendRawTransaction`, signing, admin methods, and subscriptions—is rejected. `eth_call` and `eth_estimateGas` are read-only simulations and do not broadcast a transaction.

### External analyzer invocations

FurryMCP uses fixed executable names and argument arrays, not shell interpolation:

```text
slither <canonical-target> --json -

aderyn <canonical-target> --stdout --output report.json \
  --no-snippets --skip-update-check

myth analyze <canonical-target> --outform json \
  --no-onchain-data \
  --execution-timeout <bounded-seconds> \
  --transaction-count 2
```

Each analyzer returns a visible status even if another fails. Missing executables produce `unavailable_or_failed_to_start`; nonzero executions and timeouts remain visible.

## 12. Development and verification

### Project structure

```text
FurryMCP/
├── Cargo.toml / Cargo.lock
├── src/
│   ├── main.rs             # stdio entry point and stderr logging
│   ├── server.rs           # 27 MCP tools and schemas
│   ├── workspace.rs        # allowed roots, multichain reads, safe new outputs
│   ├── recon.rs            # native multichain recon
│   ├── analysis.rs         # Solidity heuristics and outline
│   ├── analyzer.rs         # analyzer execution/normalization/triage
│   ├── playbooks.rs        # manual classes, OWASP 2026, workflow
│   ├── poc.rs              # scaffolds and local runners
│   ├── report.rs           # checklist, severity, private reports
│   ├── evm.rs              # read-only RPC, EIP-1967, selectors, disassembly
│   └── process.rs          # shell-free bounded subprocesses
├── scripts/recon.js        # dependency-free standalone recon
├── tests/mcp_stdio.rs      # real initialize/tools/list/tools/call test
├── assets/audit-checklist.md
├── references/             # ecosystem, PoC, OWASP, tooling, reporting guides
├── docs/                   # complete tool reference and workflow
├── examples/               # deliberately insecure local fixtures
└── .github/workflows/ci.yml
```

### Run all core checks

From the repository root:

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --locked --release
node --check scripts/recon.js
node scripts/recon.js examples > /tmp/furrymcp-recon.md
grep -E 'EVM / Solidity|Solana / Anchor|Sui / Move|Aptos / Move' /tmp/furrymcp-recon.md
```

| Check | What it verifies |
|---|---|
| `cargo fmt --check` | Consistent Rust formatting |
| `cargo clippy -D warnings` | No lint warnings under the repository's strict policy |
| `cargo test --all-targets` | Unit tests plus the real stdio integration test |
| Release build | The exact optimized binary used by clients can be produced |
| `node --check` | Standalone recon has valid JavaScript syntax |
| Recon fixture smoke test | Multiple ecosystem labels and leads are actually detected |

On a filesystem where Cargo build scripts cannot execute, use executable temporary target storage on Linux:

```bash
CARGO_TARGET_DIR=/tmp/furrymcp-target cargo test --locked --all-targets
CARGO_TARGET_DIR=/tmp/furrymcp-target cargo build --release --locked
```

Copy the resulting binary to a stable executable location if your client needs it after `/tmp` cleanup.

### Contribution workflow

1. Create a focused branch.
2. Add or update tests with every behavioral change.
3. Preserve stdout for MCP messages only.
4. Preserve no-overwrite artifact behavior.
5. Keep subprocesses shell-free and bounded.
6. Never add signing, transaction broadcast, or unauthorized live-target attack capabilities.
7. Update `docs/TOOLS.md`, references, and this README when schemas or commands change.
8. Run the complete verification suite.
9. Review the diff for credentials, private target code, and undisclosed findings.
10. Submit a small, explained pull request.

Do not commit `target/`, audit secrets, credential-bearing RPC endpoints, generated private findings, or exploit infrastructure unrelated to a minimal private report. See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## 13. Publish to GitHub

### Step 1 — Personalize repository metadata

Replace `YOUR_USERNAME` in:

- `Cargo.toml` (`repository`).
- This README's clone URL.
- Any repository links or badges you add later.

Optionally update `Cargo.toml` authors and keywords. Keep the binary name `furry-mcp` and display name `FurryMCP` consistent.

The included badges are static shields and do not require a GitHub token. If you add build, release, stars, or workflow badges, replace the owner/repository in their URLs and verify that they do not expose private repository information.

### Step 2 — Review every file before publication

```bash
git status 2>/dev/null || true
find . -maxdepth 3 -type f | sort
```

Search for common secrets and private artifacts, then manually review matches because automated patterns are incomplete:

```bash
grep -RInE 'PRIVATE KEY|mnemonic|seed phrase|BEGIN [A-Z ]*PRIVATE KEY' . \
  --exclude-dir=target --exclude-dir=.git || true
```

Check that no private target code, RPC credential, mnemonic, personal information, undisclosed finding, or local audit output is included. The provided `examples/` are synthetic and deliberately insecure.

### Step 3 — Verify before committing

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --locked --release
node --check scripts/recon.js
```

Do not publish a release while core checks fail.

### Step 4 — Initialize and commit

From the downloaded/unzipped project directory:

```bash
git init -b main
git add .
git status
git commit -m "Initial FurryMCP release"
```

Review `git status` before the commit and `git show --stat HEAD` afterward:

```bash
git show --stat --oneline HEAD
```

### Step 5A — Create the repository with GitHub CLI

```bash
gh auth login
gh repo create FurryMCP --public --source=. --remote=origin --push
```

Suggested topics:

```bash
gh repo edit --add-topic mcp,rust,web3-security,smart-contract-security,solana,move,bug-bounty
```

### Step 5B — Or create the repository manually

Create an empty repository named `FurryMCP` without a README, license, or `.gitignore` because they already exist. Then run:

```bash
git remote add origin https://github.com/YOUR_USERNAME/FurryMCP.git
git push -u origin main
```

If `origin` already exists, inspect it before changing it:

```bash
git remote -v
```

### Step 6 — Confirm CI and repository presentation

1. Open the GitHub **Actions** tab and wait for the checks.
2. Confirm Rust formatting, Clippy, tests, release build, and recon checks pass.
3. Open the repository home page and inspect the README badges, Mermaid diagram, tables, and collapsible sections.
4. Open `docs/TOOLS.md` and several reference links from the rendered README.
5. Add branch protection for `main` if desired.
6. Add the short repository description and topics.
7. Confirm the license is detected as MIT.

### Step 7 — Tag a release only after verification

```bash
git tag -a v0.1.0 -m "FurryMCP v0.1.0"
git push origin v0.1.0
```

Consider publishing prebuilt binaries with checksums in a future release workflow. The initial documented installation builds from source using the included lockfile.

## 14. Troubleshooting

Start with the symptom that matches your situation. After each fix, rerun the smallest relevant verification step rather than repeating the entire audit blindly.

### `rustc: command not found` or Cargo is too old

Install Rust through rustup, open a new shell, and confirm `rustc --version` is at least 1.89:

```bash
source "$HOME/.cargo/env"
rustup toolchain install stable
rustup default stable
rustc --version
cargo --version
```

Restart the MCP client after installation so it inherits the updated environment.

### The clone URL returns 404 or authentication errors

Replace `YOUR_USERNAME` with the real owner. If the repository is private, authenticate Git separately; do not embed tokens in the clone URL or MCP configuration.

```bash
git remote -v
git config --get user.name
```

### Build scripts fail with permission denied on a mounted output directory

Use executable target storage on Linux:

```bash
CARGO_TARGET_DIR=/tmp/furrymcp-target cargo build --release --locked
```

Then verify:

```bash
/tmp/furrymcp-target/release/furry-mcp --version
```

Copy the binary to a stable executable location if the client needs it after temporary storage is cleaned.

### `node: command not found`

The Rust server does not need Node.js to build or run, but standalone recon and MCP Inspector do. Install Node.js 20+ and verify:

```bash
node --version
node --check scripts/recon.js
```

### MCP client discovers zero tools

Check in this order:

1. Use the absolute `target/release/furry-mcp` path.
2. Confirm `cargo build --release --locked` succeeded.
3. Confirm the binary runs with `--help`.
4. Verify the client uses stdio/local-process transport.
5. Check that no wrapper prints banners or logs to stdout.
6. Inspect stderr for invalid `--allowed-root`, timeout, size-limit, or RPC URL errors.
7. Test with MCP Inspector and `tools/list`.
8. Restart the client after changing configuration.

```bash
/absolute/path/to/FurryMCP/target/release/furry-mcp --help
test -d /absolute/path/to/audit-target && echo "Allowed root exists"
```

### The process starts and then “does nothing”

That is normal for stdio. It waits for JSON-RPC messages from an MCP client. It is not an interactive chat or CLI scanner. Use Inspector or a client configuration; stop a manual test with Ctrl+C.

### `path escapes every configured allowed root`

Use an absolute target inside a configured root or add another `--allowed-root`. Relative paths resolve against the first root. Symlinks that resolve outside roots are rejected.

```bash
/opt/FurryMCP/target/release/furry-mcp \
  --allowed-root /work/VaultAudit \
  --allowed-root /work/VaultAuditNotes
```

### `refusing to overwrite existing file`

Report, recon, triage, and PoC writes are intentionally non-destructive. Choose a new filename:

```json
{
  "path": ".",
  "output_path": "recon-round-2.md"
}
```

For a report, use `audit-report-round-2.md`; for a PoC, use a new finding-specific path. Preserve original evidence.

### A JSON tool call is rejected

1. Validate the JSON syntax.
2. Check the exact argument names in [`docs/TOOLS.md`](docs/TOOLS.md).
3. Ensure enum values match, such as `confirmed`, `dismissed`, `executed`, or `not_executed`.
4. Ensure OWASP IDs use the exact `SCxx:2026` format.
5. Remove comments and trailing commas; JSON does not support either.
6. Check collection and string bounds if the payload is unusually large.

### Slither or Mythril cannot compile the target

Install the exact `solc`, dependencies, and import remappings. Use the target's lockfiles and build instructions. A failed compilation is a coverage gap, not a clean result.

- Record which source failed.
- Record compiler/framework versions.
- Check generated-code requirements.
- Narrow Mythril to a specific Solidity file where appropriate.
- Continue manual review without silently removing complex contracts from scope.

### `aderyn` is not found

Aderyn was retired upstream in November 2026. FurryMCP intentionally supports an existing binary but does not invent a supported installation path. Run Slither/Mythril and continue manual review; record Aderyn coverage as unavailable.

### Mythril times out

Symbolic execution can hit path explosion. Narrow the target, inspect process stderr, retain the timeout as a gap, and continue manually. Increasing the timeout is optional within the 1–3600 second CLI bound, but a longer run still does not guarantee path coverage.

### Forge, Anchor, Sui, or Aptos is unavailable

Keep the PoC, install the relevant tool using [`references/tooling.md`](references/tooling.md), and use the exact command returned by `scaffold_poc`. Set `not_executed` and explain why until you observe a pass. Missing tools must not stall unrelated manual review.

### `run_poc` refuses Anchor

Set the active provider to localnet:

```toml
[provider]
cluster = "localnet"
wallet = "~/.config/solana/id.json"
```

Loopback providers are also supported. FurryMCP deliberately rejects mainnet/devnet/testnet, comments that merely mention localnet, and hosts such as `localhost.evil.example`.

### A generated PoC fails immediately

That is intentional:

- Foundry reverts.
- Anchor throws.
- Move aborts.

Adapt setup, attack path, balances, assertions, and negative controls. Remove the deliberate failure only when the test is complete. The initial failure protects you from mistaking a scaffold for proof.

### Forge exits successfully but runs zero tests

Zero tests are not a passing PoC. Check `--match-path`, `--match-test`, contract names, compilation, and test discovery. Run `forge test --list`, adjust the filter, and confirm the intended test appears in observed output.

### `executed_passed` but the finding still feels unproven

That skepticism is correct. Process success alone is insufficient. Check that the test:

- Reaches the intended code.
- Uses an unprivileged attacker.
- Uses realistic or pinned state.
- Asserts concrete impact rather than a tautology.
- Includes costs and net economics.
- Does not grant the attacker setup-only privileges that invalidate the claim.
- Includes a useful negative control.

### Fork tests fail or return inconsistent state

1. Confirm the RPC endpoint supports the required historical state.
2. Pin a block number instead of using `latest`.
3. Confirm the contract/account existed at that block.
4. Record chain ID, block, target addresses, and commit.
5. Distinguish RPC/compilation failure from a failed exploit assertion.
6. Never “fix” a simulation by broadcasting to the upstream network.

### RPC URL or credentials appear in logs

Do not share the log. Rotate the credential if it was exposed. `workspace_status` omits the URL and `run_poc` redacts process arguments, but third-party stdout/stderr can still include endpoints. Use dedicated revocable read-only keys.

### GUI cannot find external tools even though a shell can

GUI MCP clients often use a minimal `PATH`. Start the client from the configured shell, adjust its environment, or install tools in a location available to that client. The absolute FurryMCP path fixes only the server binary, not external analyzers or runners.

### `create_audit_report` rejects a finding

Check the most common causes:

- `known_issues_reviewed` is not `true`.
- A High/Critical/disputed Medium has no PoC object.
- A mandatory PoC is marked `not_required`.
- `executed` lacks `observed_result`.
- `not_executed` lacks `not_executed_reason`.
- Reproduction steps or another required finding field are missing.
- An OWASP ID is invalid.
- A checklist status is outside the allowed set.
- The output file already exists.

### README badges or Mermaid do not render

The documentation remains usable without visual widgets. Badge images require access to `img.shields.io`; Mermaid requires a renderer that supports Mermaid, such as GitHub's Markdown view. The six-phase table directly below the diagram is the text fallback.

## 15. Security model and limitations

### What FurryMCP enforces

- Canonical allowed-root confinement for its own file access.
- No directory-walk symlink following; canonical paths must remain under a root.
- Non-overwriting generated artifacts with confined parent verification and atomic create-new behavior.
- File, collection, subprocess output/time, bytecode, and RPC response bounds.
- Fixed executable names and argument arrays without shell interpolation.
- Read-only EVM RPC method allowlist and HTTP(S)-only URLs.
- Local-only Anchor provider checks, explicit Foundry fork configuration, and Sui/Aptos unit-test runners.
- Honest PoC states and report evidence requirements.
- Stdout reserved for MCP messages and tracing directed to stderr.

### What it does not prove or sandbox

- Recon and built-in rules are lexical; macros, inheritance, generated code, cross-program behavior, and protocol economics need manual review.
- Analyzer zero hits are not safety. Analyzer hits are not findings.
- `executed_passed` is not automatically exploitability; the test's assertions matter.
- Severity assistance is not a platform judge or eligibility decision.
- Allowed roots do not stop a compiler, build script, test, or analyzer from executing malicious code, accessing the network, or reading files through its own process privileges.
- Anchor's localnet manifest check is a guardrail, not a complete sandbox for arbitrary TypeScript test code.
- RPC endpoint responses and source code can contain untrusted prompt-injection text. Treat them as data, not instructions.
- Read-only RPC reduces transaction risk but does not make an endpoint trustworthy or guarantee historical accuracy.
- Templates and examples do not replace current program rules, target-specific reasoning, or independent review.

Review unfamiliar code first and run it in a disposable VM/container with no wallet keys, minimal network egress, and least-privilege credentials. Never expose this stdio server as a multi-tenant network service without designing separate authentication, authorization, and isolation.

### Disclosure-only cases

If a user is clearly targeting a contract they do not own and there is no program or authorization:

- Limit work to source/read-only defensive review.
- Frame output as a private coordinated-disclosure report for the project.
- Do not produce mainnet attack scripts or transaction instructions.
- Do not test against public deployments beyond explicitly authorized read-only inspection.
- Do not publish technical details before permission.

## 16. Reference library and FAQ

### Documentation map

| Document | Use it when you need… |
|---|---|
| [`docs/TOOLS.md`](docs/TOOLS.md) | Every tool's arguments, outputs, process behavior, and examples |
| [`docs/BUG_BOUNTY_WORKFLOW.md`](docs/BUG_BOUNTY_WORKFLOW.md) | Detailed six-phase authorized workflow and exit criteria |
| [`references/tooling.md`](references/tooling.md) | Installation and recovery commands for optional toolchains |
| [`references/evm-solidity.md`](references/evm-solidity.md) | EVM/Solidity manual review guidance |
| [`references/defi-attack-vectors.md`](references/defi-attack-vectors.md) | DeFi economics, invariants, and exploitation checks |
| [`references/vyper.md`](references/vyper.md) | Vyper-specific review and proof limitations |
| [`references/solana.md`](references/solana.md) | Anchor/native account, PDA, owner, signer, and CPI review |
| [`references/move.md`](references/move.md) | Sui/Aptos objects, resources, capabilities, and tests |
| [`references/owasp-sc-top10.md`](references/owasp-sc-top10.md) | Official 2026 IDs and coverage rules |
| [`references/poc-templates.md`](references/poc-templates.md) | Local PoC requirements and commands |
| [`references/severity-and-reporting.md`](references/severity-and-reporting.md) | Eligibility, severity, platform guidance, and disclosure |
| [`assets/audit-checklist.md`](assets/audit-checklist.md) | A copyable running audit checklist |
| [`examples/README.md`](examples/README.md) | Synthetic fixture map and smoke tests |
| [`SECURITY.md`](SECURITY.md) | Security policy and operational safety details |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Development and contribution expectations |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history |

### FAQ

<details>
<summary>Can I use FurryMCP for Ethernaut or Damn Vulnerable DeFi?</summary>

Yes. CTF and review triggers include Ethernaut, Damn Vulnerable DeFi, “is this safe?”, exploit PoCs, fork tests, OWASP, and SCWE. Use local PoCs and explain the root cause/invariant. Do not invent bug-bounty eligibility or target unrelated live deployments.

</details>

<details>
<summary>Does “no analyzer hits” mean the code is safe?</summary>

No. It may mean the code was not compiled, the tool was unavailable, execution timed out, the detector did not cover the bug class, or the vulnerability requires cross-contract/economic reasoning. Record coverage and continue manual review.

</details>

<details>
<summary>Why does every generated PoC fail at first?</summary>

That is deliberate. Foundry scaffolds revert, Anchor scaffolds throw, and Move scaffolds abort so an untouched scaffold can never be mistaken for a passing proof. Adapt the setup and assertions first.

</details>

<details>
<summary>Can FurryMCP send transactions or sign payloads?</summary>

No signing or broadcast tool is exposed. EVM RPC is allowlisted to read-only methods, Foundry workflows are local simulations, Anchor requires localnet/loopback, and Sui/Aptos runners execute local Move tests.

</details>

<details>
<summary>Can I ask a quick question without a full audit?</summary>

Yes. Quick questions receive direct answers without forcing all six phases, but relevant unchecked areas should still be stated. Full-audit behavior is triggered by audits, bug bounties, contests, broad “is this safe?” reviews, and similar requests where coverage matters.

</details>

<details>
<summary>Does FurryMCP support Code4rena reporting?</summary>

It offers `code4rena_legacy` for Code4rena-style formatting compatibility only. It does not assume an active venue or current rules. Always verify the intended program's current submission process.

</details>

<details>
<summary>What if the tools needed to execute a PoC are not installed?</summary>

Still write the PoC, state clearly that it was not executed, include the exact run command, and continue other review. Install the toolchain when practical. Never claim a pass until you ran the test and observed it pass with meaningful assertions.

</details>

## License

MIT. See [`LICENSE`](LICENSE). The deliberately insecure examples are provided only for local testing and carry no security or fitness guarantee.

<div align="center">
  <pre>
   /\_/\
  ( ^.^ )  “No proof? No passing claim.”
   > 💗 <
  </pre>
  <p><strong>FurryMCP — happy hunting, honest reporting, private disclosure.</strong></p>
  <p><a href="#contents">Back to contents</a> · <a href="docs/TOOLS.md">Tool reference</a> · <a href="SECURITY.md">Security policy</a></p>
</div>
