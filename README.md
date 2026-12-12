<div align="center">
  <h1>🦊 FurryMCP</h1>

  <img width="50%" height="50%" alt="FurryMCP Lavender Wolf Mascot Logo" src="https://github.com/user-attachments/assets/e470004b-050e-47c7-88d7-adc077e7b543" />
  
  <p><strong>A friendly Rust MCP server for Web3 security reviews.</strong></p>
  <p>Find possible bugs. Check them carefully. Prove them locally.</p>
  <pre>
   /\_/\
  ( o.o )  31 tools · 143 ZIION entries · local PoCs
   > ^ <
  </pre>
  <p>
    <a href="https://www.rust-lang.org/"><img alt="Rust 1.89+" src="https://img.shields.io/badge/Rust-1.89%2B-dea584?logo=rust&logoColor=white"></a>
    <a href="docs/TOOLS.md"><img alt="31 MCP tools" src="https://img.shields.io/badge/MCP-31_tools-ff8fab"></a>
    <a href="docs/ZIION.md"><img alt="143 ZIION entries" src="https://img.shields.io/badge/ZIION-143_entries-fcacff"></a>
    <a href="references/owasp-sc-top10.md"><img alt="OWASP 2026" src="https://img.shields.io/badge/OWASP-SC_Top_10_2026-9bf6ff"></a>
    <a href="#example-4-create-a-local-poc"><img alt="Local PoCs" src="https://img.shields.io/badge/PoCs-local_only-a0c4ff"></a>
    <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/License-MIT-bdb2ff"></a>
  </p>
  <p>
    <a href="#installation">🚀 Installation</a> ·
    <a href="#connect-to-an-ai-app">🔌 Connect</a> ·
    <a href="#example-usage">🧪 Examples</a> ·
    <a href="#troubleshooting">🛠️ Help</a>
  </p>
</div>

## What is FurryMCP?

FurryMCP helps an AI assistant review smart-contract code. It gives the assistant **31 tools** for tasks such as:

- Listing source files and entry points.
- Finding risky code patterns.
- Running Slither, Aderyn, and Mythril when they are installed.
- Finding and safely using tools from ZIION's 143-entry catalog.
- Checking common bug types with manual-review guides.
- Creating and running local proof-of-concept tests.
- Writing private audit reports.

A **proof of concept**, or **PoC**, is a small test that shows whether a bug is real.

FurryMCP supports:

| Chain or language | What FurryMCP can do |
|---|---|
| Solidity / EVM | Recon, built-in checks, external analyzers, Foundry PoCs, read-only RPC |
| Vyper | Recon and manual-review guides; run Vyper tests with your own local test setup |
| Solana / Anchor | Recon, account and PDA review guides, Anchor localnet PoCs |
| Solana / native Rust | Recon and account-review guides |
| Sui Move | Recon, object and capability review guides, local Move tests |
| Aptos Move | Recon, signer and resource review guides, local Move tests |

FurryMCP uses the **Model Context Protocol (MCP)**. This lets a supported AI app start FurryMCP and call its tools. It is not a website or an interactive chat program.

## Safety first

> [!WARNING]
> Use FurryMCP only on code you own or targets you are allowed to test. Check the program's scope, excluded items, known issues, and testing rules first.
>
> Run PoCs only on local tests, local validators, or local forks. Never send exploit transactions to mainnet or a public testnet. Keep reports private until the program allows disclosure.

> [!IMPORTANT]
> Do not run an unknown project's build scripts or tests on your main computer. Use a disposable VM or container with no wallet keys or private credentials. FurryMCP limits its own file access, but it cannot sandbox every compiler, test, or build script.

## How it works

A full audit follows six steps:

```text
1. Check scope       →  What am I allowed to test?
2. Scan and triage   →  Which scanner results are real?
3. Review manually   →  What did the scanners miss?
4. Test locally      →  Can a PoC prove the issue?
5. Check severity    →  What is the real impact?
6. Write privately   →  Can someone reproduce the finding?
```

For a small question, you do not need all six steps. Ask your question directly and check any areas that were not reviewed.

## Installation

### Easiest way: Linux, ZIION, or macOS

First download FurryMCP and enter its folder:

```bash
git clone https://github.com/YOUR_USERNAME/FurryMCP.git
cd FurryMCP
```

Replace `YOUR_USERNAME` with the real GitHub owner. If you downloaded the ZIP, unzip it and enter the `FurryMCP` folder instead.

Now run one command. Replace the example folder with the full path to your authorized audit:

```bash
bash install.sh --root /full/path/to/your-audit
```

This command:

1. Builds FurryMCP.
2. Runs its tests.
3. Installs `furry-mcp` in `~/.local/bin`.
4. Adds FurryMCP to OpenCode.
5. Keeps a backup if OpenCode already has a configuration file.

Restart OpenCode when it finishes. Then ask:

```text
Call workspace_status, then ziion_doctor. Do not scan anything yet.
```

If Rust or basic build tools are missing, use:

```bash
bash install.sh --root /full/path/to/your-audit --install-deps
```

The installer may ask for your system password to install prerequisites. It never asks for a wallet key or mnemonic.

Other choices:

```bash
# Print generic MCP JSON instead of changing OpenCode.
bash install.sh --root /full/path/to/your-audit --client generic

# Install only; do not change any client configuration.
bash install.sh --root /full/path/to/your-audit --client none

# Allow two audit folders.
bash install.sh --root /full/path/to/project --root /full/path/to/audit-notes
```

**If the easy installer works, skip the manual build steps below.** The installer does not install the ZIION operating system or all of its tools. On ZIION, it detects the tools already bundled with the VM. See [`docs/ZIION.md`](docs/ZIION.md) for details.

### 1. Install the required tools manually

| Tool | Needed? | Purpose |
|---|---:|---|
| Rust 1.89 or newer | Yes | Builds and runs FurryMCP |
| Git | Yes | Downloads the project |
| An MCP-compatible AI app | For MCP use | Starts FurryMCP and calls its tools |
| Node.js 20 or newer | Optional | Runs standalone recon and MCP Inspector |

#### Linux and macOS

Install Git with your package manager if needed. Then install Rust:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o rustup-init.sh
sh rustup-init.sh
source "$HOME/.cargo/env"
```

Check the installations:

```bash
rustc --version
cargo --version
git --version
node --version
```

Rust and Cargo must be version **1.89 or newer**. If you do not want standalone recon or MCP Inspector, you can skip Node.js.

#### Windows

1. Install [Git for Windows](https://git-scm.com/download/win).
2. Install the Microsoft C++ Build Tools required by Rust.
3. Install Rust from [rustup.rs](https://rustup.rs/).
4. Install [Node.js](https://nodejs.org/) if you want standalone recon or MCP Inspector.
5. Open a new PowerShell window and run:

```powershell
rustc --version
cargo --version
git --version
node --version
```

### 2. Download FurryMCP

Clone the repository. Replace `YOUR_USERNAME` with the real GitHub owner:

```bash
git clone https://github.com/YOUR_USERNAME/FurryMCP.git
cd FurryMCP
```

If you downloaded the ZIP file instead:

```bash
unzip FurryMCP.zip
cd FurryMCP
```

### 3. Build the server

```bash
cargo build --release --locked
```

This creates the server here:

```text
Linux/macOS: target/release/furry-mcp
Windows:     target\release\furry-mcp.exe
```

Check that it works:

```bash
./target/release/furry-mcp --help
```

On Windows PowerShell:

```powershell
.\target\release\furry-mcp.exe --help
```

You should see options such as `--allowed-root` and `--rpc-url`.

### 4. Run the tests

```bash
cargo test --locked --all-targets
```

If Node.js is installed, also check the standalone recon script:

```bash
node --check scripts/recon.js
```

If the tests pass, the core installation is ready. External analyzers and PoC runners can be installed later.

## Try it without an AI app

You can test the recon script without setting up MCP. Recon means “look through the project and make a source map.”

Run this from the FurryMCP folder:

```bash
node scripts/recon.js examples
```

The command prints a report with:

- Detected chains and languages.
- Source files and approximate code size.
- Public or external functions.
- Privileged roles and account checks.
- Risky code patterns.
- Files that were skipped.

To scan your own authorized project:

```bash
node /full/path/to/FurryMCP/scripts/recon.js /full/path/to/your-project > recon.md
```

Open `recon.md` in a text editor. The results are **leads**, not confirmed bugs.

> [!CAUTION]
> The files under `examples/` are insecure on purpose. Use them only for local tests. Never deploy them.

## Connect to an AI app

### 1. Choose the folder FurryMCP may access

FurryMCP uses `--allowed-root` to choose which folders it can read and write. Use the full path to your authorized target.

Examples:

```text
Linux/macOS target: /home/YOUR_NAME/VaultAudit
Windows target:     C:\Audits\VaultAudit
```

Relative paths in tool calls use the first allowed root. To allow another folder, repeat `--allowed-root`.

### 2. Add the server configuration

Many MCP apps use JSON like this. Change both paths to match your computer:

```json
{
  "mcpServers": {
    "FurryMCP": {
      "command": "/home/YOUR_NAME/FurryMCP/target/release/furry-mcp",
      "args": [
        "--allowed-root",
        "/home/YOUR_NAME/VaultAudit"
      ],
      "env": {
        "RUST_LOG": "warn"
      }
    }
  }
}
```

Use the **full binary path**. Do not use `./target/release/furry-mcp` in the client configuration.

Save the file, then restart or reload the AI app.

### LM Studio setup

For an LM Studio configuration that uses a local command array, use:

```json
{
  "mcpServers": {
    "FurryMCP": {
      "type": "local",
      "command": [
        "/home/YOUR_NAME/FurryMCP/target/release/furry-mcp",
        "--allowed-root",
        "/home/YOUR_NAME/VaultAudit"
      ],
      "env": {
        "RUST_LOG": "warn"
      }
    }
  }
}
```

Steps:

1. Open LM Studio's MCP or server settings.
2. Add a local server or edit its JSON configuration.
3. Paste the example.
4. Replace the binary and target paths.
5. Save the configuration.
6. Restart the server or LM Studio.
7. Start a new chat and send the test prompt below.

```text
Call workspace_status. Show my allowed folders and the available tools.
Do not scan anything yet.
```

<details>
<summary>Windows configuration example</summary>

Use double backslashes in JSON paths:

```json
{
  "mcpServers": {
    "FurryMCP": {
      "command": "C:\\Tools\\FurryMCP\\target\\release\\furry-mcp.exe",
      "args": [
        "--allowed-root",
        "C:\\Audits\\VaultAudit"
      ],
      "env": {
        "RUST_LOG": "warn"
      }
    }
  }
}
```

</details>

### Optional: test with MCP Inspector

MCP Inspector is a small tool for checking MCP servers. With Node.js installed, run:

```bash
cd /full/path/to/FurryMCP
npx @modelcontextprotocol/inspector \
  ./target/release/furry-mcp \
  --allowed-root /full/path/to/your-project
```

In Inspector:

1. Open the shown local URL.
2. Connect to the server.
3. Open **Tools**.
4. Check that **31 tools** are listed.
5. Call `workspace_status` with `{}`.

If you start `furry-mcp` directly in a terminal, it will wait without showing a prompt. That is normal. It is waiting for an MCP client, not ordinary text.

## Usage

After connecting the server, you can ask the AI assistant to use a tool. Most tools take a small JSON object.

The examples below assume:

- Your allowed root is the project you want to review.
- You use `.` for that project's main folder.
- You have permission to test the project.

You can paste the JSON into MCP Inspector or ask your AI app to make the same tool call.

## Example usage

### Example 1: Make a source map

Call `recon`:

```json
{
  "path": ".",
  "max_files": 500,
  "output_path": "recon.md"
}
```

This creates `recon.md` in the allowed root. It lists source files, entry points, risky patterns, and review gaps.

If `recon.md` already exists, use another name such as `recon-round-2.md`. FurryMCP does not overwrite generated files.

To list files without creating a report, call `list_source_files`:

```json
{
  "path": ".",
  "max_files": 300
}
```

### Example 2: Scan Solidity code

Call `solidity_scan`:

```json
{
  "path": "src",
  "max_files": 200
}
```

The built-in scanner returns possible issues with a file, line, and short explanation. These are not confirmed findings. Read the code and test each important result.

To run Slither and Mythril when they are installed, call `static_analysis`:

```json
{
  "path": ".",
  "analyzers": ["slither", "mythril"]
}
```

If a tool is missing or fails, FurryMCP returns that status. Continue manual review and record the missing coverage.

After scanning, use `triage_findings` to confirm or dismiss each important result:

```json
{
  "findings": [
    {
      "candidate_id": "SCAN-001",
      "source": "slither",
      "title": "Possible reentrancy in withdraw",
      "severity": "High",
      "location": "src/Vault.sol:42",
      "status": "confirmed",
      "reason": "The callback can enter withdraw again before the user balance is reduced.",
      "owasp": ["SC08:2026"],
      "poc": "test/poc/f_001.t.sol"
    }
  ],
  "output_path": "triage.md"
}
```

Use `dismissed` instead of `confirmed` when the code or test shows that the result is not a real issue. Give a clear reason.

### Example 3: Get a manual-review guide

Call `vulnerability_playbook` to get review steps for one bug class:

```json
{
  "class": "reentrancy",
  "ecosystem": "evm"
}
```

Other useful class names include:

- `access-control`
- `oracle-manipulation`
- `flash-loan`
- `rounding`
- `erc4626`
- `signature-replay`
- `proxy`
- `missing-signer` for Solana
- `pda` for Solana
- `move-capability` for Sui or Aptos

For a Solana account review:

```json
{
  "class": "missing-signer",
  "ecosystem": "solana"
}
```

Each guide gives review steps, things to test, PoC ideas, and reasons to dismiss or lower a finding.

### Example 4: Create a local PoC

First, create a Foundry PoC file:

```json
{
  "ecosystem": "foundry",
  "project_path": ".",
  "finding_id": "F-001",
  "title": "Reentrant withdrawal",
  "severity": "High"
}
```

This creates:

```text
test/poc/f_001.t.sol
```

The new test is a **scaffold**. It fails on purpose until you adapt it. Its status is `not_executed`.

Before running it:

1. Set up realistic local state.
2. Use an attacker with no special role.
3. Add the attack steps.
4. Record balances before and after.
5. Assert the real loss, profit, or broken rule.
6. Remove the deliberate failure only after the test is ready.

Then call `run_poc`:

```json
{
  "ecosystem": "foundry",
  "project_path": ".",
  "poc_path": "test/poc/f_001.t.sol",
  "match_test": "test_f_001_reentrant_withdrawal"
}
```

Or run Forge yourself:

```bash
forge test \
  --root /full/path/to/your-project \
  --match-path test/poc/f_001.t.sol \
  --match-test test_f_001_reentrant_withdrawal \
  -vvvv
```

Understand the result:

| Status | Meaning |
|---|---|
| `not_executed` | The test did not start. This is not a passing PoC. |
| `executed_failed` | The test ran but failed. This is not a passing PoC. |
| `executed_passed` | The test process passed. Check that its assertions really prove the issue. |

For a pinned local fork, add your read-only RPC URL and block:

```json
{
  "ecosystem": "foundry",
  "project_path": ".",
  "poc_path": "test/poc/f_001.t.sol",
  "use_configured_fork": true,
  "fork_block_number": 12345678
}
```

Set the RPC URL in the client configuration only when needed:

```json
{
  "env": {
    "RUST_LOG": "warn",
    "FURRYMCP_RPC_URL": "https://your-read-only-rpc-endpoint"
  }
}
```

Never add a private key or mnemonic. Never add `--broadcast` to a PoC command.

### Example 5: Create a simple practice report

This example creates a report with no findings. It is only for learning the report tool:

```json
{
  "target": "ExampleVault local practice project",
  "platform": "generic",
  "commit_or_deployment": "local commit abc123",
  "authorization": "Local practice only",
  "known_issues_reviewed": true,
  "executive_summary": "This is a practice report. No vulnerability has been confirmed.",
  "scope": ["src/Vault.sol"],
  "out_of_scope": ["All public deployments"],
  "findings": [],
  "coverage_gaps": ["This example does not include a real code review."],
  "output_path": "audit-report.md"
}
```

Call `create_audit_report` with this object. It creates `audit-report.md` without overwriting an existing file.

For real High/Critical findings and disputed Medium findings, add PoC details. An executed PoC needs the real observed result. An unexecuted PoC needs the reason and exact command. See [`docs/TOOLS.md`](docs/TOOLS.md) for the full report format.

### Example 6: Ask for a full audit

You can use this prompt after setting the correct allowed root:

```text
Review this authorized project with FurryMCP.

Program or permission: <add the program link or owner permission>
Commit: <add the exact commit>
In scope: <list files and assets>
Out of scope: <list excluded items>
Known issues and old audits: <list what you checked>

Use local tests or local forks only. Do not use public-network transactions.

Please:
1. Start with recon and a source map.
2. Run available scanners.
3. Confirm or dismiss important scanner results.
4. Review the code manually with relevant playbooks.
5. Create local PoCs for High/Critical findings and disputed Medium findings.
6. Keep a checklist and list all review gaps.
7. Create audit-report.md.
8. End with each finding's severity, one-line summary, real PoC status,
   and promising ideas that still need review.

Never call a scaffold or failed test a passing PoC.
```

If you do not have permission to test a live target, ask only for a source review and a private disclosure report.

### Example 7: Use ZIION tools

FurryMCP includes all **143 entries** from the official ZIION tool documentation. Some tools run safely inside FurryMCP. Others are GUI programs, services, editor extensions, or tools that you should run yourself.

See the full list:

```json
{
  "limit": 200
}
```

Call `ziion_inventory` with this object. Then call `ziion_doctor` with `{}` to see which commands your MCP app can find.

Get one tool's details:

```json
{
  "tool": "go-tools-gosec"
}
```

Call `ziion_tool_info` with that object. It explains what the tool does and how FurryMCP integrates it.

For a local Go project, you can run GoSec with `ziion_run`:

```json
{
  "tool": "go-tools-gosec",
  "path": "."
}
```

FurryMCP does not allow arbitrary shell commands or unrestricted remote scans. Read [`docs/ZIION.md`](docs/ZIION.md) for the 18 safe local runners and the guided tools.

### Simple prompts you can copy

| Goal | Prompt |
|---|---|
| List code | `Use list_source_files to show the project files.` |
| Explain a function | `Read src/Vault.sol and explain the withdraw function. List anything you did not check.` |
| Review access control | `Use the access-control playbook and review every privileged function.` |
| Review Solana accounts | `Use the missing-signer and pda playbooks on this Anchor program.` |
| Check OWASP coverage | `Use owasp_coverage and show which categories still need evidence.` |
| Check tool setup | `Call workspace_status and list missing external tools.` |
| Check ZIION | `Call ziion_doctor and show which ZIION tools are available.` |
| List safe ZIION runners | `Call ziion_inventory with integration set to safe_cli.` |

## Optional tools

The core server works without these tools. Install only what your project needs.

| Tool | Used for | Guide |
|---|---|---|
| Foundry | Solidity tests and local/fork PoCs | [`references/tooling.md`](references/tooling.md) |
| Slither | Solidity static analysis | [`references/tooling.md`](references/tooling.md) |
| Mythril | EVM symbolic execution | [`references/tooling.md`](references/tooling.md) |
| Vyper | Vyper compilation and local tests | [`references/vyper.md`](references/vyper.md) |
| Anchor + Solana CLI | Anchor localnet tests | [`references/solana.md`](references/solana.md) |
| Sui CLI | Sui Move tests | [`references/move.md`](references/move.md) |
| Aptos CLI | Aptos Move tests | [`references/move.md`](references/move.md) |
| ZIION tools | 143-entry catalog, detection, and safe local adapters | [`docs/ZIION.md`](docs/ZIION.md) |

Aderyn is supported only if you already have its historical binary. It was retired upstream in November 2026, so a new installation is not recommended.

<details>
<summary>Install Slither, Mythril, and Vyper in an isolated Python environment</summary>

```bash
python3 -m venv "$HOME/furrymcp-tools"
source "$HOME/furrymcp-tools/bin/activate"
python -m pip install --upgrade pip
python -m pip install slither-analyzer mythril vyper
slither --version
myth version
vyper --version
```

Restart your AI app after installing tools. A desktop app may use a different `PATH` from your terminal.

</details>

## Useful settings

### Allow more than one folder

Repeat `--allowed-root`:

```bash
/full/path/to/FurryMCP/target/release/furry-mcp \
  --allowed-root /full/path/to/project \
  --allowed-root /full/path/to/audit-notes
```

Relative tool paths use the first folder. Use a full output path when writing to the second folder.

### Change the command timeout

The default timeout is 120 seconds. This example allows 180 seconds:

```bash
/full/path/to/FurryMCP/target/release/furry-mcp \
  --allowed-root /full/path/to/project \
  --command-timeout-secs 180
```

The allowed range is 1 to 3600 seconds.

### Read-only RPC

FurryMCP accepts only listed read-only EVM RPC methods. It does not provide a tool for signing or sending transactions. See [`docs/TOOLS.md`](docs/TOOLS.md) for the full RPC list and all size limits.

## Troubleshooting

| Problem | What to do |
|---|---|
| `rustc` or `cargo` is not found | Install Rust, open a new terminal, and check `cargo --version`. |
| Rust is too old | Run `rustup update stable`. Rust 1.89 or newer is required. |
| The AI app finds no tools | Use the full release-binary path, build again, restart the app, and test with MCP Inspector. |
| The server seems to do nothing | This is normal. It waits for MCP messages. Use an MCP app or Inspector. |
| `path escapes every configured allowed root` | Add the correct `--allowed-root`, or use a path inside the existing root. |
| A report or PoC already exists | Choose a new file name. FurryMCP does not overwrite generated files. |
| Slither or Mythril cannot compile the project | Install the project's compiler, dependencies, and import settings. Record this as a review gap. |
| Forge, Anchor, Sui, or Aptos is missing | Install the needed runner and run the exact PoC command. Until then, keep the status `not_executed`. |
| A new PoC fails on purpose | Adapt the scaffold first. The starting test is designed to fail so it cannot be mistaken for proof. |
| Anchor execution is refused | Set `cluster = "localnet"` in `Anchor.toml`, or use a localhost/loopback provider. |
| A desktop app cannot find an installed tool | The app may use another `PATH`. Restart it from your configured terminal or update its environment. |
| `create_audit_report` rejects input | Check the required fields, PoC evidence rules, OWASP IDs, and whether the output file already exists. |

For more help, see the detailed guides below.

## Build and publish your copy

Run the main checks before publishing changes:

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --release --locked
node --check scripts/recon.js
bash -n install.sh
python3 -m py_compile scripts/configure_client.py
```

Then create a Git repository:

```bash
git init -b main
git add .
git commit -m "Initial FurryMCP release"
```

Create an empty GitHub repository named `FurryMCP`, then push:

```bash
git remote add origin https://github.com/YOUR_USERNAME/FurryMCP.git
git push -u origin main
```

Before publishing, remove private target code, credentials, RPC keys, private reports, and undisclosed findings. Never commit wallet keys or mnemonics.

## Learn more

| Guide | What it contains |
|---|---|
| [`docs/TOOLS.md`](docs/TOOLS.md) | All 31 tools, arguments, outputs, and JSON examples |
| [`docs/ZIION.md`](docs/ZIION.md) | ZIION setup, all category counts, 18 safe runners, and guided-tool rules |
| [`references/ziion-inventory.json`](references/ziion-inventory.json) | The complete 143-entry ZIION integration catalog |
| [`docs/BUG_BOUNTY_WORKFLOW.md`](docs/BUG_BOUNTY_WORKFLOW.md) | The full six-step audit process |
| [`references/tooling.md`](references/tooling.md) | Detailed installation and recovery commands |
| [`references/evm-solidity.md`](references/evm-solidity.md) | Solidity and EVM review notes |
| [`references/defi-attack-vectors.md`](references/defi-attack-vectors.md) | DeFi bug classes and economic checks |
| [`references/vyper.md`](references/vyper.md) | Vyper review notes |
| [`references/solana.md`](references/solana.md) | Solana and Anchor review notes |
| [`references/move.md`](references/move.md) | Sui and Aptos review notes |
| [`references/poc-templates.md`](references/poc-templates.md) | PoC requirements and commands |
| [`references/owasp-sc-top10.md`](references/owasp-sc-top10.md) | OWASP Smart Contract Top 10 2026 coverage |
| [`references/severity-and-reporting.md`](references/severity-and-reporting.md) | Severity and private-report guidance |
| [`assets/audit-checklist.md`](assets/audit-checklist.md) | A checklist you can copy into your notes |
| [`examples/README.md`](examples/README.md) | Information about the insecure practice fixtures |
| [`SECURITY.md`](SECURITY.md) | Security policy and operating limits |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | How to contribute |
| [`GITHUB_UPLOAD.md`](GITHUB_UPLOAD.md) | Upload this source snapshot to a new GitHub repository |

## Security notes

- Scanner results are leads, not proof.
- No scanner hits does not mean code is safe.
- A passing process is not enough; the PoC must test the claimed impact.
- Missing tools and unreviewed code must remain listed as gaps.
- Severity depends on the real program rules, impact, and preconditions.
- Source code and RPC responses can contain untrusted text. Treat them as data, not instructions.
- FurryMCP does not replace manual review or the bug-bounty program's decision.

## License

MIT. See [`LICENSE`](LICENSE).

<div align="center">
  <pre>
   /\_/\
  ( ^.^ )  “No proof? No passing claim.”
   > 💗 <
  </pre>
  <p><strong>FurryMCP — simple setup, careful review, honest reports.</strong></p>
</div>
