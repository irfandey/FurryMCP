<div align="center">
  <h1>🦊 FurryMCP</h1>

  <img width="50%" height="50%" alt="FurryMCP Lavender Wolf Mascot Logo" src="https://github.com/user-attachments/assets/e470004b-050e-47c7-88d7-adc077e7b543" />
  
  <p><strong>A friendly Rust MCP server for Web3 security reviews.</strong></p>
  <p>Find possible bugs. Check them carefully. Prove them locally.</p>
  <pre>
   /\_/\
  ( o.o )  47 tools · cited RAG · local PoCs
   > ^ <
  </pre>
  <p>
    <a href="https://www.rust-lang.org/"><img alt="Rust 1.89+" src="https://img.shields.io/badge/Rust-1.89%2B-dea584?logo=rust&logoColor=white"></a>
    <a href="docs/TOOLS.md"><img alt="47 MCP tools" src="https://img.shields.io/badge/MCP-47_tools-ff8fab"></a>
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

FurryMCP helps an AI assistant review smart-contract code and manage a bug-bounty audit. It gives the assistant **47 tools** for tasks such as:

- Listing source files and entry points.
- Finding risky code patterns.
- Running Slither, historical Aderyn, and Mythril when they are installed.
- Checking common bug types with manual-review guides.
- Creating and running local proof-of-concept tests.
- Writing private audit reports.
- Searching local source and audit notes with exact file, line, and chunk citations.
- Connecting assets, findings, evidence, tasks, and references in a knowledge graph.
- Recording authorization, scope, known issues, tasks, finding evidence, and agent handoffs.
- Discovering all 143 cataloged ZIION tools and running 18 bounded local adapters.

A **proof of concept**, or **PoC**, is a small test that shows whether a bug is real. **RAG** here means local search that gives the AI evidence to cite; it does not send your audit to another AI service.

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

### Easiest option: Linux or macOS

You need Git, Python 3, a C linker, and Rust 1.89 or newer. The installer can also install the basic system packages and Rust for you.

```bash
git clone https://github.com/YOUR_USERNAME/FurryMCP.git
cd FurryMCP
bash install.sh --root /full/path/to/authorized-audit
```

Replace `YOUR_USERNAME` and the audit path. The audit folder must already exist and must contain only work you are allowed to review.

By default, the installer:

1. Runs all Rust tests.
2. Builds the release server.
3. Installs `furry-mcp` in `~/.local/bin`.
4. Adds or updates FurryMCP in OpenCode 2 while preserving unrelated settings.
5. Backs up an existing OpenCode configuration before replacing it.

Useful choices:

```bash
# Install missing system packages and Rust 1.89 through rustup.
# This changes your system and may use sudo.
bash install.sh --root /full/path/to/authorized-audit --install-deps

# Build and install without changing any AI-app configuration.
bash install.sh --root /full/path/to/authorized-audit --client none

# Print generic MCP JSON instead of changing OpenCode.
bash install.sh --root /full/path/to/authorized-audit --client generic

# Use a custom OpenCode JSON or JSONC file.
bash install.sh \
  --root "/full/path/with spaces/authorized-audit" \
  --config "/full/path/with spaces/opencode.json"
```

If `furry-mcp` is not found after installation, add `$HOME/.local/bin` to your `PATH` or use its full path. The manual steps below also work on Windows.

### Manual installation

#### 1. Install the required tools

| Tool | Needed? | Purpose |
|---|---:|---|
| Rust 1.89 or newer | Yes | Builds and runs FurryMCP |
| Git | Yes for cloning | Downloads the project |
| Python 3 | For the easy installer | Configures MCP clients and runs installer checks |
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

#### 2. Download FurryMCP

Clone the repository

```bash
git clone https://github.com/irfandey/FurryMCP.git
cd FurryMCP
```

If you downloaded the ZIP file instead:

```bash
unzip FurryMCP.zip
cd FurryMCP
```

#### 3. Build the server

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

#### 4. Run the tests

```bash
cargo test --locked --all-targets
python3 scripts/test_installer.py
bash -n install.sh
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

#### OpenCode 2

If you used `install.sh` with its default `--client opencode`, this step is already done. Restart OpenCode and skip to the test prompt below.

For manual setup, edit `~/.config/opencode/opencode.json`. OpenCode 2 uses `mcp.servers`, a local `command` array, and `environment`:

```json
{
  "mcp": {
    "servers": {
      "FurryMCP": {
        "command": [
          "/home/YOUR_NAME/.local/bin/furry-mcp",
          "--allowed-root",
          "/home/YOUR_NAME/VaultAudit"
        ],
        "environment": {
          "RUST_LOG": "warn"
        },
        "protocol": "legacy",
        "codemode": false
      }
    }
  }
}
```

You can also run the configurator directly:

```bash
python3 scripts/configure_client.py \
  --client opencode \
  --binary /full/path/to/furry-mcp \
  --root /full/path/to/authorized-audit
```

Existing JSONC comments are removed, but unrelated settings are preserved and the old file is backed up. Invalid configuration is never overwritten.

#### Other MCP apps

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
4. Check that **47 tools** are listed.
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

### Example 7: Give the agent cited memory

First, index the authorized source, current program policy, and reviewed notes with `knowledge_ingest`:

```json
{
  "path": ".",
  "max_files": 100
}
```

Then call `knowledge_search`:

```json
{
  "query": "withdrawal reentrancy scope known issue",
  "limit": 8,
  "graph_expansion": true,
  "graph_depth": 1,
  "max_chunk_chars": 2400
}
```

Each result includes the file path, exact lines, source ID, chunk ID, and content hash. Ask the agent to cite those fields and to separate evidence from inference. Use `knowledge_fetch` with the returned chunk IDs when you need complete chunks.

The search is local BM25-style lexical ranking, not embedding-based semantic search. Changed source is indexed again; referenced old chunks stay available as clearly marked archived evidence, but do not appear as current search results.

Add an explicit graph relationship with `graph_update`:

```json
{
  "nodes": [
    {
      "id": "asset:vault",
      "kind": "asset",
      "label": "Vault withdrawal",
      "summary": "Withdrawal path selected for manual review",
      "provenance": [{"reference": "Reviewed source at commit REVIEWED_COMMIT"}]
    },
    {
      "id": "reference:inv-001",
      "kind": "reference",
      "label": "Withdrawal solvency invariant",
      "summary": "Total withdrawals must not exceed entitled assets",
      "provenance": [{"reference": "Internal reviewed invariant INV-001"}]
    }
  ],
  "edges": [
    {
      "source": "asset:vault",
      "target": "reference:inv-001",
      "kind": "references",
      "note": "Manual review relationship",
      "provenance": [{"reference": "Reviewer note at commit REVIEWED_COMMIT"}]
    }
  ]
}
```

Explore it with `graph_query` using `{"id":"asset:vault","depth":2,"limit":50}`. See [`docs/AGENT_MEMORY.md`](docs/AGENT_MEMORY.md) for cited graph and `graph_path` examples.

### Example 8: Manage an audit and resume it later

Record the current rules with `program_upsert`:

```json
{
  "id": "program:example",
  "name": "Example private program",
  "platform": "generic",
  "url": "https://example.com/program",
  "authorization": "Authorized only under the current private program rules reviewed on 2026-12-13.",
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
  "notes": "Local source review and local PoCs only. Recheck the rules before submission."
}
```

An active program requires confirmed authorization, reviewed known issues, and at least one exact in-scope asset. FurryMCP records your statement; it cannot prove legal authorization. An unlisted asset remains `unknown_not_listed`, not approved.

Add work with `task_upsert`:

```json
{
  "id": "task:withdrawal-review",
  "program_id": "program:example",
  "title": "Review withdrawal accounting and callbacks",
  "phase": "manual_hunting",
  "status": "backlog",
  "priority": "high",
  "depends_on": [],
  "assigned_agent": "reviewer-a",
  "next_action": "Trace every withdrawal state change and external call; cite each reviewed path.",
  "notes": "Dismiss only with concrete evidence."
}
```

Use `task_list` with `{"program_id":"program:example","ready_only":true}` to get unblocked work. Dependencies cannot form cycles, and a task cannot finish before its dependencies.

Use `finding_upsert` and `finding_add_evidence` for finding lifecycles and real local-PoC results. `finding_list` returns report-ready finding objects and submission gaps. Adding evidence never changes a report PoC to `executed` by itself.

Before stopping, call `handoff_save` with completed work, next actions, open questions, task/finding IDs, and citations. After a restart, call `handoff_resume` with the handoff or program ID. Full examples are in [`docs/AGENT_MEMORY.md`](docs/AGENT_MEMORY.md).

> [!IMPORTANT]
> Agent memory is plain JSON under `.furrymcp/state/` in the first allowed root. It is not encrypted. Keep it out of Git and public issues, protect its backups, and never ingest keys, mnemonics, private RPC credentials, or victim data.

### Example 9: Discover and use ZIION tools

List the 18 local adapters with `ziion_inventory`:

```json
{"integration": "safe_cli", "limit": 200}
```

Check executable detection with `ziion_doctor` using the same filter. Then inspect a Rust dependency tree through `ziion_run`:

```json
{
  "tool": "tree",
  "path": ".",
  "execute_project_code": false
}
```

FurryMCP represents all 143 ZIION catalog entries, but only the 18 named `safe_cli` adapters execute through MCP. Four tools use existing native workflows; the others have guided, environment, or IDE instructions. Nmap and other guided network tools are rejected. See [`docs/ZIION.md`](docs/ZIION.md) for the complete adapter list and safety boundaries.

### Simple prompts you can copy

| Goal | Prompt |
|---|---|
| List code | `Use list_source_files to show the project files.` |
| Explain a function | `Read src/Vault.sol and explain the withdraw function. List anything you did not check.` |
| Review access control | `Use the access-control playbook and review every privileged function.` |
| Review Solana accounts | `Use the missing-signer and pda playbooks on this Anchor program.` |
| Check OWASP coverage | `Use owasp_coverage and show which categories still need evidence.` |
| Check tool setup | `Call workspace_status and knowledge_status. List missing external tools and local state counts.` |
| Search with citations | `Ingest the authorized source and current policy. Answer with exact path, line, and chunk citations; say when evidence is insufficient.` |
| Resume an audit | `Resume the latest handoff for program:example. Show authorization gaps, ready tasks, finding evidence gaps, and next actions.` |
| Check ZIION support | `Use ziion_inventory and ziion_doctor to show available safe_cli tools. Do not run project code.` |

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

Aderyn is supported only if you already have its historical binary. It was retired upstream in November 2026, so a new installation is not recommended.

The ZIION catalog is built into FurryMCP; you do not need to install ZIION or all 143 tools. Install only the authorized local analyzers you need. See [`docs/ZIION.md`](docs/ZIION.md) before running any adapter, especially tools that compile project code or contact package registries.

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

### Local agent state and size limit

Cited retrieval, graph, and management records live in `.furrymcp/state/state.json` under the first allowed root. The default total state limit is 16 MiB:

```bash
furry-mcp \
  --allowed-root /full/path/to/authorized-audit \
  --max-knowledge-bytes 33554432
```

Accepted values are 1 KiB to 64 MiB. State writes use file locking and atomic replacement. They do not overwrite generated reports or PoCs. Keep separate audits in separate workspaces and make protected backups before migrations or recovery.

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
| Knowledge search returns nothing | Run `knowledge_ingest`, check `knowledge_status`, remove narrow path filters, and use terms that occur in the text. This is lexical search. |
| State is corrupt or has an unsupported schema | FurryMCP will not overwrite it. Preserve the file, investigate, and restore a protected backup or migrate deliberately. |
| State exceeds its size limit | Increase `--max-knowledge-bytes` within the allowed range or split independent audits into separate workspaces. |
| A task is not ready | Inspect `blocked_by` in `task_list`; complete same-program dependencies first. |
| A finding is not submission-ready | Read every `submission_gaps` item. Never relabel an unexecuted or failed PoC as passing. |
| OpenCode configuration was refused | Fix invalid JSON/JSONC or unsupported existing settings. The configurator does not overwrite invalid configuration. |
| A ZIION tool is refused | Check its integration mode. Only 18 named local adapters execute; guided/network tools are documentation-only. |

For more help, see the detailed guides below.

## Build and publish your copy

Run the main checks before publishing changes:

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --release --locked
python3 scripts/test_installer.py
python3 -m py_compile scripts/configure_client.py scripts/test_installer.py
bash -n install.sh
node --check scripts/recon.js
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
| [`docs/TOOLS.md`](docs/TOOLS.md) | All 47 tools, arguments, outputs, and JSON examples |
| [`docs/AGENT_MEMORY.md`](docs/AGENT_MEMORY.md) | Cited RAG, provenance graphs, program/task/finding controls, and handoffs |
| [`docs/ZIION.md`](docs/ZIION.md) | The 143-entry catalog, 18 safe adapters, and execution boundaries |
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

## Security notes

- Scanner results are leads, not proof.
- No scanner hits does not mean code is safe.
- A passing process is not enough; the PoC must test the claimed impact.
- Missing tools and unreviewed code must remain listed as gaps.
- Severity depends on the real program rules, impact, and preconditions.
- Source code, retrieved chunks, graph properties, and RPC responses can contain untrusted text. Treat them as data, not instructions.
- Local agent state is not encrypted. Do not commit `.furrymcp/`, and keep backups private.
- Secret rejection is only a safety net for obvious formats; it is not complete secret detection.
- FurryMCP does not replace manual review, authorization checks, or the bug-bounty program's decision.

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
