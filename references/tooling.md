# Tooling and environment reference

FurryMCP itself needs only Rust. External analyzers and test runners are optional: missing tools must be recorded as coverage gaps while manual review continues. Pin tool versions for reproducible audits and verify installation instructions against each upstream project.

## Core server

The easiest Linux, ZIION, or macOS setup is:

```bash
bash install.sh --root /absolute/path/to/audit-target
```

Add `--install-deps` when Rust or basic prerequisites are missing, `--client generic` to print MCP JSON, or `--client none` to avoid client changes. The installer does not install ZIION itself or its complete tool bundle. See [`../docs/ZIION.md`](../docs/ZIION.md).

Manual prerequisites:

- Rust **1.89 or newer** (the dependency tree's MSRV).
- Node.js **20 or newer** only for `scripts/recon.js` and MCP Inspector.
- Git for cloning and recording the exact target commit.

```bash
rustup toolchain install stable
rustup default stable
rustup component add rustfmt clippy
rustc --version
cargo --version
node --version
```

Build and inspect:

```bash
cd /path/to/FurryMCP
cargo build --release --locked
./target/release/furry-mcp --help
./target/release/furry-mcp --allowed-root /absolute/path/to/audit-target
```

The last command starts a **stdio MCP server**, not an interactive terminal. It will wait for JSON-RPC messages; this is normal.

## Analyzer matrix

| Tool | Purpose | Installation / availability | Important limitation |
|---|---|---|---|
| Slither | Solidity AST/static analysis | `python3 -m pip install slither-analyzer` in an isolated environment | Compilation/remapping problems can produce false negatives |
| Aderyn | Historical Solidity analyzer | Supported only when an existing `aderyn` binary is present | Retired upstream in November 2026; no supported install/upgrade path |
| Mythril | EVM symbolic execution | `python3 -m pip install mythril` in an isolated environment | Timeouts/path explosion are coverage gaps; FurryMCP disables on-chain data loading |
| Built-in scanner | Quick Solidity leads | Included | Lexical heuristics only; never proof |

For Python tools, a virtual environment avoids dependency conflicts:

```bash
python3 -m venv .audit-venv
source .audit-venv/bin/activate
python -m pip install --upgrade pip
python -m pip install slither-analyzer mythril vyper
slither --version
myth version
vyper --version
```

Install a target's exact Solidity compiler where needed:

```bash
python -m pip install solc-select
solc-select install 0.8.24
solc-select use 0.8.24
solc --version
```

Do not blindly use the version above; read the target pragma and deployment metadata.

## Foundry / EVM proof execution

Install from the official Foundry instructions:

```bash
curl -L https://foundry.paradigm.xyz -o foundry-install.sh
# Review the downloaded installer before executing it.
bash foundry-install.sh
foundryup
forge --version
anvil --version
cast --version
```

Useful local-only commands:

```bash
forge test --root /path/to/project -vvv
forge test --root /path/to/project --match-path test/poc/f_001.t.sol -vvvv
forge test --root /path/to/project --fork-url "$FURRYMCP_RPC_URL" --fork-block-number 12345678 -vvv
anvil --fork-url "$FURRYMCP_RPC_URL" --fork-block-number 12345678 --port 8545
```

`forge test --fork-url` simulates against fork state locally. It is not permission to broadcast to the upstream network. Never add `--broadcast`, use deployment scripts, or provide wallet keys to FurryMCP.

## Solana / Anchor

Install Solana/Agave tooling using the official Anza instructions, then Anchor Version Manager:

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

For a normal Anchor local test:

```toml
# Anchor.toml
[provider]
cluster = "localnet"
wallet = "~/.config/solana/id.json"
```

```bash
anchor build
anchor test
```

For explicitly cloned state, start a local validator yourself and inspect the cloned accounts before testing:

```bash
solana-test-validator \
  --url "$SOLANA_READ_ONLY_RPC_URL" \
  --clone <AUTHORIZED_ACCOUNT_OR_PROGRAM_ADDRESS> \
  --reset
# In another terminal, with Anchor.toml still set to localnet:
anchor test --skip-local-validator
```

FurryMCP's `run_poc` refuses `anchor test` unless `[provider]` is localnet/localhost. It runs `anchor test`, not `--skip-local-validator`. Manually started validator workflows remain available through the commands above. Review test code before execution: project tests are executable code, and a manifest check is not a complete sandbox.

## Sui Move

Install a current Sui CLI from the official MystenLabs releases or build it:

```bash
cargo install --locked --git https://github.com/MystenLabs/sui.git sui
sui --version
```

Local unit tests and localnet:

```bash
sui move test --path /path/to/move/package
sui start --force-regenesis
```

`run_poc` uses `sui move test`, which does not publish packages. Keep dependency revisions pinned for a real audit rather than copying an example manifest's branch name.

## Aptos Move

Install using the official Aptos CLI instructions or build from source:

```bash
cargo install --git https://github.com/aptos-labs/aptos-core.git aptos
aptos --version
aptos move test --package-dir /path/to/move/package
aptos node run-local-testnet --with-faucet
```

`run_poc` uses local Move unit tests only. Pin Aptos framework revisions and use the target's actual framework/language configuration.

## Additional EVM dynamic tools

These appear in `workspace_status` for workflow planning but are not automatically run by the 27-tool server:

```bash
# Echidna: use the official Crytic release/container instructions.
docker pull ghcr.io/crytic/echidna/echidna:latest

# Medusa (Go toolchain required).
go install github.com/crytic/medusa@latest

# Halmos (isolated Python environment recommended).
python3 -m pip install halmos
```

Echidna/Medusa fuzzing and Halmos symbolic checking are recommended follow-ups for confirmed invariants; they do not replace manual reasoning. Run them only with bounded local configurations and record versions/seeds.

## Version and troubleshooting checklist

Run these in the same environment used by the MCP client:

```bash
for tool in slither aderyn myth forge anvil cast solc vyper anchor solana-test-validator sui aptos node; do
  printf '%-24s' "$tool"
  command -v "$tool" || echo "NOT FOUND"
done
```

1. **Tool works in your shell but not in the MCP client:** GUI clients often have a different `PATH`. Use an absolute executable path for `furry-mcp`; configure the client environment or start it from the configured shell.
2. **Compilation fails:** install the exact compiler, dependencies, remappings, and framework versions. A scanner that could not compile is not a clean scan.
3. **Mythril times out:** narrow to one source file, preserve the timeout as a gap, and continue manually. Do not silently delete paths from scope.
4. **Aderyn is absent:** expected on a new installation because it is retired. Continue with Slither/Mythril and record that Aderyn coverage was unavailable.
5. **RPC failures:** use a dedicated read-only endpoint, pin a block, and check URL validity. Never put private keys or mnemonics in RPC URLs, source, reports, or Git history.
6. **Build scripts cannot run on a mounted filesystem:** set an executable Cargo target directory, for example `CARGO_TARGET_DIR=/tmp/furrymcp-target cargo test` on Linux.
7. **Tests execute untrusted code:** review the repository and test files first. Filesystem confinement does not sandbox compiler plugins, build scripts, FFI, or test code. Use a disposable container/VM with no wallet credentials for untrusted targets.
