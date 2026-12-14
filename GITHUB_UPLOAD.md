# Upload FurryMCP to GitHub

The GitHub-ready ZIP contains the source repository, including hidden `.github` and `.gitignore` files. Upload the **extracted contents**, not only the ZIP.

## 1. Review before publishing

- Remove private reports, target code, RPC credentials, wallet material, and `.furrymcp/` state.
- Confirm you have permission to publish every included fixture and reference.
- Add the repository URL to `Cargo.toml` if desired; no placeholder owner is required by the package.
- Run the verification commands below.

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
python3 scripts/test_installer.py
node --check scripts/recon.js
```

## 2. Create an empty GitHub repository

Create a repository named `FurryMCP` through GitHub's web interface. Do not initialize it with a README, license, or `.gitignore`; the package already contains them.

## Option A: upload through the web

1. Extract `FurryMCP-GitHub.zip`.
2. Open the extracted `FurryMCP` folder.
3. In the empty GitHub repository, choose **Add file → Upload files**.
4. Drag all files and folders, including `.github/` and `.gitignore`.
5. Commit directly to `main`.
6. Confirm that `.github/workflows/ci.yml`, `docs/AGENT_MEMORY.md`, `docs/ZIION.md`, `install.sh`, and `scripts/configure_client.py` appear in the repository.

## Option B: use Git

```bash
cd /full/path/to/extracted/FurryMCP
git init -b main
git add .
git commit -m "Initial FurryMCP release"
git remote add origin https://github.com/YOUR_USERNAME/FurryMCP.git
git push -u origin main
```

Replace `YOUR_USERNAME` with the real owner. Use your normal secure GitHub authentication; never put a token in the repository or MCP state.

## 3. Suggested repository settings

- Description: **Multichain Rust MCP for provable Web3 audits with cited RAG, knowledge graphs, ZIION integration, and agent audit management.**
- Topics: `mcp`, `rust`, `web3-security`, `smart-contract-security`, `bug-bounty`, `solana`, `move`, `rag`, `knowledge-graph`, `ziion`.
- Enable GitHub Actions and private vulnerability reporting.
- Keep the MIT license and security policy.
- Create a `v0.3.0` release only after CI passes.

## 4. Test a fresh clone

```bash
git clone https://github.com/YOUR_USERNAME/FurryMCP.git
cd FurryMCP
cargo test --locked --all-targets
bash install.sh --root /full/path/to/authorized-audit --client none
```

The installer tests the project, builds a release binary, and installs it under `~/.local/bin` by default. Use `--client opencode` to configure OpenCode automatically or `--client generic` to print generic MCP JSON.
