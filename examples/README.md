# Deliberately insecure local fixtures

Every example in this directory is **intentionally vulnerable** and exists only to test FurryMCP recon, scanner output, review prompts, and local PoC workflows. Never deploy or publish these programs to a public network, and never place real assets in them.

| Fixture | Intended review signals |
|---|---|
| `insecure/InsecureVault.sol` | Floating pragma, `tx.origin`, delegatecall, selfdestruct, low-level calls, timestamp dependence, packed encoding |
| `vyper/InsecureVault.vy` | Missing authorization and `raw_call` value flow |
| `solana-anchor/` | Unchecked vault/recipient accounts; missing authority, owner, PDA, and binding checks |
| `solana-native/` | Native account iteration without signer/owner/PDA/discriminator validation |
| `sui/` | Vault object withdrawal without owner/capability binding |
| `aptos/` | Resource withdrawal without signer/resource-owner binding |

## Standalone recon smoke test

From the repository root:

```bash
node scripts/recon.js examples > /tmp/furrymcp-examples-recon.md
cat /tmp/furrymcp-examples-recon.md
```

The report should identify EVM/Solidity, EVM/Vyper, Solana/Anchor, Solana/native Rust, Sui/Move, and Aptos/Move, with source nSLOC, entry points, privileged patterns, and risky-pattern leads. It does not claim the fixtures are exploitable on any deployment.

## MCP smoke test

Configure `--allowed-root` as this repository's absolute path, then ask the client to call:

1. `recon` with `{"path":"examples"}`.
2. `solidity_outline` with `{"path":"examples/insecure"}`.
3. `solidity_scan` with `{"path":"examples/insecure/InsecureVault.sol"}`.
4. `vulnerability_playbook` with `{"class":"missing-signer","ecosystem":"solana"}`.
5. `vulnerability_playbook` with `{"class":"move-capability"}`.
6. Manually triage every result; no fixture result is automatically a valid live-target finding.

## Fixture compilation

The examples are primarily recon fixtures. Their framework branches/versions are not audit reference pins. Use the actual target's dependency lockfiles and framework versions for real reviews. Compilation of the Solana/Move examples may download large upstream dependencies and is not required by FurryMCP CI.
