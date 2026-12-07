# Solana Anchor and native Rust review reference

Solana findings commonly arise from missing account relationships rather than Solidity-style call patterns. For every instruction, create an account-constraint matrix before hunting.

## Account-constraint matrix

| Account | Required checks |
|---|---|
| Authority | Exact signer or canonical PDA; bound to vault/market/user/resource |
| Program-owned data | Owner program, discriminator, data length, deserialization, address/PDA |
| PDA | Program ID, seed types/order/content, canonical bump, domain separation |
| Token account | Mint, token program, owner/authority, amount, decimals, account state |
| Mint | Exact expected mint, supply/decimals/freeze and mint authority where relevant |
| CPI program | Exact program ID and expected instruction/accounts; no attacker-selected target |
| Sysvar | Exact sysvar identity; do not trust an arbitrary lookalike account |
| Remaining accounts | Expected count, order, identity, owner, signer/writable flags, and relation |

Duplicate mutable accounts and closing/reinitialization sequences need separate review.

## Missing signer/owner checks — SC01 / SC05

### Anchor

Review `Signer`, `Account`, `UncheckedAccount`, `AccountInfo`, `has_one`, `constraint`, `seeds`, `bump`, `owner`, `token::mint`, and `token::authority`. Anchor's automatic checks apply only to the declared account type and constraints; they do not make an `UncheckedAccount` safe.

Look for:

- Public handlers with no authority signer.
- `has_one` omitted for a resource's authority.
- Manually deserialized or zero-copy accounts without owner/discriminator checks.
- Arbitrary recipients or token accounts not bound to the expected mint/vault.
- `init_if_needed`, close, and reinitialization abuse.

### Native programs

For every `next_account_info`, verify `is_signer`, `is_writable`, `owner`, `key`, data length/discriminator, and resource relationship. Account order alone is not authentication. Check `invoke`/`invoke_signed` program IDs, account metadata, seed domains, and PDA authority scope.

## PDA and account confusion — SC01 / SC05 / SC02

Derive the expected PDA independently. Seeds should bind every relevant vault, market, mint, user, epoch, and action domain without ambiguous concatenation. Check:

- Wrong/noncanonical bump acceptance.
- Missing program ID or seed identifier.
- One authority PDA reused to sign unrelated CPI actions.
- Fake account with valid-looking data but wrong owner.
- Cross-vault/user account substitution.
- Wrong token program, mint, or associated-token-address derivation.

A PoC should print expected and supplied keys, owners, seeds, and resulting balances/state. Deserialization success alone is not impact.

## Arithmetic and lamports — SC07 / SC09 / SC02

Use checked arithmetic for amounts. Review direct `lamports.borrow_mut()` changes, rent-exempt minimums, account resizing, closing refunds, integer casts, token decimals, and rounding. Reconcile actual token/lamport balances with internal accounting after every CPI.

## Local validation

Normal Anchor test:

```toml
[provider]
cluster = "localnet"
wallet = "~/.config/solana/id.json"
```

```bash
anchor build
anchor test
```

Cloned local state:

```bash
solana-test-validator \
  --url "$SOLANA_READ_ONLY_RPC_URL" \
  --clone <AUTHORIZED_ACCOUNT_OR_PROGRAM_ADDRESS> \
  --reset
anchor test --skip-local-validator
```

Use unprivileged generated keypairs. Snapshot lamports and token balances for attacker, victim, vault, and fee recipients. Assert exact net profit/loss or unauthorized state change and include a negative control. Never substitute mainnet/devnet/testnet for localnet in an exploit test.

## FurryMCP commands

```json
{
  "ecosystem": "anchor",
  "project_path": "/absolute/path/to/anchor-project",
  "finding_id": "F-001",
  "title": "Missing vault authority signer",
  "severity": "High"
}
```

Pass this to `scaffold_poc`, adapt `tests/poc/f_001.ts`, then call `run_poc` with ecosystem `anchor` and the same project path. FurryMCP refuses nonlocal Anchor providers. The generated test deliberately throws until adapted and is always `not_executed` initially.

## Local fixtures

- `examples/solana-anchor/`: unchecked vault and recipient accounts with no authority binding.
- `examples/solana-native/`: native account iteration with missing signer/owner/PDA checks.

Both are intentionally unsafe and must never be deployed.
