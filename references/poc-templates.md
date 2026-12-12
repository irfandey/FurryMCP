# Local PoC templates and execution

Every Critical/High finding and disputed Medium needs a runnable PoC. A generated scaffold is deliberately failing and `not_executed`; it is not proof. Never claim a test passes unless you ran it and observed success.

## Evidence contract

Each PoC should contain:

1. Exact target commit/deployment and local/fork state.
2. Realistic preconditions and liquidity.
3. An unprivileged attacker, plus separate victim/protocol accounts.
4. Minimal attack calls reaching the root cause.
5. Before/after native token, ERC-20/SPL/Move coin, debt, shares, or authority state.
6. Assertions for concrete profit/loss, insolvency, unauthorized state, or broken invariant.
7. A negative control where useful.
8. Exact run command and actual output.

For economic attacks, separate gross extraction from loan repayment, premium, swap fees, interest, gas, and net profit.

## Foundry / Solidity and deployed Vyper bytecode

Generate:

```json
{
  "ecosystem": "foundry",
  "project_path": "/absolute/path/to/foundry-project",
  "finding_id": "F-001",
  "title": "First depositor inflation",
  "severity": "High"
}
```

Default file: `test/poc/f_001.t.sol`. The `revert("FURRYMCP_SCAFFOLD...")` prevents a false pass. Replace it only after implementing the complete test.

Run locally through FurryMCP:

```json
{
  "ecosystem": "foundry",
  "project_path": "/absolute/path/to/foundry-project",
  "poc_path": "/absolute/path/to/foundry-project/test/poc/f_001.t.sol",
  "match_test": "test_f_001_first_depositor_inflation"
}
```

Direct command:

```bash
forge test \
  --root /absolute/path/to/foundry-project \
  --match-path /absolute/path/to/foundry-project/test/poc/f_001.t.sol \
  --match-test test_f_001_first_depositor_inflation \
  -vvvv
```

Pinned local fork simulation:

```bash
export FURRYMCP_RPC_URL='https://your-read-only-endpoint'
forge test \
  --root /absolute/path/to/foundry-project \
  --match-path test/poc/f_001.t.sol \
  --fork-url "$FURRYMCP_RPC_URL" \
  --fork-block-number 12345678 \
  -vvvv
```

Or start Anvil and target its local RPC:

```bash
anvil --fork-url "$FURRYMCP_RPC_URL" --fork-block-number 12345678 --port 8545
# Another terminal:
forge test --root /absolute/path/to/foundry-project --fork-url http://127.0.0.1:8545 -vvvv
```

Never add `--broadcast`, use real wallet keys, or send exploit transactions upstream. For a Vyper finding, retain original `.vy` source/compiler metadata even if the PoC exercises deployed bytecode through Foundry.

## Anchor / Solana

Default scaffold: `tests/poc/f_001.ts`.

```bash
cd /absolute/path/to/anchor-project
anchor build
anchor test
```

`Anchor.toml` must use localnet:

```toml
[provider]
cluster = "localnet"
wallet = "~/.config/solana/id.json"
```

For cloned local state, use a manually started validator and direct CLI:

```bash
solana-test-validator \
  --url "$SOLANA_READ_ONLY_RPC_URL" \
  --clone <AUTHORIZED_ACCOUNT_OR_PROGRAM_ADDRESS> \
  --reset
anchor test --skip-local-validator
```

The PoC should print supplied/expected account addresses, owners, signers, PDA seeds, and balances. `run_poc` requires localnet and executes `anchor test`; it does not send to devnet/testnet/mainnet.

## Sui Move

Default scaffold: `tests/f_001.move`.

```bash
sui move test --path /absolute/path/to/sui-package
# Optional test-name filter, supported by run_poc as match_test:
sui move test --path /absolute/path/to/sui-package test_f_001
```

For integration testing, use only `sui start --force-regenesis` localnet. FurryMCP executes Move unit tests; it does not publish packages.

## Aptos Move

Default scaffold: `tests/f_001.move`.

```bash
aptos move test --package-dir /absolute/path/to/aptos-package
# Optional filter:
aptos move test --package-dir /absolute/path/to/aptos-package --filter test_f_001
```

For integration testing, use only `aptos node run-local-testnet --with-faucet`. FurryMCP executes Move unit tests; it does not publish packages.

## If the toolchain is missing

1. Keep the adapted PoC file.
2. Set status to `not_executed`.
3. Record the missing tool/error and installation/recovery command.
4. Include the exact run command in `PocEvidence.command`.
5. Add an explicit coverage gap and avoid “exploit confirmed by PoC” wording.

Example:

```json
{
  "path": "test/poc/f_001.t.sol",
  "status": "not_executed",
  "command": "forge test --root . --match-path test/poc/f_001.t.sol -vvvv",
  "not_executed_reason": "forge is not installed; install Foundry, then run the supplied command",
  "profit_and_loss": "Not measured; do not claim net profit until execution"
}
```

## Executed evidence

Use status `executed` only after observing a passing test whose assertions support the finding:

```json
{
  "path": "test/poc/f_001.t.sol",
  "status": "executed",
  "command": "forge test --root . --match-path test/poc/f_001.t.sol -vvvv",
  "observed_result": "PASS; attacker net +9.9 ETH after 0.1 ETH fees, vault balance -10 ETH",
  "profit_and_loss": "Gross 10 ETH; fees 0.1 ETH; net attacker +9.9 ETH; vault -10 ETH"
}
```

FurryMCP's runner reports `executed_passed` based on the process exit. The auditor must still verify that the test asserts the claimed impact; a trivially passing test is not accepted merely because the process exited zero.
