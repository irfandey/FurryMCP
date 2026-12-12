# EVM and Solidity review reference

Use this after scope/recon, not as a substitute for protocol-specific invariants. A valid finding identifies a reachable root cause and demonstrates concrete impact.

## 1. Build the execution and authority map

For every external/public function record:

- Caller assumptions (`msg.sender`, `tx.origin`, relayer, meta-transaction signer, account abstraction).
- ETH/token flows and balance accounting before/after external calls.
- Roles, initialization state, pause state, and upgrade/proxy context.
- Contracts called, callback surface, return-value checks, and trusted integration assumptions.
- Storage reads/writes and invariants shared with other functions.

Include `receive`, `fallback`, callbacks, hooks, permit functions, liquidation/keeper functions, and views consumed by other protocols.

## 2. Reentrancy and unchecked calls — SC08 / SC06

Check more than `nonReentrant` presence:

1. State written after ETH/token/low-level calls.
2. Cross-function paths sharing debt, shares, reserves, roles, or allowances.
3. Read-only reentrancy where another contract prices an intermediate state.
4. ERC-777/721/1155 callbacks and arbitrary hooks.
5. Missing return-value/returndata checks, including tokens with nonstandard returns.
6. Reentrancy guards that do not cover all affected entry points or views.

A PoC should use an attacker contract, nested call trace, before/after balances, and a profit/loss or accounting assertion. A callback that merely executes is not enough.

## 3. Access control and initialization — SC01

Build an authority matrix covering initialization, reinitialization, upgrades, withdrawals, role administration, configuration, pause/recovery, and arbitrary calls. Test:

- Uninitialized proxy and implementation separately.
- Default roles and role-admin changes.
- `tx.origin`, signature signer, relayer, and caller confusion.
- Public functions assumed to be “only called internally.”
- Cross-contract authority where one vault/market's identity is not bound to the check.

Admin-only behavior is not automatically a vulnerability. Show which documented trust assumption is violated and who loses what.

## 4. Proxy and upgrade safety — SC10

At the exact deployment and block:

```text
EIP-1967 implementation: 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bcc
EIP-1967 admin:          0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103
EIP-1967 beacon:         0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50
```

Use `inspect_contract` for these slots, then verify code and permissions. Compare storage layouts including inherited contracts and gaps; test initializer/reinitializer authorization, selector clashes, implementation initialization, upgrade timelocks, and migration invariants. A local upgrade PoC should assert code address, storage meaning, assets, roles, and liveness before/after.

## 5. Signatures and permits — SC05 / SC01

Reconstruct exact signed bytes and test:

- EIP-712 domain separator, chain ID, verifying contract, action, and resource.
- Nonce consumption order, deadlines, cancellation, cross-function/account replay.
- `ecrecover(0)` rejection, malleability policy, contract-wallet signers.
- `abi.encodePacked` dynamic-type collisions and struct encoding.
- Permit front-running and relayer assumptions.

One signature must produce at most one intended effect in one domain. Include altered-domain negative controls.

## 6. Accounting, arithmetic, and tokens — SC07 / SC09 / SC02

Label units, decimals, sign, and rounding direction for every operation. Test first/last user, zero/one/dust/huge values, repeated round trips, downcasts, and signed values. Include:

- Donations and direct token transfers.
- Fee-on-transfer, rebasing, callbacks, nonstandard decimals, and missing returns.
- Shares/assets/debt/rewards conservation and actual-vs-internal balances.
- Multiplication before division, virtual offsets, and fixed-point scale changes.

For ERC-4626, explicitly simulate seed deposit → donation → victim deposit/mint → attacker redemption. Include all capital and fees; virtual liquidity can make inflation uneconomic.

## 7. Compiler and runtime review

- Pin pragmas for production; a floating pragma is normally a quality lead, not impact.
- Check compiler bugs relevant to the exact version, optimizer, via-IR, and EVM target.
- Review inline assembly memory, calldata, returndata, storage slots, and call conventions.
- Distinguish Keccak-256 selectors from standardized SHA3-256.
- Do not treat `selfdestruct`, PUSH0, or delegatecall behavior as identical across all chains/forks.

## 8. Negative controls and completion

For each dismissed lead, record the specific control: caller rejected, value bounded, unreachable state, insufficient liquidity, no consumer of the manipulated value, or no economic impact. For every unexecuted test, record the exact command and missing dependency. “No Slither findings” and “test scaffold created” are not completion evidence.
