# FurryMCP running audit checklist

Copy this file into the audit workspace or use its categories in `create_audit_report.checklist`. Status values: `tested`, `partial`, `not_tested`, `not_applicable`. Every `tested` claim needs evidence; every `not_applicable` needs a reason. OWASP IDs are included so report coverage can be traced.

## Scope, recon, and invariants

- [ ] Authorization, program/contest URL, exact commit/deployments, chains, assets, scope, and exclusions recorded.
- [ ] Previous audits, known issues, acknowledged behavior, and duplicates reviewed.
- [ ] Source inventory and nSLOC generated; skipped/generated/vendored files identified.
- [ ] External/public entry points and privileged roles/accounts/objects/capabilities mapped.
- [ ] Asset, authority, oracle, signature, external-call, CPI, and cross-domain flows mapped.
- [ ] Protocol-specific conservation, solvency, authorization, monotonicity, and liveness invariants written.
- [ ] Trust assumptions and external dependencies documented.

Evidence / gaps:

```text

```

## SC01:2026 — Access Control Vulnerabilities

- [ ] Authority matrix completed for every privileged state transition.
- [ ] Initialization, reinitialization, default roles, and role administration tested.
- [ ] `msg.sender`, `tx.origin`, relayer, meta-transaction, and account-abstraction assumptions checked.
- [ ] Solana signer/owner/discriminator/resource relationships checked where applicable.
- [ ] Move signer/capability/object/resource ID relationships checked where applicable.
- [ ] Pause, recovery, sweep, emergency, and configuration powers reviewed against documented trust.

Evidence / gaps:

```text

```

## SC02:2026 — Business Logic Vulnerabilities

- [ ] Deposit/withdraw, mint/redeem, borrow/repay, liquidation, settlement, and reward sequences reviewed.
- [ ] Multi-actor, multi-block, and multi-transaction paths tested.
- [ ] First/last user, empty state, dust, donation, pause, upgrade, and recovery states tested.
- [ ] Keeper/relayer/solver incentives and griefing economics evaluated.
- [ ] Emergency exits and user recovery remain available under adversarial conditions.

Evidence / gaps:

```text

```

## SC03:2026 — Price Oracle Manipulation

- [ ] Oracle source/account/object identity and program/contract binding verified.
- [ ] Freshness, heartbeat, confidence, sequencer, fallback, and min/max behavior tested.
- [ ] Base/quote, inverse price, decimal scaling, and multi-hop conversions checked.
- [ ] Spot/donation/low-liquidity manipulation modeled with realistic capital and fees.
- [ ] Stale, zero, negative, extreme, and inconsistent values tested at every consumer.

Evidence / gaps:

```text

```

## SC04:2026 — Flash Loan–Facilitated Attacks

- [ ] Underlying business-logic/oracle/arithmetic/access-control root cause identified.
- [ ] Instant balance, vote, reward, collateral, share, and settlement dependencies reviewed.
- [ ] Atomic sequence repays the loan and includes premium, swap, interest, gas, and protocol costs.
- [ ] Net profit and victim/protocol loss asserted; persistent-capital alternative considered.

Evidence / gaps:

```text

```

## SC05:2026 — Lack of Input Validation

- [ ] Addresses, accounts, objects, types, amounts, arrays, and lengths validated.
- [ ] Signature domain, chain ID, verifier, action, resource, nonce, deadline, and signer checked.
- [ ] Packed/dynamic encoding ambiguity and malformed inputs tested.
- [ ] Solana remaining accounts, sysvars, token mints/programs, and duplicate accounts checked.
- [ ] Move generic coin types, dynamic-field keys/values, and object identity checked.

Evidence / gaps:

```text

```

## SC06:2026 — Unchecked External Calls

- [ ] Low-level call success and returndata length/content checked.
- [ ] Token return values, callbacks, hooks, and malicious dependency behavior tested.
- [ ] State updates after external calls traced.
- [ ] Solana CPI program ID, accounts, signer seeds, and return/error assumptions checked.
- [ ] Unexpected reverting/paused/upgraded integrations and emergency behavior reviewed.

Evidence / gaps:

```text

```

## SC07:2026 — Arithmetic Errors

- [ ] Units, decimals, sign, scale, and rounding direction labeled for every value.
- [ ] Multiplication/division order, repeated rounding, fixed-point conversions, and dust tested.
- [ ] Conservation and solvency assertions include bounded rounding tolerance.
- [ ] ERC-4626 empty-vault, donation, virtual-liquidity, and preview/execution behavior tested.
- [ ] Solana/Move direct balance/resource arithmetic reconciled with internal accounting.

Evidence / gaps:

```text

```

## SC08:2026 — Reentrancy Attacks

- [ ] ETH/token/low-level call and callback control-transfer graph built.
- [ ] Single-function, cross-function, cross-contract, and read-only reentrancy reviewed.
- [ ] Guards cover all affected entry points and shared state/views.
- [ ] Attacker-contract nested-call PoC executed or specific prevention control recorded.
- [ ] Before/after balances and exact profit/loss asserted.

Evidence / gaps:

```text

```

## SC09:2026 — Integer Overflow and Underflow

- [ ] Boundary values, casts, signed arithmetic, and downcasts reviewed.
- [ ] Exact compiler/language checked-arithmetic and abort semantics considered.
- [ ] Overflow/underflow paths evaluated for economic impact and denial of service.
- [ ] Zero, one, maximum, and near-boundary inputs tested.

Evidence / gaps:

```text

```

## SC10:2026 — Proxy & Upgradeability Vulnerabilities

- [ ] EIP-1967 implementation/admin/beacon or equivalent authority inspected at pinned state.
- [ ] Proxy and implementation initialization/reinitialization tested separately.
- [ ] Old/new storage layouts, inherited contracts, gaps, and migrations compared.
- [ ] Delegatecall targets, selector clashes, rollback, beacon, and upgrade timelocks reviewed.
- [ ] Local upgrade regression preserves assets, roles, storage meaning, and liveness.

Evidence / gaps:

```text

```

## Solana Anchor/native Rust

- [ ] Per-account owner/signer/writable/address/discriminator/resource matrix completed.
- [ ] PDA seed types/order/domain and canonical bump independently derived.
- [ ] `UncheckedAccount`, `AccountInfo`, manual/zero-copy deserialization, and remaining accounts reviewed.
- [ ] `invoke_signed` authority scope, CPI program identity, and duplicate mutable accounts tested.
- [ ] Token mint/authority/decimals and lamport/rent/close/reinitialize flows tested.
- [ ] Local validator PoC uses unprivileged keypairs and exact balance/state assertions.

Evidence / gaps:

```text

```

## Sui/Aptos Move

- [ ] Owned/shared objects, resources, capabilities, IDs, types, and entry functions inventoried.
- [ ] Capability creation/storage/transfer and exact target-object/domain binding checked.
- [ ] Sui public transfer, receiving, dynamic fields, hot potatoes, and shared-object flows reviewed.
- [ ] Aptos signer addresses, global resources, resource accounts, and object refs reviewed.
- [ ] Generic coin types, wrapping/unwrapping, and conservation invariants tested.
- [ ] Local Move tests include attacker/authorized negative controls and concrete impact assertions.

Evidence / gaps:

```text

```

## Vyper

- [ ] Exact Vyper version and EVM target recorded.
- [ ] `raw_call` value/delegate/static/revert behavior and return data reviewed.
- [ ] Explicit authorization assertions and initialization/default-function behavior checked.
- [ ] Arithmetic, oracle, business logic, and reentrancy tested with Vyper-native local tooling.
- [ ] Solidity-only analyzer limitations recorded as coverage gaps.

Evidence / gaps:

```text

```

## Web3/off-chain and integrations

- [ ] Chain ID, contract/program address, calldata/instruction, spender, and signature display validated.
- [ ] RPC failover, stale/malformed responses, reorg/finality, and indexer consistency reviewed.
- [ ] Permit/infinite-approval and misleading simulation/signature risks reviewed.
- [ ] API authentication, replay protection, rate limits, and key separation checked where in scope.

Evidence / gaps:

```text

```

## PoC, severity, and reporting

- [ ] Every Medium/High/Critical scanner candidate confirmed or dismissed with one-line evidence.
- [ ] Every High/Critical and disputed Medium has a runnable local PoC.
- [ ] Every `executed` status was actually observed passing and asserts the claimed impact.
- [ ] Every `not_executed` status has reason, exact command, and explicit coverage gap.
- [ ] Severity reflects concrete impact, likelihood, privileges, preconditions, and current program rules.
- [ ] Known issues, duplicates, admin-only behavior, and out-of-scope items removed/downgraded.
- [ ] `audit-report.md` includes triage, checklist, OWASP 2026 coverage, gaps, and unexplored leads.
- [ ] Report is private; publication waits for explicit permission.

Evidence / gaps:

```text

```
