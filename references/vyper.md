# Vyper review reference

FurryMCP reads `.vy` files and includes them in multichain recon. Slither/Aderyn/Mythril support and compilation behavior vary by tool/version; do not assume Solidity analyzer coverage extends to Vyper. Manual review and Vyper-native tests remain necessary.

## High-priority review areas

### External calls and reentrancy — SC06 / SC08

Review `raw_call` arguments, especially `value`, `is_delegate_call`, `is_static_call`, gas, revert_on_failure, and return-data handling. Trace state changes after calls and token callbacks. Check `@nonreentrant` coverage across functions sharing state, and do not assume a guard protects views consumed elsewhere.

### Authorization — SC01

Vyper code often uses explicit assertions rather than modifier-heavy Solidity patterns. Search and manually validate:

- `assert msg.sender == ...` and role/ownership state.
- Initialization and owner assignment.
- Default exported/interface functions and `__default__` behavior.
- Module/import behavior for the exact Vyper version.

The absence of `onlyOwner` text does not imply missing authorization, and the presence of one assertion does not bind every affected resource.

### Arithmetic and precision — SC07 / SC09

Check decimal scaling, division order, conversion between signed/unsigned values, bounds, and rounding directions. Vyper's checked arithmetic and revert behavior can prevent overflow but may introduce denial of service at boundaries. Test zero denominators, dust, extreme values, and repeated round trips.

### Oracle and business logic — SC03 / SC02

Review AMM spot prices, donations, balance-dependent share calculations, stale price inputs, and min-out/deadline protections. Vyper's safer language defaults do not prevent flawed protocol economics.

### Proxy/delegate behavior — SC10

Inspect every delegatecall/minimal-proxy/forwarder design manually. Storage layout, target trust, initialization, and caller authorization remain relevant even though Vyper's proxy patterns differ from Solidity frameworks.

## Recommended workflow

1. Record exact Vyper version and EVM target from source/deployment.
2. Run `recon` and read all external/public functions.
3. Compile/test with the target's native environment:

   ```bash
   vyper examples/vyper/InsecureVault.vy
   vyper -f ir_runtime examples/vyper/InsecureVault.vy
   ```

   These commands inspect/compile the deliberately insecure local fixture; never deploy it.

4. Use Titanoboa, Boa, or the project's existing test framework for executable local proofs where available. FurryMCP's standardized PoC runner currently targets Foundry/Anchor/Sui/Aptos; a Vyper test can still be included under `poc/` and reported honestly with its exact command.
5. If using a Foundry integration for deployed Vyper bytecode, keep the original Vyper source and compiler metadata with the PoC.
6. Record analyzer limitations explicitly. A Solidity-only tool returning no Vyper issues is a coverage gap.

## Local fixture

`examples/vyper/InsecureVault.vy` deliberately permits anyone to call `withdraw_all` and drain the contract. It is solely for testing recon and review prompts. Do not deploy it to any network.
