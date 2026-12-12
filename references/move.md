# Sui and Aptos Move review reference

Move's type and ability system prevents many memory/resource bugs, but it does not prove application authorization or economics. Focus on object identity, signer/capability binding, shared state, generic types, and lifecycle invariants.

## Shared review model

For every entry/public function record:

- Expected signer/owner/capability and actual check.
- Object/resource address, UID/ID, type, owner, and shared/owned status.
- Coin/balance type and amount flow.
- Capability creation, storage, transfer, return, wrapping, and destruction.
- Abort behavior and whether an abort creates liveness impact.
- Conservation of assets and intended authority across the whole transaction.

A function taking `&mut Vault`, `&AdminCap`, or `&signer` is not automatically authorized: the capability/signer must be bound to the exact resource and action.

## Sui objects and capabilities — SC01 / SC02 / SC05

Review:

- `public entry`, `entry`, `public`, and `public(package)` exposure.
- `UID`/ID equality between capability and target object.
- `transfer::public_transfer` versus restricted transfer; accidental irrecoverable ownership.
- Shared-object mutation and transaction-order assumptions.
- `transfer::receive`/receiving objects and parent-child relationships.
- Dynamic fields: parent UID, key/value types, existence, addition/removal authorization.
- Hot-potato values that must be consumed and wrapper/unwrap flows.
- Generic `Coin<T>`/`Balance<T>` type confusion and coin merging/splitting.

Capability structs should generally be non-forgeable, created only in intended initialization, stored safely, and checked against the target object's ID/domain. Consider what happens if a capability is transferred legitimately.

Local test:

```bash
sui move test --path /path/to/sui/package
# For integration work, use a separate localnet only:
sui start --force-regenesis
```

## Aptos resources, signers, and objects — SC01 / SC02 / SC05

Review:

- `signer::address_of` compared with the exact resource/object owner.
- `exists`, `borrow_global`, `borrow_global_mut`, `move_to`, and `move_from` addresses/types.
- Resource-account signer capability creation and use.
- Object `ExtendRef`, `TransferRef`, `DeleteRef`, and `DeriveRef` generation/storage.
- Primary fungible-store versus object-store assumptions and dispatchable fungible assets.
- Generic coin types, extraction/deposit, and frozen/ungated stores.
- Initialization functions that can be replayed or called at an unintended address.

Local test:

```bash
aptos move test --package-dir /path/to/aptos/package
# For integration work, use local testnet only:
aptos node run-local-testnet --with-faucet
```

## PoC evidence

Use distinct attacker and authorized signers and realistic objects/resources. A strong test demonstrates:

1. Setup under the intended package and type parameters.
2. Unauthorized object/capability/account substitution or omitted authority.
3. Before/after balances and object/resource ownership.
4. Concrete theft, unauthorized mutation, or permanent liveness failure.
5. A negative control showing the intended path and corrected rejection behavior.

A test that merely aborts somewhere is not proof. Distinguish an expected type-safety/runtime abort from an exploit-preventing check.

## FurryMCP commands

```json
{
  "ecosystem": "sui",
  "project_path": "/absolute/path/to/sui-package",
  "finding_id": "F-002",
  "title": "Vault capability is not bound to object ID",
  "severity": "High"
}
```

Use `scaffold_poc`, adapt the generated `tests/f_002.move`, then call `run_poc` with ecosystem `sui` or `aptos`. The generated test deliberately aborts and is marked `not_executed` until actually run.

## Local fixtures

- `examples/sui/`: shared vault withdrawal without owner/capability binding.
- `examples/aptos/`: resource withdrawal without signer/resource-owner binding.

These fixtures are intentionally vulnerable and must never be published or deployed. Their dependency branches are examples, not audit pins; use the target's exact framework revisions.
