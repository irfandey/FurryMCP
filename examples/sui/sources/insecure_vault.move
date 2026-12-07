// DELIBERATELY INSECURE — local recon/review fixture only. Never deploy.
module furrymcp_examples::insecure_vault {
    use sui::balance::Balance;
    use sui::coin;
    use sui::sui::SUI;
    use sui::transfer;
    use sui::tx_context::{Self, TxContext};

    public struct Vault has key {
        id: UID,
        balance: Balance<SUI>,
    }

    public entry fun withdraw(vault: &mut Vault, amount: u64, ctx: &mut TxContext) {
        // Missing owner/capability check binding the caller to this Vault object.
        let withdrawn = coin::take(&mut vault.balance, amount, ctx);
        transfer::public_transfer(withdrawn, tx_context::sender(ctx));
    }
}
