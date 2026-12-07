// DELIBERATELY INSECURE — local recon/review fixture only. Never deploy.
module furrymcp_examples::insecure_vault {
    use std::signer;
    use aptos_framework::aptos_coin::AptosCoin;
    use aptos_framework::coin::{Self, Coin};

    struct Vault has key {
        coins: Coin<AptosCoin>,
    }

    public entry fun withdraw(attacker: &signer, vault: address, amount: u64) acquires Vault {
        // Missing signer/resource-owner/capability check for the Vault address.
        let vault = borrow_global_mut<Vault>(vault);
        let stolen = coin::extract(&mut vault.coins, amount);
        coin::deposit(signer::address_of(attacker), stolen);
    }
}
