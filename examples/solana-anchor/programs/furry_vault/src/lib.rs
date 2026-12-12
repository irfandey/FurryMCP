// DELIBERATELY INSECURE — local recon/review fixture only. Never deploy.
use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

#[program]
pub mod furry_vault {
    use super::*;

    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        // Missing vault authority, PDA, owner, and recipient binding checks.
        **ctx.accounts.vault.try_borrow_mut_lamports()? -= amount;
        **ctx.accounts.recipient.try_borrow_mut_lamports()? += amount;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    /// CHECK: deliberately unchecked for the security fixture.
    #[account(mut)]
    pub vault: UncheckedAccount<'info>,
    /// CHECK: deliberately unchecked for the security fixture.
    #[account(mut)]
    pub recipient: UncheckedAccount<'info>,
}
