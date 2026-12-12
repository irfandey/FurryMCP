// DELIBERATELY INSECURE — local recon/review fixture only. Never deploy.
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint,
    entrypoint::ProgramResult,
    pubkey::Pubkey,
};

entrypoint!(process_instruction);

pub fn process_instruction(
    _program_id: &Pubkey,
    accounts: &[AccountInfo],
    _instruction_data: &[u8],
) -> ProgramResult {
    let accounts = &mut accounts.iter();
    let vault = next_account_info(accounts)?;
    let recipient = next_account_info(accounts)?;

    // Missing signer, owner, PDA, discriminator, and recipient binding checks.
    let amount = 1;
    **vault.try_borrow_mut_lamports()? -= amount;
    **recipient.try_borrow_mut_lamports()? += amount;
    Ok(())
}
