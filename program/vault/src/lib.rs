pub mod instructions;
use instructions::*;

use pinocchio::{
    account_info::AccountInfo, entrypoint, program_error::ProgramError, pubkey::Pubkey,
    ProgramResult,
};

entrypoint!(process_instruction);

fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    let (discriminator, data) = instruction_data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    match VaultInstructions::try_from(discriminator)? {
        VaultInstructions::SplitVault => SplitVault::deserialize(data)?.process(program_id, accounts),
        VaultInstructions::OpenVault => OpenVault::deserialize(data)?.process(program_id, accounts),
        VaultInstructions::CloseVault => CloseVault::deserialize(data)?.process(program_id, accounts),
    }
}

/// Fast PDA equivalence check: sha256(seed, bump, program id, marker) == vault.
/// lastkey: the program id is the one the runtime passes in, never a compiled-in
/// constant, so the same binary is correct on devnet and mainnet.
#[inline(always)]
pub(crate) fn check_vault(hash: &[u8; 32], bump: &[u8; 1], program_id: &Pubkey, vault: &Pubkey) -> ProgramResult {
    if solana_nostd_sha256::hashv(&[hash.as_ref(), bump.as_ref(), program_id.as_ref(), b"ProgramDerivedAddress"])
        .ne(vault)
    {
        return Err(ProgramError::MissingRequiredSignature);
    }
    Ok(())
}
