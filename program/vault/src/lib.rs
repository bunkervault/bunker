pub mod instructions;
use instructions::*;

use pinocchio::{
    account_info::AccountInfo, entrypoint, program_error::ProgramError, pubkey::Pubkey,
    ProgramResult,
};

// AMN9DCn1kp7dPF27XExvhpvZocRGtMELgXVxdbgicrSS (devnet)
pub const ID: Pubkey = [
    138, 240, 180, 15, 21, 110, 226, 208, 205, 62, 156, 143, 108, 7, 66, 35, 134, 174, 124, 2,
    244, 0, 135, 45, 55, 85, 216, 24, 202, 129, 189, 143,
];

entrypoint!(process_instruction);

fn process_instruction(
    _program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    let (discriminator, data) = instruction_data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    match VaultInstructions::try_from(discriminator)? {
        VaultInstructions::SplitVault => SplitVault::deserialize(data)?.process(accounts),
        VaultInstructions::OpenVault => OpenVault::deserialize(data)?.process(accounts),
        VaultInstructions::CloseVault => CloseVault::deserialize(data)?.process(accounts),
    }
}

/// Fast PDA equivalence check: sha256(seed, bump, program id, marker) == vault.
#[inline(always)]
pub(crate) fn check_vault(hash: &[u8; 32], bump: &[u8; 1], vault: &Pubkey) -> ProgramResult {
    if solana_nostd_sha256::hashv(&[hash.as_ref(), bump.as_ref(), ID.as_ref(), b"ProgramDerivedAddress"])
        .ne(vault)
    {
        return Err(ProgramError::MissingRequiredSignature);
    }
    Ok(())
}
