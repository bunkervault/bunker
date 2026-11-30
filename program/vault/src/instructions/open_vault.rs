use pinocchio::pubkey::Pubkey;
use pinocchio::{
    account_info::AccountInfo,
    instruction::{Seed, Signer},
    program_error::ProgramError,
    sysvars::{rent::Rent, Sysvar},
    ProgramResult,
};
use pinocchio_system::instructions::{Assign, CreateAccount, Transfer};

pub struct OpenVault {
    hash: [u8; 32],
    bump: [u8; 1],
}

impl OpenVault {
    pub fn deserialize(bytes: &[u8]) -> Result<Self, ProgramError> {
        let data: &[u8; 33] = bytes
            .try_into()
            .map_err(|_| ProgramError::InvalidInstructionData)?;
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&data[..32]);
        Ok(Self {
            hash,
            bump: [data[32]],
        })
    }

    pub fn process(&self, program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
        let [payer, vault, _system_program] = accounts else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };

        // bunker: refuse to "re-open" a live vault (the system program's Assign
        // would otherwise return Ok as a no-op).
        if vault.owner() == program_id {
            return Err(ProgramError::AccountAlreadyInitialized);
        }

        let rent = Rent::get()?.minimum_balance(0);
        let seeds = [Seed::from(&self.hash), Seed::from(&self.bump)];
        let signers = [Signer::from(&seeds)];

        let current = vault.lamports();
        if current == 0 {
            // Create our vault
            CreateAccount {
                from: payer,
                to: vault,
                lamports: rent,
                space: 0,
                owner: program_id,
            }
            .invoke_signed(&signers)
        } else {
            // bunker: the address already holds lamports (a transfer or a split
            // landed before open). CreateAccount would fail and strand them, so
            // top up to rent if needed and take ownership instead.
            if current < rent {
                Transfer {
                    from: payer,
                    to: vault,
                    lamports: rent - current,
                }
                .invoke()?;
            }
            Assign {
                account: vault,
                owner: program_id,
            }
            .invoke_signed(&signers)
        }
    }
}
