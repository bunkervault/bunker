use pinocchio::pubkey::Pubkey;
use bunker_wots::{digits, recover_pubkey_hash, split_message_digest, SIG_LEN};
use pinocchio::{account_info::AccountInfo, program_error::ProgramError, ProgramResult};

pub struct SplitVault<'a> {
    signature: &'a [u8; SIG_LEN],
    amount: u64,
    bump: [u8; 1],
}

impl<'a> SplitVault<'a> {
    pub fn deserialize(bytes: &'a [u8]) -> Result<Self, ProgramError> {
        if bytes.len() != SIG_LEN + 8 + 1 {
            return Err(ProgramError::InvalidInstructionData);
        }
        Ok(Self {
            signature: bytes[..SIG_LEN].try_into().unwrap(),
            amount: u64::from_le_bytes(bytes[SIG_LEN..SIG_LEN + 8].try_into().unwrap()),
            bump: [bytes[SIG_LEN + 8]],
        })
    }

    pub fn process(&self, program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
        let [vault, split, refund] = accounts else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };

        // bunker: see close_vault.rs (replay after close)
        if vault.owner() != program_id {
            return Err(ProgramError::IllegalOwner);
        }

        // bunker: the signed message binds the program, the vault, the amount
        // and both recipients.
        let digest =
            split_message_digest(program_id, vault.key(), self.amount, split.key(), refund.key());
        let hash = recover_pubkey_hash(self.signature, &digits(&digest));
        crate::check_vault(&hash, &self.bump, program_id, vault.key())?;

        let total = vault.lamports();
        if self.amount > total {
            return Err(ProgramError::InsufficientFunds);
        }

        // Close Vault, send split balance to Split account, refund remainder to Refund account
        *split.try_borrow_mut_lamports()? += self.amount;
        *refund.try_borrow_mut_lamports()? += total - self.amount;

        vault.close()
    }
}
