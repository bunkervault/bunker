use pinocchio::pubkey::Pubkey;
use bunker_wots::{close_message_digest, digits, recover_pubkey_hash, SIG_LEN};
use pinocchio::{account_info::AccountInfo, program_error::ProgramError, ProgramResult};

pub struct CloseVault<'a> {
    signature: &'a [u8; SIG_LEN],
    bump: [u8; 1],
}

impl<'a> CloseVault<'a> {
    pub fn deserialize(bytes: &'a [u8]) -> Result<Self, ProgramError> {
        if bytes.len() != SIG_LEN + 1 {
            return Err(ProgramError::InvalidInstructionData);
        }
        Ok(Self {
            signature: bytes[..SIG_LEN].try_into().unwrap(),
            bump: [bytes[SIG_LEN]],
        })
    }

    pub fn process(&self, program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
        let [vault, refund] = accounts else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };

        // bunker: a closed vault is system-owned with 0 lamports; without this a
        // replayed close would succeed as a no-op.
        if vault.owner() != program_id {
            return Err(ProgramError::IllegalOwner);
        }

        // bunker: the signed message binds the program, the vault and the recipient.
        let digest = close_message_digest(program_id, vault.key(), refund.key());
        let hash = recover_pubkey_hash(self.signature, &digits(&digest));
        crate::check_vault(&hash, &self.bump, program_id, vault.key())?;

        // Close Vault and refund balance to Refund account
        *refund.try_borrow_mut_lamports()? += vault.lamports();
        vault.close()
    }
}
