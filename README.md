# bunker

A Solana vault that holds SOL behind a hash-based one-time key (Winternitz) instead of an elliptic-curve key.

- `program/vault`: the on-chain program (pinocchio). Open, close (withdraw everything to one recipient), split.
- `program/wots`: the Winternitz one-time signature scheme: keccak-256 truncated to 28 bytes, w = 256, 28 message digits + 2 checksum digits, 840-byte signatures.
- `program/vectors`: test vectors from the Rust code, checked byte for byte by the TypeScript client.
- `vault-ts`: the browser client: key generation, key files, signing, instruction builders for `@solana/web3.js`.
- `program/REVIEW.md`: what changed from upstream and why, with the security notes.

Forked from [blueshift-gg/solana-winternitz-vault](https://github.com/blueshift-gg/solana-winternitz-vault) (MIT). The upstream signature had no checksum, which lets anyone who sees a signature forge one for another recipient. This fork adds the checksum and binds every signed message to the program, the vault and the recipient.

**One key, one withdrawal.** Each key signs exactly one withdrawal. Your key file is your vault's only key, so keep it safe.

## Build

```
cd program/vault && cargo build-sbf
cd vault-ts && npm ci && npm run test:vectors
```

MIT licence, see `LICENSE`.
