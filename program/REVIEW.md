# bunker vault program: security review (2026-11-30)

Upstream: https://github.com/blueshift-gg/solana-winternitz-vault at commit
`beb312c7a62914079d68e7eee2c1a3e44bda7a3d` (2025-01-09), MIT, cloned in `upstream/`.
Signature crate it uses: `solana-winternitz` 0.1.1 (read from the cargo registry), with
`pinocchio` 0.7.0, `pinocchio-system` 0.2.1, `solana-nostd-keccak` 0.1.3, `solana-nostd-sha256` 0.1.3.

**Verdict: upstream as-is is NO-GO (forgeable signatures, see 4). The fork in `vault/` + `wots/`
fixes it and passed every devnet test: GO for phase 1, still unaudited.**

## 1. Upstream scheme
- Hash: keccak256, every chain step truncated to the first **28 bytes** (224 bits).
- w = 256: each digit is one byte, chain length 256. Public end = H^256(secret).
- 32 chains, one per byte of `keccak256(message)`. Signer releases H^(256 - d)(secret);
  verifier hashes it d more times.
- Signature: 32 x 28 = **896 bytes**.
- No checksum.

## 2. Pubkey hash and PDA
- Pubkey hash = a 5-level keccak merkle root over the 32 public ends (`merklize()`).
- Vault = PDA with seeds `[pubkey_hash (32), bump]`. The program checks it with
  `sha256(hash || bump || program_id || "ProgramDerivedAddress") == vault` (no curve check
  needed because only `open` can create it, through `invoke_signed`).
- `open` funds only rent (0 data bytes); the deposit is a plain system transfer to the PDA.

## 3. What the upstream signature covers
- close: `keccak256(refund pubkey)`. Only the recipient. **Not** the vault, the bump,
  the program id or any amount.
- split: `keccak256(amount_le8 || split || refund)`. No vault, no program id.
- No domain tag between close and split (they only differ by message length).

## 4. Forgery: NO-GO in upstream
Without a checksum, anyone holding a valid signature on digest d can hash elements forward
and produce a valid signature on any digest d' with d'_i <= d_i for every i. For close, the
attacker picks the recipient: grind keypairs (or PDAs, which are cheap sha256 hashes) until
`keccak256(recipient)` is digit-wise below d. Success chance per try is
prod((d_i + 1) / 256), about 2^-45.5 for a typical digest (estimate: the mean of
log2((d+1)/256) over uniform bytes is about -1.42 bits, times 32) and much better for digests
with many high bytes. That is plausibly GPU-feasible offline (estimate, not measured), and the signature is visible
to anyone the moment it is sent (RPCs, leaders, a dropped or failed tx, anywhere the site
stores it). A front-runner who wins the grind redirects the whole vault. Same for split.

### The fix (in `wots/src/lib.rs`, used by the program and the vector generator)
- Sign **28 message digits** (first 28 bytes of keccak256(message)) plus a **2-digit checksum**
  `C = sum(255 - d_i)`, big-endian base 256. 30 chains, **840-byte signature**.
- Why it works: in this construction a forger can only *lower* digits. Lowering any message
  digit raises C, and a higher C needs at least one checksum digit to rise, which means
  inverting the hash. Host test `forward_hash_forgery_rejected` builds the upstream attack
  and shows it fails; devnet negative N2 (advanced signature) fails with
  `MissingRequiredSignature`.
- Why 28 + 2: 32 + 2 (34 chains, 952 bytes) puts split at about 1,271 bytes, over the
  1,232 limit even without a priority-fee ix. 30 + 2 (896 bytes) would fit by about 5 bytes
  with both compute-budget ixs, too tight for whatever a wallet adds. 28 + 2 leaves 61 bytes
  spare on split and 102 on close (with a price ix). 28 digest bytes = 224 bits, the same
  level as the 28-byte chain hash.
- Pubkey hash is now `keccak256(concat of the 30 public ends)` (one hash, replaces the
  32-leaf merkle tree). PDA seeds unchanged in shape: `[pubkey_hash, bump]`.
- Messages now bind everything, with a tag per instruction:
  - close: `"bunker:close:v1" || program_id || vault || recipient`
  - split: `"bunker:split:v1" || program_id || vault || amount_le8 || split || recipient`
  Binding the vault stops one signature draining a second vault opened with the same key
  and a different bump (possible upstream). Devnet N4 (close signature used as split) fails.
- Secret: one 32-byte seed; chain i starts at `keccak256("bunker:sk:v1" || seed || i)[..28]`.

### Remaining strength notes
- 224-bit chain values and digest: about 2^224 classical second preimage, about 2^112 with
  Grover. Digest collisions (2^112) don't help: the owner composes the only message signed.
- No per-chain tweaks (unlike WOTS+), so an attacker targeting T published chain values at
  once gets a T-fold speedup. With a million vaults T is about 2^33: still about 2^191.

## 5. Replay after close
- Upstream: after `close()` the vault is system-owned with 0 lamports. A replay passes the
  signature and PDA checks, adds 0 lamports and rewrites unchanged fields, so it most likely
  **succeeds as a no-op** (from reading pinocchio 0.7 `close_unchecked` and the runtime rule
  that unchanged accounts pass; **not verified on chain against upstream**).
- Fork: close and split now require `vault.owner == program id`. Devnet N6 (replay after
  close, fresh blockhash so the duplicate check isn't what stops it) fails with `IllegalOwner`.
- Still true by design: anyone can re-open the same pubkey hash after a close. If SOL is then
  sent to it, anyone can replay the old public close signature, and it pays the **original
  recipient**. That's not theft. It's also a rescue path for SOL sent to a closed vault
  address by mistake. The ui must never reuse a key.

## 6. Pre-funded PDA (stranding and griefing)
- Upstream `open` uses CreateAccount, which fails if the address already holds lamports. A
  1-transfer griefer (or a split whose remainder goes to a not-yet-opened vault) blocks
  `open` forever and strands the lamports: no instruction moves SOL out of a system-owned PDA.
- Fork: if the PDA already has lamports, `open` tops up to rent if needed and takes it over
  with `Assign` (signed by the PDA seeds). It refuses an already-open vault
  (`AccountAlreadyInitialized`, devnet N5). Verified on devnet: a griefed address still opens
  (run griefD), and split → remainder into the unopened vault C → open C → close C paid out
  everything. **Not verified:** the `current < rent` top-up branch. A system transfer to a new
  address must already be rent-exempt, so it only matters if rent rises.
- Open is not idempotent: a retried or front-run open fails the whole open + deposit tx
  (`AccountAlreadyInitialized`). The site should fall back to a plain transfer when the vault
  is already open. Owner/planner call whether the program should treat it as a no-op instead.

## 7. Other checks
- split: explicit `amount <= vault lamports` (`InsufficientFunds`, devnet N8 with a valid
  signature). Split replay after close fails with `IllegalOwner` (N9). Upstream relied on the
  runtime's balance check.
- A signature whose tx can never land (recipient = the vault) can't be safely replaced,
  because a second signature weakens the key. `signClose`/`signSplit` refuse the vault as a
  recipient; the site should also validate the address before signing.
- Upstream's mollusk tests were dropped, not ported; testing is host unit tests in `wots/`
  plus the devnet runs.
- Compute: verify cost = about 4,669 + 151 x steps CU (fit over 5 devnet closes). Steps =
  sum of the 30 digits, at most 7,140 → **worst case about 1,082,809 CU**, under the 1.4M cap,
  so no vault can become too expensive to close. `closeIx` sets the limit to
  10,000 + 160 x steps. These CU numbers are **devnet measurements**: the worst case only
  breaks the 1.4M cap above about 195 CU per step, and the 160-per-step limit in `closeIx`
  would fail first if mainnet costs more. Do a mainnet canary close (and re-measure) before
  the upgrade authority is revoked.
- Tx size (legacy tx, one fee payer): close to a third address **1,118 bytes** (1,130 with a
  priority-fee ix), split **1,159** (1,171). Limit 1,232.
- `.so` 28,024 bytes, built with `--remap-path-prefix` (no build paths inside).

## 8. Caveats to publish
- Unaudited. Devnet program is upgradeable (devnet deployer key); mainnet immutability is
  the owner's call.
- One-time key: sign one withdrawal, store it, only resend it. Re-signing another recipient
  with the same key leaks enough chain values to start forging.
- The key file holds the seed in plain json (no password). Anyone with the file can withdraw.
- A split to a brand-new recipient must be at least rent-exempt (the runtime rejects less).
- The program has no deposit cap. The 5 SOL cap is ui-only.

## Changes from upstream (all marked `bunker:` in the source)
1. Program id: `AMN9DCn1kp7dPF27XExvhpvZocRGtMELgXVxdbgicrSS` (devnet).
2. Signature scheme: checksum, 30 chains, 840-byte signature, flat pubkey hash (`wots/`).
3. Signed messages: tagged, bind program id + vault (+ amount, split) + recipient.
4. close/split: vault owner check (replay after close).
5. split: explicit amount check.
6. open: refuses a live vault; adopts a pre-funded PDA with Transfer (top-up) + Assign.
7. Release profile: opt-level z, fat lto, overflow checks on.
