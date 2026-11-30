// bunker vault client: Winternitz one-time keys + @solana/web3.js v1 instruction builders.
// Browser-safe: no node built-ins. Hashing via @noble/hashes, randomness via crypto.getRandomValues.
// Byte-for-byte port of program/wots (checked against test/vectors.json).
import { keccak_256 } from "@noble/hashes/sha3.js";
import { Buffer } from "buffer";
import {
  ComputeBudgetProgram,
  Connection,
  PublicKey,
  SystemProgram,
  TransactionInstruction,
} from "@solana/web3.js";

// ---------- scheme constants (must match program/wots/src/lib.rs) ----------
export const N = 28; // bytes per chain element
export const MSG_DIGITS = 28;
export const CHAINS = 30; // 28 message digits + 2 checksum digits
export const SIG_LEN = CHAINS * N; // 840
export const CHAIN_LEN = 256;
const enc = new TextEncoder();
const CLOSE_TAG = enc.encode("lastkey:close:v1");
const SPLIT_TAG = enc.encode("lastkey:split:v1");
const SECRET_TAG = enc.encode("lastkey:sk:v1");
const KEYFILE_TAG = enc.encode("lastkey:keyfile:v1");

export const IX_OPEN = 0;
export const IX_SPLIT = 1;
export const IX_CLOSE = 2;

/** Devnet program id (phase 1 go/no-go). Mainnet id will differ. */
export const DEVNET_PROGRAM_ID = new PublicKey("AMN9DCn1kp7dPF27XExvhpvZocRGtMELgXVxdbgicrSS");

// ---------- byte helpers ----------
export function toHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}
export function fromHex(h: string): Uint8Array {
  if (h.length % 2 !== 0 || /[^0-9a-f]/i.test(h)) throw new Error("bad hex");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}
function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}
function eq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
function u64le(v: bigint): Uint8Array {
  if (v < 0n || v > 0xffffffffffffffffn) throw new Error("amount out of u64 range");
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, v, true);
  return out;
}

// ---------- winternitz core ----------
export function chain(x: Uint8Array, times: number): Uint8Array {
  let v = x;
  for (let i = 0; i < times; i++) v = keccak_256(v).subarray(0, N);
  return v;
}

/** 28 message digits + checksum C = sum(255 - d_i) as two big-endian digits. */
export function digits(digest: Uint8Array): Uint8Array {
  const out = new Uint8Array(CHAINS);
  out.set(digest.subarray(0, MSG_DIGITS));
  let c = 0;
  for (let i = 0; i < MSG_DIGITS; i++) c += 255 - digest[i];
  out[MSG_DIGITS] = c >> 8;
  out[MSG_DIGITS + 1] = c & 0xff;
  return out;
}

export function verifySteps(d: Uint8Array): number {
  let s = 0;
  for (const x of d) s += x;
  return s;
}

export function closeMessage(programId: PublicKey, vault: PublicKey, recipient: PublicKey): Uint8Array {
  return concat(CLOSE_TAG, programId.toBytes(), vault.toBytes(), recipient.toBytes());
}

export function splitMessage(
  programId: PublicKey,
  vault: PublicKey,
  amount: bigint,
  split: PublicKey,
  recipient: PublicKey,
): Uint8Array {
  return concat(SPLIT_TAG, programId.toBytes(), vault.toBytes(), u64le(amount), split.toBytes(), recipient.toBytes());
}

export function secretFromSeed(seed: Uint8Array): Uint8Array[] {
  const sk: Uint8Array[] = [];
  for (let i = 0; i < CHAINS; i++) sk.push(keccak_256(concat(SECRET_TAG, seed, Uint8Array.of(i))).subarray(0, N));
  return sk;
}

export function pubkeyHashFromSeed(seed: Uint8Array): Uint8Array {
  const sk = secretFromSeed(seed);
  return keccak_256(concat(...sk.map((s) => chain(s, CHAIN_LEN))));
}

export function signDigits(seed: Uint8Array, d: Uint8Array): Uint8Array {
  const sk = secretFromSeed(seed);
  return concat(...sk.map((s, i) => chain(s, CHAIN_LEN - d[i])));
}

export function recoverPubkeyHash(sig: Uint8Array, d: Uint8Array): Uint8Array {
  if (sig.length !== SIG_LEN) throw new Error("bad signature length");
  const ends: Uint8Array[] = [];
  for (let i = 0; i < CHAINS; i++) ends.push(chain(sig.subarray(i * N, (i + 1) * N), d[i]));
  return keccak_256(concat(...ends));
}

// ---------- keys ----------
export interface VaultKey {
  /** 32-byte secret seed. Whoever holds it can sign once for this vault. */
  seed: Uint8Array;
  /** keccak256 of the 30 public chain ends; the vault PDA seed. */
  pubkeyHash: Uint8Array;
}

export function generateKey(): VaultKey {
  const seed = new Uint8Array(32);
  globalThis.crypto.getRandomValues(seed);
  return keyFromSeed(seed);
}

export function keyFromSeed(seed: Uint8Array): VaultKey {
  if (seed.length !== 32) throw new Error("seed must be 32 bytes");
  return { seed: Uint8Array.from(seed), pubkeyHash: pubkeyHashFromSeed(seed) };
}

const KEYFILE_FORMAT = "bunker-vault-key";
const KEYFILE_VERSION = 1;

function keyfileCheck(seed: Uint8Array, pubkeyHash: Uint8Array): string {
  return toHex(keccak_256(concat(KEYFILE_TAG, seed, pubkeyHash)).subarray(0, 8));
}

export function keyToFile(key: VaultKey): string {
  return JSON.stringify(
    {
      format: KEYFILE_FORMAT,
      version: KEYFILE_VERSION,
      scheme: "lastkey-wots-v1",
      seed: toHex(key.seed),
      pubkeyHash: toHex(key.pubkeyHash),
      check: keyfileCheck(key.seed, key.pubkeyHash),
      warning:
        "one-time key. it can sign exactly one withdrawal. anyone with this file can withdraw the vault. never reuse it for a second vault.",
    },
    null,
    2,
  );
}

/** Parses and fully re-derives a key file. Throws on any mismatch (bad re-upload). */
export function keyFromFile(text: string): VaultKey {
  let j: any;
  try {
    j = JSON.parse(text);
  } catch {
    throw new Error("key file is not valid json");
  }
  if (j?.format !== KEYFILE_FORMAT) throw new Error("not a bunker key file");
  if (j.version !== KEYFILE_VERSION) throw new Error(`unsupported key file version ${j.version}`);
  if (j.scheme !== "lastkey-wots-v1") throw new Error("unsupported scheme");
  if (typeof j.seed !== "string" || j.seed.length !== 64) throw new Error("bad seed");
  const seed = fromHex(j.seed);
  const pubkeyHash = fromHex(String(j.pubkeyHash));
  if (j.check !== keyfileCheck(seed, pubkeyHash)) throw new Error("key file checksum mismatch");
  const key = keyFromSeed(seed);
  if (!eq(key.pubkeyHash, pubkeyHash)) throw new Error("key file pubkey hash mismatch");
  return key;
}

// ---------- addresses ----------
export function vaultAddress(
  key: Pick<VaultKey, "pubkeyHash">,
  programId: PublicKey,
): { address: PublicKey; bump: number; pubkeyHash: Uint8Array } {
  const [address, bump] = PublicKey.findProgramAddressSync([key.pubkeyHash], programId);
  return { address, bump, pubkeyHash: key.pubkeyHash };
}

// ---------- open ----------
/** Open the vault and deposit `lamports` in one transaction (the payer also pays rent, returned on close). */
export function openIx(args: {
  payer: PublicKey;
  key: Pick<VaultKey, "pubkeyHash">;
  lamports: number | bigint;
  programId: PublicKey;
}): TransactionInstruction[] {
  const { address, bump, pubkeyHash } = vaultAddress(args.key, args.programId);
  const ixs = [
    new TransactionInstruction({
      programId: args.programId,
      keys: [
        { pubkey: args.payer, isSigner: true, isWritable: true },
        { pubkey: address, isSigner: false, isWritable: true },
        { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      ],
      data: Buffer.from(concat(Uint8Array.of(IX_OPEN), pubkeyHash, Uint8Array.of(bump))),
    }),
  ];
  if (BigInt(args.lamports) > 0n)
    ixs.push(SystemProgram.transfer({ fromPubkey: args.payer, toPubkey: address, lamports: BigInt(args.lamports) }));
  return ixs;
}

// ---------- signed withdrawals ----------
export interface SignedClose {
  kind: "close";
  programId: string;
  vault: string;
  bump: number;
  recipient: string;
  /** exact bytes hashed for the signature: tag || program id || vault || recipient */
  message: Uint8Array;
  signature: Uint8Array; // 840 bytes
  /** chain steps the program runs to verify (drives compute units) */
  steps: number;
}

export interface SignedSplit {
  kind: "split";
  programId: string;
  vault: string;
  bump: number;
  amount: string; // lamports, decimal string (u64)
  split: string;
  recipient: string;
  message: Uint8Array;
  signature: Uint8Array;
  steps: number;
}

/**
 * Sign the one withdrawal this key will ever make. Store the result and only resend it;
 * never call this twice with the same key for a different recipient.
 */
export function signClose(key: VaultKey, recipient: PublicKey, programId: PublicKey): SignedClose {
  const { address, bump } = vaultAddress(key, programId);
  // a close to the vault itself can never land, and a second signature would weaken the key
  if (recipient.equals(address)) throw new Error("recipient cannot be the vault itself");
  const message = closeMessage(programId, address, recipient);
  const d = digits(keccak_256(message));
  const signature = signDigits(key.seed, d);
  if (!eq(recoverPubkeyHash(signature, d), key.pubkeyHash)) throw new Error("self-check failed");
  return {
    kind: "close",
    programId: programId.toBase58(),
    vault: address.toBase58(),
    bump,
    recipient: recipient.toBase58(),
    message,
    signature,
    steps: verifySteps(d),
  };
}

/** Send `amount` lamports to `split` and everything else to `recipient`, closing the vault. Same one-time rule. */
export function signSplit(
  key: VaultKey,
  args: { amount: number | bigint; split: PublicKey; recipient: PublicKey },
  programId: PublicKey,
): SignedSplit {
  const amount = BigInt(args.amount);
  const { address, bump } = vaultAddress(key, programId);
  if (args.split.equals(address) || args.recipient.equals(address))
    throw new Error("split and recipient cannot be the vault itself");
  const message = splitMessage(programId, address, amount, args.split, args.recipient);
  const d = digits(keccak_256(message));
  const signature = signDigits(key.seed, d);
  if (!eq(recoverPubkeyHash(signature, d), key.pubkeyHash)) throw new Error("self-check failed");
  return {
    kind: "split",
    programId: programId.toBase58(),
    vault: address.toBase58(),
    bump,
    amount: amount.toString(),
    split: args.split.toBase58(),
    recipient: args.recipient.toBase58(),
    message,
    signature,
    steps: verifySteps(d),
  };
}

/** JSON-safe form for storing a signed withdrawal (localStorage etc). */
export function signedToJson(s: SignedClose | SignedSplit): string {
  return JSON.stringify({ ...s, message: toHex(s.message), signature: toHex(s.signature) });
}
export function signedFromJson(text: string): SignedClose | SignedSplit {
  const j = JSON.parse(text);
  return { ...j, message: fromHex(j.message), signature: fromHex(j.signature) };
}

// Measured on devnet (see REVIEW.md): CU = base + perStep * steps. Margin included.
export const CU_BASE = 20_000;
export const CU_PER_STEP = 185; // measured ~151/step (devnet fit + mainnet canary 620,752 cu at 4,080 steps); 185 is headroom, worst case 7140 steps -> 1.34M of 1.4M
export function computeUnitsFor(steps: number): number {
  return Math.min(1_400_000, CU_BASE + steps * CU_PER_STEP);
}

function checkProgram(signed: { programId: string }, programId: PublicKey) {
  if (signed.programId !== programId.toBase58()) throw new Error("signed for a different program id");
}

/**
 * Close instructions. `payer` pays the fee (it signs the transaction, not the vault).
 * Includes a compute-unit limit sized from the signature's verify steps.
 */
export function closeIx(args: { signed: SignedClose; payer: PublicKey; programId: PublicKey }): TransactionInstruction[] {
  const { signed, programId } = args;
  checkProgram(signed, programId);
  return [
    ComputeBudgetProgram.setComputeUnitLimit({ units: computeUnitsFor(signed.steps) }),
    new TransactionInstruction({
      programId,
      keys: [
        { pubkey: new PublicKey(signed.vault), isSigner: false, isWritable: true },
        { pubkey: new PublicKey(signed.recipient), isSigner: false, isWritable: true },
      ],
      data: Buffer.from(concat(Uint8Array.of(IX_CLOSE), signed.signature, Uint8Array.of(signed.bump))),
    }),
  ];
}

export function splitIx(args: { signed: SignedSplit; payer: PublicKey; programId: PublicKey }): TransactionInstruction[] {
  const { signed, programId } = args;
  checkProgram(signed, programId);
  return [
    ComputeBudgetProgram.setComputeUnitLimit({ units: computeUnitsFor(signed.steps) }),
    new TransactionInstruction({
      programId,
      keys: [
        { pubkey: new PublicKey(signed.vault), isSigner: false, isWritable: true },
        { pubkey: new PublicKey(signed.split), isSigner: false, isWritable: true },
        { pubkey: new PublicKey(signed.recipient), isSigner: false, isWritable: true },
      ],
      data: Buffer.from(
        concat(Uint8Array.of(IX_SPLIT), signed.signature, u64le(BigInt(signed.amount)), Uint8Array.of(signed.bump)),
      ),
    }),
  ];
}

// ---------- reads ----------
export interface VaultState {
  address: string;
  /** true while the vault is open (owned by the program) */
  open: boolean;
  lamports: number;
  owner: string | null;
}

export async function readVault(connection: Connection, address: PublicKey, programId?: PublicKey): Promise<VaultState> {
  const info = await connection.getAccountInfo(address);
  if (!info) return { address: address.toBase58(), open: false, lamports: 0, owner: null };
  const open = programId ? info.owner.equals(programId) : !info.owner.equals(SystemProgram.programId);
  return { address: address.toBase58(), open, lamports: info.lamports, owner: info.owner.toBase58() };
}

/** All open vaults (the program owns only vault accounts, all with 0 data bytes). */
export async function listVaults(
  connection: Connection,
  programId: PublicKey,
): Promise<{ count: number; totalLamports: number; vaults: { address: string; lamports: number }[] }> {
  const accts = await connection.getProgramAccounts(programId, {
    dataSlice: { offset: 0, length: 0 },
    filters: [{ dataSize: 0 }],
  });
  const vaults = accts.map((a) => ({ address: a.pubkey.toBase58(), lamports: a.account.lamports }));
  return { count: vaults.length, totalLamports: vaults.reduce((n, v) => n + v.lamports, 0), vaults };
}
