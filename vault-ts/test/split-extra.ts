// Extra split negatives: validly signed over-balance split, and split replay after close.
import { readFileSync, writeFileSync } from "node:fs"; import { homedir } from "node:os"; import { join } from "node:path";
import { Connection, Keypair, Transaction, TransactionInstruction } from "@solana/web3.js";
import * as b from "../src/index.ts";
const conn = new Connection("https://api.devnet.solana.com", "confirmed");
const payer = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(join(homedir(), ".config/bunker-devnet/payer.json"), "utf8"))));
const to = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(join(homedir(), ".config/bunker-devnet/split-recipient.json"), "utf8")))).publicKey;
const PID = b.DEVNET_PROGRAM_ID; const out: any = {};
const mk = async (ixs: TransactionInstruction[]) => { const t = new Transaction().add(...ixs); t.feePayer = payer.publicKey; t.recentBlockhash = (await conn.getLatestBlockhash()).blockhash; t.sign(payer); return t; };
const send = async (ixs: TransactionInstruction[]) => { const s = await conn.sendRawTransaction((await mk(ixs)).serialize()); await conn.confirmTransaction(s, "confirmed"); return s; };
const sim = async (ixs: TransactionInstruction[]) => JSON.stringify((await conn.simulateTransaction(await mk(ixs))).value.err);
// guard
try { const k = b.generateKey(); b.signClose(k, b.vaultAddress(k, PID).address, PID); out.guard = "no throw"; } catch (e: any) { out.guard = e.message; }
// E: validly signed split for balance + 1
const kE = b.generateKey(); const E = b.vaultAddress(kE, PID);
out.openE = await send(b.openIx({ payer: payer.publicKey, key: kE, lamports: 5_000_000, programId: PID }));
const balE = (await b.readVault(conn, E.address, PID)).lamports;
out.overBalance = await sim(b.splitIx({ signed: b.signSplit(kE, { amount: balE + 1, split: to, recipient: payer.publicKey }, PID), payer: payer.publicKey, programId: PID }));
// clean-up close of E (test-only: E's key has now signed two messages; never in production)
out.closeE = await send(b.closeIx({ signed: b.signClose(kE, payer.publicKey, PID), payer: payer.publicKey, programId: PID }));
// F: valid split, then replay it
const kF = b.generateKey();
out.openF = await send(b.openIx({ payer: payer.publicKey, key: kF, lamports: 5_000_000, programId: PID }));
const sF = b.splitIx({ signed: b.signSplit(kF, { amount: 1_000_000, split: to, recipient: payer.publicKey }, PID), payer: payer.publicKey, programId: PID });
out.splitF = await send(sF);
out.splitReplayAfterClose = await sim(sF);
console.log(JSON.stringify(out, null, 1));
const r = JSON.parse(readFileSync(new URL("./devnet-results.json", import.meta.url), "utf8"));
r.negatives.N8_splitOverBalance_validSig = out.overBalance; r.negatives.N9_splitReplayAfterClose = out.splitReplayAfterClose;
writeFileSync(new URL("./devnet-results.json", import.meta.url), JSON.stringify(r, null, 2));
