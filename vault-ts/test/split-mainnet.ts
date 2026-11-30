// Mainnet split canary: open B (0.01) -> split 0.005 to the wallet, remainder into unopened vault C
// -> open C (adopts the pre-funded pda) -> close C to the wallet. Owner checked after every open.
import { readFileSync, writeFileSync } from "node:fs";
import { Connection, Keypair, PublicKey, Transaction, TransactionInstruction } from "@solana/web3.js";
import * as b from "../src/index.ts";
const conn = new Connection(process.env.RPC!, "confirmed");
const payer = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(process.env.PAYER!, "utf8"))));
const PID = new PublicKey(process.env.PROGRAM_ID!);
const me = payer.publicKey;
async function send(ixs: TransactionInstruction[], label: string) {
  const t = new Transaction().add(...ixs); t.feePayer = me; t.recentBlockhash = (await conn.getLatestBlockhash()).blockhash; t.sign(payer);
  const s = await conn.sendRawTransaction(t.serialize()); await conn.confirmTransaction(s, "confirmed");
  const info = await conn.getTransaction(s, { commitment: "confirmed", maxSupportedTransactionVersion: 0 });
  if (info?.meta?.err) throw new Error(`${label} failed ${JSON.stringify(info.meta.err)}`);
  console.log(label, s, "cu", info?.meta?.computeUnitsConsumed); return s;
}
async function owned(addr: PublicKey) { const i = await conn.getAccountInfo(addr); if (!i || !i.owner.equals(PID)) throw new Error(`owner check failed for ${addr.toBase58()}`); return i.lamports; }
const keyB = b.generateKey(), B = b.vaultAddress(keyB, PID).address;
const keyC = b.generateKey(), C = b.vaultAddress(keyC, PID).address;
const out: any = { programId: PID.toBase58() };
out.openB = await send(b.openIx({ payer: me, key: keyB, lamports: 10_000_000n, programId: PID }), "open B");
await owned(B);
out.split = await send(b.splitIx({ signed: b.signSplit(keyB, { amount: 5_000_000, split: me, recipient: C }, PID), payer: me, programId: PID }), "split B");
out.openC = await send(b.openIx({ payer: me, key: keyC, lamports: 0n, programId: PID }), "open C");
out.cLamports = await owned(C);
out.closeC = await send(b.closeIx({ signed: b.signClose(keyC, me, PID), payer: me, programId: PID }), "close C");
out.bAfter = (await conn.getAccountInfo(B))?.lamports ?? 0; out.cAfter = (await conn.getAccountInfo(C))?.lamports ?? 0;
console.log(JSON.stringify(out, null, 1));
writeFileSync(new URL("./split-mainnet.json", import.meta.url), JSON.stringify(out, null, 1));
