// Simulate an open on a cluster and read the vault back: its owner must be the program itself.
import { readFileSync } from "node:fs";
import { Connection, Keypair, PublicKey, Transaction } from "@solana/web3.js";
import * as b from "../src/index.ts";
const conn = new Connection(process.env.RPC!, "confirmed");
const payer = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(process.env.PAYER!, "utf8"))));
const PID = new PublicKey(process.env.PROGRAM_ID!);
const key = b.generateKey();
const v = b.vaultAddress(key, PID).address;
const t = new Transaction().add(...b.openIx({ payer: payer.publicKey, key, lamports: 10_000_000n, programId: PID }));
t.feePayer = payer.publicKey; t.recentBlockhash = (await conn.getLatestBlockhash()).blockhash; t.sign(payer);
const r = await conn.simulateTransaction(t, undefined, [v]);
const owner = r.value.accounts?.[0] ? new PublicKey((r.value.accounts[0] as any).owner).toBase58() : null;
console.log({ err: r.value.err, vault: v.toBase58(), owner, ownerIsProgram: owner === PID.toBase58() });
process.exit(owner === PID.toBase58() && !r.value.err ? 0 : 1);
