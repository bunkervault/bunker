// one-off: simulate closes with a 1.4M limit to measure CU per verify step
import { readFileSync } from "node:fs"; import { homedir } from "node:os"; import { join } from "node:path";
import { ComputeBudgetProgram, Connection, Keypair, Transaction } from "@solana/web3.js";
import * as b from "../src/index.ts";
const conn = new Connection("https://api.devnet.solana.com", "confirmed");
const payer = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(join(homedir(), ".config/bunker-devnet/payer.json"), "utf8"))));
const PID = b.DEVNET_PROGRAM_ID;
const k = b.generateKey();
const t = new Transaction().add(...b.openIx({ payer: payer.publicKey, key: k, lamports: 1_000_000, programId: PID }));
t.feePayer = payer.publicKey; t.recentBlockhash = (await conn.getLatestBlockhash()).blockhash; t.sign(payer);
const s = await conn.sendRawTransaction(t.serialize()); await conn.confirmTransaction(s, "confirmed"); console.log("open", s);
// simulation only: several recipients for calibration (never do this on a real vault)
for (let i = 0; i < 4; i++) {
  const sg = b.signClose(k, Keypair.generate().publicKey, PID);
  const ix = b.closeIx({ signed: sg, payer: payer.publicKey, programId: PID });
  ix[0] = ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 });
  const tt = new Transaction().add(...ix); tt.feePayer = payer.publicKey; tt.recentBlockhash = (await conn.getLatestBlockhash()).blockhash; tt.sign(payer);
  const r = await conn.simulateTransaction(tt);
  console.log(JSON.stringify({ steps: sg.steps, cu: r.value.unitsConsumed, err: r.value.err }));
}
const sg = b.signClose(k, payer.publicKey, PID);
const ix = b.closeIx({ signed: sg, payer: payer.publicKey, programId: PID }); ix[0] = ComputeBudgetProgram.setComputeUnitLimit({ units: 1_400_000 });
const tt = new Transaction().add(...ix); tt.feePayer = payer.publicKey; tt.recentBlockhash = (await conn.getLatestBlockhash()).blockhash; tt.sign(payer);
const s2 = await conn.sendRawTransaction(tt.serialize()); await conn.confirmTransaction(s2, "confirmed"); console.log("closed calib vault", s2);
