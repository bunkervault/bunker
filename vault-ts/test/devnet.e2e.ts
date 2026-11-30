// Devnet end-to-end for the bunker vault program, driven by src/index.ts.
// Fee payer = an ordinary keypair (stands in for Phantom). Run: npx tsx test/devnet.e2e.ts
import { readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import {
  ComputeBudgetProgram,
  Connection,
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  SystemProgram,
  Transaction,
  TransactionInstruction,
} from "@solana/web3.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import * as b from "../src/index.ts";

const RPC = "https://api.devnet.solana.com";
const conn = new Connection(RPC, "confirmed");
const PID = b.DEVNET_PROGRAM_ID;
const load = (n: string) =>
  Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(join(homedir(), ".config", "bunker-devnet", n + ".json"), "utf8"))));
const payer = load("payer");
const recipient = load("recipient").publicKey;
const splitTo = load("split-recipient").publicKey;

const results: any = { programId: PID.toBase58(), rpc: RPC, runs: {}, negatives: {}, measurements: {} };
const link = (s: string) => `https://solscan.io/tx/${s}?cluster=devnet`;
let failures = 0;
const ok = (name: string, cond: boolean, detail = "") => {
  console.log(`${cond ? "PASS" : "FAIL"} ${name} ${detail}`);
  if (!cond) failures++;
};

async function tx(ixs: TransactionInstruction[]): Promise<Transaction> {
  const t = new Transaction().add(...ixs);
  t.feePayer = payer.publicKey;
  t.recentBlockhash = (await conn.getLatestBlockhash("confirmed")).blockhash;
  t.sign(payer);
  return t;
}
async function send(ixs: TransactionInstruction[], label: string) {
  const t = await tx(ixs);
  const sig = await conn.sendRawTransaction(t.serialize(), { skipPreflight: false });
  await conn.confirmTransaction(sig, "confirmed");
  const info = await conn.getTransaction(sig, { commitment: "confirmed", maxSupportedTransactionVersion: 0 });
  const cu = info?.meta?.computeUnitsConsumed;
  console.log(`  ${label}: ${link(sig)} cu=${cu} size=${t.serialize().length}`);
  return { sig, link: link(sig), cu, size: t.serialize().length, err: info?.meta?.err ?? null };
}
async function simulate(ixs: TransactionInstruction[]) {
  const t = await tx(ixs);
  const r = await conn.simulateTransaction(t);
  return { err: r.value.err, logs: r.value.logs ?? [], cu: r.value.unitsConsumed };
}
const errName = (err: any) => JSON.stringify(err);
const bal = (p: PublicKey) => conn.getBalance(p, "confirmed");

async function main() {
  console.log("payer", payer.publicKey.toBase58(), (await bal(payer.publicKey)) / LAMPORTS_PER_SOL, "sol");

  // ---------- 1. open 0.1 sol -> close to a third address ----------
  const keyA = b.generateKey();
  const A = b.vaultAddress(keyA, PID);
  // key file round trip, as the site will force it
  const keyA2 = b.keyFromFile(b.keyToFile(keyA));
  ok("keyfile round trip", b.toHex(keyA2.seed) === b.toHex(keyA.seed));
  const deposit = Number(process.env.E2E_A ?? 0.1) * LAMPORTS_PER_SOL;
  const open = await send(b.openIx({ payer: payer.publicKey, key: keyA, lamports: deposit, programId: PID }), "open A 0.1");
  const stA = await b.readVault(conn, A.address, PID);
  ok("vault A open + funded", stA.open && stA.lamports > deposit, `lamports=${stA.lamports}`);
  const listed = await b.listVaults(conn, PID);
  ok("listVaults sees A", listed.vaults.some((v) => v.address === A.address.toBase58()), `count=${listed.count} total=${listed.totalLamports}`);
  results.measurements.listVaultsAfterOpen = { count: listed.count, totalLamports: listed.totalLamports };

  const signedA = b.signClose(keyA, recipient, PID);
  // stored and resent form survives json
  const signedA2 = b.signedFromJson(b.signedToJson(signedA)) as b.SignedClose;
  const closeIxs = b.closeIx({ signed: signedA2, payer: payer.publicKey, programId: PID });
  const before = await bal(recipient);
  const sim = await simulate(closeIxs);
  ok("close A simulates", sim.err === null, `cu=${sim.cu} steps=${signedA.steps}`);

  // negatives on the live vault A (simulation, program errors asserted)
  // N1: same signature, different recipient
  const n1 = b.closeIx({ signed: { ...signedA, recipient: splitTo.toBase58(), steps: 7140 }, payer: payer.publicKey, programId: PID });
  const r1 = await simulate(n1);
  ok("N1 same sig, other recipient fails", errName(r1.err).includes("MissingRequiredSignature"), errName(r1.err));
  // also land it on chain as a failed tx for the record
  {
    const t = await tx(n1);
    const s = await conn.sendRawTransaction(t.serialize(), { skipPreflight: true });
    await conn.confirmTransaction(s, "confirmed");
    const info = await conn.getTransaction(s, { commitment: "confirmed", maxSupportedTransactionVersion: 0 });
    results.negatives.N1_onchain = { sig: s, link: link(s), err: info?.meta?.err };
    ok("N1 landed and failed on chain", info?.meta?.err != null, `${link(s)} ${errName(info?.meta?.err)}`);
  }
  results.negatives.N1_otherRecipient = errName(r1.err);
  // N2: advanced signature (hash one chain forward: the upstream forgery move)
  {
    const d = b.digits(keccak_256(signedA.message));
    const i = [...d.subarray(0, b.MSG_DIGITS)].findIndex((x) => x > 0);
    const adv = Uint8Array.from(signedA.signature);
    adv.set(b.chain(adv.subarray(i * b.N, (i + 1) * b.N), 1), i * b.N);
    const r = await simulate(b.closeIx({ signed: { ...signedA, signature: adv }, payer: payer.publicKey, programId: PID }));
    ok("N2 advanced signature fails", errName(r.err).includes("MissingRequiredSignature"), errName(r.err));
    results.negatives.N2_advancedSig = errName(r.err);
  }
  // N3: wrong key (a different key signs a close bound to vault A)
  {
    const keyX = b.generateKey();
    const msg = b.closeMessage(PID, A.address, recipient);
    const d = b.digits(keccak_256(msg));
    const forged: b.SignedClose = { ...signedA, signature: b.signDigits(keyX.seed, d), steps: b.verifySteps(d) };
    const r = await simulate(b.closeIx({ signed: forged, payer: payer.publicKey, programId: PID }));
    ok("N3 wrong key fails", errName(r.err).includes("MissingRequiredSignature"), errName(r.err));
    results.negatives.N3_wrongKey = errName(r.err);
  }
  // N4: the close signature replayed as a split (domain separation)
  {
    const asSplit: b.SignedSplit = {
      kind: "split", programId: PID.toBase58(), vault: signedA.vault, bump: signedA.bump, amount: "0",
      split: recipient.toBase58(), recipient: recipient.toBase58(), message: signedA.message,
      signature: signedA.signature, steps: 7140, // an attacker sets the max cu limit
    };
    const r = await simulate(b.splitIx({ signed: asSplit, payer: payer.publicKey, programId: PID }));
    ok("N4 close sig used as split fails", errName(r.err).includes("MissingRequiredSignature"), errName(r.err));
    results.negatives.N4_closeAsSplit = errName(r.err);
  }
  // N5: open an already open vault
  {
    const r = await simulate(b.openIx({ payer: payer.publicKey, key: keyA, lamports: 0, programId: PID }));
    ok("N5 re-open live vault fails", errName(r.err).includes("AccountAlreadyInitialized"), errName(r.err));
    results.negatives.N5_reopenLive = errName(r.err);
  }

  // the real close
  const vaultBefore = (await b.readVault(conn, A.address, PID)).lamports;
  const close = await send(closeIxs, "close A");
  const after = await bal(recipient);
  ok("recipient got the whole vault", after - before === vaultBefore, `+${after - before} lamports (vault had ${vaultBefore})`);
  const stA2 = await b.readVault(conn, A.address, PID);
  ok("vault A gone", !stA2.open && stA2.lamports === 0);
  results.runs.openA = open;
  results.runs.closeA = { ...close, steps: signedA.steps, recipientDelta: after - before };

  // N6: replay after close, fresh blockhash so the dedup check can't be what stops it
  {
    const r = await simulate(closeIxs);
    ok("N6 replay after close fails", errName(r.err).includes("IllegalOwner"), errName(r.err));
    results.negatives.N6_replayAfterClose = errName(r.err);
  }

  // ---------- tx size with a priority-fee ix too (wallets may add one) ----------
  {
    const price = ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 1000 });
    const tClose = await tx([price, ...closeIxs]);
    results.measurements.closeTxBytes = close.size;
    results.measurements.closeTxBytesWithPriceIx = tClose.serialize().length;
  }

  // ---------- 2. open -> split (remainder into an unopened new vault) -> open it -> close ----------
  const keyB = b.generateKey();
  const B = b.vaultAddress(keyB, PID);
  const keyC = b.generateKey(); // the new key for the remainder, backed up first in the ui
  const C = b.vaultAddress(keyC, PID);
  const openB = await send(b.openIx({ payer: payer.publicKey, key: keyB, lamports: Number(process.env.E2E_B ?? 0.05) * LAMPORTS_PER_SOL, programId: PID }), "open B");
  const bLamports = (await b.readVault(conn, B.address, PID)).lamports;
  const amount = Number(process.env.E2E_SPLIT ?? 0.02) * LAMPORTS_PER_SOL;
  const signedB = b.signSplit(keyB, { amount, split: splitTo, recipient: C.address }, PID);
  const splitIxs = b.splitIx({ signed: signedB, payer: payer.publicKey, programId: PID });
  // N7: amount above the balance (re-signed would be needed; here: tamper amount -> sig fails first)
  {
    const r = await simulate(b.splitIx({ signed: { ...signedB, amount: String(amount + 1), steps: 7140 }, payer: payer.publicKey, programId: PID }));
    ok("N7 tampered split amount fails", errName(r.err).includes("MissingRequiredSignature"), errName(r.err));
    results.negatives.N7_tamperedAmount = errName(r.err);
  }
  const splitBefore = await bal(splitTo);
  const split = await send(splitIxs, "split B");
  const splitAfter = await bal(splitTo);
  const cState = await b.readVault(conn, C.address, PID);
  ok("split recipient got amount", splitAfter - splitBefore === amount, `+${splitAfter - splitBefore}`);
  ok("remainder sits at unopened vault C (system-owned)", !cState.open && cState.lamports === bLamports - amount, `lamports=${cState.lamports} owner=${cState.owner}`);
  {
    const t = await tx([ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 1000 }), ...splitIxs]);
    results.measurements.splitTxBytes = split.size;
    results.measurements.splitTxBytesWithPriceIx = t.serialize().length;
  }
  // open C on the pre-funded address (Assign path), no extra deposit
  const openC = await send(b.openIx({ payer: payer.publicKey, key: keyC, lamports: 0, programId: PID }), "open C (pre-funded)");
  const cOpen = await b.readVault(conn, C.address, PID);
  ok("vault C adopted by program", cOpen.open && cOpen.lamports === cState.lamports, `lamports=${cOpen.lamports}`);
  const signedC = b.signClose(keyC, recipient, PID);
  const rBefore = await bal(recipient);
  const closeC = await send(b.closeIx({ signed: signedC, payer: payer.publicKey, programId: PID }), "close C");
  ok("close C paid out", (await bal(recipient)) - rBefore === cOpen.lamports);
  results.runs.openB = openB;
  results.runs.splitB = { ...split, steps: signedB.steps };
  results.runs.openC_prefunded = openC;
  results.runs.closeC = { ...closeC, steps: signedC.steps };

  // ---------- 3. griefing check: 1 lamport sent to a PDA before open ----------
  {
    const keyD = b.generateKey();
    const D = b.vaultAddress(keyD, PID);
    // a fresh system account needs rent, so send rent-exempt min (what a griefer would have to pay)
    const grief = await send([SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey: D.address, lamports: 890_880 })], "grief transfer to D");
    const openD = await send(b.openIx({ payer: payer.publicKey, key: keyD, lamports: 0.001 * LAMPORTS_PER_SOL, programId: PID }), "open D after grief");
    const sD = await b.readVault(conn, D.address, PID);
    ok("open still works on a pre-funded pda", sD.open, `lamports=${sD.lamports}`);
    const closeD = await send(b.closeIx({ signed: b.signClose(keyD, payer.publicKey, PID), payer: payer.publicKey, programId: PID }), "close D");
    results.runs.griefD = { grief, openD, closeD };
  }

  // ---------- 4. CU calibration: several vaults, one close each ----------
  const calib: { steps: number; cu: number }[] = [
    { steps: signedA.steps, cu: close.cu! },
    { steps: signedC.steps, cu: closeC.cu! },
  ];
  for (let i = 0; i < 3; i++) {
    const k = b.generateKey();
    await send(b.openIx({ payer: payer.publicKey, key: k, lamports: 0.001 * LAMPORTS_PER_SOL, programId: PID }), `open calib ${i}`);
    const s = b.signClose(k, payer.publicKey, PID);
    const r = await send(b.closeIx({ signed: s, payer: payer.publicKey, programId: PID }), `close calib ${i}`);
    calib.push({ steps: s.steps, cu: r.cu! });
  }
  results.measurements.closeCalibration = calib;
  results.measurements.splitCU = { steps: signedB.steps, cu: split.cu };
  results.measurements.cuPerStepFit = fit(calib);
  console.log("calibration", calib, results.measurements.cuPerStepFit);

  const listedEnd = await b.listVaults(conn, PID);
  results.measurements.listVaultsAtEnd = { count: listedEnd.count, totalLamports: listedEnd.totalLamports };
  results.failures = failures;
  writeFileSync(new URL("./devnet-results.json", import.meta.url), JSON.stringify(results, null, 2));
  console.log(JSON.stringify(results.measurements, null, 1));
  console.log(failures === 0 ? "ALL PASS" : `${failures} FAILURES`);
  process.exit(failures ? 1 : 0);
}

function fit(pts: { steps: number; cu: number }[]) {
  const n = pts.length;
  const mx = pts.reduce((a, p) => a + p.steps, 0) / n;
  const my = pts.reduce((a, p) => a + p.cu, 0) / n;
  const sxy = pts.reduce((a, p) => a + (p.steps - mx) * (p.cu - my), 0);
  const sxx = pts.reduce((a, p) => a + (p.steps - mx) ** 2, 0);
  const slope = sxy / sxx;
  return { perStep: slope, base: my - slope * mx, worstCase7140: Math.round(my - slope * mx + slope * 7140) };
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
