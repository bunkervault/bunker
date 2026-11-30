// Bundled for the browser (esbuild --platform=browser) to prove src/index.ts is browser-safe.
import { Connection, Keypair, Transaction } from "@solana/web3.js";
import * as b from "../src/index.ts";

(globalThis as any).bunkerBrowserTest = async (opts: { rpc?: string; payerSecret?: number[]; recipient?: string }) => {
  const out: any = { isNode: typeof (globalThis as any).process?.versions?.node === "string" };
  const PID = b.DEVNET_PROGRAM_ID;
  const t0 = performance.now();
  const key = b.generateKey();
  out.keygenMs = Math.round(performance.now() - t0);
  const back = b.keyFromFile(b.keyToFile(key));
  out.keyfileRoundTrip = b.toHex(back.seed) === b.toHex(key.seed);
  const v = b.vaultAddress(key, PID);
  out.vault = v.address.toBase58();
  out.bump = v.bump;
  const recipient = Keypair.generate().publicKey;
  const signed = b.signClose(key, recipient, PID);
  out.steps = signed.steps;
  const feePayer = opts.payerSecret ? Keypair.fromSecretKey(Uint8Array.from(opts.payerSecret)) : Keypair.generate();
  const tx = new Transaction().add(...b.closeIx({ signed, payer: feePayer.publicKey, programId: PID }));
  tx.feePayer = feePayer.publicKey;
  tx.recentBlockhash = "11111111111111111111111111111111";
  tx.sign(feePayer);
  out.closeTxBytes = tx.serialize().length;

  // bonus: full devnet open -> close from the page
  if (opts.rpc && opts.payerSecret) {
    const conn = new Connection(opts.rpc, "confirmed");
    const send = async (ixs: any[]) => {
      const t = new Transaction().add(...ixs);
      t.feePayer = feePayer.publicKey;
      t.recentBlockhash = (await conn.getLatestBlockhash()).blockhash;
      t.sign(feePayer);
      const s = await conn.sendRawTransaction(t.serialize());
      await conn.confirmTransaction(s, "confirmed");
      return s;
    };
    const k2 = b.generateKey();
    const dest = opts.recipient ? new (await import("@solana/web3.js")).PublicKey(opts.recipient) : feePayer.publicKey;
    out.openSig = await send(b.openIx({ payer: feePayer.publicKey, key: k2, lamports: 2_000_000, programId: PID }));
    const st = await b.readVault(conn, b.vaultAddress(k2, PID).address, PID);
    out.openedLamports = st.lamports;
    out.closeSig = await send(b.closeIx({ signed: b.signClose(k2, dest, PID), payer: feePayer.publicKey, programId: PID }));
    out.afterClose = await b.readVault(conn, b.vaultAddress(k2, PID).address, PID);
    out.board = await b.listVaults(conn, PID);
  }
  return out;
};
