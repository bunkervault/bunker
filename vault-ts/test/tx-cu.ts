import { Connection, PublicKey } from "@solana/web3.js";
const conn = new Connection(process.env.RPC!, "confirmed");
for (const s of process.argv.slice(2)) {
  const t = await conn.getTransaction(s, { commitment: "confirmed", maxSupportedTransactionVersion: 0 });
  console.log(s.slice(0, 8), { err: t?.meta?.err, cu: t?.meta?.computeUnitsConsumed, fee: t?.meta?.fee, slot: t?.slot, blockTime: t?.blockTime });
}
const v = await conn.getAccountInfo(new PublicKey("5qwx9MPtEc6q4GVRkfG1N7MdAUGyNxmjQurjK8PqXDgy"));
console.log("vault after:", v ? v.lamports : "gone");
