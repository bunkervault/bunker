// Checks the ts port against vectors printed by the rust crate (program/wots).
import { readFileSync } from "node:fs";
import { PublicKey } from "@solana/web3.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import * as v from "../src/index.ts";

const vec = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8"));
let fails = 0;
const check = (name: string, a: string, b: string) => {
  if (a !== b) {
    fails++;
    console.log("FAIL", name, a.slice(0, 40), "!=", b.slice(0, 40));
  }
};
const pid = new PublicKey(v.fromHex(vec.programId));
check("programId", pid.toBase58(), v.DEVNET_PROGRAM_ID.toBase58());
for (const [i, c] of vec.cases.entries()) {
  const seed = v.fromHex(c.seed);
  const sk = v.secretFromSeed(seed);
  check(`c${i} secret0`, v.toHex(sk[0]), c.secret0);
  check(`c${i} secret29`, v.toHex(sk[29]), c.secret29);
  const key = v.keyFromSeed(seed);
  check(`c${i} pubkeyHash`, v.toHex(key.pubkeyHash), c.pubkeyHash);
  const vault = new PublicKey(v.fromHex(c.vault));
  const refund = new PublicKey(v.fromHex(c.refund));
  const split = new PublicKey(v.fromHex(c.split));
  const cmsg = v.closeMessage(pid, vault, refund);
  const cd = keccak_256(cmsg);
  check(`c${i} close digest`, v.toHex(cd), c.close.digest);
  const cdig = v.digits(cd);
  check(`c${i} close digits`, v.toHex(cdig), c.close.digits);
  check(`c${i} close steps`, String(v.verifySteps(cdig)), String(c.close.steps));
  const csig = v.signDigits(seed, cdig);
  check(`c${i} close sig`, v.toHex(csig), c.close.signature);
  check(`c${i} close recover`, v.toHex(v.recoverPubkeyHash(v.fromHex(c.close.signature), cdig)), c.pubkeyHash);
  const smsg = v.splitMessage(pid, vault, BigInt(c.amount), split, refund);
  const sd = keccak_256(smsg);
  check(`c${i} split digest`, v.toHex(sd), c.splitSig.digest);
  const sdig = v.digits(sd);
  check(`c${i} split digits`, v.toHex(sdig), c.splitSig.digits);
  check(`c${i} split sig`, v.toHex(v.signDigits(seed, sdig)), c.splitSig.signature);
  // key file round trip + tamper detection
  const file = v.keyToFile(key);
  check(`c${i} keyfile roundtrip`, v.toHex(v.keyFromFile(file).seed), c.seed);
  const j = JSON.parse(file);
  j.seed = j.seed.slice(0, 63) + (j.seed[63] === "0" ? "1" : "0");
  let threw = false;
  try { v.keyFromFile(JSON.stringify(j)); } catch { threw = true; }
  check(`c${i} keyfile tamper rejected`, String(threw), "true");
}
console.log(fails === 0 ? `vectors OK (${vec.cases.length} cases, close + split + keyfile)` : `${fails} FAILURES`);
process.exit(fails ? 1 : 0);
