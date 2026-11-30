// Canary through the shipped site bundle: drives web/site /app in headless chromium
// (served by web/dev.mjs with its /api/rpc proxy), with a test wallet standing in for Phantom.
// Open a vault, back up + re-drop the key file, lock SOL, then withdraw it back to the wallet.
// Usage: CANARY_KEY=<path to payer keypair> PROGRAM_ID=<id> PORT=8814 node test/canary.site.mjs [cluster]
import { chromium } from "playwright";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Connection, Keypair, PublicKey } from "@solana/web3.js";
import { ed25519 } from "@noble/curves/ed25519.js";

const cluster = process.argv[2] === "devnet" ? "devnet" : "mainnet";
const kp = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(readFileSync(process.env.CANARY_KEY, "utf8"))));
const PID = process.env.PROGRAM_ID;
const AMOUNT = process.env.CANARY_SOL ?? "0.01";
const base = `http://127.0.0.1:${process.env.PORT ?? 8814}`;
const dir = mkdtempSync(join(tmpdir(), "canary-"));

const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROME || undefined });
const ctx = await browser.newContext({ acceptDownloads: true });
const page = await ctx.newPage();
const errors = [];
page.on("pageerror", (e) => errors.push(String(e)));
// the brand file decides which program the page talks to
await page.route("**/assets/brand.json", async (route) => {
  const r = await route.fetch();
  const b = await r.json();
  if (cluster === "devnet") b.devnet_program_id = PID; else b.program_id = PID;
  await route.fulfill({ response: r, json: b });
});
await page.exposeFunction("__canarySign", (msgB64) => Buffer.from(ed25519.sign(Buffer.from(msgB64, "base64"), kp.secretKey.slice(0, 32))).toString("base64"));
await page.addInitScript((pk) => {
  const publicKey = { toString: () => pk, toBase58: () => pk };
  const b64 = (u8) => btoa(String.fromCharCode(...u8));
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  window.solana = {
    isPhantom: true, publicKey,
    connect: async () => ({ publicKey }),
    signTransaction: async (tx) => { tx.addSignature(tx.feePayer, unb64(await window.__canarySign(b64(tx.serializeMessage())))); return tx; },
  };
}, kp.publicKey.toBase58());

const q = cluster === "devnet" ? "?cluster=devnet" : "";
await page.goto(`${base}/app/${q}#open`);
await page.click("#mk-go");
const vault = await page.$eval("#mk-out a", (a) => a.href.split("/account/")[1].split("?")[0]);
const [dl] = await Promise.all([page.waitForEvent("download"), page.click("#bk-dl")]);
const keyPath = join(dir, "key.json");
await dl.saveAs(keyPath);
await page.setInputFiles("#bk-drop input", keyPath);
await page.waitForSelector("#s-lock.open", { timeout: 15000 });
await page.fill("#lk-amt", AMOUNT);
await page.click("#lk-go");
await page.waitForFunction(() => document.querySelector("#lk-out a") || document.querySelector("#s-lock .note.bad"), null, { timeout: 120000 });
const openTx = await page.$eval("#lk-out a", (a) => a.href).catch(async () => { throw new Error("open failed: " + (await page.textContent("#s-lock .note"))); });

// gate: the vault must belong to the program before we try to withdraw
if (process.env.RPC) {
  const info = await new Connection(process.env.RPC, "confirmed").getAccountInfo(new PublicKey(vault));
  if (!info || info.owner.toBase58() !== PID) throw new Error(`vault owner is ${info?.owner.toBase58()}, not the program: stop`);
  console.log("owner check ok", vault, info.lamports);
}
await page.goto(`${base}/app/${q}#withdraw`);
await page.setInputFiles("#wd-drop input", keyPath);
await page.waitForSelector("#w-go.open", { timeout: 30000 });
await page.fill("#wd-to", kp.publicKey.toBase58());
await page.click("#wd-go");
await page.waitForFunction(() => document.querySelector("#wd-out a") || document.querySelector("#w-go .note.bad"), null, { timeout: 120000 });
const closeTx = await page.$eval("#wd-out a", (a) => a.href).catch(async () => { throw new Error("withdraw failed: " + (await page.textContent("#w-go .note"))); });

const out = { cluster, programId: PID, wallet: kp.publicKey.toBase58(), vault, amountSol: Number(AMOUNT), open: openTx, withdraw: closeTx, pageErrors: errors };
console.log(JSON.stringify(out, null, 1));
writeFileSync(join(dir, "..", `canary-${cluster}.json`), JSON.stringify(out, null, 1));
rmSync(dir, { recursive: true, force: true });
await browser.close();
