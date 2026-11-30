// Runs the browser bundle in headless chromium. Bonus: devnet open -> close from the page.
import { chromium } from "playwright";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { homedir } from "node:os";
import { join } from "node:path";
const bundle = readFileSync(new URL("./.browser-bundle.js", import.meta.url));
const srv = createServer((req, res) => {
  if (req.url === "/b.js") { res.writeHead(200, { "content-type": "text/javascript" }); return res.end(bundle); }
  res.writeHead(200, { "content-type": "text/html" }); res.end('<!doctype html><title>t</title><script src="/b.js"></script>');
}).listen(0);
const port = srv.address().port;
const browser = await chromium.launch({ headless: true });
const page = await browser.newPage();
const errors = [];
page.on("pageerror", (e) => errors.push(String(e)));
await page.goto(`http://127.0.0.1:${port}/`);
const payerSecret = JSON.parse(readFileSync(join(homedir(), ".config/bunker-devnet/payer.json"), "utf8"));
const out = await page.evaluate((a) => globalThis.bunkerBrowserTest(a), { rpc: "https://api.devnet.solana.com", payerSecret });
console.log(JSON.stringify({ userAgent: await page.evaluate(() => navigator.userAgent), ...out, board: out.board && { count: out.board.count, totalLamports: out.board.totalLamports }, pageErrors: errors }, null, 1));
await browser.close(); srv.close();
