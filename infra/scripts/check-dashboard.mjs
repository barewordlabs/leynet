// Run with Node 22+, Playwright and Chrome on a Unix test machine.
// Use only a disposable home. Never print the management URL or invite.
import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const { chromium } = createRequire(import.meta.url)("playwright");
const cli = process.argv[2];
if (!cli || process.platform === "win32") throw Error("Pass the path to a Unix leynet executable");

async function address() {
  const server = createServer().listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address();
  await new Promise(resolve => server.close(resolve));
  return "127.0.0.1:" + port;
}

const home = mkdtempSync(join(tmpdir(), "leynet-dashboard-"));
const env = { ...process.env, LEYNET_HOME: home };
let daemon, browser;
async function start(web) {
  daemon = spawn(cli, ["up", "--http", web], { env, stdio: ["ignore", "ignore", "pipe"] });
  const deadline = setTimeout(() => daemon.kill("SIGKILL"), 15000);
  try {
    for await (const line of createInterface({ input: daemon.stderr })) {
      const match = line.match(/http:\/\/localhost:\d+\/\?key=[0-9a-f]+/);
      if (match) return match[0];
    }
    throw Error("Dashboard failed to start");
  } finally {
    clearTimeout(deadline);
  }
}

async function stop() {
  if (daemon && daemon.exitCode === null && daemon.signalCode === null) {
    const stopped = once(daemon, "exit");
    daemon.kill("SIGKILL");
    await stopped;
  }
}

try {
  const lan = await address();
  let web = await address();
  while (web === lan) web = await address();
  execFileSync(cli, ["create", "--lan", lan], { env, stdio: "ignore", timeout: 15000 });
  browser = await chromium.launch({ channel: "chrome" });
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", e => errors.push(e.name));
  page.setDefaultTimeout(12000);
  const open = async url => {
    try {
      await page.goto(url);
    } catch {
      throw Error("Could not open dashboard");
    }
    await page.getByText(/^Updated /).waitFor();
    assert.equal(new URL(page.url()).search, "");
    await page.locator("#toggle-invite").click();
    await page.locator("#invite-form button").click();
    await page.locator("#invite-live-status .qr-pre").waitFor();
  };

  await open(await start(web));
  console.log("Created an invitation in Chrome");
  daemon.kill("SIGSTOP");
  try {
    await page.locator("#refresh-now").click();
    await page.getByText(/^Disconnected/).waitFor({timeout: 9500});
    console.log("Stalled overview reported");
  } finally {
    daemon.kill("SIGCONT");
  }
  await page.getByText(/^Updated /).waitFor();
  console.log("Resumed automatically");
  await stop();
  const next = await start(web);
  await page.locator("#refresh-now").click();
  await page.getByText(/^LeyNet restarted/).waitFor();
  assert.equal(await page.locator("#toggle-invite").isVisible(), false);
  assert.equal(await page.locator("#invite-live-status code").count(), 0);
  assert.equal(await page.locator('meta[name="leynet-csrf"]').count(), 0);
  console.log("Retired old controls and invite on restart");
  await open(next);
  await page.getByText("Cancel Invite", { exact: true }).click();
  await page.getByText("Cancelled active invitation.", { exact: true }).waitFor();
  assert.deepEqual(errors, []);
  console.log("Fresh controls created and cancelled a new invitation");
} catch (error) {
  // Playwright diagnostics can include the complete page location and DOM.
  console.error("Dashboard check failed", error.name, error.stack?.match(/check-dashboard\.mjs:\d+/)?.[0]);
  process.exitCode = 1;
} finally {
  await stop();
  await browser?.close();
  rmSync(home, { recursive: true, force: true });
}
