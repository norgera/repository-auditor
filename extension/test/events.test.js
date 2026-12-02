// Publish/subscribe from the consumer side: live change events from real registry processes, with failover.
const { test, after } = require("node:test");
const assert = require("node:assert");
const { spawn } = require("node:child_process");
const path = require("node:path");
const { RegistryClient } = require("../out/registryClient.js");

const ROOT = path.resolve(__dirname, "..", "..");
const TOKEN = "test-token";
const A = "http://127.0.0.1:18801", B = "http://127.0.0.1:18802";
const META = { id: "s7", name: "Seven", description: "test", capabilities: ["cap"], url: "http://127.0.0.1:1", version: "1", tool: null, accepts: ["*"], inputMode: "files", maxBytes: 10 };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const start = (name, port) => spawn("python3", ["-m", "registry_service.app"], { cwd: ROOT, stdio: "ignore",
  env: { ...process.env, PYTHONPATH: ROOT, PYTHONDONTWRITEBYTECODE: "1", REGISTRY_NAME: name, PORT: String(port), REGISTRY_TOKEN: TOKEN, LEASE_TTL: "60" } });
async function up(url) {
  for (let i = 0; i < 100; i++) { try { if ((await fetch(url + "/health")).ok) return; } catch {} await sleep(50); }
  throw new Error("registry did not start: " + url);
}
async function until(cond, ms, what) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (cond()) return; await sleep(20); }
  throw new Error("timed out waiting for " + what);
}
const procs = [];
after(() => procs.forEach((p) => p.kill("SIGKILL")));

test("changes are pushed within a second, and the stream fails over to the backup", async () => {
  procs.push(start("A", 18801), start("B", 18802));
  await up(A); await up(B);
  const client = new RegistryClient({ urls: [A, B], retryMs: 100, probeIntervalMs: 300 });
  const kinds = [], states = [];
  const sub = client.subscribe((k) => kinds.push(k), (live, source) => states.push(live ? source : "down"));
  try {
    await until(() => kinds.includes("snapshot") && states.at(-1) === "primary", 3000, "stream from primary");

    const t0 = Date.now();
    await fetch(A + "/v1/services", { method: "POST", headers: { "X-Registration-Token": TOKEN }, body: JSON.stringify(META) });
    await until(() => kinds.includes("registered"), 1000, "registered event");
    console.log(`registered event arrived after ${Date.now() - t0} ms`);
    await fetch(A + "/v1/services/s7", { method: "DELETE", headers: { "X-Registration-Token": TOKEN } });
    await until(() => kinds.includes("deregistered"), 1000, "deregistered event");

    procs[0].kill("SIGKILL"); // primary crashes: the stream ends, and the client moves to the backup
    const t1 = Date.now();
    await until(() => states.at(-1) === "backup", 6000, "stream from backup");
    console.log(`event stream moved to the backup after ${Date.now() - t1} ms`);
    const before = kinds.length;
    await fetch(B + "/v1/services", { method: "POST", headers: { "X-Registration-Token": TOKEN }, body: JSON.stringify(META) });
    await until(() => kinds.slice(before).includes("registered"), 1000, "event from backup");

    procs.push(start("A", 18801)); // primary returns: the probe moves the stream back
    await up(A);
    await until(() => states.at(-1) === "primary", 3000, "stream back on primary");
  } finally {
    sub.close();
  }
});
