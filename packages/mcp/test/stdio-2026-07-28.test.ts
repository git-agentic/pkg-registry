import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { after, before, test } from "node:test";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { DEFAULT_POLICY } from "@git-agentic/sentinel-core";
import { createServer } from "../../proxy/src/server.js";
import { AuditStore } from "../../proxy/src/store.js";
import { LocalFixtureUpstream } from "../../proxy/src/upstream.js";
import { ApprovalStore } from "../../proxy/src/approvals.js";
import { PrivatePackageStore } from "../../proxy/src/private-store.js";
import { ViolationStore } from "../../proxy/src/violations.js";
import { ApprovalRequestStore } from "../../proxy/src/approval-requests.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(HERE, "..", "..", "..");
const FIXTURES = join(REPO_ROOT, "fixtures");
const ENTRY = join(HERE, "..", "src", "index.ts");
const VERSION_KEY = "io.modelcontextprotocol/protocolVersion";
const CAPS_KEY = "io.modelcontextprotocol/clientCapabilities";
const META = { [VERSION_KEY]: "2026-07-28", [CAPS_KEY]: {} };

interface Reply { id: number; result?: Record<string, any>; error?: { code: number; message: string; data?: any } }

function ensureFixtures(): void {
  if (existsSync(join(FIXTURES, "registry.json")) && existsSync(join(FIXTURES, ".tarballs"))) return;
  execFileSync("npx", ["tsx", join(REPO_ROOT, "scripts", "make-fixtures.ts")], { cwd: REPO_ROOT, stdio: "ignore" });
}

let proxy: Server;
let proxyUrl: string;

before(async () => {
  ensureFixtures();
  const app = createServer({
    upstream: new LocalFixtureUpstream(FIXTURES), store: new AuditStore(),
    approvals: new ApprovalStore(), enterprisePolicy: DEFAULT_POLICY,
    privateStore: new PrivatePackageStore(), violations: new ViolationStore(),
    approvalRequests: new ApprovalRequestStore(),
  });
  await new Promise<void>((r) => { proxy = app.listen(0, () => { proxyUrl = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`; r(); }); });
});
after(() => proxy?.close());

async function rpc(message: { method: string; params: unknown }): Promise<Reply> {
  const child: ChildProcess = spawn(process.execPath, ["--import", "tsx", ENTRY], {
    cwd: REPO_ROOT, env: { ...process.env, SENTINEL_PROXY: proxyUrl }, stdio: ["pipe", "pipe", "inherit"],
  });
  try {
    return await new Promise<Reply>((resolve, reject) => {
      let out = "";
      const timer = setTimeout(() => reject(new Error(`no reply: ${out}`)), 20000);
      child.on("exit", (code) => { clearTimeout(timer); reject(new Error(`exited ${code}: ${out}`)); });
      child.stdout!.on("data", (d: Buffer) => {
        out += d.toString();
        const line = out.split("\n").find((l) => l.includes('"id":1'));
        if (line) { clearTimeout(timer); resolve(JSON.parse(line) as Reply); }
      });
      child.stdin!.write(JSON.stringify({ jsonrpc: "2.0", id: 1, ...message }) + "\n");
    });
  } finally {
    child.removeAllListeners("exit");
    child.kill("SIGKILL");
  }
}

const CACHE = { resultType: "complete", ttlMs: 300000, cacheScope: "private" };

test("server/discover answers the 2026-07-28 shape without initialize", async () => {
  const { result } = await rpc({ method: "server/discover", params: { _meta: META } });
  assert.ok(result);
  assert.equal(result.resultType, "complete");
  assert.deepEqual(result.supportedVersions, ["2026-07-28"]);
  assert.ok(result.capabilities.tools);
  assert.equal(result._meta["io.modelcontextprotocol/serverInfo"].name, "sentinel");
  assert.match(result.instructions, /Sentinel audits npm packages/);
  assert.equal(result.ttlMs, CACHE.ttlMs);
  assert.equal(result.cacheScope, CACHE.cacheScope);
});

test("tools/list without initialize is sorted and cache-hinted", async () => {
  const { result } = await rpc({ method: "tools/list", params: { _meta: META } });
  assert.ok(result);
  const names = (result.tools as { name: string }[]).map((t) => t.name);
  assert.equal(names.length, 7);
  assert.deepEqual(names, [...names].sort());
  assert.equal(result.resultType, CACHE.resultType);
  assert.equal(result.ttlMs, CACHE.ttlMs);
  assert.equal(result.cacheScope, CACHE.cacheScope);
});

test("tools/call without initialize reaches the proxy", async () => {
  const { result } = await rpc({
    method: "tools/call",
    params: { name: "sentinel_audit", arguments: { package: "color-stream", version: "1.4.1" }, _meta: META },
  });
  assert.ok(result);
  assert.equal(result.resultType, "complete");
  assert.equal(result.structuredContent.verdict, "block");
});

test("a request without the _meta envelope after a 2026-07-28 opening is -32602", async () => {
  const { error } = await rpc({ method: "tools/list", params: { _meta: { [VERSION_KEY]: "2026-07-28" } } });
  assert.equal(error?.code, -32602);
});

test("an unsupported protocolVersion answers -32022 with data.supported", async () => {
  const { error } = await rpc({ method: "tools/list", params: { _meta: { ...META, [VERSION_KEY]: "2099-01-01" } } });
  assert.equal(error?.code, -32022);
  assert.deepEqual(error?.data.supported, ["2026-07-28"]);
});

test("legacy initialize still works during the expand phase", async () => {
  const { result } = await rpc({
    method: "initialize",
    params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "legacy", version: "0.0.0" } },
  });
  assert.ok(result);
  assert.equal(result.serverInfo.name, "sentinel");
  assert.match(result.instructions, /Sentinel audits npm packages/);
});
