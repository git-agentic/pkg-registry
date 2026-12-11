#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/server";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { ProxyClient, ProxyError } from "./client.js";
import { TOOLS } from "./tools.js";

const INSTRUCTIONS =
  "Sentinel audits npm packages before install. Use the sentinel_* tools to audit a package or lockfile, inspect capabilities and provenance, and explain a verdict. sentinel_request_approval only records a request; it never grants approval.";

/** Build an McpServer with every Sentinel tool registered against `client`. */
export function createMcpServer(client: ProxyClient): McpServer {
  const cacheHint = { ttlMs: 300000, cacheScope: "private" } as const;
  const server = new McpServer(
    { name: "sentinel", version: "0.1.0-alpha.3" },
    {
      instructions: INSTRUCTIONS,
      cacheHints: { "server/discover": cacheHint, "tools/list": cacheHint },
    },
  );
  for (const tool of [...TOOLS].sort((a, b) => a.name.localeCompare(b.name))) {
    server.registerTool(
      tool.name,
      { description: tool.description, inputSchema: tool.inputSchema },
      async (args: Record<string, unknown>) => {
        try {
          const { text, structured } = await tool.handler(args, client);
          return { content: [{ type: "text" as const, text }], structuredContent: structured as Record<string, unknown> };
        } catch (e) {
          const msg = e instanceof ProxyError ? e.message : `tool ${tool.name} failed: ${(e as Error).message}`;
          return { content: [{ type: "text" as const, text: msg }], isError: true };
        }
      },
    );
  }
  return server;
}

async function main(): Promise<void> {
  const client = new ProxyClient(process.env.SENTINEL_PROXY ?? "http://127.0.0.1:4873");
  serveStdio(() => createMcpServer(client));
}

// Run only when invoked as the entrypoint (not when imported by a test).
import { realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";
function isMain(): boolean {
  const a = process.argv[1];
  if (!a) return false;
  try { return import.meta.url === pathToFileURL(realpathSync(a)).href; } catch { return false; }
}
if (isMain()) main().catch((e) => { console.error(`sentinel-mcp: ${(e as Error).message}`); process.exit(1); });
