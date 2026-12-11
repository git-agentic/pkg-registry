# @git-agentic/sentinel-mcp

`sentinel-mcp`: a stdio [Model Context Protocol](https://modelcontextprotocol.io/)
server exposing Sentinel's pre-install audit tools to agent hosts. It is a
thin client to a running Sentinel proxy — it audits nothing itself, and the
only write tool *requests* approval; it can never grant one.

> **Alpha.** This is a pre-1.0 alpha preview. APIs may change
> without notice. Not production-ready.

```bash
npm install -g @git-agentic/sentinel-mcp
```

MCP client configuration:

```json
{
  "mcpServers": {
    "sentinel": {
      "command": "sentinel-mcp",
      "env": { "SENTINEL_PROXY": "http://localhost:4873" }
    }
  }
}
```

Tools: `sentinel_audit`, `sentinel_audit_tree`, `sentinel_capabilities`,
`sentinel_check_provenance`, `sentinel_list_violations`, `sentinel_explain`,
and `sentinel_request_approval` (request-only, never a grant). See the
[Sentinel repository](https://github.com/git-agentic/pkg-registry) for the
full documentation.

## Protocol

The server speaks MCP `2026-07-28` over stdio: no `initialize`, a per-request
`_meta` envelope, `server/discover`, and `ttlMs` / `cacheScope: "private"` cache
hints on `server/discover` and `tools/list` (tools sorted by name). A legacy
`initialize` opening is still served for clients that have not moved yet; the
connection's era is fixed by its first message.

## License

Apache-2.0
