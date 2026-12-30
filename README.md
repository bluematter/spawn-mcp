# Spawn AI MCP Server

Official remote Model Context Protocol (MCP) server for [Spawn AI](https://tryspawnai.com), an always-on AI marketing team and native 1080p UGC ad studio.

Connect any MCP-compatible AI assistant directly over Streamable HTTP with zero API keys and zero local installation.

- **Remote MCP Endpoint:** `https://tryspawnai.com/mcp`
- **Transport:** Streamable HTTP (`POST /mcp` JSON-RPC 2.0, `GET /mcp` discovery)
- **Authentication:** None required
- **Human Docs:** https://tryspawnai.com/mcp-docs/
- **Discovery Card:** https://tryspawnai.com/.well-known/mcp.json
- **Live 1080p Samples:** https://tryspawnai.com/samples/director-ugc/

## Available Tools

| Tool | Description |
| --- | --- |
| `audit_marketing_readiness` | Live website scan checking Meta Pixel, GA4, JSON-LD structured data, OpenGraph tags, AI crawler access in `robots.txt` (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`), and `/llms.txt`. Returns a 0-100 readiness score, priority fixes, and 3 tailored UGC ad angles. |
| `generate_ugc_script_brief` | Generates a 21-second, 4-angle native 1080p UGC video brief (real-skin editorial look, hybrid frame-locked audio, zero-halo flat typography, B-roll shot list) matched to a website and target customer. |
| `request_custom_ad_pack` | Submits a custom 1080p UGC sample or full AI CMO pack request directly to the Spawn AI team. |
| `get_spawn_samples_and_pricing` | Returns live 1080p video sample links, static creative examples, and flat monthly plans. |

## Prompts & Resources

- **Prompt:** `audit-and-ugc-plan` (runs a live website readiness audit and produces a concrete 4-angle 1080p UGC script in one step)
- **Resource:** `spawn://playbook/1080p-ugc-standard` (Spawn AI's native 1080p multi-angle UGC production standard)

## Quick Connect

### Claude Code

```bash
claude mcp add --transport http spawn-ai https://tryspawnai.com/mcp
```

### Cursor / Windsurf / MCP JSON Config

Add to `.cursor/mcp.json` or your MCP client config:

```json
{
  "mcpServers": {
    "spawn-ai": {
      "url": "https://tryspawnai.com/mcp"
    }
  }
}
```

### Claude Desktop / Claude.ai Custom Connector

1. Open **Settings -> Connectors -> Add custom connector**
2. Name: `Spawn AI`
3. Remote MCP Server URL: `https://tryspawnai.com/mcp`
4. Auth: None

### Test via curl

```bash
curl -s https://tryspawnai.com/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

## Example Prompts After Connecting

- "Run a Spawn AI marketing and ChatGPT readiness audit on https://example.com"
- "Write a 21-second 1080p multi-angle UGC script brief for my medspa at https://example.com targeting cash-pay patients"
- "Show me Spawn AI's live 1080p video samples and pricing"
- "Request a custom 1080p ad pack from Spawn AI for https://example.com using my email founder@example.com"

## Architecture

Hosted globally on Cloudflare Pages Functions (`functions/mcp.js`) with SSRF protection that resolves hosts and re-checks redirect hops, CORS support for browser/web MCP clients, and stateless JSON-RPC 2.0 Streamable HTTP handling.

Lead intake (`request_custom_ad_pack`) reads the destination from the `SPAWN_LEADS_WORKER_URL` environment variable and rate-limits by client IP through the `LEAD_RATE_KV` KV binding (or a `LEAD_RATE_LIMITER` binding if the project is later moved to Workers).

## License

MIT
