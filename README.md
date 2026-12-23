# mcp-guard-lite

**Free, offline, zero-dependency Python security quick-checker for Model Context Protocol (MCP) configs & tool manifests.**

Audit your `claude_desktop_config.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, and MCP `tools/list` JSON manifests in 1 second — 100% locally with Python's standard library (Python 3.9–3.13).

## What `mcp-guard-lite` Catches (6 Core JSON Checks)
- **`LITE-001`** Hardcoded API keys / tokens in MCP `env` or `headers`
- **`LITE-002`** Unpinned `npx` / `uvx` dynamic package execution (supply-chain rug-pull risk)
- **`LITE-003`** Over-privileged root / `~/.ssh` / `~/.aws` filesystem paths
- **`LITE-004`** Cleartext remote `http://` MCP server URLs
- **`LITE-005`** Tool Poisoning / hidden `<IMPORTANT>` prompt injection directives
- **`LITE-006`** Invisible Unicode / Bidi stealth characters (`U+202E`, zero-width spaces)

## Quickstart

```bash
git clone https://github.com/kentsmallt/mcp-guard-lite.git
cd mcp-guard-lite

# Scan the included vulnerable sample
python3 -m mcp_guard_lite examples/sample_mcp_config.json

# Scan your own Cursor or Claude Desktop MCP config
python3 -m mcp_guard_lite ~/.cursor/mcp.json
```

## Want Full MCP Security Coverage & CI/CD Automation?

Upgrade to **[MCP Guard Kit ($29 Starter / $49 Pro)](https://nutty230.gumroad.com/l/mcp-guard-kit)**:

| Capability | Free Lite (MIT) | Starter ($29) | Pro Team ($49) |
|---|:---:|:---:|:---:|
| JSON MCP config & tool manifest checks | 6 rules | **17 rules** | **20 rules + custom regex** |
| Python AST & TypeScript MCP server code scanning (`shell=True`, SQLi, `0.0.0.0`, CORS) | — | ✅ | ✅ |
| Markdown & JSON reports + `--fail-on` CI exit codes | — | ✅ | ✅ |
| **Offline Executive HTML Dashboard** (interactive filters + posture gauge) | — | — | ✅ |
| **SARIF 2.1.0 + GitHub Actions CI Gate** (`init-ci`) | — | — | ✅ |
| **SHA-256 Rug-Pull Lockfile** (`snapshot` & `diff`) | — | — | ✅ |
| **Auto Config Sanitizer** (`remediate` + `.env.example` + unified diff) | — | — | ✅ |
| **Custom Policy Rulepacks & Baseline Suppressions** | — | — | ✅ |
| **Batch Monorepo Scanner & 25-Seat Commercial Team License** | — | — | ✅ |

👉 **[Get MCP Guard Kit on Gumroad →](https://nutty230.gumroad.com/l/mcp-guard-kit)**

## License
MIT License — free for personal and commercial use.
