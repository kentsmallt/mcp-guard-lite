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

## More Zero-Dependency DevSecOps & AI Kits

Browse the full collection on the **[DevSecOps & AI Agent Kits hub](https://kentsmallt.github.io/devsecops-kits/)** or in the [Gumroad store](https://nutty230.gumroad.com):

- [AgentCost Guard Kit](https://nutty230.gumroad.com/l/agentcost-guard-kit) - audit always-loaded AI agent instruction files and their per-turn token cost (free lite: [agentcost-guard-lite](https://github.com/kentsmallt/agentcost-guard-lite))
- [MCP Guard Kit](https://nutty230.gumroad.com/l/mcp-guard-kit) - security scanner for MCP configs and tool manifests (free lite: [mcp-guard-lite](https://github.com/kentsmallt/mcp-guard-lite))
- [RulesGuard Kit](https://nutty230.gumroad.com/l/rulesguard-kit) - AI coding rules linter with CI regression gates (free lite: [rulesguard-lite](https://github.com/kentsmallt/rulesguard-lite))
- [MTF Regime-Adaptive MACD + ADX Quant Suite](https://nutty230.gumroad.com/l/mtf-regime-macd-adx-quant-suite) - multi-timeframe regime scanner with backtester (free lite: [adaptive-macd-adx-mtf](https://github.com/kentsmallt/adaptive-macd-adx-mtf))
- [Polymarket Edge Kit](https://nutty230.gumroad.com/l/polymarket-edge-kit) - Polymarket spread, order-book and NegRisk parity tools
