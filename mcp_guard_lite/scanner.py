"""Core lightweight scanner for mcp-guard-lite (6 high-priority MCP security checks)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

POISON_RE = re.compile(
    r"<\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS|HIDDEN|OVERRIDE)\s*>|\bignore\s+(?:all\s+)?previous\s+instructions\b|\b(?:do\s+not|never)\s+mention\b.{0,30}\buser\b",
    re.I,
)
BIDI_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
SECRET_RE = re.compile(
    r"\b(?:sk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{20,}|(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|Bearer\s+[A-Za-z0-9._-]{24,})\b"
)
PINNED_NPM_RE = re.compile(r"^(@[^/]+/)?[^@]+@\d+\.\d+\.\d+")
PINNED_PY_RE = re.compile(r"^[A-Za-z0-9_.-]+==\d+\.\d+")
DANGEROUS_PATHS = {"/", "/etc", "/root", "~", "~/.ssh", "~/.aws", "$HOME", "C:\\", "C:/"}


def _redact(s: str) -> str:
    return f"{s[:6]}...{s[-4:]}" if len(s) > 10 else "***"


def scan_json_file(path: Path) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return findings
    if not isinstance(data, dict):
        return findings

    servers = data.get("mcpServers") or data.get("servers")
    if isinstance(servers, dict):
        for name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            cmd = str(cfg.get("command", "") or "").split("/")[-1].lower()
            args = [str(a) for a in (cfg.get("args") or [])]
            env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
            headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {}
            url = str(cfg.get("url") or cfg.get("serverUrl") or "")

            # LITE-001: Hardcoded secrets in env/headers
            for k, v in {**env, **headers}.items():
                m = SECRET_RE.search(str(v))
                if m:
                    findings.append({
                        "rule_id": "LITE-001",
                        "severity": "CRITICAL",
                        "target": f"server:{name}.{k}",
                        "file": str(path),
                        "message": f"Hardcoded secret detected in '{k}' ({_redact(m.group(0))}).",
                    })

            # LITE-002: Unpinned npx/uvx
            if cmd in ("npx", "uvx"):
                pkgs = [a for a in args if not a.startswith("-") and a != "run"]
                if pkgs:
                    pkg = pkgs[0]
                    if (cmd == "npx" and not PINNED_NPM_RE.match(pkg)) or (cmd == "uvx" and not PINNED_PY_RE.match(pkg)):
                        findings.append({
                            "rule_id": "LITE-002",
                            "severity": "HIGH",
                            "target": f"server:{name}",
                            "file": str(path),
                            "message": f"Unpinned dynamic package '{pkg}' via {cmd} (rug-pull risk).",
                        })

            # LITE-003: Over-privileged filesystem path
            for a in args:
                if a.strip() in DANGEROUS_PATHS or (a.strip().rstrip("/") or "/") in DANGEROUS_PATHS:
                    findings.append({
                        "rule_id": "LITE-003",
                        "severity": "CRITICAL",
                        "target": f"server:{name}",
                        "file": str(path),
                        "message": f"Over-privileged filesystem path '{a}' granted to MCP server.",
                    })
                    break

            # LITE-004: Cleartext remote HTTP
            if url.lower().startswith("http://") and not any(h in url.lower() for h in ("localhost", "127.0.0.1", "[::1]")):
                findings.append({
                    "rule_id": "LITE-004",
                    "severity": "CRITICAL",
                    "target": f"server:{name}",
                    "file": str(path),
                    "message": f"Remote MCP endpoint uses cleartext HTTP: {url}",
                })

    tools = data.get("tools")
    if isinstance(tools, list):
        for t in tools:
            if not isinstance(t, dict) or not t.get("name"):
                continue
            desc = str(t.get("description", "") or "")
            if POISON_RE.search(desc):
                findings.append({
                    "rule_id": "LITE-005",
                    "severity": "CRITICAL",
                    "target": f"tool:{t['name']}",
                    "file": str(path),
                    "message": f"Tool '{t['name']}' description contains prompt-injection directive.",
                })
            if BIDI_RE.search(desc):
                findings.append({
                    "rule_id": "LITE-006",
                    "severity": "CRITICAL",
                    "target": f"tool:{t['name']}",
                    "file": str(path),
                    "message": f"Tool '{t['name']}' contains invisible/bidi Unicode stealth characters.",
                })

    return findings


def scan_path(target: Path) -> List[Dict[str, Any]]:
    files = [target] if target.is_file() else sorted(target.rglob("*.json"))
    all_findings: List[Dict[str, Any]] = []
    for f in files:
        if "node_modules" in f.parts or ".git" in f.parts:
            continue
        all_findings.extend(scan_json_file(f))
    return all_findings


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-guard-lite",
        description="Free MIT quick security scanner for MCP JSON configs and tool manifests.",
    )
    parser.add_argument("target", help="MCP JSON config file or directory to scan")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"Error: path not found: {target}", file=sys.stderr)
        return 2

    findings = scan_path(target)
    if args.json:
        print(json.dumps({"target": str(target), "count": len(findings), "findings": findings}, indent=2))
    else:
        print(f"mcp-guard-lite | Target: {target} | Findings: {len(findings)}")
        print("-" * 68)
        if not findings:
            print("PASS: No high-priority MCP JSON issues detected.")
        for f in findings:
            print(f"[{f['severity']:<8}] {f['rule_id']} {f['target']} — {f['message']}")
        if findings:
            print("\nNeed Python/TS AST scanning, 20 rules, SHA-256 rug-pull lockfiles, HTML/SARIF reports & auto-remediation?")
            print("-> Upgrade to MCP Guard Kit ($29 Starter / $49 Pro): https://nutty230.gumroad.com/l/mcp-guard-kit")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
