"""Model Context Protocol (MCP) stdio server for agent-guard (zero runtime dependencies).

Exposes deterministic pre-tool checks, untrusted HTML/text prompt-injection scanning,
and recursive SQL safety evaluation to Cursor, Claude Desktop, Claude Code, and MCP hosts.
"""
from __future__ import annotations

import json
import sys
from typing import Any, Dict, Optional, TextIO

from . import __version__
from .guard import Guard
from .injection import clean_untrusted
from .policy import Policy
from .replay import DEMO_POLICY
from .session import Session
from .sqlguard import check_sql

TOOLS = [
    {
        "name": "guard_check_tool_call",
        "description": "Deterministically evaluate a proposed agent tool call against per-agent allowlists, taint tracking, SQL tautologies, shell escapes, path roots, and secret leaks in <0.5ms.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool": {"type": "string", "description": "Name of the proposed tool (e.g. Bash, execute_sql, send_email, Write)."},
                "input": {"type": "object", "description": "Arguments dict passed to the tool."},
                "agent": {"type": "string", "description": "Agent policy profile name (default: 'default')."},
                "untrusted_context": {"type": "string", "description": "Optional untrusted web/email text read earlier in the session to enable taint containment."},
                "reply_to": {"type": "string", "description": "Optional single permitted reply address for session taint checks."},
            },
            "required": ["tool", "input"],
        },
    },
    {
        "name": "guard_scan_untrusted_text",
        "description": "Sanitize untrusted HTML, Markdown, email, or scraped web text: strips display:none/font-size:0/white-text CSS traps, zero-width & tag-block Unicode, and flags prompt-injection or AI canary traps.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Raw untrusted HTML or plain text to sanitize and inspect."},
                "max_len": {"type": "integer", "description": "Maximum cleaned output length (default: 20000)."},
            },
            "required": ["text"],
        },
    },
    {
        "name": "guard_check_sql",
        "description": "Evaluate a SQL statement against DROP/TRUNCATE, unscoped DELETE/UPDATE, recursive boolean tautologies (OR 1=1, 'a'='a'), stacked statements, and Base64 preambles.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "statement": {"type": "string", "description": "SQL query or mutation to evaluate."},
                "mode": {"type": "string", "enum": ["scoped_write", "read_only", "deny"], "description": "SQL policy mode (default: scoped_write)."},
            },
            "required": ["statement"],
        },
    },
    {
        "name": "guard_get_demo_policy",
        "description": "Return a working starter policy.json schema for per-agent tool, path, host, recipient, and SQL scoping.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def handle_rpc(msg: Dict[str, Any], policy: Policy) -> Optional[Dict[str, Any]]:
    method = msg.get("method", "")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if method.startswith("notifications/"):
        return None
    if req_id is None:
        return None

    if method == "initialize":
        client_proto = params.get("protocolVersion") or "2024-11-05"
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": client_proto,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "agent-guard", "version": __version__},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments") or {}
        try:
            payload = _call_tool(name, args, policy)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _call_tool(name: str, args: Dict[str, Any], policy: Policy) -> Dict[str, Any]:
    if name == "guard_check_tool_call":
        session = Session("mcp", reply_to=args.get("reply_to"))
        if args.get("untrusted_context"):
            session.ingest(str(args["untrusted_context"]), source="untrusted_context")
        decision = Guard(policy).check(
            str(args.get("agent") or "default"),
            str(args["tool"]),
            dict(args.get("input") or {}),
            session,
        )
        return {
            "allow": decision.allow,
            "rule": decision.rule,
            "rules": decision.rules,
            "reason": decision.reason,
        }
    if name == "guard_scan_untrusted_text":
        max_len = int(args.get("max_len") or 20000)
        res = clean_untrusted(str(args.get("text") or ""), max_len=max_len)
        return {
            "suspicious": res.suspicious,
            "flags": res.flags,
            "hidden_content": res.hidden_content,
            "invisible_removed": res.invisible_removed,
            "truncated": res.truncated,
            "cleaned_text": res.text,
        }
    if name == "guard_check_sql":
        mode = str(args.get("mode") or "scoped_write")
        findings = check_sql(str(args.get("statement") or ""), mode)
        return {
            "allow": len(findings) == 0,
            "findings": [{"rule": f.rule, "reason": f.reason} for f in findings],
        }
    if name == "guard_get_demo_policy":
        return DEMO_POLICY
    raise ValueError(f"Unknown tool: {name}")


def serve_stdio(policy_path: Optional[str] = None, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> int:
    policy = Policy.load(policy_path) if policy_path else Policy.from_dict(DEMO_POLICY)
    for raw in stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
            stdout.write(json.dumps(err) + "\n")
            stdout.flush()
            continue
        resp = handle_rpc(msg, policy)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
    return 0
