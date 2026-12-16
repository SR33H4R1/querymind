"""Model Context Protocol (MCP) JSON-RPC 2.0 server mounted at ``/mcp``.

Exposes two read-only analytics tools to MCP-compatible AI agents:
- ``describe_schema``: Returns live PostgreSQL schema metadata.
- ``query_analytics``: Runs natural-language or read-only SQL queries through
  QueryMind's 3-layer ``sqlglot`` AST safety guard, ``EXPLAIN`` plan-cost gate,
  and Redis/LRU query cache.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.cache import get_query_cache
from app.config import get_settings
from app.database import execute_select, get_engine
from app.guards import format_sql_for_response, validate_safe_select
from app.llm import generate_sql
from app.schema import introspect_schema_cached

logger = logging.getLogger(__name__)
settings = get_settings()

MCP_PROTOCOL_VERSION = "2024-11-05"
MCP_SERVER_INFO = {
    "name": "querymind-mcp",
    "version": "2.0.0",
}

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "describe_schema",
        "description": (
            "Inspect the live PostgreSQL public schema (tables, columns, types, nullability). "
            "Optionally filter to a single table name."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "table": {
                    "type": "string",
                    "description": "Optional table name filter (case-insensitive).",
                }
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "query_analytics",
        "description": (
            "Execute a safe, read-only PostgreSQL analytics query from either natural language "
            "(`question`) or direct read-only SQL (`sql`). Enforces the 3-layer sqlglot AST "
            "guard, row LIMIT cap, EXPLAIN plan-cost gate, READ ONLY transaction, and result cache."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "question": {
                    "type": "string",
                    "description": "Natural-language analytics question to translate into SQL.",
                },
                "sql": {
                    "type": "string",
                    "description": "Direct read-only PostgreSQL SELECT / WITH query.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                    "description": "Optional row limit (capped at server MAX_ROWS).",
                },
            },
            "additionalProperties": False,
        },
    },
]

router = APIRouter(prefix="/mcp", tags=["mcp"])


class JsonRpcRequest(BaseModel):
    jsonrpc: str = Field(..., examples=["2.0"])
    method: str
    params: dict[str, Any] = Field(default_factory=dict)
    id: int | str | None = None


def _jsonrpc_result(req_id: int | str | None, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(
    req_id: int | str | None,
    code: int,
    message: str,
    data: Any = None,
) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": error}


def _tool_result(payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    text_body = payload if isinstance(payload, str) else json.dumps(payload, default=str)
    return {
        "content": [{"type": "text", "text": text_body}],
        "isError": is_error,
    }


def _call_describe_schema(arguments: dict[str, Any]) -> dict[str, Any]:
    table_filter = arguments.get("table")
    engine = get_engine()
    tables = introspect_schema_cached(engine, settings.schema_cache_ttl_seconds)

    if isinstance(table_filter, str) and table_filter.strip():
        target = table_filter.strip().lower()
        tables = [tbl for tbl in tables if str(tbl.get("table", "")).lower() == target]

    return _tool_result({"tables": tables, "table_count": len(tables)})


def _call_query_analytics(arguments: dict[str, Any]) -> dict[str, Any]:
    question = arguments.get("question")
    direct_sql = arguments.get("sql")
    requested_limit = arguments.get("limit")

    if not question and not direct_sql:
        return _tool_result(
            "Provide either `question` (natural language) or `sql` (read-only SELECT).",
            is_error=True,
        )

    effective_limit = settings.max_rows
    if requested_limit is not None:
        if not isinstance(requested_limit, int) or isinstance(requested_limit, bool) or requested_limit < 1:
            return _tool_result("`limit` must be a positive integer.", is_error=True)
        effective_limit = min(requested_limit, settings.max_rows)

    cache = get_query_cache()

    if direct_sql:
        # Validate through Layers 1-3 BEFORE touching cache or database.
        safe_sql = validate_safe_select(str(direct_sql), max_rows=effective_limit)
        cache_key = cache.make_key("mcp_sql", f"{effective_limit}:{safe_sql}")
        cached_payload = cache.get(cache_key)
        if cached_payload is not None:
            return _tool_result({**cached_payload, "cached": True, "cache_backend": cache.backend})

        engine = get_engine()
        rows = execute_select(engine, safe_sql, max_rows=effective_limit)
        payload = {
            "sql": format_sql_for_response(safe_sql),
            "rows": rows,
            "row_count": len(rows),
        }
        cache.set(cache_key, payload)
        return _tool_result({**payload, "cached": False, "cache_backend": cache.backend})

    question_text = str(question).strip()
    if not question_text:
        return _tool_result("`question` cannot be empty.", is_error=True)

    cache_key = cache.make_key("mcp_question", f"{effective_limit}:{question_text}")
    cached_payload = cache.get(cache_key)
    if cached_payload is not None:
        return _tool_result({**cached_payload, "cached": True, "cache_backend": cache.backend})

    engine = get_engine()
    schema_metadata = introspect_schema_cached(engine, settings.schema_cache_ttl_seconds)
    generated_sql = generate_sql(question_text, schema_metadata)
    safe_sql = validate_safe_select(generated_sql, max_rows=effective_limit)
    rows = execute_select(engine, safe_sql, max_rows=effective_limit)
    payload = {
        "sql": format_sql_for_response(safe_sql),
        "rows": rows,
        "row_count": len(rows),
    }
    cache.set(cache_key, payload)
    return _tool_result({**payload, "cached": False, "cache_backend": cache.backend})


@router.get("")
def mcp_info() -> dict[str, Any]:
    """Discovery endpoint describing QueryMind's MCP server capabilities."""
    return {
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "serverInfo": MCP_SERVER_INFO,
        "transport": "jsonrpc-2.0-http",
        "tools": [tool["name"] for tool in MCP_TOOLS],
    }


@router.post("")
def mcp_rpc(request: JsonRpcRequest) -> dict[str, Any]:
    """JSON-RPC 2.0 MCP endpoint supporting initialize, ping, tools/list, and tools/call."""
    if request.jsonrpc != "2.0":
        return _jsonrpc_error(request.id, -32600, "Invalid Request: jsonrpc must be '2.0'")

    method = request.method

    if method == "initialize":
        return _jsonrpc_result(
            request.id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": MCP_SERVER_INFO,
            },
        )

    if method in ("notifications/initialized", "ping"):
        return _jsonrpc_result(request.id, {})

    if method == "tools/list":
        return _jsonrpc_result(request.id, {"tools": MCP_TOOLS})

    if method == "tools/call":
        tool_name = request.params.get("name")
        arguments = request.params.get("arguments") or {}
        if not isinstance(tool_name, str) or not isinstance(arguments, dict):
            return _jsonrpc_error(
                request.id,
                -32602,
                "Invalid params: expected `name` (str) and `arguments` (object)",
            )

        try:
            if tool_name == "describe_schema":
                return _jsonrpc_result(request.id, _call_describe_schema(arguments))
            if tool_name == "query_analytics":
                return _jsonrpc_result(request.id, _call_query_analytics(arguments))
            return _jsonrpc_error(request.id, -32602, f"Unknown tool: {tool_name}")
        except HTTPException as exc:
            logger.warning("MCP tool '%s' rejected request (%s): %s", tool_name, exc.status_code, exc.detail)
            return _jsonrpc_result(request.id, _tool_result(str(exc.detail), is_error=True))

    return _jsonrpc_error(request.id, -32601, f"Method not found: {method}")
