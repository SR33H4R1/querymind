import json
import time
from typing import Any

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError as RedisConnectionError

import app.main as main_module
import app.mcp_server as mcp_module
from app.cache import QueryCache
from app.database import execute_select

client = TestClient(main_module.app)

SAMPLE_SCHEMA = [
    {
        "schema": "public",
        "table": "customers",
        "columns": [
            {"name": "id", "type": "integer", "nullable": False},
            {"name": "name", "type": "text", "nullable": False},
            {"name": "country", "type": "text", "nullable": False},
        ],
    },
    {
        "schema": "public",
        "table": "orders",
        "columns": [
            {"name": "id", "type": "integer", "nullable": False},
            {"name": "customer_id", "type": "integer", "nullable": False},
            {"name": "total", "type": "numeric", "nullable": False},
        ],
    },
]


class _FakeRedis:
    def __init__(self, *, fail_on_ops: bool = False) -> None:
        self.store: dict[str, str] = {}
        self.fail_on_ops = fail_on_ops

    def ping(self) -> bool:
        if self.fail_on_ops:
            raise RedisConnectionError("redis down")
        return True

    def get(self, key: str) -> str | None:
        if self.fail_on_ops:
            raise RedisConnectionError("redis down")
        return self.store.get(key)

    def setex(self, key: str, ttl: int, value: str) -> bool:
        if self.fail_on_ops:
            raise RedisConnectionError("redis down")
        self.store[key] = value
        return True

    def delete(self, key: str) -> int:
        if self.fail_on_ops:
            raise RedisConnectionError("redis down")
        return 1 if self.store.pop(key, None) is not None else 0

    def scan_iter(self, match: str = "*") -> list[str]:
        if self.fail_on_ops:
            raise RedisConnectionError("redis down")
        prefix = match.rstrip("*")
        return [k for k in list(self.store) if k.startswith(prefix)]


# ---------------------------------------------------------------------------
# 1. QueryCache: Redis primary + graceful in-memory LRU fallback
# ---------------------------------------------------------------------------
def test_memory_cache_hit_miss_and_lru_eviction() -> None:
    cache = QueryCache(redis_url=None, ttl_seconds=60, max_entries=2)
    assert cache.backend == "memory"

    k1 = cache.make_key("question", "Top customers")
    k2 = cache.make_key("question", "Orders by country")
    k3 = cache.make_key("question", "Revenue by category")

    assert cache.get(k1) is None
    cache.set(k1, {"rows": [{"id": 1}]})
    cache.set(k2, {"rows": [{"id": 2}]})
    # Touch k1 so k2 becomes least-recently-used.
    assert cache.get(k1) == {"rows": [{"id": 1}]}
    cache.set(k3, {"rows": [{"id": 3}]})

    assert cache.get(k2) is None  # evicted by LRU
    assert cache.get(k1) == {"rows": [{"id": 1}]}
    assert cache.get(k3) == {"rows": [{"id": 3}]}

    stats = cache.stats()
    assert stats["backend"] == "memory"
    assert stats["hits"] == 3
    assert stats["misses"] == 2
    assert stats["memory_entries"] == 2


def test_memory_cache_ttl_expiration(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [100.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])

    cache = QueryCache(redis_url=None, ttl_seconds=5)
    key = cache.make_key("sql", "SELECT 1")
    cache.set(key, {"rows": [{"one": 1}]})
    assert cache.get(key) == {"rows": [{"one": 1}]}

    now[0] = 106.0
    assert cache.get(key) is None


def test_cache_uses_redis_client_when_healthy() -> None:
    fake_redis = _FakeRedis()
    cache = QueryCache(redis_client=fake_redis, ttl_seconds=120)
    assert cache.backend == "redis"

    key = cache.make_key("question", "  show   customers ")
    same_key = cache.make_key("question", "SHOW CUSTOMERS")
    assert key == same_key

    cache.set(key, {"sql": "SELECT * FROM customers LIMIT 500", "rows": [], "row_count": 0})
    assert key in fake_redis.store
    assert cache.get(same_key) == {
        "sql": "SELECT * FROM customers LIMIT 500",
        "rows": [],
        "row_count": 0,
    }


def test_cache_falls_back_to_memory_when_redis_errors() -> None:
    broken_redis = _FakeRedis(fail_on_ops=True)
    cache = QueryCache(redis_client=broken_redis, ttl_seconds=60)

    key = cache.make_key("question", "Total revenue")
    cache.set(key, {"rows": [{"revenue": 379.47}]})
    assert cache.backend == "memory"
    assert cache.get(key) == {"rows": [{"revenue": 379.47}]}
    assert cache.stats()["redis_errors"] >= 2


# ---------------------------------------------------------------------------
# 2. Layer 3 execute_select: READ ONLY + statement_timeout + EXPLAIN gate
# ---------------------------------------------------------------------------
class _FakeMappingsResult:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows

    def fetchmany(self, size: int) -> list[dict[str, Any]]:
        return self._rows[:size]


class _FakeResult:
    def __init__(self, *, scalar_val: Any = None, rows: list[dict[str, Any]] | None = None) -> None:
        self._scalar_val = scalar_val
        self._rows = rows or []

    def scalar(self) -> Any:
        return self._scalar_val

    def mappings(self) -> _FakeMappingsResult:
        return _FakeMappingsResult(self._rows)


class _FakeConnection:
    def __init__(self, plan_cost: float, plan_rows: int, rows: list[dict[str, Any]]) -> None:
        self.executed: list[str] = []
        self._plan_cost = plan_cost
        self._plan_rows = plan_rows
        self._rows = rows

    def __enter__(self) -> "_FakeConnection":
        return self

    def __exit__(self, *args: Any) -> None:
        return None

    def begin(self) -> "_FakeConnection":
        return self

    def execute(self, stmt: Any) -> _FakeResult:
        sql = str(stmt)
        self.executed.append(sql)
        if sql.startswith("EXPLAIN (FORMAT JSON)"):
            return _FakeResult(
                scalar_val=[
                    {
                        "Plan": {
                            "Node Type": "Seq Scan",
                            "Total Cost": self._plan_cost,
                            "Plan Rows": self._plan_rows,
                        }
                    }
                ]
            )
        return _FakeResult(rows=self._rows)


class _FakeEngine:
    def __init__(self, conn: _FakeConnection) -> None:
        self._conn = conn

    def connect(self) -> _FakeConnection:
        return self._conn


def test_execute_select_enforces_read_only_timeout_explain_and_limit() -> None:
    conn = _FakeConnection(plan_cost=12.4, plan_rows=5, rows=[{"id": 1}, {"id": 2}])
    engine = _FakeEngine(conn)

    rows = execute_select(engine, "SELECT id FROM customers", max_rows=50, explain_gate=True)
    assert rows == [{"id": 1}, {"id": 2}]
    assert conn.executed[0] == "SET TRANSACTION READ ONLY"
    assert conn.executed[1].startswith("SET LOCAL statement_timeout")
    assert conn.executed[2].startswith("EXPLAIN (FORMAT JSON) SELECT id FROM customers LIMIT 50")
    assert conn.executed[3] == "SELECT id FROM customers LIMIT 50"


def test_execute_select_rejects_runaway_plan_before_running_query() -> None:
    conn = _FakeConnection(plan_cost=999_999.0, plan_rows=10, rows=[{"id": 1}])
    engine = _FakeEngine(conn)

    with pytest.raises(HTTPException) as exc_info:
        execute_select(engine, "SELECT id FROM customers", max_rows=50, explain_gate=True)
    assert exc_info.value.status_code == 422
    # Must stop after EXPLAIN and never execute the actual SELECT.
    assert len(conn.executed) == 3


# ---------------------------------------------------------------------------
# 3. FastAPI /query caching & /cache/stats
# ---------------------------------------------------------------------------
def test_query_endpoint_caches_results(monkeypatch: pytest.MonkeyPatch) -> None:
    cache = QueryCache(redis_url=None, ttl_seconds=60)
    calls = {"llm": 0, "db": 0}

    monkeypatch.setattr(main_module, "get_query_cache", lambda: cache)
    monkeypatch.setattr(main_module, "get_engine", lambda: object())
    monkeypatch.setattr(main_module, "introspect_schema_cached", lambda eng, ttl: SAMPLE_SCHEMA)

    def _fake_generate_sql(question: str, schema: list[dict[str, Any]]) -> str:
        calls["llm"] += 1
        return "SELECT id, name FROM customers"

    def _fake_execute_select(engine: Any, sql: str, max_rows: int | None = None) -> list[dict[str, Any]]:
        calls["db"] += 1
        return [{"id": 1, "name": "Aisha Khan"}]

    monkeypatch.setattr(main_module, "generate_sql", _fake_generate_sql)
    monkeypatch.setattr(main_module, "execute_select", _fake_execute_select)

    r1 = client.post("/query", json={"question": "Show customers"})
    assert r1.status_code == 200
    body1 = r1.json()
    assert body1["cached"] is False
    assert body1["cache_backend"] == "memory"
    assert "LIMIT" in body1["sql"]
    assert body1["row_count"] == 1

    r2 = client.post("/query", json={"question": "  show   customers  "})
    assert r2.status_code == 200
    body2 = r2.json()
    assert body2["cached"] is True
    assert body2["rows"] == body1["rows"]
    assert calls == {"llm": 1, "db": 1}

    stats_resp = client.get("/cache/stats")
    assert stats_resp.status_code == 200
    assert stats_resp.json()["hits"] == 1
    assert stats_resp.json()["misses"] == 1


# ---------------------------------------------------------------------------
# 4. MCP JSON-RPC 2.0 server (/mcp)
# ---------------------------------------------------------------------------
def test_mcp_discovery_initialize_ping_and_tools_list() -> None:
    info = client.get("/mcp")
    assert info.status_code == 200
    assert set(info.json()["tools"]) == {"describe_schema", "query_analytics"}

    init = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init.status_code == 200
    init_body = init.json()
    assert init_body["result"]["serverInfo"]["name"] == "querymind-mcp"
    assert "tools" in init_body["result"]["capabilities"]

    ping = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "ping"})
    assert ping.status_code == 200
    assert ping.json()["result"] == {}

    listed = client.post("/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    assert listed.status_code == 200
    tools = listed.json()["result"]["tools"]
    assert [t["name"] for t in tools] == ["describe_schema", "query_analytics"]


def test_mcp_describe_schema_full_and_filtered(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mcp_module, "get_engine", lambda: object())
    monkeypatch.setattr(mcp_module, "introspect_schema_cached", lambda eng, ttl: SAMPLE_SCHEMA)

    full = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "describe_schema", "arguments": {}},
        },
    )
    assert full.status_code == 200
    result = full.json()["result"]
    assert result["isError"] is False
    payload = json.loads(result["content"][0]["text"])
    assert payload["table_count"] == 2

    filtered = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "describe_schema", "arguments": {"table": "orders"}},
        },
    )
    payload_f = json.loads(filtered.json()["result"]["content"][0]["text"])
    assert payload_f["table_count"] == 1
    assert payload_f["tables"][0]["table"] == "orders"


def test_mcp_query_analytics_enforces_guard_and_caches(monkeypatch: pytest.MonkeyPatch) -> None:
    cache = QueryCache(redis_url=None, ttl_seconds=60)
    db_calls = {"count": 0}

    monkeypatch.setattr(mcp_module, "get_query_cache", lambda: cache)
    monkeypatch.setattr(mcp_module, "get_engine", lambda: object())

    def _fake_execute_select(engine: Any, sql: str, max_rows: int | None = None) -> list[dict[str, Any]]:
        db_calls["count"] += 1
        return [{"country": "India", "total": 119.48}]

    monkeypatch.setattr(mcp_module, "execute_select", _fake_execute_select)

    # 1. Adversarial SQL must be blocked BEFORE touching DB.
    blocked = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "query_analytics",
                "arguments": {"sql": "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d"},
            },
        },
    )
    assert blocked.status_code == 200
    blocked_res = blocked.json()["result"]
    assert blocked_res["isError"] is True
    assert "Unsafe SQL blocked" in blocked_res["content"][0]["text"]
    assert db_calls["count"] == 0

    # 2. Legitimate SQL runs and caches on second call.
    req = {
        "jsonrpc": "2.0",
        "id": 21,
        "method": "tools/call",
        "params": {
            "name": "query_analytics",
            "arguments": {
                "sql": "SELECT country, SUM(total) AS total FROM orders GROUP BY country",
                "limit": 25,
            },
        },
    }
    first = client.post("/mcp", json=req)
    first_payload = json.loads(first.json()["result"]["content"][0]["text"])
    assert first_payload["cached"] is False
    assert "LIMIT 25" in first_payload["sql"]
    assert first_payload["row_count"] == 1

    second = client.post("/mcp", json=req)
    second_payload = json.loads(second.json()["result"]["content"][0]["text"])
    assert second_payload["cached"] is True
    assert second_payload["rows"] == first_payload["rows"]
    assert db_calls["count"] == 1


def test_mcp_protocol_errors() -> None:
    bad_ver = client.post("/mcp", json={"jsonrpc": "1.0", "id": 1, "method": "ping"})
    assert bad_ver.json()["error"]["code"] == -32600

    unknown_method = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "does/not/exist"})
    assert unknown_method.json()["error"]["code"] == -32601

    unknown_tool = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "drop_everything", "arguments": {}},
        },
    )
    assert unknown_tool.json()["error"]["code"] == -32602
