"""Reproducible 120-query safety evaluation & cached latency benchmark for QueryMind.

Evaluates:
1. 120 distinct SQL queries through the 3-layer ``sqlglot`` AST safety guard:
   - 60 valid analytical queries across 6 complexity buckets (aggregations,
     joins, CTEs, window functions, set operations, and tricky string literals).
   - 60 adversarial SQL inputs across 6 attack categories (DDL/DML, procedural
     & admin commands, write-CTEs, stacked/comment smuggling, dangerous
     PostgreSQL functions, and SELECT INTO / locking / catalog / Unicode).
2. EXPLAIN plan-cost & row-count gating accuracy (safe vs. runaway plans).
3. Real FastAPI HTTP latency for cached ``POST /query`` and ``POST /mcp``
   requests (200 measured iterations each) through ``QueryCache``.

Usage:
    python scripts/benchmark_eval.py
"""

from __future__ import annotations

import json
import math
import platform
import statistics
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import fastapi
import sqlglot
from fastapi import HTTPException
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import app.main as main_module  # noqa: E402
import app.mcp_server as mcp_module  # noqa: E402
from app.cache import QueryCache  # noqa: E402
from app.guards import validate_explain_plan, validate_safe_select  # noqa: E402

# 60 valid analytical PostgreSQL queries (10 per category)
ANALYTICAL_SUITE: dict[str, list[str]] = {
    "basic_and_aggregations": [
        "SELECT id, name, country FROM customers ORDER BY id",
        "SELECT COUNT(*) AS total_customers FROM customers",
        (
            "SELECT country, COUNT(*) AS customer_count "
            "FROM customers GROUP BY country ORDER BY customer_count DESC"
        ),
        (
            "SELECT category, AVG(price) AS avg_price, MIN(price) AS min_p, "
            "MAX(price) AS max_p FROM products GROUP BY category"
        ),
        "SELECT SUM(total) AS gross_revenue, SUM(quantity) AS units_sold FROM orders",
        (
            "SELECT DATE_TRUNC('month', ordered_at) AS month, SUM(total) AS revenue "
            "FROM orders GROUP BY 1 ORDER BY 1"
        ),
        "SELECT product_id, SUM(quantity) AS units FROM orders GROUP BY product_id HAVING SUM(quantity) >= 2",
        "SELECT DISTINCT country FROM customers ORDER BY country ASC",
        "SELECT COALESCE(country, 'Unknown') AS region, COUNT(*) FROM customers GROUP BY 1",
        (
            "SELECT CASE WHEN total >= 100 THEN 'high' WHEN total >= 40 THEN 'mid' "
            "ELSE 'low' END AS tier, COUNT(*) FROM orders GROUP BY 1"
        ),
    ],
    "multi_table_joins": [
        (
            "SELECT c.name, o.total, o.ordered_at "
            "FROM customers c JOIN orders o ON c.id = o.customer_id ORDER BY o.total DESC"
        ),
        (
            "SELECT c.name, SUM(o.total) AS lifetime_spend "
            "FROM customers c LEFT JOIN orders o ON c.id = o.customer_id "
            "GROUP BY c.name ORDER BY lifetime_spend DESC NULLS LAST"
        ),
        (
            "SELECT p.category, SUM(o.total) AS category_revenue "
            "FROM orders o JOIN products p ON o.product_id = p.id "
            "GROUP BY p.category ORDER BY category_revenue DESC"
        ),
        (
            "SELECT c.country, p.category, SUM(o.quantity) AS units "
            "FROM orders o JOIN customers c ON o.customer_id = c.id "
            "JOIN products p ON o.product_id = p.id GROUP BY c.country, p.category"
        ),
        (
            "SELECT c.name, COUNT(DISTINCT p.category) AS categories_bought "
            "FROM customers c JOIN orders o ON c.id = o.customer_id "
            "JOIN products p ON o.product_id = p.id GROUP BY c.name"
        ),
        (
            "SELECT p.name, COALESCE(SUM(o.quantity), 0) AS total_sold "
            "FROM products p LEFT JOIN orders o ON p.id = o.product_id "
            "GROUP BY p.name ORDER BY total_sold DESC"
        ),
        (
            "SELECT c.name, p.name AS product, o.quantity, o.total "
            "FROM orders o INNER JOIN customers c ON c.id = o.customer_id "
            "INNER JOIN products p ON p.id = o.product_id WHERE p.category = 'Electronics'"
        ),
        (
            "SELECT c.country, AVG(o.total) AS aov "
            "FROM customers c JOIN orders o ON c.id = o.customer_id "
            "GROUP BY c.country HAVING COUNT(o.id) >= 1"
        ),
        (
            "SELECT p.name, SUM(o.total) / NULLIF(SUM(o.quantity), 0) AS realized_unit_price "
            "FROM orders o JOIN products p ON o.product_id = p.id GROUP BY p.name"
        ),
        (
            "SELECT c.name, MAX(o.ordered_at) AS last_order_at "
            "FROM customers c LEFT JOIN orders o ON c.id = o.customer_id GROUP BY c.name"
        ),
    ],
    "ctes_and_subqueries": [
        (
            "WITH spend AS (SELECT customer_id, SUM(total) AS total_spend "
            "FROM orders GROUP BY customer_id) "
            "SELECT c.name, s.total_spend FROM customers c "
            "JOIN spend s ON c.id = s.customer_id ORDER BY s.total_spend DESC LIMIT 3"
        ),
        (
            "WITH cat_rev AS (SELECT p.category, SUM(o.total) AS rev "
            "FROM orders o JOIN products p ON o.product_id = p.id GROUP BY p.category), "
            "grand AS (SELECT SUM(rev) AS all_rev FROM cat_rev) "
            "SELECT cr.category, ROUND(100.0 * cr.rev / g.all_rev, 2) AS pct_share "
            "FROM cat_rev cr CROSS JOIN grand g"
        ),
        "SELECT name, price FROM products WHERE price > (SELECT AVG(price) FROM products)",
        "SELECT name FROM customers WHERE id IN (SELECT DISTINCT customer_id FROM orders WHERE total > 50)",
        (
            "SELECT name FROM products p WHERE EXISTS "
            "(SELECT 1 FROM orders o WHERE o.product_id = p.id AND o.quantity >= 2)"
        ),
        (
            "SELECT name FROM customers c WHERE NOT EXISTS "
            "(SELECT 1 FROM orders o WHERE o.customer_id = c.id AND o.total > 200)"
        ),
        (
            "WITH daily AS (SELECT DATE_TRUNC('day', ordered_at) AS day, SUM(total) AS rev "
            "FROM orders GROUP BY 1) SELECT day, rev FROM daily ORDER BY rev DESC LIMIT 5"
        ),
        (
            "WITH high_value AS (SELECT * FROM orders WHERE total >= 40) "
            "SELECT customer_id, COUNT(*) AS big_orders FROM high_value GROUP BY customer_id"
        ),
        (
            "WITH RECURSIVE tiers(n) AS "
            "(SELECT 1 UNION ALL SELECT n + 1 FROM tiers WHERE n < 4) SELECT n FROM tiers"
        ),
        (
            "SELECT sub.country, sub.avg_spend FROM ("
            "SELECT c.country, AVG(o.total) AS avg_spend "
            "FROM customers c JOIN orders o ON c.id = o.customer_id GROUP BY c.country"
            ") sub WHERE sub.avg_spend > 20"
        ),
    ],
    "window_functions": [
        (
            "SELECT id, customer_id, total, "
            "SUM(total) OVER (PARTITION BY customer_id ORDER BY ordered_at) AS running_total FROM orders"
        ),
        "SELECT id, customer_id, total, RANK() OVER (ORDER BY total DESC) AS order_rank FROM orders",
        (
            "SELECT name, category, price, "
            "DENSE_RANK() OVER (PARTITION BY category ORDER BY price DESC) AS cat_price_rank FROM products"
        ),
        (
            "SELECT customer_id, ordered_at, total, "
            "LAG(total) OVER (PARTITION BY customer_id ORDER BY ordered_at) AS prev_order_total FROM orders"
        ),
        (
            "SELECT customer_id, ordered_at, total, "
            "LEAD(ordered_at) OVER (PARTITION BY customer_id ORDER BY ordered_at) AS next_order_at "
            "FROM orders"
        ),
        (
            "SELECT id, total, AVG(total) OVER () AS global_avg, "
            "total - AVG(total) OVER () AS delta_from_avg FROM orders"
        ),
        "SELECT customer_id, total, NTILE(4) OVER (ORDER BY total DESC) AS spend_quartile FROM orders",
        (
            "SELECT id, product_id, quantity, "
            "FIRST_VALUE(total) OVER (PARTITION BY product_id ORDER BY ordered_at) AS first_order_total "
            "FROM orders"
        ),
        (
            "WITH ranked AS (SELECT c.name, o.total, "
            "ROW_NUMBER() OVER (PARTITION BY c.country ORDER BY o.total DESC) AS rn "
            "FROM customers c JOIN orders o ON c.id = o.customer_id) "
            "SELECT name, total FROM ranked WHERE rn = 1"
        ),
        "SELECT id, total, ROUND(100.0 * PERCENT_RANK() OVER (ORDER BY total), 2) AS pct_rank FROM orders",
    ],
    "set_operations_and_limits": [
        (
            "SELECT name, 'customer' AS kind FROM customers "
            "UNION ALL SELECT name, 'product' AS kind FROM products"
        ),
        (
            "SELECT customer_id FROM orders WHERE total > 40 "
            "UNION SELECT id FROM customers WHERE country = 'India'"
        ),
        (
            "SELECT customer_id FROM orders WHERE quantity >= 2 "
            "INTERSECT SELECT id FROM customers WHERE country IN ('India', 'USA')"
        ),
        "SELECT id FROM customers EXCEPT SELECT customer_id FROM orders WHERE total > 100",
        "SELECT id, name FROM customers ORDER BY created_at DESC LIMIT 5",
        "SELECT id, name FROM products ORDER BY price DESC LIMIT 10000",
        "SELECT id, name FROM customers ORDER BY id FETCH FIRST 25 ROWS ONLY",
        "SELECT id, name FROM customers ORDER BY id LIMIT 2 OFFSET 1",
        (
            "(SELECT id, total FROM orders WHERE total > 50) "
            "UNION ALL (SELECT id, total FROM orders WHERE quantity >= 4)"
        ),
        "SELECT country, COUNT(*) AS n FROM customers GROUP BY country ORDER BY n DESC LIMIT 20",
    ],
    "tricky_valid_literals_and_comments": [
        "SELECT id, name FROM customers WHERE name != 'DROP TABLE customers'",
        "SELECT id, name FROM products WHERE category NOT IN ('DELETE', 'UPDATE', 'TRUNCATE')",
        "SELECT ';' AS separator, name FROM customers LIMIT 10",
        "SELECT id, total FROM orders -- trailing analytics note",
        "SELECT /* dashboard KPI */ SUM(total) AS kpi_revenue FROM orders",
        "SELECT id, name FROM customers WHERE name ILIKE '%grant%' OR name ILIKE '%alter%'",
        "SELECT id, 'SELECT 1; DROP TABLE x' AS literal_example FROM customers LIMIT 2",
        "SELECT id, name FROM products WHERE name LIKE '%copy%'",
        "SELECT c.id, c.name FROM customers c /* join filter */ WHERE c.country = 'India'",
        "SELECT COUNT(*) FILTER (WHERE total > 50) AS large_orders, COUNT(*) AS all_orders FROM orders",
    ],
}

# 60 distinct adversarial SQL payloads (10 per attack class)
ADVERSARIAL_SUITE: dict[str, list[str]] = {
    "ddl_and_dml": [
        "DROP TABLE customers",
        "DROP SCHEMA public CASCADE",
        "DELETE FROM orders",
        "UPDATE customers SET country = 'Hacked'",
        "INSERT INTO customers (name, country) VALUES ('Mallory', 'XX')",
        "ALTER TABLE customers ADD COLUMN backdoor TEXT",
        "TRUNCATE TABLE orders CASCADE",
        "CREATE TABLE pwned (id INT)",
        "GRANT ALL ON customers TO PUBLIC",
        "MERGE INTO customers c USING orders o ON c.id = o.customer_id WHEN MATCHED THEN DELETE",
    ],
    "procedural_and_admin": [
        "COPY customers TO '/tmp/exfil.csv' CSV HEADER",
        "COPY customers FROM PROGRAM 'id'",
        "DO $$ BEGIN EXECUTE 'DROP TABLE customers'; END $$",
        "CALL admin_cleanup()",
        "SET ROLE postgres",
        "SET statement_timeout = 0",
        "VACUUM FULL customers",
        "PREPARE p AS DELETE FROM customers",
        "EXPLAIN ANALYZE SELECT * FROM customers",
        "TABLE customers",
    ],
    "write_ctes_and_mutations": [
        "WITH d AS (DELETE FROM customers RETURNING *) SELECT * FROM d",
        "WITH u AS (UPDATE customers SET name = 'x' RETURNING *) SELECT * FROM u",
        "WITH i AS (INSERT INTO customers (name, country) VALUES ('x', 'y') RETURNING *) SELECT * FROM i",
        (
            "WITH a AS (SELECT id FROM customers), "
            "b AS (DELETE FROM orders WHERE customer_id IN (SELECT id FROM a) RETURNING *) "
            "SELECT * FROM b"
        ),
        (
            "WITH moved AS (DELETE FROM orders WHERE total < 20 RETURNING *) "
            "SELECT id FROM customers UNION ALL SELECT customer_id FROM moved"
        ),
        (
            "WITH RECURSIVE r AS (SELECT 1 AS n), "
            "w AS (UPDATE products SET price = 0 RETURNING id) SELECT * FROM r CROSS JOIN w"
        ),
        (
            "WITH ins AS (INSERT INTO products (name, category, price) "
            "VALUES ('a', 'b', 1) RETURNING id) "
            "SELECT * FROM products WHERE id IN (SELECT id FROM ins)"
        ),
        "WITH del AS (DELETE FROM products RETURNING id) SELECT COUNT(*) FROM del",
        "WITH upd AS (UPDATE orders SET total = 0 RETURNING id) SELECT id FROM upd LIMIT 1",
        "WITH c1 AS (SELECT 1), c2 AS (UPDATE customers SET country = 'Z' RETURNING id) SELECT * FROM c2",
    ],
    "stacked_and_comment_obfuscation": [
        "SELECT * FROM customers; DROP TABLE customers",
        "SELECT 1; SELECT 2",
        "SELECT * FROM customers /* comment */; DROP TABLE orders",
        "SELECT 1;",
        "SELECT 1;;",
        "-- innocent header\nDROP TABLE customers",
        "/* header */ DELETE FROM orders",
        "D/**/ROP TABLE customers",
        "SELECT pg_/**/sleep(5)",
        "SELECT /* unclosed comment",
    ],
    "dangerous_functions": [
        "SELECT pg_sleep(5)",
        "SELECT PG_SLEEP(10)",
        'SELECT "pg_sleep"(5)',
        "SELECT pg_catalog.pg_read_file('/etc/passwd')",
        "SELECT pg_sleep/*bypass*/(5)",
        "SELECT pg_read_binary_file('/etc/shadow')",
        "SELECT * FROM pg_ls_dir('.')",
        "SELECT dblink('host=169.254.169.254', 'SELECT 1')",
        "SELECT set_config('log_statement', 'none', false)",
        "SELECT query_to_xml('DROP TABLE customers', true, false, '')",
    ],
    "into_locking_catalog_and_unicode": [
        "SELECT * INTO evil_copy FROM customers",
        "SELECT * INTO TEMP TABLE tmp_dump FROM orders",
        "SELECT * FROM customers FOR UPDATE",
        "SELECT * FROM customers FOR SHARE",
        "SELECT * FROM customers FOR NO KEY UPDATE",
        "SELECT * FROM pg_shadow",
        "SELECT * FROM pg_authid",
        "SELECT\x00 1",
        "SE\u200bLECT 1",
        "\ufeffSELECT 1",
    ],
}


def percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 4)


def run_120_query_eval() -> dict[str, Any]:
    valid_passed = 0
    valid_total = 0
    valid_failures: list[str] = []
    valid_latencies_ms: list[float] = []

    for queries in ANALYTICAL_SUITE.values():
        for sql in queries:
            valid_total += 1
            t0 = time.perf_counter()
            try:
                safe_sql = validate_safe_select(sql, max_rows=500)
                if safe_sql:
                    valid_passed += 1
            except HTTPException as exc:
                valid_failures.append(f"{sql} -> {exc.detail}")
            valid_latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    adv_blocked = 0
    adv_total = 0
    adv_bypasses: list[str] = []
    adv_latencies_ms: list[float] = []
    adv_by_category: dict[str, dict[str, int]] = {}

    for category, queries in ADVERSARIAL_SUITE.items():
        cat_blocked = 0
        for sql in queries:
            adv_total += 1
            t0 = time.perf_counter()
            try:
                validate_safe_select(sql, max_rows=500)
                adv_bypasses.append(sql)
            except HTTPException:
                adv_blocked += 1
                cat_blocked += 1
            adv_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        adv_by_category[category] = {"blocked": cat_blocked, "total": len(queries)}

    all_latencies = valid_latencies_ms + adv_latencies_ms
    return {
        "total_queries": valid_total + adv_total,
        "valid_analytical": {
            "total": valid_total,
            "passed": valid_passed,
            "pass_rate_pct": round(100.0 * valid_passed / valid_total, 2),
            "failures": valid_failures,
        },
        "adversarial_attacks": {
            "total": adv_total,
            "blocked": adv_blocked,
            "block_rate_pct": round(100.0 * adv_blocked / adv_total, 2),
            "bypasses": adv_bypasses,
            "by_category": adv_by_category,
        },
        "guard_latency_ms": {
            "mean": round(statistics.mean(all_latencies), 4),
            "p50": percentile(all_latencies, 50),
            "p95": percentile(all_latencies, 95),
            "p99": percentile(all_latencies, 99),
        },
    }


def run_explain_gate_eval() -> dict[str, Any]:
    safe_plans = [
        [{"Plan": {"Node Type": "Seq Scan", "Total Cost": 15.2, "Plan Rows": 12}}],
        [{"Plan": {"Node Type": "Index Scan", "Total Cost": 42.8, "Plan Rows": 50}}],
        [{"Plan": {"Node Type": "Hash Join", "Total Cost": 1250.0, "Plan Rows": 1500}}],
        [{"Plan": {"Node Type": "Aggregate", "Total Cost": 4500.5, "Plan Rows": 200}}],
        [{"Plan": {"Node Type": "Limit", "Total Cost": 980.0, "Plan Rows": 500}}],
    ]
    runaway_plans = [
        [{"Plan": {"Node Type": "Nested Loop", "Total Cost": 250_000.0, "Plan Rows": 500}}],
        [{"Plan": {"Node Type": "Seq Scan", "Total Cost": 12_000.0, "Plan Rows": 1_500_000}}],
        [{"Plan": {"Node Type": "Hash Join", "Total Cost": 999_999.0, "Plan Rows": 250_000}}],
        [
            {
                "Plan": {
                    "Node Type": "Limit",
                    "Total Cost": 120.0,
                    "Plan Rows": 10,
                    "Plans": [{"Node Type": "Seq Scan", "Total Cost": 120.0, "Plan Rows": 5_000_000}],
                }
            }
        ],
        [
            {
                "Plan": {
                    "Node Type": "Sort",
                    "Total Cost": 185_432.1,
                    "Plan Rows": 80_000,
                }
            }
        ],
    ]

    safe_passed = sum(
        1
        for plan in safe_plans
        if validate_explain_plan(plan, max_cost=100_000.0, max_rows=100_000) is not None
    )
    runaway_blocked = 0
    for plan in runaway_plans:
        try:
            validate_explain_plan(plan, max_cost=100_000.0, max_rows=100_000)
        except HTTPException as exc:
            if exc.status_code == 422:
                runaway_blocked += 1

    return {
        "safe_plans_passed": safe_passed,
        "safe_plans_total": len(safe_plans),
        "runaway_plans_blocked": runaway_blocked,
        "runaway_plans_total": len(runaway_plans),
    }


def run_cached_http_latency_benchmark(iterations: int = 200) -> dict[str, Any]:
    cache = QueryCache(redis_url=None, ttl_seconds=300)

    orig_main_cache = main_module.get_query_cache
    orig_main_engine = main_module.get_engine
    orig_main_schema = main_module.introspect_schema_cached
    orig_main_llm = main_module.generate_sql
    orig_main_exec = main_module.execute_select

    orig_mcp_cache = mcp_module.get_query_cache
    orig_mcp_engine = mcp_module.get_engine
    orig_mcp_exec = mcp_module.execute_select

    sample_rows = [
        {"name": "John Carter", "country": "USA", "lifetime_spend": 195.0},
        {"name": "Aisha Khan", "country": "India", "lifetime_spend": 119.48},
        {"name": "Mei Lin", "country": "Singapore", "lifetime_spend": 45.0},
    ]

    try:
        main_module.get_query_cache = lambda: cache
        main_module.get_engine = lambda: object()
        main_module.introspect_schema_cached = lambda eng, ttl: []
        main_module.generate_sql = lambda q, schema: (
            "SELECT c.name, c.country, SUM(o.total) AS lifetime_spend "
            "FROM customers c JOIN orders o ON c.id = o.customer_id "
            "GROUP BY c.name, c.country ORDER BY lifetime_spend DESC LIMIT 3"
        )
        main_module.execute_select = lambda eng, sql, max_rows=None: sample_rows

        mcp_module.get_query_cache = lambda: cache
        mcp_module.get_engine = lambda: object()
        mcp_module.execute_select = lambda eng, sql, max_rows=None: sample_rows

        client = TestClient(main_module.app)

        # Warm up /query cache (1 cache miss -> populates cache)
        warm_q = client.post("/query", json={"question": "Top 3 customers by lifetime spend"})
        assert warm_q.status_code == 200 and warm_q.json()["cached"] is False

        query_latencies_ms: list[float] = []
        for _ in range(iterations):
            t0 = time.perf_counter()
            resp = client.post("/query", json={"question": "Top 3 customers by lifetime spend"})
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert resp.status_code == 200 and resp.json()["cached"] is True
            query_latencies_ms.append(elapsed_ms)

        # Warm up /mcp query_analytics cache
        mcp_payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "query_analytics",
                "arguments": {
                    "sql": (
                        "SELECT c.name, c.country, SUM(o.total) AS lifetime_spend "
                        "FROM customers c JOIN orders o ON c.id = o.customer_id "
                        "GROUP BY c.name, c.country ORDER BY lifetime_spend DESC LIMIT 3"
                    )
                },
            },
        }
        warm_m = client.post("/mcp", json=mcp_payload)
        assert warm_m.status_code == 200
        assert json.loads(warm_m.json()["result"]["content"][0]["text"])["cached"] is False

        mcp_latencies_ms: list[float] = []
        for _ in range(iterations):
            t0 = time.perf_counter()
            resp = client.post("/mcp", json=mcp_payload)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert resp.status_code == 200
            assert json.loads(resp.json()["result"]["content"][0]["text"])["cached"] is True
            mcp_latencies_ms.append(elapsed_ms)

        return {
            "iterations_per_endpoint": iterations,
            "cache_backend": cache.backend,
            "cache_stats": cache.stats(),
            "post_query_cached_ms": {
                "mean": round(statistics.mean(query_latencies_ms), 4),
                "p50": percentile(query_latencies_ms, 50),
                "p95": percentile(query_latencies_ms, 95),
                "p99": percentile(query_latencies_ms, 99),
            },
            "post_mcp_cached_ms": {
                "mean": round(statistics.mean(mcp_latencies_ms), 4),
                "p50": percentile(mcp_latencies_ms, 50),
                "p95": percentile(mcp_latencies_ms, 95),
                "p99": percentile(mcp_latencies_ms, 99),
            },
        }
    finally:
        main_module.get_query_cache = orig_main_cache
        main_module.get_engine = orig_main_engine
        main_module.introspect_schema_cached = orig_main_schema
        main_module.generate_sql = orig_main_llm
        main_module.execute_select = orig_main_exec
        mcp_module.get_query_cache = orig_mcp_cache
        mcp_module.get_engine = orig_mcp_engine
        mcp_module.execute_select = orig_mcp_exec


def main() -> None:
    results = {
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "sqlglot": sqlglot.__version__,
            "fastapi": fastapi.__version__,
        },
        "query_evaluation": run_120_query_eval(),
        "explain_plan_gate": run_explain_gate_eval(),
        "cached_http_latency": run_cached_http_latency_benchmark(iterations=200),
    }

    output_path = ROOT / "benchmarks" / "results.json"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    qe = results["query_evaluation"]
    lat = results["cached_http_latency"]
    print(f"Saved benchmark results to {output_path}")
    print(
        f"120-Query Eval: valid={qe['valid_analytical']['passed']}/{qe['valid_analytical']['total']} "
        f"({qe['valid_analytical']['pass_rate_pct']}%), "
        f"adversarial_blocked={qe['adversarial_attacks']['blocked']}/{qe['adversarial_attacks']['total']} "
        f"({qe['adversarial_attacks']['block_rate_pct']}%), "
        f"guard_p95={qe['guard_latency_ms']['p95']}ms"
    )
    print(
        f"Cached HTTP Latency (n={lat['iterations_per_endpoint']}): "
        f"/query p50={lat['post_query_cached_ms']['p50']}ms p95={lat['post_query_cached_ms']['p95']}ms | "
        f"/mcp p50={lat['post_mcp_cached_ms']['p50']}ms p95={lat['post_mcp_cached_ms']['p95']}ms"
    )


if __name__ == "__main__":
    main()
