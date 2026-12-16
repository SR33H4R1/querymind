# QueryMind

**Natural language → safe, read-only PostgreSQL.** QueryMind introspects a live PostgreSQL schema, translates natural-language questions into SQL via any OpenAI-compatible LLM, enforces a **3-layer `sqlglot` AST safety guard + `EXPLAIN` plan-cost gate**, caches results in **Redis** (with graceful in-memory LRU fallback), and exposes both a **REST API + Web UI** and a **Model Context Protocol (MCP) JSON-RPC 2.0 server** (`/mcp`).

![Demo UI](screenshots/demo.png)

## Why it's built this way

The hard part of text-to-SQL isn't generating SQL — it's **guaranteeing an untrusted LLM output can never mutate data, exfiltrate server files, or take down PostgreSQL with a runaway scan.** QueryMind fails closed across three independent safety layers:

1. **Layer 1 — Structural `sqlglot` AST Allowlist (`app/guards.py`)**
   - Rejects NUL bytes, BOM, zero-width/bidirectional Unicode tricks, empty/comment-only input, and statement-separator semicolons (`sqlglot.tokenize(..., read="postgres")`).
   - Parses with `sqlglot.parse(..., read="postgres")` and requires exactly one root `SELECT`, `UNION`, `INTERSECT`, or `EXCEPT` statement.
   - Walks the entire AST to block DDL/DML (`DROP`, `DELETE`, `UPDATE`, `INSERT`, `ALTER`, `TRUNCATE`, `CREATE`, `GRANT`, `REVOKE`, `MERGE`, `COPY`), write-CTEs (`WITH d AS (DELETE ... RETURNING *) SELECT * FROM d`), row locks (`FOR UPDATE` / `FOR SHARE`), transaction/session commands (`DO`, `CALL`, `SET`, `VACUUM`, `PREPARE`, `EXECUTE`), and unparsed `Command` fallbacks.
2. **Layer 2 — Semantic AST Inspection (`app/guards.py`)**
   - Blocks `SELECT ... INTO` table creation.
   - Blocks dangerous PostgreSQL functions (`pg_sleep`, `pg_read_file`, `pg_read_binary_file`, `pg_ls_dir`, `pg_stat_file`, `dblink`, `dblink_exec`, `lo_import`, `lo_export`, `pg_terminate_backend`, `pg_cancel_backend`, `set_config`, `current_setting`, `query_to_xml`, advisory locks) regardless of casing, quoting, inline comments, or schema qualification (`pg_catalog.*`, `public.*`).
   - Blocks direct reads of sensitive system catalogs (`pg_shadow`, `pg_authid`, `pg_hba_file_rules`, `pg_file_settings`).
3. **Layer 3 — Execution Limits & `EXPLAIN` Plan-Cost Gate (`app/guards.py`, `app/database.py`)**
   - Injects or caps a top-level `LIMIT <= MAX_ROWS` directly on the AST (including capping `LIMIT ALL`, arithmetic expressions, and `FETCH FIRST N ROWS ONLY`).
   - Runs inside `SET TRANSACTION READ ONLY` with `SET LOCAL statement_timeout`.
   - Runs `EXPLAIN (FORMAT JSON)` before execution and rejects runaway query plans exceeding `MAX_EXPLAIN_COST` or `MAX_EXPLAIN_ROWS` (`HTTP 422`).

## Architecture

```mermaid
flowchart LR
    Client["REST Client / Web UI"] --> Nginx["Nginx Reverse Proxy (:80)"]
    Agent["MCP AI Agent"] --> Nginx
    Nginx --> API["FastAPI Service (:8000)"]
    API --> Cache["QueryCache (Redis + LRU Fallback)"]
    Cache -- "Cache Hit" --> API
    Cache -- "Cache Miss" --> Schema["Schema Introspector (information_schema)"]
    Schema --> LLM["OpenAI-Compatible LLM"]
    LLM --> Guard["3-Layer sqlglot AST Guard"]
    Guard --> Explain["EXPLAIN Cost Gate + READ ONLY Tx"]
    Explain --> PG["PostgreSQL 16"]
    PG --> Cache
```

## Reproducible Benchmarks (`benchmarks/results.json`)

Run the benchmark locally (no live Postgres or Redis required):

```bash
python scripts/benchmark_eval.py
```

Measured on Python `3.13.14` / `sqlglot 30.40.0` / `FastAPI 0.115.6` (exact output saved in [benchmarks/results.json](benchmarks/results.json)):

| Benchmark Metric | Measured Result |
|---|---|
| **120-Query Guard Evaluation — Valid Analytical SQL** | **60 / 60 passed (100.0%)** |
| **120-Query Guard Evaluation — Adversarial Attacks** | **60 / 60 blocked (100.0%)** across 6 attack classes |
| **3-Layer `sqlglot` AST Guard Latency** | **p50 = 0.47 ms · p95 = 1.42 ms · mean = 0.63 ms** |
| **`EXPLAIN` Plan-Cost Gate Accuracy** | **5 / 5 safe passed · 5 / 5 runaway blocked** |
| **`POST /query` Cached Latency (`n=200`, LRU fallback)** | **p50 = 1.64 ms · p95 = 2.22 ms · p99 = 2.92 ms** |
| **`POST /mcp` Cached Latency (`n=200`, AST + cache)** | **p50 = 3.02 ms · p95 = 3.70 ms · p99 = 4.73 ms** |

## Quickstart (Docker Compose)

Starts **PostgreSQL 16** (seeded via `seed.sql`), **Redis 7**, **FastAPI**, and **Nginx**:

```bash
cp .env.example .env        # set LLM_API_KEY
docker compose up --build
```

Open:
- Web UI (via Nginx) — `http://localhost/` (or direct API `http://localhost:8000/`)
- Swagger Docs — `http://localhost:8000/docs`
- MCP Discovery — `http://localhost:8000/mcp`

## Local Development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env        # configure DATABASE_URL, LLM_API_KEY (REDIS_URL optional)
uvicorn app.main:app --reload
```

### LLM Provider Configuration

QueryMind works with any **OpenAI-compatible** endpoint:

| Provider | `LLM_BASE_URL` | `LLM_API_KEY` | `LLM_MODEL` |
|---|---|---|---|
| OpenAI | *(empty)* | your OpenAI key | `gpt-4o-mini` |
| Ollama (local) | `http://localhost:11434/v1` | `ollama` | `llama3.1` |

## Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/health` | Liveness probe (no DB) |
| `GET` | `/ready` | Readiness probe (verifies PostgreSQL connectivity) |
| `GET` | `/schema` | Live `public` schema from `information_schema` |
| `GET` | `/cache/stats` | Query cache hit/miss telemetry and active backend (`redis` / `memory`) |
| `POST` | `/query` | `{ "question": "..." }` → `{ sql, rows, row_count, cached, cache_backend }` |
| `GET` | `/mcp` | MCP server metadata and exposed tool list |
| `POST` | `/mcp` | JSON-RPC 2.0 MCP endpoint (`initialize`, `ping`, `tools/list`, `tools/call`) |

### Example `curl` Calls

**Natural-language query (`POST /query`)**:

```bash
curl -s http://localhost:8000/query \
  -H "Content-Type: application/json" \
  -d '{"question": "Top 3 customers by total spend"}' | jq
```

**MCP JSON-RPC 2.0 (`POST /mcp`) — list tools & run guarded analytics**:

```bash
# 1. Initialize MCP session
curl -s http://localhost:8000/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' | jq

# 2. List tools (describe_schema, query_analytics)
curl -s http://localhost:8000/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | jq

# 3. Execute read-only analytics via MCP (passes through 3-layer sqlglot guard + cache)
curl -s http://localhost:8000/mcp \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 3,
    "method": "tools/call",
    "params": {
      "name": "query_analytics",
      "arguments": {
        "sql": "SELECT country, COUNT(*) AS customers FROM customers GROUP BY country",
        "limit": 50
      }
    }
  }' | jq
```

## Tests & CI

```bash
pip install -r requirements-dev.txt
ruff check .
pytest -q
```

The test suite includes **82 distinct adversarial SQL guard test cases** (100% block rate across DDL/DML, write-CTEs, stacked queries, comment smuggling, dangerous Postgres functions, `SELECT INTO`, row locking, sensitive catalogs, and Unicode tricks), plus tests for `LIMIT` enforcement, `EXPLAIN` plan-cost gating, Redis/LRU caching, and MCP JSON-RPC 2.0 endpoints. GitHub Actions runs `ruff` and `pytest` on every push (`.github/workflows/ci.yml`).

## Tech Stack

FastAPI · `sqlglot` · SQLAlchemy 2 · PostgreSQL 16 · Redis 7 · Model Context Protocol (JSON-RPC 2.0) · Nginx · Docker Compose · pytest · ruff · GitHub Actions

## License

MIT — see [LICENSE](LICENSE).
