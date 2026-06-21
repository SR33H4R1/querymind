# QueryMind

**Natural language → safe, read-only PostgreSQL.** QueryMind introspects a live database schema, asks an LLM for a single `SELECT`, validates it through a multi-layer safety guard, runs it inside a read-only transaction, and returns JSON — over both a REST API and a small web UI.

![Demo UI](screenshots/demo.png)

## Why it's interesting

The hard part of "text-to-SQL" isn't generating SQL — it's **never letting a generated query damage your database.** This project treats the LLM as untrusted and enforces safety at three independent layers:

1. **Prompt** — the model is instructed to return one read-only `SELECT` and nothing else.
2. **Static guard** (`app/guards.py`) — strips comments, rejects multiple statements, allows only `SELECT` / `WITH`, and blocks dangerous keywords (`DROP`, `DELETE`, …) and functions (`pg_read_file`, `lo_import`, `dblink`, …).
3. **Execution** (`app/database.py`) — runs inside `SET TRANSACTION READ ONLY` with a `statement_timeout` and a hard row cap, so even a query that slipped past the guard cannot write or hang.

If any layer is unsure, the request is rejected — **fail closed, not open.**

## Architecture

```
question ──▶ POST /query ──▶ introspect schema ──▶ LLM (SELECT) ──▶ guard ──▶ READ ONLY exec ──▶ JSON
                             information_schema     app/llm.py    app/guards.py  app/database.py
```

## Quickstart (Docker)

```bash
cp .env.example .env        # then set LLM_API_KEY
docker compose up --build
```

This starts Postgres (seeded with a small demo store schema) and the API together. Then open:

- Web UI — http://localhost:8000/
- Swagger — http://localhost:8000/docs

Try: *"top 3 customers by total spend"* or *"how many orders per product category"*.

## Local development

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
cp .env.example .env                                 # set DATABASE_URL + LLM_API_KEY
uvicorn app.main:app --reload
```

### LLM provider

QueryMind talks to any **OpenAI-compatible** endpoint:

| Provider | `LLM_BASE_URL` | `LLM_API_KEY` | `LLM_MODEL` |
|---|---|---|---|
| OpenAI | *(empty)* | your OpenAI key | `gpt-4o-mini` |
| Ollama (local, free) | `http://localhost:11434/v1` | `ollama` | `llama3.1` |

## Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/health` | Liveness probe (no DB) |
| `GET` | `/schema` | Live `public` schema from `information_schema` |
| `POST` | `/query` | `{ "question": "..." }` → `{ sql, rows, row_count }` |

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

The suite focuses on the safety guard — proving that writes, DDL, multi-statements, comment-smuggling, and dangerous functions are all rejected while legitimate `SELECT` / `WITH` queries pass. CI runs them on every push (`.github/workflows/ci.yml`).

## Deploy

Any container host works (Render, Railway, Fly.io). Provide `DATABASE_URL`, `LLM_API_KEY`, and `LLM_MODEL` as environment variables; the image runs `uvicorn app.main:app` by default.

## Tech stack

FastAPI · SQLAlchemy 2 · PostgreSQL · OpenAI-compatible LLM client · Docker · pytest · GitHub Actions · vanilla HTML/CSS/JS

## License

MIT — see [LICENSE](LICENSE).
