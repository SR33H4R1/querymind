import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.cache import get_query_cache
from app.config import get_settings
from app.database import check_connection, execute_select, get_engine
from app.guards import format_sql_for_response, validate_safe_select
from app.llm import generate_sql
from app.mcp_server import router as mcp_router
from app.schema import introspect_schema_cached

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)
settings = get_settings()
MAX_QUESTION_LENGTH = 500


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("QueryMind NL-to-SQL API started (cache backend=%s)", get_query_cache().backend)
    yield


app = FastAPI(
    title="QueryMind — Natural Language PostgreSQL Query API",
    description=(
        "Introspects a live PostgreSQL schema and answers natural-language "
        "questions with 3-layer sqlglot AST-validated read-only SELECT queries, "
        "Redis/LRU caching, and an MCP JSON-RPC 2.0 server."
    ),
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in settings.cors_allow_origins.split(",")],
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
app.include_router(mcp_router)


class QueryRequest(BaseModel):
    question: str = Field(
        ...,
        min_length=1,
        max_length=MAX_QUESTION_LENGTH,
        examples=["Show the first 10 customers"],
    )


class QueryResponse(BaseModel):
    sql: str
    rows: list[dict[str, Any]]
    row_count: int
    cached: bool = False
    cache_backend: str | None = None


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(TEMPLATES_DIR / "index.html")


@app.get("/health")
def health() -> dict[str, str]:
    """Liveness probe — the process is up. Does not touch the database."""
    return {"status": "ok"}


@app.get("/ready")
def ready() -> dict[str, str]:
    """Readiness probe — verifies the database is reachable before serving traffic."""
    engine = get_engine()
    try:
        check_connection(engine)
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Database not ready") from exc
    return {"status": "ready"}


@app.get("/cache/stats")
def cache_stats() -> dict[str, Any]:
    """Return query-result cache hit/miss telemetry and active backend."""
    return get_query_cache().stats()


@app.get("/schema")
def schema() -> dict[str, Any]:
    engine = get_engine()
    return {"tables": introspect_schema_cached(engine, settings.schema_cache_ttl_seconds)}


@app.post("/query", response_model=QueryResponse)
def query(request: QueryRequest) -> QueryResponse:
    cache = get_query_cache()
    cache_key = cache.make_key("question", request.question)
    cached_payload = cache.get(cache_key)
    if cached_payload is not None:
        return QueryResponse(
            sql=cached_payload["sql"],
            rows=cached_payload["rows"],
            row_count=cached_payload["row_count"],
            cached=True,
            cache_backend=cache.backend,
        )

    engine = get_engine()
    schema_metadata = introspect_schema_cached(engine, settings.schema_cache_ttl_seconds)
    generated_sql = generate_sql(request.question, schema_metadata)
    safe_sql = validate_safe_select(generated_sql, max_rows=settings.max_rows)
    rows = execute_select(engine, safe_sql, max_rows=settings.max_rows)

    formatted_sql = format_sql_for_response(safe_sql)
    payload = {
        "sql": formatted_sql,
        "rows": rows,
        "row_count": len(rows),
    }
    cache.set(cache_key, payload)
    return QueryResponse(
        sql=formatted_sql,
        rows=rows,
        row_count=len(rows),
        cached=False,
        cache_backend=cache.backend,
    )
