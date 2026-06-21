import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.config import get_settings
from app.database import check_connection, execute_select, get_engine
from app.guards import format_sql_for_response
from app.llm import generate_sql
from app.schema import introspect_schema_cached

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)
settings = get_settings()
MAX_QUESTION_LENGTH = 500


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Natural Language PostgreSQL Query API started")
    yield


app = FastAPI(
    title="Natural Language PostgreSQL Query API",
    description=(
        "Introspects a live PostgreSQL schema and answers natural-language "
        "questions with safe, read-only SELECT queries."
    ),
    version="1.0.0",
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


@app.get("/schema")
def schema() -> dict[str, Any]:
    engine = get_engine()
    return {"tables": introspect_schema_cached(engine, settings.schema_cache_ttl_seconds)}


@app.post("/query", response_model=QueryResponse)
def query(request: QueryRequest) -> QueryResponse:
    engine = get_engine()
    schema_metadata = introspect_schema_cached(engine, settings.schema_cache_ttl_seconds)
    generated_sql = generate_sql(request.question, schema_metadata)
    rows = execute_select(engine, generated_sql)
    return QueryResponse(sql=format_sql_for_response(generated_sql), rows=rows, row_count=len(rows))
