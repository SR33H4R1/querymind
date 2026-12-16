import logging
from typing import Any

from fastapi import HTTPException
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import SQLAlchemyError

from app.config import get_settings
from app.guards import validate_explain_plan, validate_safe_select

logger = logging.getLogger(__name__)
settings = get_settings()


def normalize_database_url(database_url: str) -> str:
    if database_url.startswith("postgresql+asyncpg://"):
        return database_url.replace("postgresql+asyncpg://", "postgresql+psycopg2://", 1)
    return database_url


engine: Engine | None = (
    create_engine(
        normalize_database_url(settings.database_url),
        pool_pre_ping=True,
        pool_size=5,
        max_overflow=10,
    )
    if settings.database_url
    else None
)


def get_engine() -> Engine:
    if engine is None:
        raise HTTPException(status_code=500, detail="DATABASE_URL is not configured")
    return engine


def check_connection(engine: Engine) -> None:
    """Lightweight readiness check — verifies the database is reachable."""
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))


def check_explain_cost(
    connection: Connection,
    safe_sql: str,
    *,
    max_cost: float | None = None,
    max_rows: int | None = None,
) -> dict[str, float]:
    """Run PostgreSQL EXPLAIN (FORMAT JSON) and enforce cost/row thresholds."""
    cost_limit = settings.max_explain_cost if max_cost is None else max_cost
    row_limit = settings.max_explain_rows if max_rows is None else max_rows
    plan_payload = connection.execute(text(f"EXPLAIN (FORMAT JSON) {safe_sql}")).scalar()
    return validate_explain_plan(plan_payload, max_cost=cost_limit, max_rows=row_limit)


def execute_select(
    engine: Engine,
    sql: str,
    *,
    max_rows: int | None = None,
    explain_gate: bool | None = None,
) -> list[dict[str, Any]]:
    effective_max_rows = settings.max_rows if max_rows is None else max_rows
    effective_explain_gate = settings.explain_gate_enabled if explain_gate is None else explain_gate

    safe_sql = validate_safe_select(sql, max_rows=effective_max_rows)
    try:
        with engine.connect() as connection:
            with connection.begin():
                connection.execute(text("SET TRANSACTION READ ONLY"))
                connection.execute(text(f"SET LOCAL statement_timeout = '{settings.statement_timeout}'"))
                if effective_explain_gate:
                    check_explain_cost(connection, safe_sql)
                result = connection.execute(text(safe_sql))
                rows = result.mappings().fetchmany(effective_max_rows + 1)
                return [dict(row) for row in rows[:effective_max_rows]]
    except HTTPException:
        raise
    except SQLAlchemyError as exc:
        logger.exception("Database query execution failed")
        raise HTTPException(status_code=503, detail="Database query execution failed") from exc
