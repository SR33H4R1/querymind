import logging
from typing import Any

from fastapi import HTTPException
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError

from app.config import get_settings
from app.guards import validate_safe_select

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


def execute_select(engine: Engine, sql: str) -> list[dict[str, Any]]:
    validate_safe_select(sql)
    try:
        with engine.connect() as connection:
            with connection.begin():
                connection.execute(text("SET TRANSACTION READ ONLY"))
                connection.execute(text(f"SET LOCAL statement_timeout = '{settings.statement_timeout}'"))
                result = connection.execute(text(sql))
                rows = result.mappings().fetchmany(settings.max_rows + 1)
                return [dict(row) for row in rows[: settings.max_rows]]
    except SQLAlchemyError as exc:
        logger.exception("Database query execution failed")
        raise HTTPException(status_code=503, detail="Database query execution failed") from exc
