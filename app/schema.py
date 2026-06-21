import logging
import time
from typing import Any

from fastapi import HTTPException
from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError

logger = logging.getLogger(__name__)

# Time-based cache. The schema rarely changes, but /query introspects on every
# call — caching avoids a redundant round-trip to the database per request.
_cache: dict[str, Any] = {"data": None, "expires_at": 0.0}


def introspect_schema(engine: Engine) -> list[dict[str, Any]]:
    schema_sql = text(
        """
        SELECT
            table_schema,
            table_name,
            column_name,
            data_type,
            is_nullable,
            ordinal_position
        FROM information_schema.columns
        WHERE table_schema = 'public'
        ORDER BY table_schema, table_name, ordinal_position
        """
    )

    tables: dict[tuple[str, str], dict[str, Any]] = {}
    try:
        with engine.connect() as connection:
            rows = connection.execute(schema_sql).mappings().all()
    except SQLAlchemyError as exc:
        logger.exception("Database schema introspection failed")
        raise HTTPException(status_code=503, detail="Database schema introspection failed") from exc

    for row in rows:
        key = (row["table_schema"], row["table_name"])
        if key not in tables:
            tables[key] = {
                "schema": row["table_schema"],
                "table": row["table_name"],
                "columns": [],
            }
        tables[key]["columns"].append(
            {
                "name": row["column_name"],
                "type": row["data_type"],
                "nullable": row["is_nullable"] == "YES",
            }
        )

    return list(tables.values())


def introspect_schema_cached(engine: Engine, ttl_seconds: float) -> list[dict[str, Any]]:
    now = time.monotonic()
    if _cache["data"] is not None and now < _cache["expires_at"]:
        return _cache["data"]
    data = introspect_schema(engine)
    _cache["data"] = data
    _cache["expires_at"] = now + ttl_seconds
    return data
