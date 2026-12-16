"""Three-layer PostgreSQL SQL safety guard backed by ``sqlglot`` AST analysis.

Layer 1 — Structural AST allowlist:
    Single statement only (no statement-separator semicolons), leading
    ``SELECT`` / ``WITH`` / parenthesized query, root AST restricted to
    read-only query nodes (``Select``, ``Union``, ``Intersect``, ``Except``),
    and full AST walk rejecting any DDL, DML, write-CTE, locking clause,
    ``COPY``, ``MERGE``, transaction control, or unparsed ``Command`` node.

Layer 2 — Semantic AST inspection:
    Rejects ``SELECT ... INTO``, dangerous PostgreSQL functions (file I/O,
    ``pg_sleep``, ``dblink``, large-object helpers, backend termination,
    ``set_config`` / ``current_setting``, ``query_to_xml``, advisory locks)
    regardless of casing, quoting, comment smuggling, or schema qualification,
    and blocks direct reads of sensitive system credential/config catalogs.

Layer 3 — Execution resource & plan-cost gating:
    Enforces a hard top-level row ``LIMIT`` cap on the AST and validates
    PostgreSQL ``EXPLAIN (FORMAT JSON)`` plan cost and estimated row counts
    before query execution (paired with ``SET TRANSACTION READ ONLY`` and
    ``statement_timeout`` in ``app.database``).
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

import sqlglot
from fastapi import HTTPException
from sqlglot import TokenType, exp
from sqlglot.errors import SqlglotError

logger = logging.getLogger(__name__)

# Retained for visibility and compatibility with callers/audits.
DANGEROUS_KEYWORDS: frozenset[str] = frozenset(
    {
        "DROP",
        "DELETE",
        "UPDATE",
        "INSERT",
        "ALTER",
        "TRUNCATE",
        "CREATE",
        "GRANT",
        "REVOKE",
        "COPY",
        "MERGE",
        "VACUUM",
        "CALL",
        "DO",
        "SET",
        "LOCK",
        "EXECUTE",
        "PREPARE",
    }
)

DANGEROUS_FUNCTIONS: frozenset[str] = frozenset(
    {
        # Timing / DoS
        "pg_sleep",
        "pg_sleep_for",
        "pg_sleep_until",
        # Server filesystem access
        "pg_read_file",
        "pg_read_binary_file",
        "pg_ls_dir",
        "pg_ls_logdir",
        "pg_ls_waldir",
        "pg_ls_tmpdir",
        "pg_stat_file",
        # Cross-database / network egress
        "dblink",
        "dblink_exec",
        "dblink_connect",
        "dblink_connect_u",
        "dblink_send_query",
        "dblink_open",
        # Large-object filesystem/table manipulation
        "lo_import",
        "lo_export",
        "lo_get",
        "lo_put",
        "lo_unlink",
        "lo_create",
        "lo_from_bytea",
        # Process / server control & config exfiltration/mutation
        "pg_terminate_backend",
        "pg_cancel_backend",
        "pg_reload_conf",
        "pg_rotate_logfile",
        "set_config",
        "current_setting",
        # Arbitrary SQL execution via XML helpers
        "query_to_xml",
        "query_to_xml_and_xmlschema",
        "table_to_xml",
        "cursor_to_xml",
        "database_to_xml",
        "schema_to_xml",
        # Advisory locks & WAL / backup side effects
        "pg_advisory_lock",
        "pg_advisory_xact_lock",
        "pg_try_advisory_lock",
        "pg_advisory_lock_shared",
        "pg_export_snapshot",
        "pg_switch_wal",
        "pg_create_restore_point",
        "pg_backup_start",
        "pg_backup_stop",
    }
)

SENSITIVE_CATALOG_TABLES: frozenset[str] = frozenset(
    {
        "pg_shadow",
        "pg_authid",
        "pg_hba_file_rules",
        "pg_file_settings",
    }
)

ALLOWED_ROOT_NODES: tuple[type[exp.Expression], ...] = (
    exp.Select,
    exp.Union,
    exp.Intersect,
    exp.Except,
)

FORBIDDEN_AST_NODES: tuple[type[exp.Expression], ...] = (
    exp.DML,
    exp.DDL,
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Merge,
    exp.Create,
    exp.Drop,
    exp.Alter,
    exp.TruncateTable,
    exp.Grant,
    exp.Revoke,
    exp.Copy,
    exp.Command,
    exp.Lock,
    exp.Set,
    exp.Transaction,
    exp.Commit,
    exp.Rollback,
    exp.Pragma,
    exp.Refresh,
    exp.Analyze,
    exp.Kill,
)

# NUL byte, BOM, zero-width spaces, and bidirectional override characters.
_UNSAFE_CONTROL_CHARS_RE = re.compile(r"[\x00\ufeff\u200b-\u200f\u202a-\u202e\u2060-\u206f]")


def remove_sql_comments(sql: str) -> str:
    """Strip PostgreSQL line comments and (possibly nested) block comments."""
    sql = re.sub(r"--.*?$", "", sql, flags=re.MULTILINE)
    previous = None
    while previous != sql:
        previous = sql
        sql = re.sub(r"/\*[^/*]*?(?:/(?!\*)|\*(?!/)|[^/*])*?\*/", "", sql, flags=re.DOTALL)
    return re.sub(r"/\*.*?\*/", "", sql, flags=re.DOTALL)


def _check_input_hygiene(sql: str) -> str:
    if not isinstance(sql, str):
        raise HTTPException(status_code=400, detail="SQL must be a string")

    if _UNSAFE_CONTROL_CHARS_RE.search(sql):
        logger.warning("Blocked SQL containing unsafe control or invisible Unicode characters")
        raise HTTPException(
            status_code=400,
            detail="Unsafe SQL blocked: control or invisible Unicode characters are not allowed",
        )

    clean_sql = remove_sql_comments(sql).strip()
    if not clean_sql:
        logger.warning("Blocked empty or comment-only SQL")
        raise HTTPException(status_code=400, detail="Generated SQL is empty")

    return clean_sql


def _parse_single_read_only_ast(sql: str, clean_sql: str) -> exp.Expression:
    """Layer 1: Tokenize, parse via sqlglot (Postgres dialect), and enforce read-only AST."""
    try:
        tokens = sqlglot.tokenize(sql, read="postgres")
    except SqlglotError as exc:
        logger.warning("Blocked SQL that failed PostgreSQL tokenization: %s", exc)
        raise HTTPException(status_code=400, detail="Malformed SQL blocked by parser") from exc

    if any(token.token_type == TokenType.SEMICOLON for token in tokens):
        logger.warning("Blocked SQL containing statement-separator semicolon")
        raise HTTPException(status_code=400, detail="Only one SQL statement is allowed")

    if not re.match(r"^\s*\(*\s*(?:SELECT|WITH)\b", clean_sql, flags=re.IGNORECASE):
        logger.warning("Blocked non-SELECT/WITH SQL prefix")
        raise HTTPException(
            status_code=400,
            detail="Only read-only SELECT (or WITH ... SELECT) queries are allowed",
        )

    try:
        statements = sqlglot.parse(sql, read="postgres")
    except SqlglotError as exc:
        logger.warning("Blocked SQL that failed PostgreSQL AST parsing: %s", exc)
        raise HTTPException(status_code=400, detail="Malformed SQL blocked by AST guard") from exc

    non_empty = [stmt for stmt in statements if stmt is not None]
    if len(statements) != 1 or len(non_empty) != 1:
        logger.warning("Blocked multi-statement or empty parsed SQL (%d statements)", len(statements))
        raise HTTPException(status_code=400, detail="Only one SQL statement is allowed")

    statement = non_empty[0]
    if not isinstance(statement, ALLOWED_ROOT_NODES):
        logger.warning("Blocked disallowed root AST node: %s", type(statement).__name__)
        raise HTTPException(
            status_code=400,
            detail=(
                "Only read-only SELECT (or WITH ... SELECT) queries are allowed "
                f"(blocked {type(statement).__name__})"
            ),
        )

    for node in statement.walk():
        if isinstance(node, FORBIDDEN_AST_NODES):
            logger.warning("Blocked forbidden AST node inside query: %s", type(node).__name__)
            raise HTTPException(
                status_code=400,
                detail=f"Unsafe SQL blocked: {type(node).__name__} operations are not allowed",
            )

    return statement


def _extract_function_names(node: exp.Expression) -> set[str]:
    names: set[str] = set()
    if node.name:
        names.add(node.name.lower())
    if isinstance(node, exp.Func):
        sql_name = node.sql_name()
        if sql_name:
            names.add(sql_name.lower())
    return names


def _validate_layer2_ast(statement: exp.Expression) -> None:
    """Layer 2: Block SELECT INTO, dangerous functions, and sensitive catalog tables."""
    if statement.find(exp.Into) is not None:
        logger.warning("Blocked SELECT ... INTO statement")
        raise HTTPException(
            status_code=400,
            detail="Unsafe SQL blocked: SELECT INTO is not allowed",
        )

    blocked_functions: set[str] = set()
    blocked_tables: set[str] = set()

    for node in statement.walk():
        if isinstance(node, exp.Func | exp.Anonymous):
            names = _extract_function_names(node)
            blocked_functions.update(names.intersection(DANGEROUS_FUNCTIONS))
        elif isinstance(node, exp.Table):
            table_name = node.name.lower() if node.name else ""
            if table_name in SENSITIVE_CATALOG_TABLES:
                blocked_tables.add(table_name)
            elif table_name in DANGEROUS_FUNCTIONS:
                blocked_functions.add(table_name)

    if blocked_functions:
        joined = ", ".join(sorted(blocked_functions))
        logger.warning("Blocked SQL with forbidden function(s): %s", joined)
        raise HTTPException(
            status_code=400,
            detail=f"Unsafe SQL blocked. Forbidden function(s): {joined}",
        )

    if blocked_tables:
        joined = ", ".join(sorted(blocked_tables))
        logger.warning("Blocked SQL targeting sensitive catalog table(s): %s", joined)
        raise HTTPException(
            status_code=400,
            detail=f"Unsafe SQL blocked. Restricted system table(s): {joined}",
        )


def _extract_positive_int_limit(limit_node: exp.Expression | None) -> int | None:
    if isinstance(limit_node, exp.Limit):
        expr = limit_node.expression
    elif isinstance(limit_node, exp.Fetch):
        expr = limit_node.args.get("count")
    else:
        return None

    if isinstance(expr, exp.Literal) and expr.is_int:
        try:
            value = int(expr.this)
            return value if value >= 0 else None
        except (TypeError, ValueError):
            return None
    return None


def _apply_row_limit(statement: exp.Expression, max_rows: int) -> exp.Expression:
    """Layer 3 (AST): Ensure the top-level query enforces LIMIT <= max_rows."""
    if max_rows <= 0:
        raise ValueError("max_rows must be a positive integer")

    existing_limit = statement.args.get("limit")
    parsed_limit = _extract_positive_int_limit(existing_limit)
    if parsed_limit is None or parsed_limit > max_rows:
        return statement.limit(max_rows)
    return statement


def enforce_row_limit(sql: str, max_rows: int) -> str:
    """Validate SQL through Layers 1-2 and enforce a top-level LIMIT <= max_rows."""
    return validate_safe_select(sql, max_rows=max_rows)


def validate_safe_select(sql: str, max_rows: int | None = None) -> str:
    """Validate SQL through the 3-layer sqlglot AST guard and return safe Postgres SQL."""
    clean_sql = _check_input_hygiene(sql)
    statement = _parse_single_read_only_ast(sql, clean_sql)
    _validate_layer2_ast(statement)

    if max_rows is not None:
        statement = _apply_row_limit(statement, max_rows)

    return statement.sql(dialect="postgres")


def _walk_explain_plan(plan_node: dict[str, Any]) -> tuple[float, float]:
    max_cost = float(plan_node.get("Total Cost", 0.0) or 0.0)
    max_rows = float(plan_node.get("Plan Rows", 0.0) or 0.0)
    actual_rows = plan_node.get("Actual Rows")
    if actual_rows is not None:
        max_rows = max(max_rows, float(actual_rows))

    for child in plan_node.get("Plans", []) or []:
        if isinstance(child, dict):
            child_cost, child_rows = _walk_explain_plan(child)
            max_cost = max(max_cost, child_cost)
            max_rows = max(max_rows, child_rows)

    return max_cost, max_rows


def validate_explain_plan(
    plan_payload: Any,
    *,
    max_cost: float,
    max_rows: int,
) -> dict[str, float]:
    """Layer 3 (EXPLAIN gate): Reject runaway query plans exceeding cost or row limits."""
    parsed = json.loads(plan_payload) if isinstance(plan_payload, str) else plan_payload

    if not isinstance(parsed, list) or not parsed or not isinstance(parsed[0], dict):
        raise HTTPException(status_code=500, detail="Unexpected PostgreSQL EXPLAIN plan format")

    root_plan = parsed[0].get("Plan")
    if not isinstance(root_plan, dict):
        raise HTTPException(status_code=500, detail="Missing Plan object in PostgreSQL EXPLAIN output")

    total_cost, estimated_rows = _walk_explain_plan(root_plan)

    if total_cost > max_cost:
        logger.warning("Blocked runaway query plan: cost %.2f > %.2f", total_cost, max_cost)
        raise HTTPException(
            status_code=422,
            detail=(
                f"Query rejected by EXPLAIN cost gate: estimated cost {total_cost:.1f} "
                f"exceeds limit {max_cost:.1f}"
            ),
        )

    if estimated_rows > max_rows:
        logger.warning("Blocked runaway query plan: rows %.0f > %d", estimated_rows, max_rows)
        raise HTTPException(
            status_code=422,
            detail=(
                f"Query rejected by EXPLAIN row gate: estimated rows {int(estimated_rows)} "
                f"exceeds limit {max_rows}"
            ),
        )

    return {"total_cost": total_cost, "plan_rows": estimated_rows}


def format_sql_for_response(sql: str) -> str:
    return re.sub(r"\s+", " ", sql).strip()
