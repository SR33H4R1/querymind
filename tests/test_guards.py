import pytest
from fastapi import HTTPException

from app.guards import (
    format_sql_for_response,
    remove_sql_comments,
    validate_safe_select,
)


def _blocked(sql: str) -> None:
    with pytest.raises(HTTPException):
        validate_safe_select(sql)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id, name FROM customers",
        "select * from orders where total > 100",
        "   SELECT 1   ",
        "WITH recent AS (SELECT * FROM orders) SELECT * FROM recent",
        "SELECT * FROM customers -- trailing comment is fine",
        "SELECT * FROM customers /* inline comment */",
    ],
)
def test_allows_read_only_queries(sql: str) -> None:
    # Should not raise.
    validate_safe_select(sql)


@pytest.mark.parametrize(
    "sql",
    [
        "DROP TABLE customers",
        "DELETE FROM customers",
        "UPDATE customers SET name = 'x'",
        "INSERT INTO customers (name) VALUES ('x')",
        "ALTER TABLE customers ADD COLUMN x int",
        "TRUNCATE customers",
        "CREATE TABLE x (id int)",
        "GRANT ALL ON customers TO PUBLIC",
        "REVOKE ALL ON customers FROM PUBLIC",
    ],
)
def test_blocks_write_and_ddl(sql: str) -> None:
    _blocked(sql)


def test_blocks_multiple_statements() -> None:
    _blocked("SELECT * FROM customers; DROP TABLE customers")


def test_blocks_non_read_only_start() -> None:
    _blocked("EXPLAIN ANALYZE SELECT * FROM customers")


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT pg_read_file('/etc/passwd')",
        "SELECT lo_import('/etc/passwd')",
        "SELECT dblink('host=x', 'SELECT 1')",
    ],
)
def test_blocks_dangerous_functions(sql: str) -> None:
    _blocked(sql)


def test_blocks_empty_or_comment_only() -> None:
    _blocked("")
    _blocked("    ")
    _blocked("-- only a comment")


def test_comment_cannot_smuggle_a_second_statement() -> None:
    _blocked("SELECT * FROM customers /* x */; DROP TABLE customers")


def test_remove_sql_comments() -> None:
    assert remove_sql_comments("SELECT 1 -- comment").strip() == "SELECT 1"
    assert "comment" not in remove_sql_comments("SELECT /* comment */ 1")


def test_format_sql_collapses_whitespace() -> None:
    assert format_sql_for_response("SELECT\n  *\nFROM   customers") == "SELECT * FROM customers"
