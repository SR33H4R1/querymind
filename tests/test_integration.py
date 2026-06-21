"""End-to-end tests against a real Postgres.

Skipped unless TEST_DATABASE_URL is set (e.g. the docker compose database):

    TEST_DATABASE_URL=postgresql+psycopg2://app:app@localhost:5432/appdb pytest
"""

import os

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine

from app.database import execute_select

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL")

pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL,
    reason="set TEST_DATABASE_URL to run integration tests against a live Postgres",
)


@pytest.fixture(scope="module")
def engine():
    return create_engine(TEST_DATABASE_URL)


def test_select_executes(engine) -> None:
    rows = execute_select(engine, "SELECT 1 AS one")
    assert rows == [{"one": 1}]


def test_write_is_blocked_end_to_end(engine) -> None:
    with pytest.raises(HTTPException):
        execute_select(engine, "DROP TABLE customers")
