import json
import logging
import re
from typing import Any

import openai
from fastapi import HTTPException
from openai import OpenAI
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

from app.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()

SYSTEM_PROMPT = (
    "You generate PostgreSQL SQL from natural language. "
    "Use only the provided schema. "
    "Return exactly one read-only SELECT query and no explanation. "
    "Do not invent tables or columns. "
    "Do not use INSERT, UPDATE, DELETE, DROP, ALTER, TRUNCATE, CREATE, GRANT, or REVOKE."
)

# Transient failures worth retrying. Auth/validation errors (4xx) are NOT here,
# so we fail fast on those instead of hammering the provider.
_RETRYABLE_ERRORS = (
    openai.APIConnectionError,
    openai.APITimeoutError,
    openai.InternalServerError,
    openai.RateLimitError,
)


def format_schema_for_prompt(schema: list[dict[str, Any]]) -> str:
    return json.dumps(schema, indent=2)


def get_client() -> OpenAI:
    if not settings.llm_api_key:
        raise HTTPException(status_code=500, detail="LLM_API_KEY is not configured")
    return OpenAI(
        api_key=settings.llm_api_key,
        base_url=settings.llm_base_url or None,
        timeout=settings.llm_timeout_seconds,
    )


def extract_sql(content: str) -> str:
    fenced = re.search(r"```(?:sql)?\s*(.*?)```", content, flags=re.IGNORECASE | re.DOTALL)
    sql = fenced.group(1) if fenced else content
    sql = sql.strip()
    if sql.endswith(";"):
        sql = sql[:-1].strip()
    return sql


@retry(
    reraise=True,
    stop=stop_after_attempt(settings.llm_max_retries),
    wait=wait_exponential(multiplier=0.5, max=4),
    retry=retry_if_exception_type(_RETRYABLE_ERRORS),
)
def _request_completion(client: OpenAI, messages: list[dict[str, str]]) -> str:
    response = client.chat.completions.create(
        model=settings.llm_model,
        temperature=0,
        max_tokens=settings.llm_max_tokens,
        messages=messages,
    )
    return response.choices[0].message.content or ""


def generate_sql(question: str, schema: list[dict[str, Any]]) -> str:
    client = get_client()
    schema_text = format_schema_for_prompt(schema)
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": f"Schema:\n{schema_text}\n\nQuestion:\n{question}"},
    ]
    try:
        content = _request_completion(client, messages)
    except Exception as exc:
        logger.exception("LLM SQL generation failed")
        raise HTTPException(status_code=502, detail="SQL generation service failed") from exc
    return extract_sql(content)
