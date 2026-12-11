"""Bounded regular-expression helpers for analyst-configurable matching."""

import regex

from app.core.config import settings


class RegexExecutionTimeout(ValueError):
    """Raised when a configured regex exceeds the per-match time budget."""


def compile_bounded_regex(pattern: str):
    if len(pattern) > settings.MAX_USER_REGEX_LENGTH:
        raise ValueError(f"Regex pattern exceeds {settings.MAX_USER_REGEX_LENGTH} characters.")
    try:
        return regex.compile(pattern)
    except regex.error as exc:
        raise ValueError(f"Invalid regex pattern: {exc}") from exc


def bounded_search(compiled_pattern, text: str):
    try:
        return compiled_pattern.search(text, timeout=settings.REGEX_MATCH_TIMEOUT_SECONDS)
    except TimeoutError as exc:
        raise RegexExecutionTimeout("Regex match exceeded its configured time limit.") from exc


def bounded_finditer(compiled_pattern, text: str):
    try:
        yield from compiled_pattern.finditer(text, timeout=settings.REGEX_MATCH_TIMEOUT_SECONDS)
    except TimeoutError as exc:
        raise RegexExecutionTimeout("Regex match exceeded its configured time limit.") from exc
