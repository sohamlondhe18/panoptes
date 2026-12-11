import hashlib
import hmac
import logging
import re
from typing import Any

import structlog

SENSITIVE_PATTERNS = [
    re.compile(r"(sk-[A-Za-z0-9_-]{16,})"),
    re.compile(r"(hf_[A-Za-z0-9]{16,})"),
    re.compile(r"(Bearer\s+[A-Za-z0-9._-]+)", re.IGNORECASE),
    re.compile(r"(ghp_[A-Za-z0-9]{20,})"),
]


def redact_secrets(value: Any) -> Any:
    """Redact potential API keys or bearer tokens before writing to logs."""
    if isinstance(value, str):
        sanitized = value
        for pattern in SENSITIVE_PATTERNS:
            sanitized = pattern.sub("[REDACTED]", sanitized)
        return sanitized
    if isinstance(value, dict):
        redacted_dict = {}
        for k, v in value.items():
            lower_k = str(k).lower()
            if any(secret_key in lower_k for secret_key in ("api_key", "secret", "password", "token", "authorization")):
                redacted_dict[k] = "[REDACTED]" if v else ""
            else:
                redacted_dict[k] = redact_secrets(v)
        return redacted_dict
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    return value


def _redact_processor(_logger: Any, _method_name: str, event_dict: dict[str, Any]) -> dict[str, Any]:
    return redact_secrets(event_dict)


def configure_logging(debug: bool = False) -> None:
    """Configure structured JSON/console logging with automatic secret redaction."""
    log_level = logging.DEBUG if debug else logging.INFO
    logging.basicConfig(level=log_level, format="%(message)s")

    structlog.configure(
        processors=[
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.stdlib.add_log_level,
            _redact_processor,
            structlog.processors.JSONRenderer(),
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )


def get_logger(name: str) -> structlog.stdlib.BoundLogger:
    return structlog.get_logger(name)


def mask_api_key(key: str) -> str:
    """Return a masked display representation of an API key."""
    if not key:
        return "Not configured"
    if len(key) <= 8:
        return "****"
    return f"{key[:4]}...{key[-4:]}"


def sha256_hash(text: str) -> str:
    """Compute a deterministic SHA-256 hex digest for deduplication and audit."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hmac_digest(secret: str, text: str) -> str:
    return hmac.new(secret.encode("utf-8"), text.encode("utf-8"), hashlib.sha256).hexdigest()
