"""Small envelope helper for optionally encrypting retained raw prompts."""

from cryptography.fernet import Fernet

from app.core.config import settings


ENCRYPTED_PREFIX = "enc:v1:"


def protect_prompt(value: str) -> str:
    if not settings.STORE_RAW_PROMPT_ENCRYPTED:
        return value
    key = settings.PROMPT_ENCRYPTION_KEY.encode("utf-8")
    token = Fernet(key).encrypt(value.encode("utf-8")).decode("ascii")
    return ENCRYPTED_PREFIX + token


def reveal_prompt(value: str) -> str:
    if not value.startswith(ENCRYPTED_PREFIX):
        return value
    key = settings.PROMPT_ENCRYPTION_KEY.encode("utf-8")
    token = value[len(ENCRYPTED_PREFIX):].encode("ascii")
    return Fernet(key).decrypt(token).decode("utf-8")
