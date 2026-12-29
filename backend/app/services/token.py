"""Fernet encryption helpers for feed API tokens. There is no fallback key."""
from cryptography.fernet import Fernet, InvalidToken
from app.core.config import settings


class TokenKeyMissing(RuntimeError):
    pass


def _get_fernet() -> Fernet:
    key = settings.feed_secret_key
    if not key:
        raise TokenKeyMissing("FEED_SECRET_KEY is not configured, so feed API tokens cannot be stored or read")
    return Fernet(key.encode() if isinstance(key, str) else key)


def encrypt_token(token: str) -> str:
    return _get_fernet().encrypt(token.encode()).decode()


def decrypt_token(encrypted: str) -> str:
    try:
        return _get_fernet().decrypt(encrypted.encode()).decode()
    except InvalidToken as exc:
        raise ValueError("The stored API token was encrypted with a different FEED_SECRET_KEY; enter it again") from exc
