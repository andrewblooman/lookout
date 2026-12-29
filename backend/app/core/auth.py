"""Who is calling, and what they may do.

Two ways to identify a caller:
- ``Authorization: Bearer lk_...``: a named key issued with ``python -m app.keys``.
- An SSO reverse proxy that sets a user header. The header is only believed when the
  connection comes from an address in TRUSTED_PROXY_IPS.
"""
import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.db.session import get_db
from app.models import ApiKey

ROLES = {"reader": 0, "analyst": 1, "admin": 2}
KEY_PREFIX = "lk_"
_READ_METHODS = {"GET", "HEAD", "OPTIONS"}
_UNSET = object()


@dataclass(frozen=True)
class Identity:
    name: str
    role: str
    via: str  # "key" or "sso"


def new_key() -> str:
    return KEY_PREFIX + secrets.token_urlsafe(32)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def _trusted(host: str | None) -> bool:
    if not host or not settings.trusted_proxy_ips.strip():
        return False
    try:
        address = ip_address(host)
    except ValueError:
        return False
    return any(address in ip_network(n.strip(), strict=False)
               for n in settings.trusted_proxy_ips.split(",") if n.strip())


def sso_role(groups: set[str]) -> str:
    best = settings.sso_default_role if settings.sso_default_role in ROLES else "reader"
    for entry in settings.sso_role_groups.split(","):
        role, _, names = entry.partition("=")
        role = role.strip()
        if role in ROLES and groups & {n.strip() for n in names.split("|") if n.strip()}:
            if ROLES[role] > ROLES[best]:
                best = role
    return best


async def identify(request: Request, db: AsyncSession) -> Identity | None:
    if getattr(request.state, "identity", _UNSET) is _UNSET:
        request.state.identity = await _identify(request, db)
    return request.state.identity


async def _identify(request: Request, db: AsyncSession) -> Identity | None:
    header = request.headers.get("authorization", "")
    scheme, _, credential = header.partition(" ")
    if scheme.lower() == "bearer" and credential.startswith(KEY_PREFIX):
        key = await db.scalar(select(ApiKey).where(ApiKey.key_hash == hash_key(credential.strip()),
                                                   ApiKey.revoked_at.is_(None)))
        if key is None:
            return None
        now = datetime.now(timezone.utc)
        if key.last_used_at is None or now - key.last_used_at > timedelta(minutes=5):
            await db.execute(update(ApiKey).where(ApiKey.id == key.id).values(last_used_at=now))
            await db.commit()
        return Identity(key.name, key.role, "key")
    if _trusted(request.client.host if request.client else None):
        user = request.headers.get(settings.sso_user_header, "").strip()
        if user:
            groups = {g.strip() for g in request.headers.get(settings.sso_groups_header, "").split(",") if g.strip()}
            return Identity(user, sso_role(groups), "sso")
    return None


def _check(identity: Identity | None, role: str) -> Identity:
    if identity is None:
        raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})
    if ROLES[identity.role] < ROLES[role]:
        raise HTTPException(403, f"Requires the {role} role")
    return identity


def require(role: str):
    """Route dependency: the caller must hold at least ``role``."""
    async def dependency(request: Request, db: AsyncSession = Depends(get_db)) -> Identity:
        return _check(await identify(request, db), role)
    return dependency


async def baseline(request: Request, db: AsyncSession = Depends(get_db)) -> Identity | None:
    """Applied to the whole API. A write route with no stricter dependency still needs an analyst."""
    identity = await identify(request, db)
    if request.method in _READ_METHODS:
        return identity if settings.lookout_public_reads else _check(identity, "reader")
    return _check(identity, "analyst")
