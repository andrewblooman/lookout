"""Issue and revoke API keys: python -m app.keys create NAME --role analyst | list | revoke NAME"""
import argparse
import asyncio
import sys
from datetime import datetime, timezone

from sqlalchemy import select

from app.core.auth import ROLES, hash_key, new_key
from app.db.session import AsyncSessionLocal
from app.models import ApiKey


async def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.keys")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create")
    create.add_argument("name")
    create.add_argument("--role", choices=list(ROLES), default="reader")
    sub.add_parser("list")
    revoke = sub.add_parser("revoke")
    revoke.add_argument("name")
    args = parser.parse_args(argv)

    async with AsyncSessionLocal() as db:
        if args.command == "create":
            key = new_key()
            db.add(ApiKey(name=args.name, role=args.role, prefix=key[:8], key_hash=hash_key(key)))
            await db.commit()
            print(f"Created {args.role} key for {args.name}. It is shown once:\n{key}")
        elif args.command == "list":
            for key in await db.scalars(select(ApiKey).order_by(ApiKey.created_at)):
                state = "revoked" if key.revoked_at else "active"
                print(f"{key.name:30} {key.role:8} {key.prefix}…  {state:8} last used {key.last_used_at or 'never'}")
        else:
            keys = (await db.scalars(select(ApiKey).where(ApiKey.name == args.name, ApiKey.revoked_at.is_(None)))).all()
            if not keys:
                print(f"No active key named {args.name}", file=sys.stderr)
                return 1
            for key in keys:
                key.revoked_at = datetime.now(timezone.utc)
            await db.commit()
            print(f"Revoked {len(keys)} key(s) for {args.name}")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
