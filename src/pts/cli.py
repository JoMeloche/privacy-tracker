"""Command line: ``pts serve`` (single-machine install), ``pts worker``, ``pts setup-search``,
``pts create-admin``, ``pts reset-2fa``."""

import argparse
import asyncio
import os
import sys


def main() -> None:
    parser = argparse.ArgumentParser(prog="pts", description="Privacy Trace Scanner")
    sub = parser.add_subparsers(dest="cmd", required=True)

    serve = sub.add_parser("serve", help="run the web app")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument(
        "--server",
        action="store_true",
        help="multi-user mode with login (default: local single-user mode)",
    )

    sub.add_parser("worker", help="run the background job worker (server mode)")

    search = sub.add_parser(
        "setup-search", help="install the bundled SearXNG search engine (one time)"
    )
    search.add_argument("--prefix", help="virtualenv folder (default: inside the data dir)")
    search.add_argument("--source", help="SearXNG tarball URL or local checkout (default: pinned)")

    admin = sub.add_parser("create-admin", help="create or reset a password admin account")
    admin.add_argument("email")

    reset = sub.add_parser("reset-2fa", help="turn off two-factor login for a user who lost it")
    reset.add_argument("email")

    args = parser.parse_args()
    if args.cmd == "serve":
        import uvicorn

        if not args.server:
            os.environ.setdefault("PTS_MODE", "local")
        uvicorn.run("pts.app:create_app", factory=True, host=args.host, port=args.port)
    elif args.cmd == "worker":
        from arq.worker import run_worker

        from pts.jobs.worker import WorkerSettings

        run_worker(WorkerSettings)
    elif args.cmd == "setup-search":
        from pathlib import Path

        from pts.search.embedded import install

        kwargs = {"source": args.source} if args.source else {}
        prefix = install(Path(args.prefix) if args.prefix else None, **kwargs)
        print(f"SearXNG is installed in {prefix}. Scans will start it when needed.")
    elif args.cmd == "create-admin":
        import getpass

        password = getpass.getpass("Password: ")
        if len(password) < 12:
            sys.exit("Use at least 12 characters.")
        asyncio.run(_create_admin(args.email, password))
        print(f"Admin {args.email} is ready.")
    elif args.cmd == "reset-2fa":
        if asyncio.run(_reset_2fa(args.email)):
            print(f"Two-factor login is off for {args.email}. They can turn it on again.")
        else:
            sys.exit(f"{args.email} has no two-factor login.")


async def _create_admin(email: str, password: str) -> None:
    from sqlalchemy import select

    from pts.auth.passwords import hash_password
    from pts.db import create_all, sessionmaker
    from pts.models import Role, User

    await create_all()
    async with sessionmaker()() as session:
        email = email.strip().lower()
        user = await session.scalar(select(User).where(User.email == email))
        if user is None:
            user = User(email=email, display_name="Administrator")
            session.add(user)
        user.role, user.is_active = Role.admin, True
        user.password_hash = hash_password(password)
        await session.commit()


async def _reset_2fa(email: str) -> bool:
    from sqlalchemy import select

    from pts import audit
    from pts.account.models import UserTotp
    from pts.db import create_all, sessionmaker
    from pts.models import User

    await create_all()
    async with sessionmaker()() as session:
        user = await session.scalar(select(User).where(User.email == email.strip().lower()))
        second = await session.get(UserTotp, user.id) if user else None
        if second is None:
            return False
        await session.delete(second)
        await audit.record(session, "2fa.reset", target=user.email, detail={"via": "cli"})
        return True


if __name__ == "__main__":
    main()
