"""Enqueue background jobs.

Server mode sends jobs to Redis for the arq worker. Local mode has no Redis, so
jobs run in-process as asyncio tasks.
"""

import asyncio
from typing import Any

from arq import create_pool
from arq.connections import ArqRedis, RedisSettings

from pts.config import get_settings

_pool: ArqRedis | None = None
_background: set[asyncio.Task] = set()


def redis_settings() -> RedisSettings:
    return RedisSettings.from_dsn(get_settings().redis_url)


async def enqueue(function_name: str, *args: Any) -> None:
    global _pool
    if get_settings().mode == "local":
        from pts.jobs.registry import JOB_FUNCTIONS

        func = next(f for f in JOB_FUNCTIONS if f.__name__ == function_name)
        task = asyncio.create_task(func({}, *args))
        _background.add(task)
        task.add_done_callback(_background.discard)
        return
    if _pool is None:
        _pool = await create_pool(redis_settings())
    await _pool.enqueue_job(function_name, *args)


async def close() -> None:
    global _pool
    if _pool is not None:
        await _pool.aclose()
        _pool = None
