"""Background jobs. ``enqueue(name, *args)`` queues a job registered in ``pts.jobs.registry``."""


async def enqueue(function_name: str, *args) -> None:
    from pts.jobs.queue import enqueue as _enqueue

    await _enqueue(function_name, *args)
