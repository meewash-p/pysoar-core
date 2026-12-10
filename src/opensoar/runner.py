from __future__ import annotations

import argparse
import asyncio
import signal

from opensoar.config import settings


async def _run(mode: str) -> None:
    from opensoar.worker.postgres import prepare_database, run_workers

    await prepare_database()
    if mode == "migrate":
        return

    stop = asyncio.Event()
    if mode == "worker":
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, stop.set)
        await run_workers(stop)
        return

    import uvicorn

    server = uvicorn.Server(uvicorn.Config("opensoar.main:app", host="0.0.0.0", port=8000))
    if mode == "api":
        await server.serve()
        return

    workers = asyncio.create_task(run_workers(stop))
    workers.add_done_callback(lambda _: setattr(server, "should_exit", True))
    try:
        await server.serve()
    finally:
        stop.set()
        await workers


def main() -> None:
    parser = argparse.ArgumentParser(description="Run OpenSOAR API and PostgreSQL workers")
    parser.add_argument("mode", choices=("all", "api", "worker", "migrate"), nargs="?", default="all")
    mode = parser.parse_args().mode

    if settings.queue_backend != "postgres":
        parser.error("opensoar.runner requires QUEUE_BACKEND=postgres")

    asyncio.run(_run(mode))


if __name__ == "__main__":
    main()
