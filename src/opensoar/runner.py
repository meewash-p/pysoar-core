from __future__ import annotations

import argparse
import asyncio
import signal
from contextlib import nullcontext

from opensoar.config import settings


async def _run(mode: str) -> None:
    from opensoar.worker.postgres import prepare_database, run_workers

    await prepare_database()
    if mode == "migrate":
        return

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    signals = (signal.SIGTERM, signal.SIGINT)
    if mode == "worker":
        for sig in signals:
            loop.add_signal_handler(sig, stop.set)
        try:
            await run_workers(stop)
        finally:
            for sig in signals:
                loop.remove_signal_handler(sig)
        return

    import uvicorn

    config = uvicorn.Config(
        "opensoar.main:app", host="0.0.0.0", port=8000, timeout_graceful_shutdown=25
    )
    if mode == "api":
        await uvicorn.Server(config).serve()
        return

    class CombinedServer(uvicorn.Server):
        def capture_signals(self):
            # The runner has to notify both consumers before Uvicorn drains HTTP.
            return nullcontext()

    server = CombinedServer(config)

    def shutdown() -> None:
        stop.set()
        server.should_exit = True

    for sig in signals:
        loop.add_signal_handler(sig, shutdown)
    workers = asyncio.create_task(run_workers(stop))
    workers.add_done_callback(lambda _: shutdown())
    try:
        await server.serve()
    finally:
        shutdown()
        try:
            await workers
        finally:
            for sig in signals:
                loop.remove_signal_handler(sig)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run OpenSOAR API and PostgreSQL workers")
    parser.add_argument("mode", choices=("all", "api", "worker", "migrate"), nargs="?", default="all")
    mode = parser.parse_args().mode

    if settings.queue_backend != "postgres":
        parser.error("opensoar.runner requires QUEUE_BACKEND=postgres")

    asyncio.run(_run(mode))


if __name__ == "__main__":
    main()
