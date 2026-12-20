import asyncio
import logging
from contextlib import suppress
from datetime import datetime, timezone

from app.collectors.traffic_telemetry import collect_telemetry


logger = logging.getLogger(__name__)


class TelemetryHub:

    def __init__(
        self,
        collector=None,
        interval_seconds: float = 2.0
    ):
        if interval_seconds <= 0:
            raise ValueError(
                "Sampling interval must be positive"
            )

        self.collector = collector or collect_telemetry
        self.interval_seconds = interval_seconds

        self._subscribers = set()
        self._active = asyncio.Event()
        self._task = None

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)

    def subscribe(self) -> asyncio.Queue:
        queue = asyncio.Queue(maxsize=1)

        self._subscribers.add(queue)
        self._active.set()

        if self._task is None or self._task.done():
            self._task = asyncio.create_task(
                self._run()
            )

        return queue

    def unsubscribe(self, queue: asyncio.Queue):
        self._subscribers.discard(queue)

        if not self._subscribers:
            self._active.clear()

    def _broadcast(self, snapshot: dict):
        for queue in tuple(self._subscribers):

            if queue.full():
                queue.get_nowait()
                queue.task_done()

            queue.put_nowait(snapshot)

    async def _run(self):
        loop = asyncio.get_running_loop()

        while True:

            await self._active.wait()

            started_at = loop.time()

            try:
                snapshot = await asyncio.to_thread(
                    self.collector
                )

            except Exception:
                logger.exception(
                    "Telemetry sampling failed"
                )

                snapshot = {
                    "type": "traffic.telemetry",
                    "schema_version": 1,
                    "timestamp": datetime.now(
                        timezone.utc
                    ).isoformat(),
                    "status": "unavailable",
                    "bandwidth": None,
                    "connections": None,
                    "errors": ["telemetry_unavailable"]
                }

            self._broadcast(snapshot)

            elapsed = loop.time() - started_at

            await asyncio.sleep(
                max(
                    0.05,
                    self.interval_seconds - elapsed
                )
            )

    async def stop(self):
        self._active.clear()
        self._subscribers.clear()

        if self._task is not None:
            self._task.cancel()

            with suppress(asyncio.CancelledError):
                await self._task

            self._task = None
