import anyio

from fastapi import (
    APIRouter,
    WebSocket,
    WebSocketDisconnect
)


router = APIRouter()


ALLOWED_ORIGINS = {
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "http://127.0.0.1:8000",
    "http://localhost:8000"
}


@router.websocket("/api/traffic/ws")
async def traffic_websocket(websocket: WebSocket):

    origin = websocket.headers.get("origin")

    if origin is not None and origin not in ALLOWED_ORIGINS:
        await websocket.close(code=1008)
        return

    hub = websocket.app.state.traffic_telemetry

    await websocket.accept()

    queue = hub.subscribe()

    try:

        async with anyio.create_task_group() as group:

            async def send_loop():

                try:

                    while True:

                        snapshot = await queue.get()

                        try:
                            await websocket.send_json(
                                snapshot
                            )

                        finally:
                            queue.task_done()

                except (WebSocketDisconnect, OSError):
                    pass

                finally:
                    group.cancel_scope.cancel()

            async def receive_loop():

                try:

                    while True:

                        message = await websocket.receive()

                        if message["type"] == "websocket.disconnect":
                            return

                except (WebSocketDisconnect, OSError):
                    pass

                finally:
                    group.cancel_scope.cancel()

            group.start_soon(send_loop)
            group.start_soon(receive_loop)

    finally:
        hub.unsubscribe(queue)
