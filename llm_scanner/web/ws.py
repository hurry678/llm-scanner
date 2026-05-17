"""WebSocket handler for real-time scan progress."""

from fastapi import WebSocket


class ProgressManager:
    """Manages WebSocket connections for real-time scan progress."""

    def __init__(self):
        self._connections: dict[str, list[WebSocket]] = {}

    async def connect(self, scan_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        if scan_id not in self._connections:
            self._connections[scan_id] = []
        self._connections[scan_id].append(websocket)

    async def disconnect(self, scan_id: str, websocket: WebSocket) -> None:
        if scan_id in self._connections:
            self._connections[scan_id].remove(websocket)
            if not self._connections[scan_id]:
                del self._connections[scan_id]

    async def broadcast(self, scan_id: str, message: dict) -> None:
        if scan_id in self._connections:
            dead = []
            for ws in self._connections[scan_id]:
                try:
                    await ws.send_json(message)
                except Exception:
                    dead.append(ws)
            for ws in dead:
                await self.disconnect(scan_id, ws)


progress_manager = ProgressManager()
