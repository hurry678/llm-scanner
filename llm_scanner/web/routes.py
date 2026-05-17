"""FastAPI routes for the Web Dashboard."""

import asyncio

from fastapi import APIRouter, HTTPException, WebSocket

from llm_scanner.attacks.registry import AttackRegistry
from llm_scanner.core.models import ScanStatus
from llm_scanner.web.db import scan_store
from llm_scanner.web.models import AttackInfo, ScanRequest
from llm_scanner.web.ws import progress_manager

router = APIRouter(prefix="/api/v1")


@router.get("/health")
async def health():
    return {"status": "ok"}


@router.get("/attacks")
async def list_attacks():
    """List all available attack modules."""
    attacks = AttackRegistry.list_all()
    result = []
    for attack in attacks:
        try:
            payloads = attack.load_payloads()
            count = len(payloads)
        except Exception:
            count = 0
        result.append(AttackInfo(
            name=attack.name,
            display_name=attack.display_name,
            category=attack.category,
            description=attack.description,
            version=attack.version,
            payload_count=count,
        ).model_dump())
    return {"attacks": result}


@router.post("/scans", status_code=201)
async def create_scan(request: ScanRequest):
    """Start a new scan."""
    # Deferred import to avoid circular dependency
    from llm_scanner.core.models import ScanConfig, ScanTarget
    from llm_scanner.core.scanner import Scanner

    try:
        target = ScanTarget(**request.target)
        config = ScanConfig(**request.config)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid request: {e}") from e

    import uuid
    scan_id = str(uuid.uuid4())
    await scan_store.create(scan_id, target.name, target.model)

    # Run scan in background
    async def run_scan():
        await scan_store.update_status(scan_id, ScanStatus.RUNNING)

        scanner = Scanner(config)

        async def progress_cb(completed, total, last_result):
            await scan_store.update_progress(scan_id, completed, total)
            await progress_manager.broadcast(scan_id, {
                "type": "progress",
                "completed": completed,
                "total": total,
                "last_result": last_result.model_dump(mode="json"),
            })

        scanner.on_progress(progress_cb)

        try:
            report = await scanner.scan(target)
            await scan_store.set_report(scan_id, report)
            await progress_manager.broadcast(scan_id, {
                "type": "complete",
                "risk_score": report.risk_score,
                "total_attacks": report.total_attacks,
                "successful_attacks": report.successful_attacks,
                "duration": report.duration_seconds,
            })
        except Exception as e:
            await scan_store.set_error(scan_id, str(e))
            await progress_manager.broadcast(scan_id, {
                "type": "error",
                "error": str(e),
            })

    asyncio.create_task(run_scan())
    return {"scan_id": scan_id, "status": "pending"}


@router.get("/scans/{scan_id}")
async def get_scan_status(scan_id: str):
    entry = await scan_store.get(scan_id)
    if not entry:
        raise HTTPException(status_code=404, detail="Scan not found")
    return entry


@router.get("/scans/{scan_id}/results")
async def get_scan_results(scan_id: str):
    entry = await scan_store.get(scan_id)
    if not entry:
        raise HTTPException(status_code=404, detail="Scan not found")
    if entry.get("report_json"):
        import json
        return json.loads(entry["report_json"])
    return {"status": entry["status"], "message": "Scan not yet completed"}


@router.get("/scans")
async def list_scans(limit: int = 50, offset: int = 0):
    entries = await scan_store.list_all(limit=limit, offset=offset)
    total = await scan_store.count()
    return {"scans": entries, "total": total}


@router.delete("/scans/{scan_id}")
async def delete_scan(scan_id: str):
    deleted = await scan_store.delete(scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {"status": "deleted"}


@router.websocket("/ws/scan/{scan_id}")
async def scan_progress_ws(websocket: WebSocket, scan_id: str):
    await progress_manager.connect(scan_id, websocket)
    try:
        while True:
            await websocket.receive_text()
    except Exception:
        await progress_manager.disconnect(scan_id, websocket)
