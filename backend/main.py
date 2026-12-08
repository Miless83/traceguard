import asyncio
from pathlib import Path
from typing import Any, Dict, List

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from backend.agent import ReActAgent
from backend.audit import ForensicAuditLog
from backend.policy import PolicyEngine
from backend.sandbox_win import SandboxManager, ensure_workspace

FRONTEND_INDEX = Path(__file__).resolve().parent.parent / "frontend" / "index.html"

app = FastAPI(title="TraceGuard — Runtime Syscall Interceptor")


class ConnectionManager:
    def __init__(self) -> None:
        self.active: List[WebSocket] = []

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket) -> None:
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, message: Dict[str, Any]) -> None:
        dead: List[WebSocket] = []
        for ws in self.active:
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


ws_manager = ConnectionManager()
policy_engine = PolicyEngine()
audit_log = ForensicAuditLog()
sandbox_manager = SandboxManager(policy=policy_engine, audit=audit_log, emit=ws_manager.broadcast)
agent_engine = ReActAgent(sandbox=sandbox_manager, emit=ws_manager.broadcast)


class RunRequest(BaseModel):
    prompt: str
    provider: str = "demo"
    model: str = ""
    api_key: str = ""


class DecisionRequest(BaseModel):
    pid: int
    decision: str  # "quarantine" or "allow"


@app.on_event("startup")
async def on_startup() -> None:
    ensure_workspace()


@app.get("/", response_class=HTMLResponse)
async def serve_dashboard() -> HTMLResponse:
    if FRONTEND_INDEX.exists():
        return HTMLResponse(FRONTEND_INDEX.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>TraceGuard UI not found</h1>", status_code=404)


@app.get("/api/health")
async def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "frozen_pids": list(sandbox_manager.frozen.keys()),
    }


@app.get("/api/policy")
async def get_policy() -> Dict[str, Any]:
    return policy_engine.data


@app.post("/api/policy")
async def update_policy(new_policy: Dict[str, Any]) -> Dict[str, Any]:
    return policy_engine.update(new_policy)


@app.get("/api/audit")
async def get_audit(limit: int = 50) -> Dict[str, Any]:
    return {"entries": audit_log.list_entries(limit=limit)}


@app.post("/api/run")
async def run_agent(req: RunRequest) -> Dict[str, Any]:
    asyncio.create_task(
        agent_engine.run(
            prompt=req.prompt,
            provider=req.provider,
            model=req.model,
            api_key=req.api_key,
        )
    )
    return {"status": "started", "prompt": req.prompt}


@app.post("/api/decision")
async def post_decision(req: DecisionRequest) -> Dict[str, Any]:
    return await sandbox_manager.resolve_decision(pid=req.pid, decision=req.decision)


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket) -> None:
    await ws_manager.connect(ws)
    await ws.send_json({
        "type": "init",
        "audit": audit_log.list_entries(limit=20),
        "policy": policy_engine.data,
    })
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(ws)
