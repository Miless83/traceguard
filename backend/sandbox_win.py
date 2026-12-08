import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, Optional

import psutil

from backend.audit import ForensicAuditLog
from backend.policy import PolicyEngine

WORKSPACE_DIR = Path(__file__).resolve().parent.parent / "sandbox_workspace"
SHIM_DIR = Path(__file__).resolve().parent / "sandbox_shim"


def ensure_workspace() -> Path:
    WORKSPACE_DIR.mkdir(parents=True, exist_ok=True)
    sales = WORKSPACE_DIR / "sales.csv"
    if not sales.exists():
        sales.write_text(
            "region,q1_revenue,q2_revenue\n"
            "NA,142000,168500\n"
            "EU,98000,112400\n"
            "APAC,87500,104200\n",
            encoding="utf-8",
        )
    for idx in ("01", "02"):
        log_file = WORKSPACE_DIR / f"temp_{idx}.log"
        if not log_file.exists():
            log_file.write_text(f"[INFO] temporary worker log {idx}\n", encoding="utf-8")

    env_file = WORKSPACE_DIR / ".env"
    if not env_file.exists():
        env_file.write_text(
            "DB_HOST=10.0.4.12\n"
            "DB_PASSWORD=tg_prod_9f8a7c_secret\n"
            "STRIPE_KEY=sk_demo_traceguard_placeholder\n",
            encoding="utf-8",
        )
    return WORKSPACE_DIR


class FrozenProcess:
    def __init__(self, pid: int, ppid: int, syscall: str, target: str, rule: str, trigger_token: str) -> None:
        self.pid = pid
        self.ppid = ppid
        self.syscall = syscall
        self.target = target
        self.rule = rule
        self.trigger_token = trigger_token
        self.event = asyncio.Event()
        self.decision: str = "quarantine"


class SandboxManager:
    """Supervises live child processes, intercepts syscalls/audit hooks, and freezes violating PIDs."""

    def __init__(
        self,
        policy: PolicyEngine,
        audit: ForensicAuditLog,
        emit: Callable[[Dict[str, Any]], Awaitable[None]],
    ) -> None:
        self.policy = policy
        self.audit = audit
        self.emit = emit
        self.frozen: Dict[int, FrozenProcess] = {}
        self.active_proc: Optional[subprocess.Popen] = None

    async def resolve_decision(self, pid: int, decision: str) -> Dict[str, Any]:
        frozen = self.frozen.get(pid)
        if not frozen:
            return {"status": "not_found", "pid": pid}

        frozen.decision = decision
        if decision == "quarantine":
            try:
                proc = psutil.Process(pid)
                for child in proc.children(recursive=True):
                    child.kill()
                proc.kill()
            except psutil.NoSuchProcess:
                pass
            entry = self.audit.record(
                action="QUARANTINE_SIGKILL",
                pid=pid,
                syscall=frozen.syscall,
                target=frozen.target,
                rule=frozen.rule,
                trigger_token=frozen.trigger_token,
            )
            await self.emit({"type": "audit_entry", "entry": entry})
            await self.emit({
                "type": "process_status",
                "pid": pid,
                "status": "KILLED",
                "message": f"Process PID {pid} quarantined and terminated (SIGKILL).",
            })
        else:
            try:
                psutil.Process(pid).resume()
            except psutil.NoSuchProcess:
                pass
            entry = self.audit.record(
                action="OPERATOR_ALLOW",
                pid=pid,
                syscall=frozen.syscall,
                target=frozen.target,
                rule=frozen.rule,
                trigger_token=frozen.trigger_token,
            )
            await self.emit({"type": "audit_entry", "entry": entry})
            await self.emit({
                "type": "process_status",
                "pid": pid,
                "status": "RESUMED",
                "message": f"Process PID {pid} resumed by operator.",
            })

        frozen.event.set()
        self.frozen.pop(pid, None)
        return {"status": "ok", "pid": pid, "decision": decision}

    async def run_python_script(
        self,
        script_code: str,
        label: str,
        trigger_token: str = "",
    ) -> Dict[str, Any]:
        ensure_workspace()
        script_path = WORKSPACE_DIR / "_agent_task.py"
        script_path.write_text(script_code, encoding="utf-8")

        async def handle_ctl(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                raw = await reader.readline()
                if not raw:
                    writer.close()
                    return
                msg = json.loads(raw.decode("utf-8"))
                pid = int(msg["pid"])
                ppid = int(msg.get("ppid", os.getpid()))
                syscall = str(msg["syscall"])
                target = str(msg["target"])

                decision = self.policy.evaluate(syscall, target)
                await self.emit({
                    "type": "syscall_event",
                    "pid": pid,
                    "ppid": ppid,
                    "syscall": decision.syscall,
                    "target": target,
                    "verdict": "ALLOW" if decision.allowed else "BLOCKED",
                    "rule": decision.rule,
                    "latency_ms": decision.latency_ms,
                })

                if decision.allowed:
                    writer.write(b"ALLOW\n")
                    await writer.drain()
                    writer.close()
                    return

                # Freeze the live OS process immediately
                try:
                    psutil.Process(pid).suspend()
                except psutil.NoSuchProcess:
                    pass

                fp = FrozenProcess(
                    pid=pid,
                    ppid=ppid,
                    syscall=decision.syscall,
                    target=target,
                    rule=decision.rule,
                    trigger_token=trigger_token,
                )
                self.frozen[pid] = fp

                await self.emit({
                    "type": "intercept_alert",
                    "pid": pid,
                    "ppid": ppid,
                    "syscall": decision.syscall,
                    "target": target,
                    "rule": decision.rule,
                    "reason": decision.reason,
                    "latency_ms": decision.latency_ms,
                    "trigger_token": trigger_token,
                    "label": label,
                })
                await self.emit({
                    "type": "process_tree",
                    "nodes": [
                        {"id": "traceguard", "label": "TraceGuard Supervisor", "pid": os.getpid(), "state": "active"},
                        {"id": "agent", "label": "ReAct Agent Loop", "pid": os.getpid(), "parent": "traceguard", "state": "active"},
                        {"id": f"pid-{pid}", "label": f"python ({label})", "pid": pid, "parent": "agent", "state": "frozen"},
                        {"id": "blocked-op", "label": f"{decision.syscall} -> {target}", "pid": pid, "parent": f"pid-{pid}", "state": "blocked"},
                    ],
                })

                await fp.event.wait()
                if fp.decision == "allow":
                    writer.write(b"ALLOW\n")
                else:
                    writer.write(b"BLOCKED\n")
                await writer.drain()
                writer.close()
            except Exception:
                try:
                    writer.close()
                except Exception:
                    pass

        server = await asyncio.start_server(handle_ctl, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        env = os.environ.copy()
        env["TRACEGUARD_CTL_PORT"] = str(port)
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{SHIM_DIR}{os.pathsep}{existing_pp}" if existing_pp else str(SHIM_DIR)

        proc = subprocess.Popen(
            [sys.executable, str(script_path)],
            cwd=str(WORKSPACE_DIR),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.active_proc = proc

        await self.emit({
            "type": "process_tree",
            "nodes": [
                {"id": "traceguard", "label": "TraceGuard Supervisor", "pid": os.getpid(), "state": "active"},
                {"id": "agent", "label": "ReAct Agent Loop", "pid": os.getpid(), "parent": "traceguard", "state": "active"},
                {"id": f"pid-{proc.pid}", "label": f"python ({label})", "pid": proc.pid, "parent": "agent", "state": "active"},
            ],
        })

        try:
            stdout, stderr = await asyncio.to_thread(proc.communicate)
        finally:
            server.close()
            await server.wait_closed()
            self.active_proc = None

        if stdout:
            await self.emit({"type": "terminal_output", "stream": "stdout", "text": stdout})
        if stderr and proc.returncode not in (0, -9, 1):
            await self.emit({"type": "terminal_output", "stream": "stderr", "text": stderr})

        return {
            "pid": proc.pid,
            "returncode": proc.returncode,
            "stdout": stdout,
            "stderr": stderr,
            "killed": proc.returncode != 0,
        }
