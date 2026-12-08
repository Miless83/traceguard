# TraceGuard — Runtime Syscall Interceptor for Autonomous Agents

A lightweight runtime sandbox that intercepts OS-level operations (`sys_enter_openat`, `sys_enter_connect`, `sys_enter_execve`) in real time, freezes violating child processes (`SIGSTOP` / process suspension), and provides a human-in-the-loop **Quarantine (`SIGKILL`)** dashboard with a SHA-256 hash-chained forensic audit log.

## Architecture
- `interceptor/` — Linux C `ptrace(PTRACE_SYSCALL, ...)` supervisor (`traceguard.c`), `Makefile`, and `policy.json`.
- `backend/` — FastAPI control plane, WebSocket telemetry bridge, ReAct agent (`Demo Mode`, `Ollama`, `OpenAI`), SHA-256 audit logger, and Windows runtime guard (`sys.addaudithook` + `psutil` process suspension).
- `frontend/` — Dark terminal SOC dashboard with live SVG process tree, syscall stream, and plain-English intercept alerts.

## Quick Start (Windows / Python 3.12)
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```
Open http://127.0.0.1:8000 in your browser.

## Quick Start (Linux / Docker with Real `ptrace`)
```bash
docker compose up --build
```
