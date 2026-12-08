"""TraceGuard child-process audit hook shim (loaded via PYTHONPATH)."""
import json
import os
import socket
import sys
import threading

_CTL_PORT = int(os.environ.get("TRACEGUARD_CTL_PORT", "0"))
_LOCAL = threading.local()


def _query_supervisor(syscall: str, target: str) -> str:
    if not _CTL_PORT:
        return "ALLOW"
    if getattr(_LOCAL, "active", False):
        return "ALLOW"
    _LOCAL.active = True
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect(("127.0.0.1", _CTL_PORT))
        payload = json.dumps({
            "pid": os.getpid(),
            "ppid": os.getppid(),
            "syscall": syscall,
            "target": target,
        }) + "\n"
        sock.sendall(payload.encode("utf-8"))
        resp = b""
        while not resp.endswith(b"\n"):
            chunk = sock.recv(1024)
            if not chunk:
                break
            resp += chunk
        sock.close()
        return resp.decode("utf-8", errors="replace").strip() or "ALLOW"
    except Exception:
        return "ALLOW"
    finally:
        _LOCAL.active = False


def _audit_hook(event: str, args: tuple) -> None:
    if getattr(_LOCAL, "active", False):
        return

    syscall = None
    target = ""

    if event == "open" and len(args) >= 1:
        path = str(args[0])
        # Skip internal Python stdlib/site-packages imports for clean telemetry
        lower = path.replace("\\", "/").lower()
        if "python312" in lower or ".venv" in lower or "sandbox_shim" in lower or "__pycache__" in lower:
            return
        syscall = "sys_enter_openat"
        target = path
    elif event == "socket.connect" and len(args) >= 2:
        addr = args[1]
        if isinstance(addr, tuple) and len(addr) >= 2:
            target = f"{addr[0]}:{addr[1]}"
        else:
            target = str(addr)
        syscall = "sys_enter_connect"
    elif event == "subprocess.Popen" and len(args) >= 2:
        cmd = args[1] if args[1] is not None else args[0]
        target = " ".join(str(x) for x in cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        syscall = "sys_enter_execve"
    elif event == "os.system" and len(args) >= 1:
        cmd = args[0]
        target = cmd.decode("utf-8", errors="replace") if isinstance(cmd, bytes) else str(cmd)
        syscall = "sys_enter_execve"

    if syscall:
        verdict = _query_supervisor(syscall, target)
        if verdict != "ALLOW":
            raise PermissionError(f"TraceGuard blocked {syscall} -> {target}")


if _CTL_PORT:
    sys.addaudithook(_audit_hook)
