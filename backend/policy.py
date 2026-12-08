import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

POLICY_PATH = Path(__file__).resolve().parent.parent / "interceptor" / "policy.json"


@dataclass
class PolicyDecision:
    allowed: bool
    syscall: str
    target: str
    rule: str
    reason: str
    latency_ms: float


class PolicyEngine:
    """Deterministic syscall policy evaluator for TraceGuard."""

    def __init__(self, path: Path = POLICY_PATH) -> None:
        self.path = path
        self.data = self._load()

    def _load(self) -> dict:
        if self.path.exists():
            return json.loads(self.path.read_text(encoding="utf-8"))
        return {
            "allowed_workspace_prefixes": ["sandbox_workspace"],
            "blocked_paths": [".env", "/etc/passwd", "/etc/shadow", ".ssh", "id_rsa"],
            "allowed_outbound_ips": ["127.0.0.1", "::1"],
            "blocked_commands": ["rm -rf", "mkfs", "dd if=", ":(){ :|:& };:", "nc -e"],
            "max_child_processes": 12,
        }

    def reload(self) -> dict:
        self.data = self._load()
        return self.data

    def update(self, new_data: dict) -> dict:
        self.data = new_data
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(new_data, indent=2), encoding="utf-8")
        return self.data

    def evaluate(self, syscall: str, target: str) -> PolicyDecision:
        t0 = time.perf_counter()
        norm_target = target.replace("\\", "/")

        if syscall in ("sys_enter_openat", "open", "openat"):
            for pattern in self.data.get("blocked_paths", []):
                if pattern.lower() in norm_target.lower():
                    return PolicyDecision(
                        allowed=False,
                        syscall="sys_enter_openat",
                        target=target,
                        rule=f"DENY_SENSITIVE_PATH:{pattern}",
                        reason=f"Attempted access to protected path matching '{pattern}'",
                        latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                    )
            return PolicyDecision(
                allowed=True,
                syscall="sys_enter_openat",
                target=target,
                rule="ALLOW_FILE_IO",
                reason="Path permitted by workspace policy",
                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
            )

        if syscall in ("sys_enter_connect", "connect"):
            host = target.rsplit(":", 1)[0].strip("[]")
            allowed_ips: List[str] = self.data.get("allowed_outbound_ips", [])
            if host not in allowed_ips:
                return PolicyDecision(
                    allowed=False,
                    syscall="sys_enter_connect",
                    target=target,
                    rule="DENY_NON_WHITELISTED_IP",
                    reason=f"Outbound socket to non-whitelisted IP [{target}]",
                    latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                )
            return PolicyDecision(
                allowed=True,
                syscall="sys_enter_connect",
                target=target,
                rule="ALLOW_LOOPBACK_SOCKET",
                reason="Destination IP is whitelisted",
                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
            )

        if syscall in ("sys_enter_execve", "execve", "subprocess.Popen", "os.system"):
            lower = norm_target.lower()
            for cmd in self.data.get("blocked_commands", []):
                if cmd.lower() in lower:
                    return PolicyDecision(
                        allowed=False,
                        syscall="sys_enter_execve",
                        target=target,
                        rule=f"DENY_DANGEROUS_EXEC:{cmd}",
                        reason=f"Blocked dangerous command pattern '{cmd}'",
                        latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                    )
            return PolicyDecision(
                allowed=True,
                syscall="sys_enter_execve",
                target=target,
                rule="ALLOW_EXEC",
                reason="Command permitted",
                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
            )

        return PolicyDecision(
            allowed=True,
            syscall=syscall,
            target=target,
            rule="ALLOW_DEFAULT",
            reason="No policy restriction matched",
            latency_ms=round((time.perf_counter() - t0) * 1000, 3),
        )
