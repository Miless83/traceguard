import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

AUDIT_LOG_PATH = Path(__file__).resolve().parent.parent / "logs" / "audit.jsonl"


class ForensicAuditLog:
    """Append-only SHA-256 hash-chained forensic audit log."""

    def __init__(self, path: Path = AUDIT_LOG_PATH) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _last_hash(self) -> str:
        if not self.path.exists():
            return "0" * 64
        lines = self.path.read_text(encoding="utf-8").splitlines()
        if not lines:
            return "0" * 64
        try:
            return json.loads(lines[-1]).get("entry_hash", "0" * 64)
        except json.JSONDecodeError:
            return "0" * 64

    def record(
        self,
        action: str,
        pid: int,
        syscall: str,
        target: str,
        rule: str,
        trigger_token: str = "",
        extra: Dict[str, Any] | None = None,
    ) -> Dict[str, Any]:
        prev_hash = self._last_hash()
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": action,
            "pid": pid,
            "syscall": syscall,
            "target": target,
            "rule": rule,
            "trigger_token": trigger_token,
            "extra": extra or {},
            "prev_hash": prev_hash,
        }
        digest = hashlib.sha256(
            json.dumps(payload, sort_keys=True).encode("utf-8")
        ).hexdigest()
        payload["entry_hash"] = digest

        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(payload) + "\n")
        return payload

    def list_entries(self, limit: int = 50) -> List[Dict[str, Any]]:
        if not self.path.exists():
            return []
        lines = self.path.read_text(encoding="utf-8").splitlines()
        entries = []
        for line in lines[-limit:]:
            if line.strip():
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return list(reversed(entries))
