"""Unified logging / audit bus (DESIGN.md §2.2, §8.3).

Two sinks from one structured event: a human-readable operator log, and an
append-only, hash-chained audit log suitable for engagement reporting.
Every module invocation — not just successful ones, refusals too — produces
exactly one AuditRecord. Secrets are never written; only
`Credential.fingerprint()`-style redacted identifiers are.
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional


_REDACT_KEYS = {"password", "p", "secret", "hash", "nt_hash", "aes", "key"}


def redact(params: dict) -> dict:
    """Best-effort redaction of anything that looks like a secret before it
    ever reaches a log line (DESIGN.md §8.3)."""
    out = {}
    for k, v in (params or {}).items():
        if k.lower() in _REDACT_KEYS and v:
            out[k] = f"<redacted:{hashlib.sha256(str(v).encode()).hexdigest()[:8]}>"
        else:
            out[k] = v
    return out


@dataclass
class AuditRecord:
    timestamp: float
    operator: str
    engagement_id: str
    module_id: str
    attack_ids: tuple[str, ...]
    target: str
    params: dict
    scope_verdict: str          # "allowed" | "refused:<reason>"
    impact: str
    result: str                 # "ok" | "error:<message>" | "dry-run"
    correlation_id: str
    prev_hash: str = ""
    record_hash: str = field(default="", init=False, repr=False)

    def compute_hash(self) -> str:
        payload = {k: v for k, v in asdict(self).items() if k != "record_hash"}
        blob = json.dumps(payload, sort_keys=True, default=str).encode()
        return hashlib.sha256(blob).hexdigest()

    def to_json(self) -> str:
        d = asdict(self)
        return json.dumps(d, default=str)


class AuditBus:
    """Hash-chained append-only sink. Each record's `prev_hash` links to the
    previous record's `record_hash`, so tampering with history is
    detectable (`verify_chain`)."""

    def __init__(self, path: Optional[str | Path] = None, echo: bool = True) -> None:
        self.path = Path(path) if path else None
        self.echo = echo
        self._last_hash = ""
        if self.path and self.path.exists():
            # resume the chain from the last existing record
            with self.path.open() as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        self._last_hash = json.loads(line).get("record_hash", "")

    def record(
        self,
        *,
        operator: str,
        engagement_id: str,
        module_id: str,
        attack_ids: tuple[str, ...],
        target: str,
        params: dict,
        scope_verdict: str,
        impact: str,
        result: str,
        correlation_id: str,
    ) -> AuditRecord:
        rec = AuditRecord(
            timestamp=time.time(),
            operator=operator,
            engagement_id=engagement_id,
            module_id=module_id,
            attack_ids=tuple(attack_ids),
            target=target,
            params=redact(params),
            scope_verdict=scope_verdict,
            impact=impact,
            result=result,
            correlation_id=correlation_id,
            prev_hash=self._last_hash,
        )
        rec.record_hash = rec.compute_hash()
        self._last_hash = rec.record_hash

        if self.path:
            with self.path.open("a") as fh:
                fh.write(rec.to_json() + "\n")

        if self.echo:
            marker = "✓" if result == "ok" else ("…" if result == "dry-run" else "✗")
            print(
                f"[{marker}] {module_id} -> {target}  "
                f"({scope_verdict}, impact={impact}, result={result})",
                file=sys.stderr,
            )
        return rec

    def verify_chain(self) -> bool:
        """Walk the on-disk log and confirm every record's hash chain is
        intact — the tamper-evidence check referenced in DESIGN.md §8.3."""
        if not self.path or not self.path.exists():
            return True
        prev = ""
        with self.path.open() as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                data = json.loads(line)
                claimed = data.pop("record_hash")
                if data.get("prev_hash") != prev:
                    return False
                blob = json.dumps(data, sort_keys=True, default=str).encode()
                if hashlib.sha256(blob).hexdigest() != claimed:
                    return False
                prev = claimed
        return True
