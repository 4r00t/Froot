"""Credential & session store (DESIGN.md §2.2).

Single source of truth for every secret and live connection. Modules never
hold raw secrets themselves — they ask the store for "the best usable auth
for this target" and the store resolves + hands back a session, enabling
pass-the-hash / pass-the-ticket / pass-the-key transparently (DESIGN.md §7.1
"key design decisions").

Secrets are never logged in cleartext; `Credential.fingerprint()` is what the
audit bus records instead (DESIGN.md §8.3).
"""
from __future__ import annotations

import enum
import hashlib
import time
from dataclasses import dataclass, field
from typing import Optional


class CredKind(str, enum.Enum):
    PASSWORD = "password"
    NT_HASH = "nt_hash"          # pass-the-hash
    AES_KEY = "aes_key"          # pass-the-key (Kerberos)
    KERBEROS_TICKET = "kerberos_ticket"  # TGT/TGS, pass-the-ticket
    CERTIFICATE = "certificate"  # PKINIT / ADCS-issued cert
    # Not AD-specific — shared with the web domain (froot.domains.web.proto.auth)
    # so web modules can register credentials through this same store.
    SESSION_COOKIE = "session_cookie"
    BEARER_TOKEN = "bearer_token"
    API_KEY = "api_key"


# Preference order used when the store must pick "the best available"
# credential for a target, per DESIGN.md §2.2: ticket > AES key > NT hash > password.
_PREFERENCE = {
    CredKind.KERBEROS_TICKET: 0,
    CredKind.AES_KEY: 1,
    CredKind.NT_HASH: 2,
    CredKind.CERTIFICATE: 2,
    CredKind.SESSION_COOKIE: 2,
    CredKind.BEARER_TOKEN: 2,
    CredKind.API_KEY: 2,
    CredKind.PASSWORD: 3,
}


@dataclass
class Credential:
    principal: str                 # e.g. "LAB\\svc_sql" or "svc_sql@lab.local"
    domain: str
    kind: CredKind
    secret: str                    # cleartext password / NT hash hex / AES key hex / ticket blob path
    source_module: str = ""        # provenance: which module produced this
    confidence: str = "confirmed"  # "confirmed" | "candidate" (e.g. unvalidated spray hit)
    acquired_at: float = field(default_factory=time.time)

    def fingerprint(self) -> str:
        """Non-reversible identifier safe to put in logs/audit records."""
        return hashlib.sha256(f"{self.principal}:{self.kind.value}:{self.secret}".encode()).hexdigest()[:16]

    def __repr__(self) -> str:  # never let a stray print() leak a secret
        return f"Credential(principal={self.principal!r}, kind={self.kind.value}, fp={self.fingerprint()})"


@dataclass
class Session:
    target: str
    principal: str
    protocol: str  # "ldap" | "smb" | "winrm" | "kerberos"
    handle: object  # the live connection object (ldap3.Connection, SMBConnection, ...)
    established_at: float = field(default_factory=time.time)

    def key(self) -> tuple[str, str, str]:
        return (self.target, self.principal, self.protocol)


class CredentialStore:
    """In-memory store for the lifetime of a `froot` invocation / engagement
    run. Not persisted across process runs by design — re-authenticate each
    engagement session rather than caching secrets to disk."""

    def __init__(self) -> None:
        self._credentials: list[Credential] = []
        self._sessions: dict[tuple[str, str, str], Session] = {}

    # -- credentials ------------------------------------------------------
    def add_credential(self, cred: Credential) -> None:
        self._credentials.append(cred)

    def credentials_for(self, principal: str) -> list[Credential]:
        return [c for c in self._credentials if c.principal.lower() == principal.lower()]

    def best_credential(self, principal: str) -> Optional[Credential]:
        candidates = self.credentials_for(principal)
        if not candidates:
            return None
        return sorted(candidates, key=lambda c: _PREFERENCE[c.kind])[0]

    def all_credentials(self) -> list[Credential]:
        return list(self._credentials)

    # -- sessions -----------------------------------------------------------
    def put_session(self, session: Session) -> None:
        self._sessions[session.key()] = session

    def get_session(self, target: str, principal: str, protocol: str) -> Optional[Session]:
        return self._sessions.get((target, principal, protocol))

    def sessions(self) -> list[Session]:
        return list(self._sessions.values())

    def close_all(self) -> None:
        """Kill switch support (DESIGN.md §8.4): tear down every live
        connection."""
        for session in self._sessions.values():
            close = getattr(session.handle, "close", None) or getattr(session.handle, "logoff", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass
        self._sessions.clear()
