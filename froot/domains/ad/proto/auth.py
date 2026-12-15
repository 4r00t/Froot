"""Authentication resolution (DESIGN.md §5.3, §2.2).

`AuthContext` is the single place that turns CLI auth flags / stored
credentials into a usable NTLM, pass-the-hash, or Kerberos identity, and
hands that identity to the LDAP/SMB client builders. This is what lets every
module share one auth implementation instead of re-deriving NTLM/Kerberos
logic per module (DESIGN.md §7 "hardest technical challenges").

Resolution order when more than one credential form is supplied, matching
the credential store's preference (DESIGN.md §2.2):
    Kerberos ticket (ccache)  >  AES key (pass-the-key)  >  NT hash (pass-the-hash)  >  password
"""
from __future__ import annotations

import getpass
import os
from dataclasses import dataclass
from typing import Optional

from froot.store.credentials import CredentialStore, CredKind, Credential


class AuthError(Exception):
    pass


@dataclass
class AuthContext:
    username: str
    domain: str
    password: Optional[str] = None
    nt_hash: Optional[str] = None       # "<NT>" or "<LM>:<NT>"
    aes_key: Optional[str] = None
    use_kerberos: bool = False
    dc_ip: Optional[str] = None
    local_auth: bool = False
    anonymous: bool = False

    @property
    def principal(self) -> str:
        return f"{self.domain}\\{self.username}" if self.domain else self.username

    @property
    def lm_hash(self) -> str:
        if not self.nt_hash:
            return ""
        # Accepts both "<LM>:<NT>" and ":<NT>" (empty-LM) per DESIGN.md §5.3.
        # When the LM half is absent OR present-but-empty, fall back to the
        # standard "no LM hash" placeholder rather than "" — ldap3's NTLMv2
        # pass-the-hash detection (ntowf_v2) only recognizes hash mode when
        # BOTH halves are exactly 32 hex chars, so an empty LM half there
        # silently breaks LDAP pass-the-hash (verified against ldap3 source).
        lm_part = self.nt_hash.split(":")[0] if ":" in self.nt_hash else ""
        return lm_part or "aad3b435b51404eeaad3b435b51404ee"

    @property
    def nt_hash_only(self) -> str:
        if not self.nt_hash:
            return ""
        return self.nt_hash.split(":")[1] if ":" in self.nt_hash else self.nt_hash

    def credential_kind(self) -> CredKind:
        if self.use_kerberos:
            return CredKind.KERBEROS_TICKET
        if self.aes_key:
            return CredKind.AES_KEY
        if self.nt_hash:
            return CredKind.NT_HASH
        return CredKind.PASSWORD

    def to_credential(self, source_module: str = "") -> Credential:
        secret = {
            CredKind.KERBEROS_TICKET: os.environ.get("KRB5CCNAME", ""),
            CredKind.AES_KEY: self.aes_key or "",
            CredKind.NT_HASH: self.nt_hash or "",
            CredKind.PASSWORD: self.password or "",
        }[self.credential_kind()]
        return Credential(
            principal=self.principal,
            domain=self.domain,
            kind=self.credential_kind(),
            secret=secret,
            source_module=source_module,
        )

    @classmethod
    def from_cli(
        cls,
        *,
        username: str = "",
        password: Optional[str] = None,  # None: "-p not given at all" (see cli/auth_flags.py)
        ask_pass: bool = False,
        nt_hash: Optional[str] = None,
        aes_key: Optional[str] = None,
        domain: str = "",
        dc_ip: Optional[str] = None,
        kerberos: bool = False,
        local_auth: bool = False,
        no_pass: bool = False,
    ) -> "AuthContext":
        """`-p` always takes an explicit value (see cli/auth_flags.py for why
        the old "-p with no value" trick was removed — it was ambiguous and
        would silently swallow the next CLI token, e.g. the target). The
        secure prompt is now the separate, argument-less `-A/--ask-pass`
        flag, which can never consume anything else."""
        if no_pass:
            return cls(username=username, domain=domain, dc_ip=dc_ip, anonymous=True)

        if ask_pass and password is not None:
            raise AuthError("cannot combine -p/--password with -A/--ask-pass — pick one")

        if ask_pass:
            resolved_password = getpass.getpass(
                f"Password for {domain + chr(92) if domain else ''}{username}: "
            )
        else:
            resolved_password = password  # None if -p wasn't given at all

        if not any([resolved_password, nt_hash, aes_key, kerberos]):
            raise AuthError(
                "no credential material supplied: use -p, -A/--ask-pass, -H/--hash, "
                "--aes, -k/--kerberos, or --no-pass"
            )

        return cls(
            username=username,
            domain=domain,
            password=resolved_password,
            nt_hash=nt_hash,
            aes_key=aes_key,
            use_kerberos=kerberos,
            dc_ip=dc_ip,
            local_auth=local_auth,
        )

    def register_with_store(self, store: CredentialStore, source_module: str = "") -> None:
        if self.anonymous:
            return
        store.add_credential(self.to_credential(source_module=source_module))
