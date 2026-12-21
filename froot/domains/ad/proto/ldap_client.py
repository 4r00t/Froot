"""LDAP protocol stack (DESIGN.md §3.2 enum.ldap.*, §5.4 custom LDAP queries).

Built on `ldap3` for the wire protocol. Supports anonymous/null bind, NTLM
simple bind, and SASL GSSAPI (Kerberos) bind — mirrors the auth matrix of
NetExec/PowerView's LDAP connections. Every module that needs directory data
goes through `LdapClient`, never opens its own socket, so auth handling and
audit hooks stay in one place (DESIGN.md §7 "protocol stack correctness").
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from froot.domains.ad.proto.auth import AuthContext

try:
    from ldap3 import ALL, KERBEROS, MODIFY_REPLACE, NTLM, SASL, Connection, Server, Tls
    from ldap3 import SUBTREE, LEVEL, BASE
    from ldap3.extend.microsoft.modifyPassword import ad_modify_password
    from ldap3.extend.microsoft.addMembersToGroups import ad_add_members_to_groups
    from ldap3.extend.microsoft.removeMembersFromGroups import ad_remove_members_from_groups
    from ldap3.protocol.microsoft import security_descriptor_control
    from impacket.ldap import ldaptypes
    import ssl
except ImportError:  # pragma: no cover - exercised only when ldap3 is absent
    ALL = KERBEROS = MODIFY_REPLACE = NTLM = SASL = Connection = Server = Tls = None
    SUBTREE = "SUBTREE"
    LEVEL = "LEVEL"
    BASE = "BASE"
    ad_modify_password = ad_add_members_to_groups = ad_remove_members_from_groups = None
    security_descriptor_control = None
    ldaptypes = None
    ssl = None


class LdapError(Exception):
    pass


_SCOPE_MAP = {"base": BASE, "onelevel": LEVEL, "subtree": SUBTREE}

# A reasonable default attribute set for general enumeration, used when the
# caller doesn't pass --attributes (DESIGN.md §5.4).
DEFAULT_ATTRIBUTES = [
    "sAMAccountName",
    "distinguishedName",
    "objectClass",
    "objectSid",
    "objectGUID",
    "memberOf",
    "userAccountControl",
    "description",
]


# ldap3's entry_attributes_as_dict always wraps every value in a list, even
# single-valued attributes (sAMAccountName, distinguishedName, ...) — so
# str(attrs.get("sAMAccountName")) produced the literal text "['helga']"
# rather than "helga", breaking every graph node name downstream. These are
# the AD attributes we actually treat as multi-valued and must keep as a
# list (ldap_groups.py iterates `member`); everything else gets unwrapped
# to a scalar when it has exactly one value.
_MULTI_VALUED_ATTRS = {"member", "memberof", "serviceprincipalname", "objectclass"}


def _normalize_attrs(attrs: dict) -> dict:
    normalized = {}
    for key, value in attrs.items():
        if isinstance(value, list) and len(value) == 1 and key.lower() not in _MULTI_VALUED_ATTRS:
            normalized[key] = value[0]
        else:
            normalized[key] = value
    return normalized


@dataclass
class LdapSearchResult:
    dn: str
    attributes: dict


class LdapClient:
    def __init__(self, target: str, auth: AuthContext) -> None:
        if Connection is None:
            raise LdapError(
                "the 'ldap3' package is required for LDAP support — pip install ldap3"
            )
        self.target = target
        self.auth = auth
        self._conn: Optional[Connection] = None
        self._base_dn: Optional[str] = None

    # -- connection -------------------------------------------------------
    def connect(self, use_ssl: bool = False) -> "LdapClient":
        # --dc-ip (DESIGN.md §5.3) lets the operator target by domain/hostname
        # while routing the actual connection at a specific DC IP — mirrors
        # impacket's -dc-ip. Found unused during live-lab testing: it was
        # parsed into AuthContext but never read here, so traffic always went
        # straight to `target`, silently ignoring the flag.
        host = self.auth.dc_ip or self.target
        # ACL-abuse writes (set_password) require an encrypted channel — AD
        # rejects a unicodePwd modify over plaintext LDAP. Certificate
        # validation is disabled here to match NetExec/Impacket's default
        # behavior against a lab/self-issued CA; this is an offensive tool
        # operating against engagement-scoped targets, not a client meant to
        # protect itself from a hostile server.
        tls = Tls(validate=ssl.CERT_NONE) if use_ssl else None
        server = Server(host, use_ssl=use_ssl, tls=tls, get_info=ALL)

        if self.auth.anonymous:
            self._conn = Connection(server, auto_bind=True)
        elif self.auth.use_kerberos:
            self._conn = Connection(
                server,
                authentication=SASL,
                sasl_mechanism=KERBEROS,
                auto_bind=True,
            )
        else:
            user = f"{self.auth.domain}\\{self.auth.username}"
            if self.auth.nt_hash:
                # ldap3 NTLM simple bind accepts "LMHASH:NTHASH" as the password
                # field for pass-the-hash.
                password = f"{self.auth.lm_hash}:{self.auth.nt_hash_only}"
            else:
                password = self.auth.password
            self._conn = Connection(
                server,
                user=user,
                password=password,
                authentication=NTLM,
                auto_bind=True,
            )

        if not self._conn.bound:
            raise LdapError(f"LDAP bind to {self.target} failed: {self._conn.result}")

        info = getattr(server, "info", None)
        if info and getattr(info, "other", None):
            naming_contexts = info.other.get("defaultNamingContext") or info.other.get("rootDomainNamingContext")
            if naming_contexts:
                self._base_dn = naming_contexts[0]
        return self

    def close(self) -> None:
        if self._conn:
            self._conn.unbind()

    @property
    def base_dn(self) -> str:
        if self._base_dn:
            return self._base_dn
        if self.auth.domain:
            return ",".join(f"DC={p}" for p in self.auth.domain.split("."))
        raise LdapError("no base DN known — supply --base or ensure rootDSE discovery succeeded")

    # -- queries (DESIGN.md §5.4 "froot ldap query") ----------------------
    def search(
        self,
        ldap_filter: str,
        attributes: Optional[list[str]] = None,
        base: Optional[str] = None,
        scope: str = "subtree",
    ) -> list[LdapSearchResult]:
        if not self._conn:
            raise LdapError("not connected — call connect() first")
        self._conn.search(
            search_base=base or self.base_dn,
            search_filter=ldap_filter,
            search_scope=_SCOPE_MAP.get(scope, SUBTREE),
            attributes=attributes or DEFAULT_ATTRIBUTES,
        )
        return [
            LdapSearchResult(dn=entry.entry_dn, attributes=_normalize_attrs(entry.entry_attributes_as_dict))
            for entry in self._conn.entries
        ]

    def resolve_dn(self, sam_account_name: str) -> str:
        """Resolve a plain sAMAccountName to its distinguishedName with a
        live LDAP search, done fresh on every call — not read from the
        local graph db, so --principal/--group/--member work immediately
        without first running `enum ldap-users`/`enum all` to populate it."""
        if not self._conn:
            raise LdapError("not connected — call connect() first")
        results = self.search(f"(sAMAccountName={sam_account_name})", attributes=["distinguishedName"])
        if not results:
            raise LdapError(f"no object found with sAMAccountName='{sam_account_name}'")
        if len(results) > 1:
            raise LdapError(f"ambiguous sAMAccountName='{sam_account_name}' matched {len(results)} objects")
        return results[0].dn

    # -- ACL abuse (DESIGN.md §5.6 "ACL abuse", mirrors `net rpc password` /
    # PowerView Set-DomainUserPassword / Add-DomainGroupMember) ------------
    def set_password(self, user_dn: str, new_password: str) -> None:
        """Force-reset `user_dn`'s password without knowing the old one —
        requires GenericWrite/ForceChangePassword/Owns over the target and
        an encrypted connection (call connect(use_ssl=True))."""
        if not self._conn:
            raise LdapError("not connected — call connect() first")
        ok = ad_modify_password(self._conn, user_dn, new_password, None)
        if not ok:
            raise LdapError(f"password reset for '{user_dn}' failed: {self._conn.result}")

    def add_group_member(self, member_dn: str, group_dn: str) -> None:
        """Abuse WriteProperty/Self on a group's `member` attribute to add
        `member_dn` to `group_dn` — mirrors PowerView's
        Add-DomainGroupMember / `net rpc group addmem`."""
        if not self._conn:
            raise LdapError("not connected — call connect() first")
        ad_add_members_to_groups(self._conn, member_dn, group_dn, raise_error=True)

    def remove_group_member(self, member_dn: str, group_dn: str) -> None:
        if not self._conn:
            raise LdapError("not connected — call connect() first")
        ad_remove_members_from_groups(self._conn, member_dn, group_dn, True, raise_error=True)

    def resolve_sid(self, principal: str) -> str:
        """Resolve a sAMAccountName or DN to its objectSid, or pass an
        already-canonical SID straight through (mirrors Impacket's
        owneredit.py accepting -new-owner/-new-owner-dn/-new-owner-sid)."""
        if principal.upper().startswith("S-1-"):
            return principal
        ldap_filter = f"(distinguishedName={principal})" if "=" in principal else f"(sAMAccountName={principal})"
        results = self.search(ldap_filter, attributes=["objectSid"])
        if not results:
            raise LdapError(f"no object found matching '{principal}'")
        if len(results) > 1:
            raise LdapError(f"ambiguous principal '{principal}' matched {len(results)} objects")
        sid = results[0].attributes.get("objectSid")
        if not sid:
            raise LdapError(f"'{principal}' has no objectSid")
        return sid

    # -- ACL abuse: WriteOwner (DESIGN.md §5.6, mirrors Impacket's
    # owneredit.py) -------------------------------------------------------
    def get_owner_sid(self, dn: str) -> str:
        """Read the OwnerSid field of `dn`'s nTSecurityDescriptor."""
        if not self._conn:
            raise LdapError("not connected — call connect() first")
        results = self.search_security_descriptors(f"(distinguishedName={dn})")
        if not results:
            raise LdapError(f"object not found: {dn}")
        _, _, sd_bytes = results[0]
        sd = ldaptypes.SR_SECURITY_DESCRIPTOR(data=sd_bytes)
        return sd["OwnerSid"].formatCanonical()

    def set_owner(self, dn: str, new_owner_sid: str) -> None:
        """Overwrite the OwnerSid field of `dn`'s nTSecurityDescriptor —
        abuses WriteOwner to take ownership of (and from there, re-ACL) a
        principal without needing any right over its DACL directly.
        Requires an encrypted channel the same way set_password() does; the
        LDAP_SERVER_SD_FLAGS control here requests/targets owner only
        (flag 1), unlike search_security_descriptors()'s read of owner+DACL
        (flag 5) — writing only the field we actually mean to change."""
        if not self._conn:
            raise LdapError("not connected — call connect() first")
        results = self.search_security_descriptors(f"(distinguishedName={dn})")
        if not results:
            raise LdapError(f"object not found: {dn}")
        _, _, sd_bytes = results[0]
        sd = ldaptypes.SR_SECURITY_DESCRIPTOR(data=sd_bytes)
        sid = ldaptypes.LDAP_SID()
        sid.fromCanonical(new_owner_sid)
        sd["OwnerSid"] = sid
        ok = self._conn.modify(
            dn, {"nTSecurityDescriptor": [(MODIFY_REPLACE, [sd.getData()])]},
            controls=security_descriptor_control(sdflags=0x01),  # OWNER only
        )
        if not ok:
            raise LdapError(f"owner modify for '{dn}' failed: {self._conn.result}")

    def search_security_descriptors(
        self, ldap_filter: str, base: Optional[str] = None
    ) -> list[tuple[str, dict, bytes]]:
        """Like search(), but also returns each entry's raw nTSecurityDescriptor
        bytes (DESIGN.md §5.6 "ACL abuse" collection, mirrors BloodHound-python's
        ACL pass). nTSecurityDescriptor must come from `.raw_values` — ldap3's
        attribute formatting (the same mechanism _normalize_attrs works around
        for text attributes) would otherwise mangle the binary SD. The
        LDAP_SERVER_SD_FLAGS control (OID 1.2.840.113556.1.4.801) requests the
        owner (flag 1) and DACL (flag 4) sections explicitly — AD can omit them
        by default depending on rights held."""
        if not self._conn:
            raise LdapError("not connected — call connect() first")
        attrs = ["sAMAccountName", "distinguishedName", "objectSid", "objectClass", "nTSecurityDescriptor"]
        self._conn.search(
            search_base=base or self.base_dn,
            search_filter=ldap_filter,
            search_scope=SUBTREE,
            attributes=attrs,
            controls=security_descriptor_control(sdflags=0x05),  # OWNER | DACL
        )
        results = []
        for entry in self._conn.entries:
            raw = entry.nTSecurityDescriptor.raw_values if "nTSecurityDescriptor" in entry.entry_attributes else []
            sd_bytes = raw[0] if raw else b""
            other = {k: v for k, v in entry.entry_attributes_as_dict.items() if k != "nTSecurityDescriptor"}
            results.append((entry.entry_dn, _normalize_attrs(other), sd_bytes))
        return results

    def search_full(
        self, ldap_filter: str = "(objectClass=*)", base: Optional[str] = None, page_size: int = 1000
    ) -> list[tuple[str, dict, bytes]]:
        """One paged sweep over the whole subtree requesting *every*
        attribute on each entry plus its raw nTSecurityDescriptor — the
        collection method `enum collect-bloodhound` uses (mirrors bloodyAD's
        own dump pipeline: one LDAP search over the whole domain NC,
        classifying each returned entry by its real AD class and decoding
        its ACL in the same pass), unlike `search_security_descriptors()`
        above, which only ever requests a fixed small attribute set and is
        still used standalone by `enum.ldap.acl` for `froot acl ...`.
        Paged because a single non-paged search is capped by AD's
        server-side size limit (default 1000 entries) for anything but a
        small lab domain."""
        if not self._conn:
            raise LdapError("not connected — call connect() first")
        results = []
        cookie = None
        while True:
            self._conn.search(
                search_base=base or self.base_dn,
                search_filter=ldap_filter,
                search_scope=SUBTREE,
                attributes=["*", "nTSecurityDescriptor"],
                controls=security_descriptor_control(sdflags=0x05),  # OWNER | DACL
                paged_size=page_size,
                paged_cookie=cookie,
            )
            for entry in self._conn.entries:
                raw = entry.nTSecurityDescriptor.raw_values if "nTSecurityDescriptor" in entry.entry_attributes else []
                sd_bytes = raw[0] if raw else b""
                other = {k: v for k, v in entry.entry_attributes_as_dict.items() if k != "nTSecurityDescriptor"}
                results.append((entry.entry_dn, _normalize_attrs(other), sd_bytes))
            cookie = (
                self._conn.result.get("controls", {})
                .get("1.2.840.113556.1.4.319", {})
                .get("value", {})
                .get("cookie")
            )
            if not cookie:
                break
        return results

    def rootdse(self) -> dict:
        if not self._conn:
            raise LdapError("not connected — call connect() first")
        self._conn.search(
            search_base="",
            search_filter="(objectClass=*)",
            search_scope=BASE,
            attributes=["*"],
        )
        if not self._conn.entries:
            return {}
        return _normalize_attrs(self._conn.entries[0].entry_attributes_as_dict)
