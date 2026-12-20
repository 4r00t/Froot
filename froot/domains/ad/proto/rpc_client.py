"""RPC protocol stack — the real DCE/RPC primitives behind SAMR, LSARPC,
and SRVSVC, used to back `froot rpcclient` (an interactive shell that acts
like Samba/Impacket's own `rpcclient` tool: `srvinfo`, `netshareenum`,
`lsaquery`, `enumdomusers`, `enumdomgroups`, `queryuser`, `lookupnames`).

One authenticated `SMBConnection` (same login path as `smb_client.py`) is
shared across every named pipe this client binds to (\\samr, \\lsarpc,
\\srvsvc) — exactly how the real `rpcclient` keeps one session open across
however many sub-commands an operator types, rather than re-authenticating
per call.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from froot.domains.ad.proto.auth import AuthContext

try:
    from impacket.smbconnection import SMBConnection
    from impacket.dcerpc.v5 import lsad, lsat, samr, srvs, transport
    from impacket.dcerpc.v5.rpcrt import DCERPCException
    from impacket.dcerpc.v5.samr import SID_NAME_USE
except ImportError:  # pragma: no cover - exercised only when impacket is absent
    SMBConnection = None
    transport = None


class RpcError(Exception):
    pass


@dataclass
class RpcShare:
    name: str
    remark: str


@dataclass
class RpcDomainObject:
    rid: int
    name: str


@dataclass
class RpcUserInfo:
    rid: int
    username: str
    full_name: str
    comment: str
    user_account_control: int
    bad_password_count: int
    logon_count: int


def _ustr(field) -> str:
    """Pull the plain python string out of an RPC_UNICODE_STRING field."""
    try:
        return str(field["Data"])
    except Exception:  # pragma: no cover - defensive, NDR internals vary by version
        return str(field)


class RpcClient:
    """Mirrors Impacket's own `rpcclient` example: one SMB session, bound
    to whichever named pipe (samr/lsarpc/srvsvc) each command needs."""

    _PIPES = {
        "samr": (r"\samr", lambda: samr.MSRPC_UUID_SAMR),
        "lsarpc": (r"\lsarpc", lambda: lsat.MSRPC_UUID_LSAT),
        "srvsvc": (r"\srvsvc", lambda: srvs.MSRPC_UUID_SRVS),
    }

    def __init__(self, target: str, auth: AuthContext) -> None:
        if transport is None:
            raise RpcError(
                "the 'impacket' package is required for RPC support — pip install impacket"
            )
        self.target = target
        self.auth = auth
        self._smb_conn: Optional[SMBConnection] = None
        self._dces: dict = {}
        self._samr_server_handle = None
        self._samr_domain_handle = None
        self._samr_domain_sid = None
        self._lsa_policy_handle = None

    # -- connection -------------------------------------------------------
    def connect(self) -> "RpcClient":
        host = self.auth.dc_ip or self.target
        self._smb_conn = SMBConnection(host, host, sess_port=445)

        if self.auth.use_kerberos:
            self._smb_conn.kerberosLogin(
                self.auth.username, self.auth.password or "", self.auth.domain,
                lmhash="", nthash="", aesKey=self.auth.aes_key or "", kdcHost=self.auth.dc_ip,
            )
        elif self.auth.nt_hash:
            self._smb_conn.login(
                self.auth.username, "", self.auth.domain,
                lmhash=self.auth.lm_hash, nthash=self.auth.nt_hash_only,
            )
        elif self.auth.anonymous:
            self._smb_conn.login("", "")
        else:
            self._smb_conn.login(self.auth.username, self.auth.password or "", self.auth.domain)

        return self

    def close(self) -> None:
        for dce in self._dces.values():
            try:
                dce.disconnect()
            except Exception:
                pass
        self._dces.clear()
        if self._smb_conn:
            self._smb_conn.close()

    def _bind(self, pipe_key: str):
        if pipe_key in self._dces:
            return self._dces[pipe_key]
        if not self._smb_conn:
            raise RpcError("not connected — call connect() first")
        pipe, uuid_fn = self._PIPES[pipe_key]
        rpctransport = transport.SMBTransport(self.target, filename=pipe, smb_connection=self._smb_conn)
        dce = rpctransport.get_dce_rpc()
        try:
            dce.connect()
            dce.bind(uuid_fn())
        except Exception as exc:
            raise RpcError(f"RPC bind to {pipe_key} ({pipe}) failed: {exc}") from exc
        self._dces[pipe_key] = dce
        return dce

    # -- srvsvc (srvinfo, netshareenum) -----------------------------------
    def srvinfo(self) -> dict:
        dce = self._bind("srvsvc")
        try:
            resp = srvs.hNetrServerGetInfo(dce, 102)
        except DCERPCException as exc:
            raise RpcError(str(exc)) from exc
        info = resp["InfoStruct"]["ServerInfo102"]
        return {
            "name": info["sv102_name"][:-1],
            "comment": info["sv102_comment"][:-1] if info["sv102_comment"] else "",
            "version": f"{info['sv102_version_major']}.{info['sv102_version_minor']}",
            "platform_id": info["sv102_platform_id"],
        }

    def netshareenum(self) -> list[RpcShare]:
        dce = self._bind("srvsvc")
        try:
            resp = srvs.hNetrShareEnum(dce, 1)
        except DCERPCException as exc:
            raise RpcError(str(exc)) from exc
        shares = []
        for s in resp["InfoStruct"]["ShareInfo"]["Level1"]["Buffer"]:
            remark = s["shi1_remark"][:-1] if s["shi1_remark"] else ""
            shares.append(RpcShare(name=s["shi1_netname"][:-1], remark=remark))
        return shares

    # -- lsarpc (lsaquery, lookupnames) ------------------------------------
    def _lsa_policy(self):
        if self._lsa_policy_handle is not None:
            return self._lsa_policy_handle
        dce = self._bind("lsarpc")
        try:
            resp = lsad.hLsarOpenPolicy2(dce)
        except DCERPCException as exc:
            raise RpcError(str(exc)) from exc
        self._lsa_policy_handle = resp["PolicyHandle"]
        return self._lsa_policy_handle

    def lsaquery(self) -> dict:
        dce = self._bind("lsarpc")
        policy = self._lsa_policy()
        try:
            resp = lsad.hLsarQueryInformationPolicy2(
                dce, policy, lsad.POLICY_INFORMATION_CLASS.PolicyPrimaryDomainInformation
            )
        except DCERPCException as exc:
            raise RpcError(str(exc)) from exc
        info = resp["PolicyInformation"]["PolicyPrimaryDomainInfo"]
        sid = info["Sid"]
        return {
            "domain": _ustr(info["Name"]),
            "sid": sid.formatCanonical() if sid else "",
        }

    def account_domain_sid(self) -> str:
        """This *host's* local/account domain SID — distinct from
        lsaquery()'s AD domain SID (PolicyPrimaryDomainInformation);
        lookupsid.py brute-forces one or the other depending on
        --domain-sids."""
        dce = self._bind("lsarpc")
        policy = self._lsa_policy()
        try:
            resp = lsad.hLsarQueryInformationPolicy2(
                dce, policy, lsad.POLICY_INFORMATION_CLASS.PolicyAccountDomainInformation
            )
        except DCERPCException as exc:
            raise RpcError(str(exc)) from exc
        sid = resp["PolicyInformation"]["PolicyAccountDomainInfo"]["DomainSid"]
        return sid.formatCanonical() if sid else ""

    def lookup_sids(self, sids: list[str]) -> list[tuple[str, str, str, str]]:
        """Resolve a batch of SIDs to (sid, domain, name, type) over LSAT
        — mirrors Impacket's lookupsid.py. Unmapped SIDs are silently
        dropped from the result, same as the reference tool."""
        dce = self._bind("lsarpc")
        policy = self._lsa_policy()
        try:
            resp = lsat.hLsarLookupSids(dce, policy, sids, lsat.LSAP_LOOKUP_LEVEL.LsapLookupWksta)
        except DCERPCException as exc:
            if "STATUS_NONE_MAPPED" in str(exc):
                return []
            if "STATUS_SOME_NOT_MAPPED" in str(exc):
                resp = exc.get_packet()
            else:
                raise RpcError(str(exc)) from exc

        domains = resp["ReferencedDomains"]["Domains"]
        results = []
        for sid, item in zip(sids, resp["TranslatedNames"]["Names"]):
            if item["Use"] == SID_NAME_USE.SidTypeUnknown:
                continue
            domain_index = item["DomainIndex"]
            domain_name = _ustr(domains[domain_index]["Name"]) if 0 <= domain_index < len(domains) else ""
            results.append((sid, domain_name, _ustr(item["Name"]), SID_NAME_USE.enumItems(item["Use"]).name))
        return results

    def lookupnames(self, names: list[str]) -> dict[str, str]:
        dce = self._bind("lsarpc")
        policy = self._lsa_policy()
        try:
            resp = lsat.hLsarLookupNames(dce, policy, names)
        except DCERPCException as exc:
            raise RpcError(str(exc)) from exc
        domains = resp["ReferencedDomains"]["Domains"]
        result = {}
        for name, entry in zip(names, resp["TranslatedSids"]["Sids"]):
            domain_sid = domains[entry["DomainIndex"]]["Sid"].formatCanonical()
            result[name] = f"{domain_sid}-{entry['RelativeId']}"
        return result

    # -- samr (enumdomusers, enumdomgroups, queryuser) ----------------------
    def _samr_domain(self):
        if self._samr_domain_handle is not None:
            return self._samr_domain_handle
        dce = self._bind("samr")
        try:
            server = samr.hSamrConnect2(dce)
            domain_sid = samr.hSamrLookupDomainInSamServer(dce, server["ServerHandle"], self.auth.domain)
            domain = samr.hSamrOpenDomain(dce, server["ServerHandle"], domainId=domain_sid["DomainId"])
        except DCERPCException as exc:
            raise RpcError(str(exc)) from exc
        self._samr_server_handle = server["ServerHandle"]
        self._samr_domain_handle = domain["DomainHandle"]
        return self._samr_domain_handle

    def enumdomusers(self) -> list[RpcDomainObject]:
        dce = self._bind("samr")
        domain = self._samr_domain()
        try:
            resp = samr.hSamrEnumerateUsersInDomain(dce, domain)
        except DCERPCException as exc:
            raise RpcError(str(exc)) from exc
        return [
            RpcDomainObject(rid=e["RelativeId"], name=_ustr(e["Name"]))
            for e in resp["Buffer"]["Buffer"]
        ]

    def enumdomgroups(self) -> list[RpcDomainObject]:
        dce = self._bind("samr")
        domain = self._samr_domain()
        try:
            resp = samr.hSamrEnumerateGroupsInDomain(dce, domain)
        except DCERPCException as exc:
            raise RpcError(str(exc)) from exc
        return [
            RpcDomainObject(rid=e["RelativeId"], name=_ustr(e["Name"]))
            for e in resp["Buffer"]["Buffer"]
        ]

    def queryuser(self, name: str) -> RpcUserInfo:
        dce = self._bind("samr")
        domain = self._samr_domain()
        try:
            lookup = samr.hSamrLookupNamesInDomain(dce, domain, [name])
            rid = lookup["RelativeIds"]["Element"][0]
            user = samr.hSamrOpenUser(dce, domain, userId=rid)
            info = samr.hSamrQueryInformationUser2(
                dce, user["UserHandle"], samr.USER_INFORMATION_CLASS.UserAllInformation
            )
        except DCERPCException as exc:
            raise RpcError(f"queryuser '{name}' failed: {exc}") from exc
        all_info = info["Buffer"]["All"]
        return RpcUserInfo(
            rid=rid,
            username=_ustr(all_info["UserName"]),
            full_name=_ustr(all_info["FullName"]),
            comment=_ustr(all_info["AdminComment"]),
            user_account_control=all_info["UserAccountControl"],
            bad_password_count=all_info["BadPasswordCount"],
            logon_count=all_info["LogonCount"],
        )
