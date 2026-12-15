"""BloodHound CE ingest export — a NATIVE reimplementation, built from
Froot's own already-collected graph data, not a subprocess call to any
external tool.

The schema here is ported field-for-field from badldap's own BloodHound
dumper (the library bloodyAD's `get bloodhound` command actually delegates
to: badldap/bloodhound.py's MSLDAPDump2Bloodhound, and the per-object-type
`to_bh()` methods on badldap/ldap_objects/{aduser,adcomp,adgroup,adinfo}.py)
— confirmed correct by running `bloodyad get bloodhound` directly against
the same live BloodHound CE instance this exporter targets, after an
earlier attempt modeled on bloodhound-python's LEGACY schema left
BloodHound CE's own DB Stats page reporting Computers: 0 and Domains: 0
despite Users/Groups partially succeeding.

The real, concrete bug that caused that: every object type in BloodHound
CE's schema requires a top-level "IsACLProtected" key, which an earlier
version of this file removed entirely (wrongly inferring from
bloodhound-python's legacy format that it didn't belong). Computer objects
additionally need a "DumpSMSAPassword" key that was never present at all,
and a properly computed "PrimaryGroupSID" (derived from primaryGroupID,
not null). Each builder function below cites the exact badldap source file
its shape was copied from.

As of this phase, the graph this builds from comes from
froot/model/bloodhound_collect.py's one-sweep collector (every object type
in the domain NC, ACL-decoded in the same pass via froot/model/bh_acl.py),
not from Froot's older per-type enum modules — those only ever scanned user
and group objects for ACLs, which is why DCSync (two extended rights that
only ever exist on the *domain root's* own security descriptor) and
OU/GPO/Container objects were both completely absent before. GetChanges and
GetChangesAll are exported as ordinary Aces on the Domain object exactly as
the real tool does: BloodHound CE's own analysis computes DCSync-capability
from that pair at query time, so no synthetic "DCSync" edge is synthesized
here either.

Still deliberately PARTIAL relative to the real tool: sessions, local admin
rights, GPO *content* (which security groups a GPO actually grants local
admin to — GPOChanges — needs parsing the GPO's GptTmpl.inf from SYSVOL
over SMB) and cross-domain trusts are not collected. Those sections are
populated in the exact "nothing collected" shape BloodHound CE's schema
expects (Collected=false/[], FailureReason=null) rather than omitted or
fabricated.
"""
from __future__ import annotations

import json
import re
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Optional

from froot.model.graph import GraphStore, Node, NodeKind

_BH_TYPE_BY_KIND = {
    NodeKind.USER: "User",
    NodeKind.GROUP: "Group",
    NodeKind.COMPUTER: "Computer",
    NodeKind.DOMAIN: "Domain",
    NodeKind.GPO: "GPO",
    NodeKind.OU: "OU",
    NodeKind.CONTAINER: "Container",
}

# bloodyAD's own resolve_gplink(): a gPLink value is a run of
# "[LDAP://<gpo dn>;<options>]" entries; options==2 means enforced (matching
# the real tool's own convention exactly, even though that isn't quite
# MS-GPOL's bit layout — the goal here is parity with that tool's output,
# not re-deriving GPO link semantics independently).
_GPLINK_RE = re.compile(r"\[LDAP://([^;\]]+);(\d+)\]")

_RIGHT_NAMES = {
    "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner",
    "Owns", "ForceChangePassword", "AllExtendedRights", "AddMember",
    "AddSelf", "AddAllowedToAct", "AddKeyCredentialLink", "WriteSPN",
    "WriteAccountRestrictions", "GetChanges", "GetChangesAll", "GetChangesInFilteredSet",
}

# winnt.h userAccountControl bits (badldap/ldap_objects/common.py MSLDAP_UAC)
_ACCOUNTDISABLE = 0x00000002
_PASSWD_NOTREQD = 0x00000020
_DONT_EXPIRE_PASSWD = 0x00010000
_TRUSTED_FOR_DELEGATION = 0x00080000
_NOT_DELEGATED = 0x00100000
_DONT_REQUIRE_PREAUTH = 0x00400000
_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x01000000

# badldap/ldap_objects/adgroup.py MSADGroup_highvalue + is_highvalue()'s SID
# suffixes (note: includes -520 "Group Policy Creator Owners", which an
# earlier version of this file was missing).
_HIGH_VALUE_WELLKNOWN = {"S-1-5-32-544", "S-1-5-32-550", "S-1-5-32-549", "S-1-5-32-551", "S-1-5-32-548"}
_HIGH_VALUE_SUFFIXES = ("-512", "-516", "-519", "-520")

# Copied verbatim from bloodhound-python's ADUtils.WELLKNOWN_SIDS (the same
# table badldap's resolver.WELLKNOWN_SIDS uses) — see enum.ldap.acl / the
# earlier version of this file for the full rationale on why these need
# domain-prefixing (not domain-unique; BloodHound CE enforces a UNIQUE
# constraint on objectid).
_WELLKNOWN_SIDS = {
    "S-1-0": ("Null Authority", "USER"), "S-1-0-0": ("Nobody", "USER"),
    "S-1-1": ("World Authority", "USER"), "S-1-1-0": ("Everyone", "GROUP"),
    "S-1-2": ("Local Authority", "USER"), "S-1-2-0": ("Local", "GROUP"),
    "S-1-2-1": ("Console Logon", "GROUP"), "S-1-3": ("Creator Authority", "USER"),
    "S-1-3-0": ("Creator Owner", "USER"), "S-1-3-1": ("Creator Group", "USER"),
    "S-1-3-2": ("Creator Owner Server", "COMPUTER"), "S-1-3-3": ("Creator Group Server", "COMPUTER"),
    "S-1-3-4": ("Owner Rights", "GROUP"), "S-1-4": ("Non-unique Authority", "USER"),
    "S-1-5": ("NT Authority", "USER"), "S-1-5-1": ("Dialup", "GROUP"),
    "S-1-5-2": ("Network", "GROUP"), "S-1-5-3": ("Batch", "GROUP"),
    "S-1-5-4": ("Interactive", "GROUP"), "S-1-5-6": ("Service", "GROUP"),
    "S-1-5-7": ("Anonymous", "GROUP"), "S-1-5-8": ("Proxy", "GROUP"),
    "S-1-5-9": ("Enterprise Domain Controllers", "GROUP"), "S-1-5-10": ("Principal Self", "USER"),
    "S-1-5-11": ("Authenticated Users", "GROUP"), "S-1-5-12": ("Restricted Code", "GROUP"),
    "S-1-5-13": ("Terminal Server Users", "GROUP"), "S-1-5-14": ("Remote Interactive Logon", "GROUP"),
    "S-1-5-15": ("This Organization", "GROUP"), "S-1-5-17": ("IUSR", "USER"),
    "S-1-5-18": ("Local System", "USER"), "S-1-5-19": ("NT Authority", "USER"),
    "S-1-5-20": ("Network Service", "USER"), "S-1-5-80-0": ("All Services ", "GROUP"),
    "S-1-5-32-544": ("Administrators", "GROUP"), "S-1-5-32-545": ("Users", "GROUP"),
    "S-1-5-32-546": ("Guests", "GROUP"), "S-1-5-32-547": ("Power Users", "GROUP"),
    "S-1-5-32-548": ("Account Operators", "GROUP"), "S-1-5-32-549": ("Server Operators", "GROUP"),
    "S-1-5-32-550": ("Print Operators", "GROUP"), "S-1-5-32-551": ("Backup Operators", "GROUP"),
    "S-1-5-32-552": ("Replicators", "GROUP"), "S-1-5-32-554": ("Pre-Windows 2000 Compatible Access", "GROUP"),
    "S-1-5-32-555": ("Remote Desktop Users", "GROUP"), "S-1-5-32-556": ("Network Configuration Operators", "GROUP"),
    "S-1-5-32-557": ("Incoming Forest Trust Builders", "GROUP"), "S-1-5-32-558": ("Performance Monitor Users", "GROUP"),
    "S-1-5-32-559": ("Performance Log Users", "GROUP"), "S-1-5-32-560": ("Windows Authorization Access Group", "GROUP"),
    "S-1-5-32-561": ("Terminal Server License Servers", "GROUP"), "S-1-5-32-562": ("Distributed COM Users", "GROUP"),
    "S-1-5-32-568": ("IIS_IUSRS", "GROUP"), "S-1-5-32-569": ("Cryptographic Operators", "GROUP"),
    "S-1-5-32-573": ("Event Log Readers", "GROUP"), "S-1-5-32-574": ("Certificate Service DCOM Access", "GROUP"),
    "S-1-5-32-575": ("RDS Remote Access Servers", "GROUP"), "S-1-5-32-576": ("RDS Endpoint Servers", "GROUP"),
    "S-1-5-32-577": ("RDS Management Servers", "GROUP"), "S-1-5-32-578": ("Hyper-V Administrators", "GROUP"),
    "S-1-5-32-579": ("Access Control Assistance Operators", "GROUP"), "S-1-5-32-580": ("Access Control Assistance Operators", "GROUP"),
    "S-1-5-32-582": ("Storage Replica Administrators", "GROUP"),
}


def _bh_object_id(sid: str, domain_upper: str) -> str:
    if sid in _WELLKNOWN_SIDS:
        return f"{domain_upper}-{sid}"
    return sid


def _bh_principal_type(sid: str, fallback_kind: str) -> str:
    if sid in _WELLKNOWN_SIDS:
        return _WELLKNOWN_SIDS[sid][1].capitalize()
    return fallback_kind


def _bh_dt(value) -> int:
    # badldap/commons/utils.py bh_dt_convert(): -1 for "none", else a
    # clamped-to-0 unix timestamp. We don't always have a real datetime
    # (ldap3 may hand back a raw string depending on formatter coverage),
    # so this tolerates both.
    if not value:
        return -1
    if isinstance(value, datetime):
        return max(0, int(value.timestamp()))
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return -1


def _domain_sid(nodes: list[Node]) -> str:
    for n in nodes:
        sid = n.properties.get("objectSid")
        if isinstance(sid, str) and sid.count("-") >= 4:
            return sid.rsplit("-", 1)[0]
    return ""


def _object_identifier(n: Node, domain_upper: str, domain_sid: str) -> str:
    """OU/GPO/Container objects are identified by objectGUID in BloodHound's
    schema (badldap's to_bh() uses self.objectGUID.upper() for all three) —
    unlike User/Group/Computer/Domain, which are identified by SID."""
    if n.kind in (NodeKind.OU, NodeKind.GPO, NodeKind.CONTAINER):
        guid = n.properties.get("objectGUID")
        return str(guid).upper() if guid else n.id
    if n.kind == NodeKind.DOMAIN:
        return domain_sid or n.id
    raw_sid = n.properties.get("objectSid") or n.id
    return _bh_object_id(raw_sid, domain_upper)


def _dn_parent(dn: str) -> str:
    # A naive (non-escaped-comma-aware) immediate-parent split — sufficient
    # for the DNs a real AD domain actually produces; an RDN containing a
    # literal comma (escaped as "\\,") is the one case this would misparse,
    # and is rare enough in practice not to be worth a full DN parser here.
    idx = dn.find(",")
    return dn[idx + 1:] if idx != -1 else ""


def _build_child_map(all_nodes: list[Node], domain_upper: str, domain_sid: str) -> dict[str, list[dict]]:
    # badldap's lookup_dn_children(): one level of immediate children per
    # container-ish DN, computed here in one pass over everything this
    # sweep collected rather than a live per-object LDAP lookup.
    children: dict[str, list[dict]] = {}
    for n in all_nodes:
        dn = str(n.properties.get("distinguishedName") or n.id)
        parent = _dn_parent(dn).upper()
        if not parent:
            continue
        children.setdefault(parent, []).append(
            {"ObjectIdentifier": _object_identifier(n, domain_upper, domain_sid), "ObjectType": _BH_TYPE_BY_KIND.get(n.kind, "Base")}
        )
    return children


def _resolve_links(raw_gplink, gpo_dn_to_oid: dict[str, str]) -> list[dict]:
    if not raw_gplink:
        return []
    links = []
    for gpo_dn, options in _GPLINK_RE.findall(str(raw_gplink)):
        gpo_oid = gpo_dn_to_oid.get(gpo_dn.upper())
        if not gpo_oid:
            continue
        links.append({"IsEnforced": options == "2", "GUID": gpo_oid})
    return links


def _is_highvalue_group(sid: str) -> bool:
    if sid.endswith(_HIGH_VALUE_SUFFIXES):
        return True
    return sid in _HIGH_VALUE_WELLKNOWN


def _uac_bits(node: Node) -> int:
    try:
        return int(node.properties.get("userAccountControl") or 0)
    except (TypeError, ValueError):
        return 0


def _enabled(node: Node) -> bool:
    return not (_uac_bits(node) & _ACCOUNTDISABLE)


def _principal_name(node: Node, domain_upper: str) -> str:
    # badldap always uppercases the sAMAccountName half too (not just the
    # domain), e.g. aduser.py to_bh(): '%s@%s' % (sAMAccountName.upper(), domain.upper())
    sam = node.properties.get("sAMAccountName") or node.name
    sam = str(sam).rstrip("$") if node.kind == NodeKind.COMPUTER else str(sam)
    return f"{sam.upper()}@{domain_upper}"


def _computer_name(node: Node, domain_upper: str) -> str:
    dns = node.properties.get("dNSHostName")
    if dns:
        return str(dns).upper()
    return _principal_name(node, domain_upper)


def _description(node: Node) -> str:
    return str(node.properties.get("description") or node.properties.get("info") or "")


def _primary_group_sid(node: Node, domain_sid: str) -> str:
    # badldap/ldap_objects/{aduser,adcomp}.py to_bh():
    # str(objectSid).rsplit('-',1)[0] + '-' + str(primaryGroupID)
    # Always a STRING there, even when primaryGroupID wasn't collected
    # (str(None) == "None") — BloodHound CE's ingest schema has no nullable
    # variant of this field, so returning Python None/JSON null here (an
    # earlier version of this function did, whenever primaryGroupID was
    # missing) made the whole users.json file fail server-side decoding
    # with "incompatible collector", even though the other 16 users in the
    # same file were fine. Falling back to the node's own SID prefix keeps
    # this correct even on the rare node where _domain_sid() couldn't infer
    # a domain SID from any other object.
    sid_prefix = domain_sid
    if not sid_prefix:
        own_sid = node.properties.get("objectSid")
        if isinstance(own_sid, str) and own_sid.count("-") >= 4:
            sid_prefix = own_sid.rsplit("-", 1)[0]
    rid = node.properties.get("primaryGroupID")
    return f"{sid_prefix}-{rid}"


def _sid_history(node: Node) -> list[str]:
    history = node.properties.get("sIDHistory")
    if not history:
        return []
    return [str(h) for h in history] if isinstance(history, list) else [str(history)]


def _aces_for(graph: GraphStore, target_id: str, domain_upper: str) -> list[dict]:
    aces = []
    for edge in graph.edges_to(target_id, rights=_RIGHT_NAMES):
        src = graph.get_node(edge.source)
        if not src:
            continue
        raw_sid = src.properties.get("objectSid") or src.id
        aces.append(
            {
                "PrincipalSID": _bh_object_id(raw_sid, domain_upper),
                "PrincipalType": _bh_principal_type(raw_sid, src.kind),
                "RightName": edge.kind,
                "IsInherited": False,
            }
        )
    return aces


def _file(data: list[dict], type_name: str) -> dict:
    # badldap/bloodhound.py get_json_wrapper(): {"data":[...],"meta":{"methods":0,"type":...,"version":5,"count":...}}
    return {"data": data, "meta": {"methods": 0, "type": type_name, "version": 5, "count": len(data)}}


def _uncollected_section() -> dict:
    return {"Collected": False, "FailureReason": None, "Results": []}


def _build_user(n: Node, domain_upper: str, domain_sid: str, graph: GraphStore) -> dict:
    # Shape from badldap/ldap_objects/aduser.py MSADUser.to_bh().
    uac = _uac_bits(n)
    return {
        "ObjectIdentifier": n.properties.get("objectSid") or n.id,
        "PrimaryGroupSID": _primary_group_sid(n, domain_sid),
        "Aces": _aces_for(graph, n.id, domain_upper),
        "AllowedToDelegate": [],
        "SPNTargets": [],
        "HasSIDHistory": [],
        "IsDeleted": False,
        "IsACLProtected": False,
        "Properties": {
            "name": _principal_name(n, domain_upper),
            "domain": domain_upper,
            "domainsid": domain_sid,
            "distinguishedname": str(n.properties.get("distinguishedName") or n.id).upper(),
            "unconstraineddelegation": bool(uac & _TRUSTED_FOR_DELEGATION),
            "trustedtoauth": bool(uac & _TRUSTED_TO_AUTH_FOR_DELEGATION),
            "passwordnotreqd": bool(uac & _PASSWD_NOTREQD),
            "enabled": _enabled(n),
            "lastlogon": _bh_dt(n.properties.get("lastLogon")),
            "lastlogontimestamp": _bh_dt(n.properties.get("lastLogonTimestamp")),
            "pwdlastset": _bh_dt(n.properties.get("pwdLastSet")),
            "dontreqpreauth": bool(uac & _DONT_REQUIRE_PREAUTH),
            "pwdneverexpires": bool(uac & _DONT_EXPIRE_PASSWD),
            "sensitive": bool(uac & _NOT_DELEGATED),
            "serviceprincipalnames": n.properties.get("servicePrincipalName") or [],
            "hasspn": bool(n.properties.get("servicePrincipalName")),
            "displayname": None,
            "email": None,
            "title": None,
            "homedirectory": None,
            "description": _description(n),
            "userpassword": None,
            "admincount": bool(n.properties.get("adminCount")),
            "sidhistory": _sid_history(n),
            "whencreated": _bh_dt(n.properties.get("whenCreated")),
            "unixpassword": None,
            "unicodepassword": None,
            "logonscript": None,
            "samaccountname": n.properties.get("sAMAccountName") or n.name,
            "highvalue": False,
            "sfupassword": None,
        },
    }


def _build_group(n: Node, domain_upper: str, domain_sid: str, graph: GraphStore) -> dict:
    # Shape from badldap/ldap_objects/adgroup.py MSADGroup.to_bh().
    raw_sid = n.properties.get("objectSid") or n.id
    sid = _bh_object_id(raw_sid, domain_upper)
    members = []
    for member_dn in n.properties.get("member") or []:
        member_node = graph.get_node(member_dn)
        if not member_node:
            continue
        member_raw_sid = member_node.properties.get("objectSid") or member_node.id
        members.append(
            {
                "ObjectIdentifier": _bh_object_id(member_raw_sid, domain_upper),
                "ObjectType": _bh_principal_type(member_raw_sid, member_node.kind),
            }
        )
    return {
        "ObjectIdentifier": sid,
        "Aces": _aces_for(graph, n.id, domain_upper),
        "Members": members,
        "IsDeleted": False,
        "IsACLProtected": False,
        "Properties": {
            "name": _principal_name(n, domain_upper),
            "domain": domain_upper,
            "domainsid": domain_sid,
            "distinguishedname": str(n.properties.get("distinguishedName") or n.id).upper(),
            "highvalue": _is_highvalue_group(raw_sid),
            "admincount": bool(n.properties.get("adminCount")),
            "description": _description(n),
            "samaccountname": n.properties.get("sAMAccountName") or n.name,
            "whencreated": _bh_dt(n.properties.get("whenCreated")),
        },
    }


def _build_computer(n: Node, domain_upper: str, domain_sid: str, graph: GraphStore) -> dict:
    # Shape from badldap/ldap_objects/adcomp.py MSADMachine.to_bh() — this
    # object type is the one that actually broke BloodHound CE ingestion in
    # live-lab testing: missing IsACLProtected and DumpSMSAPassword
    # entirely, and PrimaryGroupSID hardcoded to null instead of computed.
    uac = _uac_bits(n)
    op = n.properties.get("operatingSystem")
    svc_pack = n.properties.get("operatingSystemServicePack")
    if op and svc_pack:
        op = f"{op} {svc_pack}"
    return {
        "ObjectIdentifier": n.properties.get("objectSid") or n.id,
        "PrimaryGroupSID": _primary_group_sid(n, domain_sid),
        "Aces": _aces_for(graph, n.id, domain_upper),
        "AllowedToDelegate": [],
        "AllowedToAct": [],
        "SPNTargets": [],
        "HasSIDHistory": [],
        "IsDeleted": False,
        "IsACLProtected": False,
        "Status": None,
        "DumpSMSAPassword": [],
        "Properties": {
            "name": _computer_name(n, domain_upper),
            "domain": domain_upper,
            "domainsid": domain_sid,
            "distinguishedname": str(n.properties.get("distinguishedName") or n.id).upper(),
            "unconstraineddelegation": bool(uac & _TRUSTED_FOR_DELEGATION),
            "enabled": _enabled(n),
            "trustedtoauth": bool(uac & _TRUSTED_TO_AUTH_FOR_DELEGATION),
            "samaccountname": n.properties.get("sAMAccountName") or n.name,
            "haslaps": bool(n.properties.get("ms-Mcs-AdmPwdExpirationTime")),
            "lastlogon": _bh_dt(n.properties.get("lastLogon")),
            "lastlogontimestamp": _bh_dt(n.properties.get("lastLogonTimestamp")),
            "whencreated": _bh_dt(n.properties.get("whenCreated")),
            "serviceprincipalnames": n.properties.get("servicePrincipalName") or [],
            "description": _description(n),
            "operatingsystem": op or "",
            "sidhistory": _sid_history(n),
            "allowedtodelegate": [],
        },
        "LocalAdmins": _uncollected_section(),
        "PSRemoteUsers": _uncollected_section(),
        "RemoteDesktopUsers": _uncollected_section(),
        "DcomUsers": _uncollected_section(),
        "Sessions": _uncollected_section(),
        "PrivilegedSessions": _uncollected_section(),
        "RegistrySessions": _uncollected_section(),
    }


def _build_domain(
    domain_node: Optional[Node], domain_upper: str, domain_sid: str, graph: GraphStore,
    children_by_parent: Optional[dict] = None, gpo_dn_to_oid: Optional[dict] = None,
) -> dict:
    # Shape from badldap/ldap_objects/adinfo.py MSADInfo.to_bh().
    children_by_parent = children_by_parent or {}
    gpo_dn_to_oid = gpo_dn_to_oid or {}
    dn = str(domain_node.properties.get("distinguishedName") or domain_node.id).upper() if domain_node else ""
    return {
        "ObjectIdentifier": domain_sid or (domain_node.id if domain_node else f"domain:{domain_upper}"),
        "Aces": _aces_for(graph, domain_node.id, domain_upper) if domain_node else [],
        "IsDeleted": False,
        "IsACLProtected": False,
        "Trusts": [],
        "ChildObjects": children_by_parent.get(dn, []),
        "GPOChanges": {
            "LocalAdmins": [],
            "RemoteDesktopUsers": [],
            "DcomUsers": [],
            "PSRemoteUsers": [],
            "AffectedComputers": [],
        },
        "Links": _resolve_links(domain_node.properties.get("_gPLink") if domain_node else None, gpo_dn_to_oid),
        "Properties": {
            "name": domain_upper,
            "domain": domain_upper,
            "domainsid": domain_sid,
            "distinguishedname": dn,
            "description": _description(domain_node) if domain_node else "",
            "functionallevel": "Unknown",
            "highvalue": True,
            "whencreated": _bh_dt(domain_node.properties.get("whenCreated")) if domain_node else -1,
        },
    }


def _build_ou(
    n: Node, domain_upper: str, domain_sid: str, graph: GraphStore,
    children_by_parent: dict, gpo_dn_to_oid: dict,
) -> dict:
    # Shape from badldap/ldap_objects/adou.py MSADOU.to_bh().
    dn = str(n.properties.get("distinguishedName") or n.id).upper()
    return {
        "ObjectIdentifier": _object_identifier(n, domain_upper, domain_sid),
        "Aces": _aces_for(graph, n.id, domain_upper),
        "Links": _resolve_links(n.properties.get("_gPLink"), gpo_dn_to_oid),
        "ChildObjects": children_by_parent.get(dn, []),
        "IsDeleted": False,
        "IsACLProtected": False,
        "GPOChanges": {
            "LocalAdmins": [],
            "RemoteDesktopUsers": [],
            "DcomUsers": [],
            "PSRemoteUsers": [],
            "AffectedComputers": [],
        },
        "Properties": {
            "name": _principal_name(n, domain_upper),
            "domain": domain_upper,
            "domainsid": domain_sid,
            "distinguishedname": dn,
            "highvalue": False,
            "whencreated": _bh_dt(n.properties.get("whenCreated")),
            "description": _description(n),
            "blocksinheritance": False,
        },
    }


def _build_gpo(n: Node, domain_upper: str, domain_sid: str, graph: GraphStore) -> dict:
    # Shape from badldap/ldap_objects/adgpo.py MSADGPO.to_bh() — note 'name'
    # here is displayName@domain, not sAMAccountName@domain like every other
    # type (GPOs have no sAMAccountName at all).
    gpc_path = n.properties.get("gPCFileSysPath")
    return {
        "ObjectIdentifier": _object_identifier(n, domain_upper, domain_sid),
        "Aces": _aces_for(graph, n.id, domain_upper),
        "IsDeleted": False,
        "IsACLProtected": False,
        "Properties": {
            "name": f"{str(n.properties.get('displayName') or n.name).upper()}@{domain_upper}",
            "domain": domain_upper,
            "domainsid": domain_sid,
            "distinguishedname": str(n.properties.get("distinguishedName") or n.id).upper(),
            "highvalue": False,
            "whencreated": _bh_dt(n.properties.get("whenCreated")),
            "description": _description(n),
            "gpcpath": str(gpc_path).upper() if gpc_path else "",
        },
    }


def _build_container(n: Node, domain_upper: str, domain_sid: str, graph: GraphStore, children_by_parent: dict) -> dict:
    # Shape from badldap/ldap_objects/adcontainer.py MSADContainer.to_bh() —
    # note 'name' here is the plain RDN, with no @domain suffix or
    # uppercasing (unlike every other type), matching the real tool exactly.
    dn = str(n.properties.get("distinguishedName") or n.id).upper()
    return {
        "ObjectIdentifier": _object_identifier(n, domain_upper, domain_sid),
        "Aces": _aces_for(graph, n.id, domain_upper),
        "IsDeleted": False,
        "IsACLProtected": False,
        "ChildObjects": children_by_parent.get(dn, []),
        "Properties": {
            "name": str(n.properties.get("name") or n.name),
            "domain": domain_upper,
            "domainsid": domain_sid,
            "distinguishedname": dn,
            "highvalue": False,
            "whencreated": _bh_dt(n.properties.get("whenCreated")),
            "description": _description(n),
        },
    }


def build_bloodhound_export(graph: GraphStore, domain: str) -> dict[str, dict]:
    domain_upper = domain.upper()
    users = graph.all_nodes(NodeKind.USER)
    groups = graph.all_nodes(NodeKind.GROUP)
    computers = graph.all_nodes(NodeKind.COMPUTER)
    ous = graph.all_nodes(NodeKind.OU)
    gpos = graph.all_nodes(NodeKind.GPO)
    containers = graph.all_nodes(NodeKind.CONTAINER)
    domain_sid = _domain_sid(users + groups + computers)

    domain_node = next(iter(graph.all_nodes(NodeKind.DOMAIN)), None)

    all_nodes = users + groups + computers + ous + gpos + containers + ([domain_node] if domain_node else [])
    children_by_parent = _build_child_map(all_nodes, domain_upper, domain_sid)
    gpo_dn_to_oid = {
        str(g.properties.get("distinguishedName") or g.id).upper(): _object_identifier(g, domain_upper, domain_sid)
        for g in gpos
    }

    return {
        "users": _file([_build_user(n, domain_upper, domain_sid, graph) for n in users], "users"),
        "groups": _file([_build_group(n, domain_upper, domain_sid, graph) for n in groups], "groups"),
        "computers": _file([_build_computer(n, domain_upper, domain_sid, graph) for n in computers], "computers"),
        "domains": _file(
            [_build_domain(domain_node, domain_upper, domain_sid, graph, children_by_parent, gpo_dn_to_oid)],
            "domains",
        ),
        "gpos": _file([_build_gpo(n, domain_upper, domain_sid, graph) for n in gpos], "gpos"),
        "ous": _file(
            [_build_ou(n, domain_upper, domain_sid, graph, children_by_parent, gpo_dn_to_oid) for n in ous], "ous"
        ),
        "containers": _file(
            [_build_container(n, domain_upper, domain_sid, graph, children_by_parent) for n in containers],
            "containers",
        ),
    }


def write_bloodhound_zip(export: dict[str, dict], output_path: str | Path) -> None:
    output_path = Path(output_path)
    with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for type_name, payload in export.items():
            zf.writestr(f"{type_name}.json", json.dumps(payload, default=str))
