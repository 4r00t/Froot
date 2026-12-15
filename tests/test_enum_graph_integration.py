"""Regression test for a bug where enum.ldap.groups wrote MemberOf edges
keyed by member DN while enum.ldap.users/computers keyed their own nodes by
objectSid — two different ID namespaces that never matched, so every
MemberOf edge was permanently unreachable from `acl from/to --path`. Both
modules now agree on DN-as-identity; this exercises them together (mocking
only the LDAP wire client) to prove the graph they jointly produce is
actually connected, not just that each module's own id scheme is internally
consistent.
"""
from unittest.mock import patch

from froot.core.module import ModuleContext
from froot.model.graph import GraphStore
from froot.domains.ad.modules.enum.ldap_groups import LdapGroupsModule
from froot.domains.ad.modules.enum.ldap_users import LdapUsersModule
from froot.domains.ad.proto.auth import AuthContext
from froot.domains.ad.proto.ldap_client import LdapSearchResult

USER_DN = "CN=svc_sql,CN=Users,DC=lab,DC=local"
GROUP_DN = "CN=Domain Admins,CN=Users,DC=lab,DC=local"


def _ctx(graph: GraphStore) -> ModuleContext:
    auth = AuthContext(username="svc_sql", domain="lab.local", password="x")
    return ModuleContext(
        targets=["dc01"], params={}, auth=auth, store=None, graph=graph,
        audit=None, scope=None, engagement_id="E", operator="tester",
    )


def test_memberof_edge_from_groups_module_resolves_against_users_module_node():
    graph = GraphStore(":memory:")
    ctx = _ctx(graph)

    user_results = [LdapSearchResult(dn=USER_DN, attributes={"sAMAccountName": "svc_sql", "objectSid": "S-1-5-21-1"})]
    group_results = [LdapSearchResult(dn=GROUP_DN, attributes={"sAMAccountName": "Domain Admins", "member": [USER_DN]})]

    with patch("froot.domains.ad.modules.enum.ldap_users.LdapClient") as mock_users:
        mock_users.return_value.connect.return_value.search.return_value = user_results
        LdapUsersModule().run(ctx)

    with patch("froot.domains.ad.modules.enum.ldap_groups.LdapClient") as mock_groups:
        mock_groups.return_value.connect.return_value.search.return_value = group_results
        LdapGroupsModule().run(ctx)

    user_node = graph.find_node_by_name("svc_sql")
    group_node = graph.find_node_by_name("Domain Admins")

    # the IDs must actually match (both DN-keyed) ...
    assert user_node.id == USER_DN
    assert group_node.id == GROUP_DN

    # ... and the edge enum.ldap.groups wrote must be reachable by querying
    # from the exact node id enum.ldap.users produced for that same account.
    edges = graph.edges_from(user_node.id)
    assert len(edges) == 1
    assert edges[0].kind == "MemberOf"
    assert edges[0].target == group_node.id

    path = graph.shortest_path(user_node.id, group_node.id)
    assert path is not None and len(path) == 1 and path[0].kind == "MemberOf"
