import datetime as dt

from froot.model.graph import Edge, GraphStore, Node, NodeKind


# -- non-JSON-serializable property values must not crash the upsert ------
# (ldap3 formats GeneralizedTime attributes like whenCreated/rootDSE's
# currentTime into datetime objects, and leaves unrecognized binary
# attributes as bytes; neither is natively JSON-serializable.)

def test_upsert_node_tolerates_datetime_property():
    g = GraphStore(":memory:")
    g.upsert_node(Node(id="dc:1", kind=NodeKind.DOMAIN, name="lab.local",
                        properties={"currentTime": dt.datetime(2026, 1, 1)}))
    node = g.get_node("dc:1")
    assert "2026-01-01" in node.properties["currentTime"]


def test_upsert_node_tolerates_bytes_property():
    g = GraphStore(":memory:")
    g.upsert_node(Node(id="user:1", kind=NodeKind.USER, name="svc_sql",
                        properties={"objectGUID": b"\x01\x02\x03\x04"}))
    node = g.get_node("user:1")
    assert node.properties["objectGUID"]  # serialized via str(bytes), didn't raise


def test_upsert_edge_tolerates_datetime_property():
    g = GraphStore(":memory:")
    g.upsert_node(Node(id="a", kind=NodeKind.USER, name="a"))
    g.upsert_node(Node(id="b", kind=NodeKind.GROUP, name="b"))
    g.upsert_edge(Edge(source="a", target="b", kind="MemberOf",
                        properties={"whenCreated": dt.datetime(2026, 1, 1)}))
    edges = g.edges_from("a")
    assert len(edges) == 1


def test_upsert_and_get_node():
    g = GraphStore(":memory:")
    g.upsert_node(Node(id="user:1", kind=NodeKind.USER, name="svc_sql", properties={"a": 1}))
    node = g.get_node("user:1")
    assert node.name == "svc_sql"
    assert node.properties["a"] == 1


def test_upsert_is_idempotent():
    g = GraphStore(":memory:")
    g.upsert_node(Node(id="user:1", kind=NodeKind.USER, name="svc_sql"))
    g.upsert_node(Node(id="user:1", kind=NodeKind.USER, name="svc_sql"))
    assert g.node_count() == 1


def test_find_node_by_name_case_insensitive():
    g = GraphStore(":memory:")
    g.upsert_node(Node(id="user:1", kind=NodeKind.USER, name="svc_sql"))
    assert g.find_node_by_name("SVC_SQL").id == "user:1"


def test_edges_from_and_to():
    g = GraphStore(":memory:")
    g.upsert_node(Node(id="user:1", kind=NodeKind.USER, name="svc_sql"))
    g.upsert_node(Node(id="group:1", kind=NodeKind.GROUP, name="DBAdmins"))
    g.upsert_edge(Edge(source="user:1", target="group:1", kind="ForceChangePassword"))

    out = g.edges_from("user:1")
    assert len(out) == 1 and out[0].kind == "ForceChangePassword"

    inc = g.edges_to("group:1")
    assert len(inc) == 1 and inc[0].source == "user:1"


def test_shortest_path_direct():
    g = GraphStore(":memory:")
    g.upsert_node(Node(id="user:1", kind=NodeKind.USER, name="svc_sql"))
    g.upsert_node(Node(id="group:1", kind=NodeKind.GROUP, name="DomainAdmins"))
    g.upsert_edge(Edge(source="user:1", target="group:1", kind="MemberOf"))
    path = g.shortest_path("user:1", "group:1")
    assert len(path) == 1 and path[0].kind == "MemberOf"


def test_shortest_path_multi_hop():
    g = GraphStore(":memory:")
    for i in range(3):
        g.upsert_node(Node(id=f"n:{i}", kind=NodeKind.USER, name=f"n{i}"))
    g.upsert_edge(Edge(source="n:0", target="n:1", kind="GenericAll"))
    g.upsert_edge(Edge(source="n:1", target="n:2", kind="MemberOf"))
    path = g.shortest_path("n:0", "n:2")
    assert [e.kind for e in path] == ["GenericAll", "MemberOf"]


def test_shortest_path_none_when_unreachable():
    g = GraphStore(":memory:")
    g.upsert_node(Node(id="n:0", kind=NodeKind.USER, name="n0"))
    g.upsert_node(Node(id="n:1", kind=NodeKind.USER, name="n1"))
    assert g.shortest_path("n:0", "n:1") is None
