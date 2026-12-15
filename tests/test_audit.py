from froot.audit.logger import AuditBus, redact


def test_redact_hides_secret_values():
    out = redact({"password": "sup3r", "username": "svc_sql"})
    assert out["username"] == "svc_sql"
    assert "sup3r" not in out["password"]
    assert out["password"].startswith("<redacted:")


def test_audit_chain_links_records(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    bus = AuditBus(log_path, echo=False)
    r1 = bus.record(
        operator="tester", engagement_id="E1", module_id="enum.ldap.users", attack_ids=("T1087.002",),
        target="dc01.lab.local", params={}, scope_verdict="allowed", impact="READ_ONLY",
        result="ok", correlation_id="c1",
    )
    r2 = bus.record(
        operator="tester", engagement_id="E1", module_id="enum.ldap.groups", attack_ids=(),
        target="dc01.lab.local", params={}, scope_verdict="allowed", impact="READ_ONLY",
        result="ok", correlation_id="c2",
    )
    assert r2.prev_hash == r1.record_hash
    assert bus.verify_chain()


def test_tampering_breaks_chain(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    bus = AuditBus(log_path, echo=False)
    bus.record(
        operator="tester", engagement_id="E1", module_id="m1", attack_ids=(), target="t1",
        params={}, scope_verdict="allowed", impact="READ_ONLY", result="ok", correlation_id="c1",
    )
    # tamper with the on-disk record
    text = log_path.read_text().replace("\"result\": \"ok\"", "\"result\": \"tampered\"")
    log_path.write_text(text)
    assert AuditBus(log_path, echo=False).verify_chain() is False
