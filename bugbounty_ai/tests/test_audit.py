from bugbounty_ai.core.actors import Actor
from bugbounty_ai.core.redaction import REDACTED, redact
from bugbounty_ai.persistence.audit import AuditLog


def test_chain_intact_after_appends(conn):
    log = AuditLog(conn)
    log.record(Actor.SYSTEM, "a", "s1", {"x": 1})
    log.record(Actor.HUMAN, "b", "s1", {"y": 2})
    log.record(Actor.SYSTEM, "c", "s1", {"z": 3})
    ok, bad = log.verify_chain()
    assert ok is True
    assert bad is None


def test_chain_detects_tampering(conn):
    log = AuditLog(conn)
    log.record(Actor.SYSTEM, "a", "s1", {"x": 1})
    e2 = log.record(Actor.HUMAN, "b", "s1", {"y": 2})
    log.record(Actor.SYSTEM, "c", "s1", {"z": 3})
    # Mutate a stored event's action without recomputing the chain.
    conn.execute("UPDATE audit_events SET action = 'HACKED' WHERE seq = ?", (e2.seq,))
    conn.commit()
    ok, bad = log.verify_chain()
    assert ok is False
    assert bad == e2.seq


def test_details_are_redacted_on_write(conn):
    log = AuditLog(conn)
    log.record(
        Actor.SYSTEM,
        "auth.attempt",
        "s1",
        {"password": "hunter2", "note": "Authorization: Bearer abc.def.ghi"},
    )
    events = log.events("s1")
    assert events[0].details["password"] == REDACTED
    assert "Bearer abc.def.ghi" not in events[0].details["note"]


def test_redact_nested():
    data = {"outer": {"api_key": "k", "list": [{"token": "t"}, "ok"]}}
    out = redact(data)
    assert out["outer"]["api_key"] == REDACTED
    assert out["outer"]["list"][0]["token"] == REDACTED
    assert out["outer"]["list"][1] == "ok"
