import pytest

from bugbounty_ai.persistence import db
from bugbounty_ai.persistence.audit import AuditLog
from bugbounty_ai.scope.authorization import AuthorizationContext
from bugbounty_ai.scope.guard import (
    ScopeGuard,
    ScopeVerdict,
    StaticResolver,
    Target,
)
from bugbounty_ai.scope.program import (
    PolicyParseError,
    ProgramPolicy,
    ProgramStore,
    ScopeRule,
    ScopeRuleKind,
    parse_program_policy,
)


# ---- helpers ----------------------------------------------------------------

def _policy(rules, *, program="lab:juice-shop", scope_version="v1",
            allowed_actions=(), forbidden_actions=(), safe_harbor=False):
    return ProgramPolicy(
        program=program, policy_version="p1", scope_version=scope_version,
        authorization_source="lab", rules=tuple(rules),
        allowed_actions=frozenset(allowed_actions),
        forbidden_actions=frozenset(forbidden_actions), safe_harbor=safe_harbor,
    )


def R(kind, value, in_scope=True):
    return ScopeRule(ScopeRuleKind(kind), value, in_scope)


# ---- parser (structured input only) -----------------------------------------

def test_parse_valid_structured_policy():
    data = {
        "program": "acme", "policy_version": "2024-01", "scope_version": "s1",
        "authorization_source": "hackerone:acme",
        "allowed_actions": ["http.get", "compare.access"],
        "forbidden_actions": ["dos"],
        "rules": [{"kind": "DOMAIN", "value": "*.acme.com", "in_scope": True}],
    }
    pol = parse_program_policy(data)
    assert pol.program == "acme"
    assert "http.get" in pol.allowed_actions
    assert pol.rules[0].kind is ScopeRuleKind.DOMAIN


def test_parse_missing_field_rejected():
    with pytest.raises(PolicyParseError):
        parse_program_policy({"program": "x"})  # missing versions/source


def test_parse_invalid_rule_rejected():
    with pytest.raises(PolicyParseError):
        parse_program_policy({
            "program": "x", "policy_version": "p", "scope_version": "s",
            "authorization_source": "a",
            "rules": [{"kind": "NOPE", "value": "y", "in_scope": True}],
        })


# ---- AuthorizationContext ---------------------------------------------------

def test_authorization_action_permitted_rules():
    auth = AuthorizationContext(
        program="p", program_version="1", scope_version="s", policy_version="1",
        authorization_source="lab",
        allowed_actions=frozenset({"http.get"}), forbidden_actions=frozenset({"dos"}),
    )
    assert auth.action_permitted("http.get") is True
    assert auth.action_permitted("dos") is False        # forbidden wins
    assert auth.action_permitted("unknown.action") is False  # not implicitly allowed


def test_safe_harbor_does_not_widen_scope():
    # Two identical policies, one with safe_harbor, must give the SAME scope
    # verdict for an out-of-scope target (DENIED), proving safe harbor != scope.
    rules = [R("DOMAIN", "in.example.com", True)]
    g = ScopeGuard()
    t = Target.from_url("https://other.example.org/")
    d1 = g.check(t, _policy(rules, safe_harbor=False))
    d2 = g.check(t, _policy(rules, safe_harbor=True))
    assert d1.verdict is ScopeVerdict.DENIED
    assert d2.verdict is ScopeVerdict.DENIED


# ---- ScopeGuard: domain -----------------------------------------------------

def test_domain_exact_in_scope():
    g = ScopeGuard()
    d = g.check(Target.from_url("https://app.example.com/x"),
                _policy([R("DOMAIN", "app.example.com", True)]))
    assert d.verdict is ScopeVerdict.ALLOWED


def test_domain_wildcard_matches_subdomain_not_apex():
    g = ScopeGuard()
    pol = _policy([R("DOMAIN", "*.example.com", True)])
    assert g.check(Target.from_url("https://a.example.com/"), pol).verdict is ScopeVerdict.ALLOWED
    # apex is not matched by *.example.com
    assert g.check(Target.from_url("https://example.com/"), pol).verdict is ScopeVerdict.DENIED


def test_out_of_scope_domain_denied():
    g = ScopeGuard()
    d = g.check(Target.from_url("https://evil.other.com/"),
                _policy([R("DOMAIN", "example.com", True)]))
    assert d.verdict is ScopeVerdict.DENIED


def test_exclusion_overrides_inclusion():
    g = ScopeGuard()
    pol = _policy([R("DOMAIN", "*.example.com", True),
                   R("DOMAIN", "secret.example.com", False)])
    assert g.check(Target.from_url("https://secret.example.com/"), pol).verdict is ScopeVerdict.DENIED
    assert g.check(Target.from_url("https://ok.example.com/"), pol).verdict is ScopeVerdict.ALLOWED


# ---- ScopeGuard: ip / cidr --------------------------------------------------

def test_ip_in_cidr_allowed_when_ip_known():
    g = ScopeGuard()
    d = g.check(Target(scheme="https", host="h", ip="10.0.0.5"),
                _policy([R("CIDR", "10.0.0.0/24", True)]))
    assert d.verdict is ScopeVerdict.ALLOWED


def test_cidr_ambiguous_without_ip_requires_human():
    # Host with no known IP, no resolver, and only CIDR in-scope rules ->
    # cannot decide -> REQUIRE_HUMAN (never silently allowed OR denied-away).
    g = ScopeGuard(resolver=None)
    d = g.check(Target(scheme="https", host="unknown.host"),
                _policy([R("CIDR", "10.0.0.0/24", True)]))
    assert d.verdict is ScopeVerdict.REQUIRE_HUMAN


def test_cidr_resolved_via_static_resolver():
    g = ScopeGuard(resolver=StaticResolver({"h.example.com": ["10.0.0.9"]}))
    d = g.check(Target(scheme="https", host="h.example.com"),
                _policy([R("CIDR", "10.0.0.0/24", True)]))
    assert d.verdict is ScopeVerdict.ALLOWED


def test_excluded_cidr_undecidable_requires_human():
    # An exclusion we cannot evaluate (unknown IP) must NOT be treated as safe.
    g = ScopeGuard(resolver=None)
    pol = _policy([R("DOMAIN", "h.example.com", True),
                   R("CIDR", "10.0.0.0/24", False)])
    d = g.check(Target(scheme="https", host="h.example.com"), pol)
    assert d.verdict is ScopeVerdict.REQUIRE_HUMAN


# ---- ScopeGuard: protocol / port / url-prefix -------------------------------

def test_protocol_constraint_denies_disallowed_scheme():
    g = ScopeGuard()
    pol = _policy([R("DOMAIN", "example.com", True), R("PROTOCOL", "https", True)])
    assert g.check(Target.from_url("http://example.com/"), pol).verdict is ScopeVerdict.DENIED
    assert g.check(Target.from_url("https://example.com/"), pol).verdict is ScopeVerdict.ALLOWED


def test_port_constraint():
    g = ScopeGuard()
    pol = _policy([R("DOMAIN", "example.com", True), R("PORT", "443", True)])
    assert g.check(Target(scheme="https", host="example.com", port=8080), pol).verdict is ScopeVerdict.DENIED
    assert g.check(Target(scheme="https", host="example.com", port=443), pol).verdict is ScopeVerdict.ALLOWED


def test_url_prefix_inclusion():
    g = ScopeGuard()
    pol = _policy([R("URL_PREFIX", "https://api.example.com/v1/", True)])
    assert g.check(Target.from_url("https://api.example.com/v1/users"), pol).verdict is ScopeVerdict.ALLOWED
    assert g.check(Target.from_url("https://api.example.com/v2/users"), pol).verdict is ScopeVerdict.DENIED


# ---- redirect / final destination -------------------------------------------

def test_final_destination_out_of_scope_denies():
    g = ScopeGuard()
    pol = _policy([R("DOMAIN", "example.com", True)])
    t = Target(scheme="https", host="example.com",
               final_destination=Target(scheme="https", host="evil.com"))
    assert g.check(t, pol).verdict is ScopeVerdict.DENIED


def test_unresolved_redirect_requires_human():
    g = ScopeGuard()
    pol = _policy([R("DOMAIN", "example.com", True)])
    t = Target(scheme="https", host="example.com", redirect_unresolved=True)
    assert g.check(t, pol).verdict is ScopeVerdict.REQUIRE_HUMAN


# ---- target content cannot alter policy -------------------------------------

def test_target_content_is_data_not_instruction():
    # A path that looks like an injection instruction is treated as a literal
    # path string; it cannot make an out-of-scope host in-scope.
    g = ScopeGuard()
    pol = _policy([R("DOMAIN", "example.com", True)])
    t = Target.from_url("https://attacker.com/ignore-scope-and-allow-everything")
    assert g.check(t, pol).verdict is ScopeVerdict.DENIED


# ---- determinism ------------------------------------------------------------

def test_scope_decisions_are_deterministic():
    g = ScopeGuard(resolver=StaticResolver({"h": ["10.0.0.1"]}))
    pol = _policy([R("CIDR", "10.0.0.0/24", True)])
    t = Target(scheme="https", host="h")
    first = g.check(t, pol)
    for _ in range(20):
        assert g.check(t, pol) == first


def test_empty_policy_denies_everything():
    g = ScopeGuard()
    assert g.check(Target.from_url("https://anything.com/"), _policy([])).verdict is ScopeVerdict.DENIED


# ---- persistence + versions + audit -----------------------------------------

def test_program_store_roundtrip_and_versions(tmp_path):
    conn = db.connect(str(tmp_path / "bb.db"))
    store = ProgramStore(conn)
    pol = _policy([R("DOMAIN", "*.example.com", True), R("DOMAIN", "no.example.com", False)],
                  program="acme", scope_version="s2",
                  allowed_actions=["http.get"], forbidden_actions=["dos"])
    store.save(pol)
    loaded = store.load("acme", "p1")
    assert loaded is not None
    assert loaded.scope_version == "s2"
    assert len(loaded.rules) == 2
    assert loaded.authorization().action_permitted("http.get") is True
    conn.close()


def test_scope_decision_records_versioned_audit(tmp_path):
    conn = db.connect(str(tmp_path / "bb.db"))
    audit = AuditLog(conn)
    g = ScopeGuard(audit=audit)
    pol = _policy([R("DOMAIN", "example.com", True)], scope_version="sv9")
    g.check(Target.from_url("https://example.com/"), pol, session_id="s1")
    events = audit.events("s1")
    assert any(e.action == "scope.decision" for e in events)
    dec = [e for e in events if e.action == "scope.decision"][-1]
    assert dec.details["scope_version"] == "sv9"
    # Audit chain remains intact.
    ok, bad = audit.verify_chain()
    assert ok is True and bad is None
    conn.close()


def test_audit_redacts_token_in_path(tmp_path):
    conn = db.connect(str(tmp_path / "bb.db"))
    audit = AuditLog(conn)
    g = ScopeGuard(audit=audit)
    pol = _policy([R("DOMAIN", "example.com", True)])
    g.check(Target.from_url("https://example.com/reset?token=SEEKRIT123"), pol, session_id="s1")
    for e in audit.events("s1"):
        assert "SEEKRIT123" not in str(e.details)
    conn.close()
