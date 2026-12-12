"""Policy decisions: allow rules > block rules > threat feeds."""
from dnscore.policy import PolicySnapshot, candidate_names, evaluate


def snapshot(**overrides) -> PolicySnapshot:
    base = dict(
        enabled=frozenset({"advertising", "malware", "phishing", "social"}),
        blocklist={"doubleclick.net": "advertising", "malicious-site.com": "malware", "tiktok.com": "social"},
        block_rules={"bad-actor.top": "other"},
        allow_rules=frozenset({"allowed-ads.doubleclick.net"}),
        local_zones=("lab.local", "56.168.192.in-addr.arpa"),
    )
    base.update(overrides)
    return PolicySnapshot(**base)


def test_candidate_names_walk_up_to_registrable_parent():
    assert candidate_names("a.b.example.com") == ("a.b.example.com", "b.example.com", "example.com")


def test_blocklist_matches_subdomains():
    decision = evaluate(snapshot(), "ad.doubleclick.net")
    assert decision.blocked
    assert (decision.category, decision.source, decision.severity) == ("advertising", "feed", "low")
    assert decision.matched == "doubleclick.net"


def test_allow_rule_overrides_blocklist():
    decision = evaluate(snapshot(), "allowed-ads.doubleclick.net")
    assert not decision.blocked
    assert decision.source == "policy"


def test_block_rule_uses_policy_source():
    decision = evaluate(snapshot(), "www.bad-actor.top")
    assert decision.blocked
    assert (decision.source, decision.category) == ("policy", "other")


def test_disabled_category_is_not_enforced():
    snap = snapshot(enabled=frozenset({"advertising", "malware", "phishing"}))
    assert not evaluate(snap, "tiktok.com").blocked


def test_local_zone_is_never_blocked():
    decision = evaluate(snapshot(block_rules={"lab.local": "other"}), "www.lab.local")
    assert not decision.blocked
    assert decision.matched == "local-zone"


def test_unlisted_domain_is_allowed():
    decision = evaluate(snapshot(), "github.com")
    assert not decision.blocked
    assert decision.source is None
