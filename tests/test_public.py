"""Public smoke tests for LDAP referral handling."""

from __future__ import annotations

from ldapref import allow_referral, merge_entries, parse_referral


def test_referral_userinfo_is_split_off_the_host() -> None:
    parsed = parse_referral(["ldaps://svc@b.example.com/dc=example,dc=com"])
    assert parsed == [
        {
            "scheme": "ldaps",
            "host": "b.example.com",
            "port": 636,
            "dn": "dc=example,dc=com",
            "userinfo": "svc",
        }
    ]


def test_scheme_outside_the_policy_is_rejected() -> None:
    assert allow_referral("ldaps://b.example.com/dc=example", {"schemes": ["ldap"]}) is False


def test_host_that_only_looks_like_the_whitelist_is_rejected() -> None:
    assert allow_referral("ldap://evil-example.com/dc=example", {"hosts": ["example.com"]}) is False


def test_port_outside_the_policy_is_rejected() -> None:
    assert allow_referral("ldap://b.example.com:636/dc=example", {"ports": [389]}) is False


def test_first_entry_wins_when_the_same_dn_arrives_twice() -> None:
    parts = [
        [{"dn": "dc=example", "attrs": {"cn": ["first"]}}],
        [{"dn": "DC=EXAMPLE", "attrs": {"cn": ["second"]}}],
    ]
    assert merge_entries(parts) == [{"dn": "dc=example", "attrs": {"cn": ["first"]}}]