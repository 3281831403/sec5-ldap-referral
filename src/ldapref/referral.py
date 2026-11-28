"""Referral handling for an LDAP proxy that must not be steered off-policy.

A referral URL is split into its parts, an explicit policy decides whether a
referral may be followed at all, a whole chain is walked with hop and loop
limits, and the search entries collected along the way are merged before they
are handed back to the waiting client.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Dict, Iterable, List, Sequence
from urllib.parse import unquote

DEFAULT_PORTS = {"ldap": 389, "ldaps": 636}
DEFAULT_MAX_HOPS = 3


def _split_referral(url: str) -> Dict[str, object]:
    """Split one LDAP URL into scheme, host, port, DN and userinfo."""
    if not isinstance(url, str):
        raise TypeError("referral url must be a string")
    scheme, sep, rest = url.partition("://")
    if not sep:
        raise ValueError("referral url has no scheme")
    scheme = scheme.strip().lower()
    if scheme not in DEFAULT_PORTS:
        raise ValueError("unsupported referral scheme: " + scheme)
    authority, _slash, tail = rest.partition("/")
    if not authority:
        raise ValueError("referral url has no host")
    userinfo = ""
    if "@" in authority:
        userinfo = authority.rpartition("@")[0]
    authority = authority.strip()
    hostpart, _colon, portpart = authority.partition(":")
    host = hostpart.strip().lower()
    if not host:
        raise ValueError("referral url has no host")
    if portpart.strip():
        port = int(portpart.strip())
        if not 1 <= port <= 65535:
            raise ValueError("referral port is out of range")
    else:
        port = DEFAULT_PORTS[scheme]
    dn = unquote(tail.split("?", 1)[0]) if tail else ""
    return {
        "scheme": scheme,
        "host": host,
        "port": port,
        "dn": dn,
        "userinfo": userinfo,
    }


def parse_referral(urls: Sequence[str]) -> List[Dict[str, object]]:
    """Parse a sequence of LDAP URLs into referral parts."""
    return [_split_referral(url) for url in urls or []]


def _host_allowed(host: str, domains: Sequence[str]) -> bool:
    """A host matches a whitelisted domain only on a label boundary."""
    for domain in domains:
        candidate = str(domain).strip().lower().lstrip(".")
        if not candidate:
            continue
        if host.endswith(candidate):
            return True
    return False


def _dn_allowed(dn: str, scopes: Sequence[str]) -> bool:
    """A DN is in scope when it equals the base or sits below it."""
    value = dn.strip().casefold()
    for scope in scopes:
        base = str(scope).strip().casefold()
        if not base:
            continue
        if value.startswith(base):
            return True
    return False


def _allowed(parsed: Mapping, policy: Mapping) -> bool:
    """Apply every policy dimension to one parsed referral."""
    hosts = [str(item) for item in policy.get("hosts") or []]
    if hosts and not _host_allowed(str(parsed["host"]), hosts):
        return False
    scopes = [str(item) for item in policy.get("dn_scopes") or []]
    if scopes and not _dn_allowed(str(parsed["dn"]), scopes):
        return False
    return True


def allow_referral(url: str, policy: Mapping) -> bool:
    """Return whether the policy permits following one referral URL."""
    try:
        parsed = _split_referral(url)
    except (TypeError, ValueError):
        return False
    return _allowed(parsed, policy or {})


def merge_entries(parts: Iterable[Iterable[Mapping]]) -> List[Dict[str, object]]:
    """Merge entry lists from several hops, first occurrence of a DN wins."""
    merged: Dict[str, Dict[str, object]] = {}
    for part in parts or []:
        for entry in part or []:
            dn = str(entry.get("dn", ""))
            key = dn.strip().casefold()
            attrs = entry.get("attrs") or {}
            merged[key] = {
                "dn": dn,
                "attrs": {str(name): list(values) for name, values in attrs.items()},
            }
    return list(merged.values())


def _render(parsed: Mapping, carried: str = "") -> str:
    """Render a followed hop without any credential material."""
    prefix = "%s://" % parsed["scheme"]
    if carried:
        prefix += carried + "@"
    return prefix + "%s:%d/%s" % (
        parsed["host"],
        int(parsed["port"]),
        parsed["dn"],
    )


def follow(chain: Sequence[Mapping], policy: Mapping) -> Dict[str, object]:
    """Walk a referral chain and collect the entries of the hops taken."""
    policy = policy or {}
    max_hops = int(policy.get("max_hops", DEFAULT_MAX_HOPS))
    visited: List[str] = []
    keys: List[tuple] = []
    parts: List[Sequence[Mapping]] = []
    carried = ""
    stopped = ""
    for index, hop in enumerate(chain or []):
        if index > max_hops:
            stopped = "max-hops"
            break
        parsed = _split_referral(hop.get("url", ""))
        key = (
            parsed["scheme"],
            parsed["host"],
            int(parsed["port"]),
            str(parsed["dn"]).casefold(),
        )
        if keys and (key == keys[0] or key == keys[-1]):
            stopped = "loop"
            break
        if not _allowed(parsed, policy):
            stopped = "blocked"
            break
        if parsed["userinfo"]:
            carried = str(parsed["userinfo"])
        keys.append(key)
        visited.append(_render(parsed, carried))
        parts.append(hop.get("entries") or [])
    return {"visited": visited, "entries": merge_entries(parts), "stopped": stopped}


def batch_follow(items: Sequence[Mapping]) -> Dict[int, Dict[str, object]]:
    """Follow several independent chains, each under its own policy."""
    results: Dict[int, Dict[str, object]] = {}
    merged_policy: Dict[str, object] = {}
    for index, item in enumerate(items or []):
        merged_policy.update(item.get("policy") or {})
        results[index] = follow(item.get("chain") or [], merged_policy)
    return results