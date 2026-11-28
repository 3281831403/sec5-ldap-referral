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
    """Split one LDAP URL into scheme, host, port, DN and userinfo.

    Only ``ldap`` and ``ldaps`` are accepted. The host is always lowercased
    and never carries userinfo; the userinfo is returned as its own field.
    The DN is returned percent-decoded.
    """
    if not isinstance(url, str):
        raise TypeError("referral url must be a string")
    scheme, sep, rest = url.partition("://")
    if not sep:
        raise ValueError("referral url has no scheme")
    scheme = scheme.strip().lower()
    if scheme not in DEFAULT_PORTS:
        raise ValueError("unsupported referral scheme: " + scheme)
    authority, _slash, tail = rest.partition("/")
    authority = authority.strip()
    if not authority:
        raise ValueError("referral url has no host")
    userinfo = ""
    if "@" in authority:
        # The last "@" separates userinfo from the host:port authority.
        userinfo, _at, authority = authority.rpartition("@")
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
    # An LDAP URL may append "?attrs?scope?filter"; only the leading DN is
    # part of the referral target, and it must be percent-decoded.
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
    """A host matches a whitelisted domain only on a dot-label boundary.

    Exact equality or being a dot-separated subdomain qualifies; a mere
    string suffix such as ``notexample.com`` versus ``example.com`` does not.
    """
    host = host.strip().lower()
    for domain in domains:
        candidate = str(domain).strip().lower().lstrip(".")
        if not candidate:
            continue
        if host == candidate or host.endswith("." + candidate):
            return True
    return False


def _dn_parts(dn: str) -> List[str]:
    """Split a DN into stripped, casefolded, comma-separated RDNs."""
    return [part.strip().casefold() for part in str(dn).split(",") if part.strip()]


def _dn_allowed(dn: str, scopes: Sequence[str]) -> bool:
    """A DN is in scope when it equals the base DN or sits below it.

    Comparison runs on comma-separated RDN boundaries, so
    ``ou=people2,dc=x`` does not match the base ``ou=people,dc=x``.
    """
    value_parts = _dn_parts(dn)
    for scope in scopes:
        base_parts = _dn_parts(scope)
        if not base_parts:
            continue
        width = len(base_parts)
        if len(value_parts) >= width and value_parts[-width:] == base_parts:
            return True
    return False


def _allowed(parsed: Mapping, policy: Mapping) -> bool:
    """Apply every policy dimension to one parsed referral.

    The four dimensions are independent: any one that is configured and does
    not match rejects the referral.
    """
    schemes = [str(item).strip().lower() for item in policy.get("schemes") or []]
    if schemes and str(parsed["scheme"]).lower() not in schemes:
        return False

    hosts = [str(item) for item in policy.get("hosts") or []]
    if hosts and not _host_allowed(str(parsed["host"]), hosts):
        return False

    ports = policy.get("ports") or []
    if ports:
        allowed_ports = set()
        for item in ports:
            try:
                allowed_ports.add(int(item))
            except (TypeError, ValueError):
                continue
        if int(parsed["port"]) not in allowed_ports:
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
    """Merge entry lists from several hops, first occurrence of a DN wins.

    Deduplication keys on the whitespace-stripped, casefolded DN; insertion
    order (the arrival order of the first occurrence) is preserved.
    """
    merged: Dict[str, Dict[str, object]] = {}
    for part in parts or []:
        for entry in part or []:
            dn = str(entry.get("dn", ""))
            key = dn.strip().casefold()
            if key in merged:
                continue
            attrs = entry.get("attrs") or {}
            merged[key] = {
                "dn": dn,
                "attrs": {str(name): list(values) for name, values in attrs.items()},
            }
    return list(merged.values())


def _render(parsed: Mapping) -> str:
    """Render a followed hop as scheme://host:port/dn.

    The output never contains userinfo: credential material must not be
    forwarded across referral hops. An empty DN keeps the trailing slash.
    """
    return "%s://%s:%d/%s" % (
        parsed["scheme"],
        parsed["host"],
        int(parsed["port"]),
        parsed["dn"],
    )


def follow(chain: Sequence[Mapping], policy: Mapping) -> Dict[str, object]:
    """Walk a referral chain and collect the entries of the hops taken.

    The same policy is re-checked on every hop. The hop limit is evaluated
    before the loop check; a loop is any (scheme, host, port, DN) tuple equal
    to a previously visited hop, not merely the first or last one. Rejected
    hops neither enter the visit record nor contribute entries.
    """
    policy = policy or {}
    try:
        max_hops = int(policy.get("max_hops", DEFAULT_MAX_HOPS))
    except (TypeError, ValueError):
        max_hops = DEFAULT_MAX_HOPS
    visited: List[str] = []
    keys: List[tuple] = []
    parts: List[Sequence[Mapping]] = []
    stopped = ""
    for index, hop in enumerate(chain or []):
        # Hop limit takes precedence over every other stop condition.
        if index >= max_hops:
            stopped = "max-hops"
            break
        try:
            parsed = _split_referral(hop.get("url", ""))
        except (TypeError, ValueError):
            # A hop that cannot even be parsed can never be followed.
            stopped = "blocked"
            break
        key = (
            parsed["scheme"],
            parsed["host"],
            int(parsed["port"]),
            str(parsed["dn"]).strip().casefold(),
        )
        # Loop against the whole visited sequence, not just the endpoints.
        if key in keys:
            stopped = "loop"
            break
        if not _allowed(parsed, policy):
            stopped = "blocked"
            break
        keys.append(key)
        visited.append(_render(parsed))
        parts.append(hop.get("entries") or [])
    return {"visited": visited, "entries": merge_entries(parts), "stopped": stopped}


def batch_follow(items: Sequence[Mapping]) -> Dict[int, Dict[str, object]]:
    """Follow several independent chains, each under its own policy.

    Policies are never inherited or merged across items.
    """
    results: Dict[int, Dict[str, object]] = {}
    for index, item in enumerate(items or []):
        results[index] = follow(item.get("chain") or [], item.get("policy") or {})
    return results
