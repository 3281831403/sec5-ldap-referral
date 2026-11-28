"""Public interface for the sec5-ldap-referral exercise."""

from .referral import (
    DEFAULT_PORTS,
    allow_referral,
    batch_follow,
    follow,
    merge_entries,
    parse_referral,
)

__all__ = [
    "parse_referral",
    "allow_referral",
    "follow",
    "merge_entries",
    "batch_follow",
    "DEFAULT_PORTS",
]