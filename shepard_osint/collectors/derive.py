"""Offline selector derivation: split emails into a username candidate and a domain.

The email's domain is recorded as third-party by default: a work address points
at the employer's domain, which the principal's consent does not cover. If the
principal owns the domain (e.g. a personal vanity domain), seed it explicitly;
seeding marks it as the subject's and it will then be pivoted.
"""
from __future__ import annotations

from ..models import EntityType, Hit
from .base import Collector

FREEMAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com",
    "icloud.com", "me.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "yandex.com",
    "mail.com", "zoho.com", "fastmail.com",
}


class DeriveSelectors(Collector):
    name = "derive"
    consumes = {EntityType.EMAIL}
    min_interval = 0.0
    acts_on_unverified = True  # offline string splitting; unverified status passes to its outputs

    async def run(self, etype: EntityType, value: str) -> list[Hit]:
        local, _, domain = value.partition("@")
        hits: list[Hit] = []
        base = local.split("+", 1)[0]
        if len(base) >= 4:
            # Weak: people reuse handles, but so do strangers. Needs corroboration.
            hits.append(Hit(EntityType.USERNAME, base, "EMAIL_LOCALPART", confidence=0.5))
        if domain and domain not in FREEMAIL:
            hits.append(Hit(EntityType.DOMAIN, domain, "EMAIL_DOMAIN", confidence=0.6, third_party=True))
        return hits
