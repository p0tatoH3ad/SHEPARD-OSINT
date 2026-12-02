"""People Data Labs person enrichment: what data brokers hold on the principal.

Broker profiles are the main source of home-address and phone exposure, and the
thing principals most often want removed. Returns names, emails, phones,
addresses, employers and social profiles with PDL's match likelihood (1-10),
which becomes the hit confidence. Set PDL_API_KEY; charged per match
(PDL_COST_USD, default $0.10). A 404 means "no record", which is a real answer.
Fields the plan does not include come back as `true`; they are counted in a
warning, not silently dropped.
"""
from __future__ import annotations

import json
import os
from urllib.parse import urlencode

from ..models import EntityType, Hit, Result
from .base import Collector


class PeopleDataLabs(Collector):
    name = "pdl"
    consumes = {EntityType.EMAIL, EntityType.PHONE}
    allowed_hosts = {"api.peopledatalabs.com"}
    follow_redirects = False
    min_interval = 0.2
    value = 1.5
    min_likelihood = 6

    def __init__(self):
        super().__init__()
        self.cost_usd = float(os.environ.get("PDL_COST_USD", "0.10"))

    def available(self) -> tuple[bool, str]:
        return bool(os.environ.get("PDL_API_KEY")), "PDL_API_KEY not set"

    async def run(self, etype: EntityType, value: str) -> Result:
        param = "email" if etype == EntityType.EMAIL else "phone"
        url = "https://api.peopledatalabs.com/v5/person/enrich?" + urlencode(
            {param: value, "min_likelihood": self.min_likelihood, "titlecase": "true"})
        resp = await self.http_get(url, headers={"X-Api-Key": os.environ["PDL_API_KEY"],
                                                 "Accept": "application/json"})
        if resp.status == 404:
            return Result([], [], {"match": False, "cost_usd": 0.0})
        if resp.status != 200:
            raise RuntimeError(f"PDL HTTP {resp.status}: {resp.body[:200]!r}")
        body = resp.json()
        data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(data, dict):
            raise ValueError("PDL response has no data object")
        return parse_person(body, data, url)


def parse_person(body: dict, data: dict, source: str) -> Result:
    warnings: list[str] = []
    likelihood = body.get("likelihood")
    if not isinstance(likelihood, int):
        warnings.append("PDL returned no match likelihood; confidence set to 0.5")
        likelihood = 5
    conf = min(0.95, likelihood / 10)
    hits: list[Hit] = []
    gated: list[str] = []

    def lst(key):
        v = data.get(key)
        if v is True:  # field exists but this plan does not include it
            gated.append(key)
            return []
        return v if isinstance(v, list) else []

    def s(key):
        v = data.get(key)
        if v is True:
            gated.append(key)
            return None
        return v if isinstance(v, str) and v.strip() else None

    def add(etype, value, rel, c=conf, **raw):
        if value:
            hits.append(Hit(etype, value, rel, c, source, raw={"likelihood": likelihood, **raw}))

    add(EntityType.PERSON, s("full_name"), "BROKER_NAME")
    for e in lst("personal_emails"):
        add(EntityType.EMAIL, e if isinstance(e, str) else None, "BROKER_EMAIL", kind="personal")
    for e in lst("emails"):
        if isinstance(e, dict):
            add(EntityType.EMAIL, e.get("address") if isinstance(e.get("address"), str) else None,
                "BROKER_EMAIL", kind=e.get("type"))
    for ph in lst("phone_numbers"):
        add(EntityType.PHONE, ph if isinstance(ph, str) else None, "BROKER_PHONE")
    add(EntityType.PHONE, s("mobile_phone"), "BROKER_PHONE", kind="mobile")
    street = ", ".join(x for x in (s("location_street_address"), s("location_locality"), s("location_region"),
                                    s("location_postal_code")) if x)
    if s("location_street_address"):
        add(EntityType.ADDRESS, street, "BROKER_HOME_ADDRESS", kind="street")
    elif s("location_name"):
        add(EntityType.ADDRESS, s("location_name"), "BROKER_LOCATION", kind="locality")
    for a in lst("street_addresses"):
        if isinstance(a, dict) and isinstance(a.get("street_address"), str):
            full = ", ".join(str(a[k]) for k in ("street_address", "locality", "region", "postal_code")
                             if isinstance(a.get(k), str))
            add(EntityType.ADDRESS, full, "BROKER_PAST_ADDRESS", round(conf * 0.9, 3), kind="street")
    add(EntityType.ORG, s("job_company_name"), "BROKER_EMPLOYER", round(conf * 0.9, 3), title=s("job_title"))
    for p in lst("profiles"):
        if isinstance(p, dict) and isinstance(p.get("url"), str):
            url = p["url"] if p["url"].startswith("http") else "https://" + p["url"]
            add(EntityType.ACCOUNT, url, "BROKER_PROFILE", network=p.get("network"))
    if hits:
        hits[0].evidence = json.dumps(body, sort_keys=True).encode()
    if gated:
        warnings.append(f"PDL plan withholds fields: {', '.join(sorted(set(gated)))}")
    return Result(hits, warnings, {"match": True, "likelihood": likelihood})

