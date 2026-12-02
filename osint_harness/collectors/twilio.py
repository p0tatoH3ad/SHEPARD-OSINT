"""Twilio Lookup v2: carrier, line type and caller-ID name for a phone number.

Line type matters for risk: a public *mobile* number is the SIM-swap and
account-recovery attack surface; VoIP numbers are easy to spoof. Caller-ID
name (CNAM, US only) shows what name the number is registered under.
Set TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN. Cost: TWILIO_COST_USD (default $0.02).
"""
from __future__ import annotations

import base64
import os
from urllib.parse import quote

from ..models import EntityType, Hit, Result
from .base import Collector


class TwilioLookup(Collector):
    name = "twilio"
    consumes = {EntityType.PHONE}
    allowed_hosts = {"lookups.twilio.com"}
    follow_redirects = False
    min_interval = 0.2
    value = 1.0

    def __init__(self):
        super().__init__()
        self.cost_usd = float(os.environ.get("TWILIO_COST_USD", "0.02"))

    def available(self) -> tuple[bool, str]:
        ok = bool(os.environ.get("TWILIO_ACCOUNT_SID") and os.environ.get("TWILIO_AUTH_TOKEN"))
        return ok, "TWILIO_ACCOUNT_SID / TWILIO_AUTH_TOKEN not set"

    def accepts(self, etype: EntityType, value: str) -> bool:
        return value.startswith("+")  # Lookup needs E.164

    async def run(self, etype: EntityType, value: str) -> Result:
        auth = base64.b64encode(
            f"{os.environ['TWILIO_ACCOUNT_SID']}:{os.environ['TWILIO_AUTH_TOKEN']}".encode()).decode()
        url = (f"https://lookups.twilio.com/v2/PhoneNumbers/{quote(value, safe='+')}"
               "?Fields=line_type_intelligence,caller_name")
        resp = await self.http_get(url, headers={"Authorization": f"Basic {auth}"})
        if resp.status == 404:
            return Result([], [f"Twilio does not recognise {value}"], {"valid": False})
        if resp.status != 200:
            raise RuntimeError(f"Twilio Lookup HTTP {resp.status}")
        return parse_lookup(resp.json(), url, resp.body)


def parse_lookup(data: dict, source: str, body: bytes | None = None) -> Result:
    if not isinstance(data, dict):
        raise ValueError("unexpected Twilio payload")
    lti = data.get("line_type_intelligence") if isinstance(data.get("line_type_intelligence"), dict) else {}
    cnam = data.get("caller_name") if isinstance(data.get("caller_name"), dict) else {}
    info = {"valid": data.get("valid"), "country": data.get("country_code"), "line_type": lti.get("type"),
            "carrier": lti.get("carrier_name")}
    warnings = []
    if data.get("valid") is False:
        warnings.append("Twilio reports the number as invalid")
    for name, block in (("line type", lti), ("caller name", cnam)):
        if block.get("error_code"):
            warnings.append(f"Twilio {name} lookup failed (error {block['error_code']})")
    if not lti:
        warnings.append("Twilio returned no line-type data")
    hits = []
    if isinstance(lti.get("carrier_name"), str) and lti["carrier_name"]:
        hits.append(Hit(EntityType.ORG, lti["carrier_name"], "PHONE_CARRIER", 0.95, source, raw=info))
    if isinstance(cnam.get("caller_name"), str) and cnam["caller_name"].strip():
        hits.append(Hit(EntityType.PERSON, cnam["caller_name"], "CALLER_ID_NAME", 0.6, source,
                        raw={**info, "caller_type": cnam.get("caller_type")}))
    if hits and body:
        hits[0].evidence = body
    return Result(hits, warnings, info)  # line_type lives in task stats even without a carrier hit
