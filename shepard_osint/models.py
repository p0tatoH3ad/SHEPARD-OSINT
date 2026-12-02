"""Entity types, canonicalisation, and the Hit/Result records collectors return."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import urlsplit, urlunsplit


class EntityType(str, Enum):
    PERSON = "Person"
    EMAIL = "Email"
    PHONE = "Phone"
    USERNAME = "Username"
    DOMAIN = "Domain"
    URL = "URL"
    ACCOUNT = "Account"
    ADDRESS = "Address"
    ORG = "Organization"
    IMAGE = "Image"
    BREACH = "Breach"
    QUERY = "Query"  # a web-search query; only planner/seeds create these


# How a third party relates to the principal. Recorded so that, if that person later
# consents, everything already found about them can be brought into scope.
RELATIONSHIPS = ("spouse_partner", "child", "parent", "sibling", "relative", "household",
                 "colleague", "friend", "other", "unknown")


def normalize_relationship(r: str | None) -> str:
    r = (r or "").strip().lower().replace(" ", "_").replace("-", "_")
    if r in RELATIONSHIPS:
        return r
    for words, rel in ((("spouse", "wife", "husband", "partner", "fiance"), "spouse_partner"),
                       (("son", "daughter", "child", "kid", "stepson", "stepdaughter"), "child"),
                       (("mother", "father", "parent", "mom", "dad"), "parent"),
                       (("brother", "sister", "sibling"), "sibling"),
                       (("cousin", "aunt", "uncle", "niece", "nephew", "grand", "relative", "family", "in_law"),
                        "relative"),
                       (("roommate", "housemate", "household"), "household"),
                       (("colleague", "coworker", "co_worker", "manager", "employee", "boss", "assistant"),
                        "colleague"),
                       (("friend",), "friend")):
        if any(w in r for w in words):
            return rel
    return "unknown" if not r else "other"


# Strong selectors are near-unique to one person and can be pivoted on alone.
# Everything else is weak: it needs corroboration from >=2 independent sources
# before the engine will pivot from it.
STRONG = {EntityType.EMAIL, EntityType.PHONE, EntityType.DOMAIN}

_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]")
_WS = re.compile(r"\s+")
_PHONE_EXT = re.compile(r"\s*(?:x|ext\.?|extension|#)\s*\d+\s*$", re.I)


DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
EMAIL_RE = re.compile(r"^[^@\s/\\?#]{1,64}@[^@\s/\\?#]{1,253}$")
# Conservative: what is safe to hand to a CLI tool as a positional argument.
USERNAME_RE = re.compile(r"^[a-z0-9_.][a-z0-9_.-]{0,63}$")


def canonicalize(etype: EntityType, value: str) -> str:
    """Normalise a selector so the same thing is stored once. Raises ValueError if empty/invalid."""
    v = _WS.sub(" ", _CONTROL.sub(" ", str(value))).strip()
    if etype == EntityType.EMAIL:
        v = v.lower()
    elif etype == EntityType.USERNAME:
        v = v.lower().lstrip("@")
    elif etype == EntityType.DOMAIN:
        v = v.lower().rstrip(".")
        if v.startswith("*."):
            v = v[2:]
        try:
            v = v.encode("idna").decode("ascii")
        except UnicodeError:
            pass
    elif etype == EntityType.PHONE:
        v = _PHONE_EXT.sub("", v)  # extensions identify a desk, not a line
        plus = v.startswith("+") or v.startswith("00")
        digits = re.sub(r"\D", "", v)
        if v.startswith("00"):
            digits = digits[2:]
        v = ("+" if plus else "") + digits
    elif etype in (EntityType.URL, EntityType.ACCOUNT, EntityType.IMAGE):
        try:
            parts = urlsplit(v)
        except ValueError:
            parts = None  # malformed URL (e.g. "http://[x"): keep verbatim rather than fail the task
        if parts and parts.scheme in ("http", "https"):
            netloc = parts.netloc
            userinfo, at, hostport = netloc.rpartition("@")
            hostport = hostport.lower()
            default_port = {"http": ":80", "https": ":443"}[parts.scheme]
            if hostport.endswith(default_port):
                hostport = hostport[: -len(default_port)]
            netloc = f"{userinfo}{at}{hostport}"
            v = urlunsplit((parts.scheme, netloc, parts.path.rstrip("/"), parts.query, ""))
    # PERSON, ADDRESS, ORG, BREACH, QUERY: whitespace-collapsed, case preserved.
    if not v or v in ("+",):
        raise ValueError(f"empty {etype.value} after canonicalisation")
    return v


@dataclass
class Hit:
    """One thing a collector found, linked back to the entity it was run on."""

    etype: EntityType
    value: str
    rel: str  # relationship from the input entity, e.g. HAS_ACCOUNT
    confidence: float = 0.8  # collector's confidence the hit is real and related
    source_url: str | None = None
    evidence: bytes | None = None  # raw response, stored content-addressed
    raw: dict = field(default_factory=dict)
    third_party: bool = False  # True if this is about someone other than the subject
    # For third parties: whose selector this is and how they relate to the principal. Hits for
    # the same person are grouped as one associate; nothing is collected about them further.
    belongs_to: str | None = None
    relationship: str | None = None
    # Hits found *on* this hit's entity (e.g. name/location parsed from an account page).
    # They link from this entity, not from the collector's input entity.
    children: list["Hit"] = field(default_factory=list)


@dataclass
class Result:
    """What a collector run returns. Collectors may also return a bare list of hits.

    `warnings` mark the run as partial (e.g. results truncated, many sites errored):
    the task is recorded as 'partial' and the report flags incomplete coverage.
    `stats` are recorded on the task for the coverage section of the report.
    """

    hits: list[Hit] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    # Raw captures to keep as evidence even when they produced no hits (e.g. a fetched page).
    captures: list[bytes] = field(default_factory=list)
