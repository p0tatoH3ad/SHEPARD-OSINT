"""Turn findings into risks a principal can act on, each with a concrete remediation.

Rules are deterministic and explainable: each risk names the findings that
triggered it. Only findings at or above the attribution threshold (or analyst-
confirmed) count, so a namesake's breach is not presented as the principal's.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from .db import Store

# Major US people-search brokers and their opt-out pages. Opt-out URLs move:
# confirm each before sending a principal to it.
BROKER_OPT_OUTS = [
    ("Spokeo", "https://www.spokeo.com/optout"),
    ("Whitepages", "https://www.whitepages.com/suppression-requests"),
    ("BeenVerified", "https://www.beenverified.com/app/optout/search"),
    ("Intelius / PeopleConnect (incl. TruthFinder, Instant Checkmate)", "https://suppression.peopleconnect.us/login"),
    ("Radaris", "https://radaris.com/control/privacy"),
    ("TruePeopleSearch", "https://www.truepeoplesearch.com/removal"),
    ("FastPeopleSearch", "https://www.fastpeoplesearch.com/removal"),
    ("PeopleFinders", "https://www.peoplefinders.com/opt-out"),
    ("Nuwber", "https://nuwber.com/removal/link"),
]
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
_STREET = re.compile(r"\d+\s+\w+.*\b(st|street|ave|avenue|rd|road|blvd|lane|ln|dr|drive|ct|court|way|pl|place|"
                     r"terrace|ter|cir|circle|hwy|pkwy)\b", re.I)


@dataclass
class Risk:
    severity: str
    title: str
    detail: str
    remediation: list[str]
    entities: list[str] = field(default_factory=list)


def _attributed(store: Store, threshold: float):
    labels = store.labels()
    for e in store.entities():
        verdict = labels.get(e["id"])
        if verdict in ("rejected", "namesake") or e["is_third_party"]:
            continue
        if e["is_subject"] or verdict == "confirmed" or e["confidence"] >= threshold:
            yield e


def _rels(store: Store, eid: str) -> set[str]:
    return {r["rel"] for r in store.conn.execute("SELECT rel FROM link WHERE dst=?", (eid,))}


def _raws(store: Store, eid: str, collector: str | None = None) -> list[dict]:
    out = []
    for o in store.observations(eid):
        if o["raw_json"] and (collector is None or o["collector"] == collector):
            try:
                out.append(json.loads(o["raw_json"]))
            except ValueError:
                pass
    return out


def _line_type(store: Store, eid: str) -> str | None:
    """Line type recorded by the twilio lookup on this phone (task stats), if any."""
    row = store.conn.execute("SELECT note FROM task WHERE entity_id=? AND collector='twilio' AND note IS NOT NULL",
                             (eid,)).fetchone()
    if row:
        try:
            lt = (json.loads(row["note"]).get("stats") or {}).get("line_type")
            return str(lt).lower() if lt else None
        except ValueError:
            return None
    return None


def assess_risks(store: Store, threshold: float = 0.7) -> list[Risk]:
    ents = list(_attributed(store, threshold))
    risks: list[Risk] = []
    by_type: dict[str, list] = {}
    for e in ents:
        by_type.setdefault(e["etype"], []).append(e)

    # 1. Home / street address exposure (brokers, pages, profiles)
    gps, street = [], []
    for a in by_type.get("Address", []):
        rels = _rels(store, a["id"])
        if "PHOTO_GPS" in rels:
            gps.append(a)
        elif not a["is_subject"] and (_STREET.search(a["value"]) or "BROKER_HOME_ADDRESS" in rels):
            street.append(a)
    if street:
        risks.append(Risk(
            "high", "Street address is publicly available",
            f"{len(street)} street-level address(es) attributed to the principal appear in broker or web data.",
            ["Submit opt-out requests to people-search brokers (list below); re-check in 30-60 days, as "
             "listings reappear.",
             "Consider a commercial removal service for ongoing suppression.",
             "Where eligible, use a state address-confidentiality program or a mail-forwarding address for "
             "public records (voter rolls, property, business filings)."]
            + [f"Opt out: {n} - {u}" for n, u in BROKER_OPT_OUTS],
            [a["id"] for a in street]))
    if gps:
        risks.append(Risk(
            "high", "Photos reveal GPS locations",
            f"{len(gps)} image(s) linked to the principal carry GPS coordinates in their metadata.",
            ["Remove or replace these images; re-upload with metadata stripped.",
             "Disable location tagging in the phone camera and in each app that posts photos."],
            [a["id"] for a in gps]))

    # 2. Breaches
    breaches = by_type.get("Breach", [])
    if breaches:
        pw = []
        for b in breaches:
            for r in _raws(store, b["id"]):
                classes = r.get("DataClasses") if isinstance(r.get("DataClasses"), list) else []
                if any("password" in str(c).lower() for c in classes):
                    pw.append(b)
                    break
        risks.append(Risk(
            "high" if pw else "medium", "Accounts exposed in data breaches",
            f"{len(breaches)} breach(es) include the principal's email(s); {len(pw)} exposed passwords.",
            ["Change the password on every breached service and anywhere it was reused; use a password manager.",
             "Turn on phishing-resistant MFA (passkeys or security keys) for email, banking and social accounts.",
             "Expect targeted phishing that quotes breached details."],
            [b["id"] for b in breaches]))

    # 3. Phone: public mobile number = SIM-swap / recovery attack surface
    phones = [p for p in by_type.get("Phone", []) if not p["is_subject"] or store.corroboration(p["id"]) > 0]
    mobile = [p for p in phones if _line_type(store, p["id"]) == "mobile"]
    public_phones = [p for p in phones if not p["is_subject"]]
    if mobile or public_phones:
        risks.append(Risk(
            "high" if mobile else "medium", "Phone number is discoverable",
            f"{len(public_phones)} phone number(s) found in public or broker data"
            + (f"; {len(mobile)} confirmed mobile (SIM-swap target)." if mobile else "."),
            ["Set a carrier port-out PIN / number lock and an account passcode with the mobile carrier.",
             "Remove SMS as a recovery or MFA method on important accounts; use an authenticator or passkey.",
             "Use a separate VoIP number for public-facing listings."],
            [p["id"] for p in (mobile or public_phones)]))

    # 4. Registrations (holehe): account-takeover surface
    regs = [a for a in by_type.get("Account", []) if "REGISTERED_ON" in _rels(store, a["id"])]
    if regs:
        risks.append(Risk(
            "medium", "Email is registered on many services",
            f"The principal's email(s) are registered on {len(regs)} services, each a password-reset target.",
            ["Close accounts no longer used; enable MFA on the rest.",
             "Use a private alias address for low-trust sign-ups."],
            [a["id"] for a in regs]))

    # 5. Broker profile (aggregator holds a dossier)
    broker = [e for e in ents if any(r.startswith("BROKER_") for r in _rels(store, e["id"]))]
    if broker:
        risks.append(Risk(
            "medium", "A data broker holds a profile",
            f"A people-data aggregator returned {len(broker)} attributes about the principal.",
            ["Send a data deletion / opt-out request to the aggregator (CCPA/GDPR rights where applicable).",
             "Re-run the assessment after removal to confirm."],
            [e["id"] for e in broker]))

    # 6. Profiles that publish name + location (correlation / doxxing)
    doxx = []
    for a in by_type.get("Account", []):
        rels = {n["rel"] for n in store.neighbors(a["id"], "out")}
        if "PROFILE_LOCATION" in rels and ("PROFILE_NAME" in rels or "PROFILE_LINK" in rels):
            doxx.append(a)
    if doxx:
        risks.append(Risk(
            "medium", "Public profiles combine identity and location",
            f"{len(doxx)} account(s) show the principal's name or links together with a location.",
            ["Remove or generalise location fields; separate personal and professional handles."],
            [a["id"] for a in doxx]))

    # 7. Camera serial numbers link photos across accounts
    cams = [o for o in by_type.get("Organization", []) if "CAMERA" in _rels(store, o["id"])]
    if cams:
        risks.append(Risk("low", "Camera serial numbers in photo metadata",
                          "Serial numbers let anyone link photos from different accounts to one camera.",
                          ["Strip metadata before publishing photos."], [c["id"] for c in cams]))

    # 8. Contested findings: act only after verification
    contested = [e for e in ents if (store.latest_assessment(e["id"], "skeptic") or {}).get("verdict") == "doubtful"]
    if contested:
        risks.append(Risk("info", "Some findings are contested",
                          f"The skeptic pass found plausible alternative explanations for {len(contested)} "
                          "finding(s). Verify before acting on them.",
                          ["Review with `review`, then label confirmed or namesake."],
                          [e["id"] for e in contested]))
    return sorted(risks, key=lambda r: SEVERITY_ORDER[r.severity])
