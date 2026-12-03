"""Identity resolution: P(this entity belongs to the principal), with reasons.

The single biggest failure in person-centred OSINT is the namesake: an account
that matches a handle or a name but belongs to someone else. A confidence that
is just multiplied down the chain cannot tell them apart. The resolver instead
scores each entity from concrete evidence features and combines them in
log-odds space:

    logit(P) = bias + sum(weight_i * feature_i)

Weights start as hand-set defaults (config.DEFAULT_WEIGHTS) and are refit from
analyst labels by `python -m shepard_osint tune`. Every score stores its feature
values and per-feature contributions, so the report can say *why*.

Seeds score 1.0. Analyst labels override: confirmed 0.99, rejected/namesake 0.01.
"""
from __future__ import annotations

import json
import math
import re
import unicodedata

from .db import Store
from .models import EntityType

MAX_IMAGE_SHARERS = 5
LABEL_SCORE = {"confirmed": 0.99, "rejected": 0.01, "namesake": 0.01}
LLM_BUCKETS = {"strong_against": -2.0, "against": -1.0, "neutral": 0.0, "for": 1.0, "strong_for": 2.0}
_HONORIFICS = {"mr", "mrs", "ms", "miss", "dr", "prof", "sir", "jr", "sr", "ii", "iii"}
_COMMON_HANDLES = {"admin", "info", "test", "user", "contact", "support", "hello", "mail", "office",
                   "john", "jane", "mike", "david", "chris", "alex", "sam", "james", "anna", "maria"}


def sigmoid(x: float) -> float:
    if x >= 0:
        return 1 / (1 + math.exp(-x))
    z = math.exp(x)
    return z / (1 + z)


def logit(p: float) -> float:
    p = min(max(p, 0.01), 0.99)
    return math.log(p / (1 - p))


def name_tokens(s: str) -> list[str]:
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode().lower()
    return [t for t in re.findall(r"[a-z]+", s) if len(t) >= 2 and t not in _HONORIFICS]


def name_evidence(principal: str, names: list[str]) -> tuple[float, float]:
    """(match, mismatch). match 1 = full name agrees, 0.5 = surname only.
    mismatch 1 = a multi-word name that shares no token with the principal's."""
    p = name_tokens(principal)
    if not p:
        return 0.0, 0.0
    best, mismatch = 0.0, False
    for n in names:
        t = name_tokens(n)
        if not t:
            continue
        if set(p) <= set(t) or (len(t) >= 2 and set(t) <= set(p)):
            best = 1.0 if len(p) >= 2 else max(best, 0.5)  # a one-word name is only a partial match
        elif p[-1] in t:
            best = max(best, 0.5)
        elif len(t) >= 2 and not set(p) & set(t):
            mismatch = True
    return best, 1.0 if (mismatch and best == 0) else 0.0


def username_rarity(u: str) -> float:
    """0 (shared by many people) .. 1 (probably unique). A crude, explainable proxy."""
    core = re.sub(r"[^a-z0-9]", "", u.lower())
    if len(core) <= 4 or core in _COMMON_HANDLES:
        return 0.0
    score = min(len(core), 14) / 14
    if re.search(r"\d", core) and re.search(r"[a-z]", core):
        score += 0.2
    if re.fullmatch(r"[a-z]+", core) and len(core) <= 7:
        score -= 0.2  # short dictionary-like words
    return min(max(score, 0.0), 1.0)


def _place_tokens(s: str) -> set[str]:
    return {t for t in name_tokens(s) if len(t) >= 4}


class Resolver:
    def __init__(self, store: Store, weights: dict[str, float]):
        self.store, self.weights = store, weights
        eng = store.engagement()
        self.principal = eng["principal_name"] if eng else ""
        self._anchor_ids: set[str] | None = None

    def refresh_anchors(self) -> None:
        self._anchor_ids = {a["id"] for a in self.store.anchors()}

    @property
    def anchor_ids(self) -> set[str]:
        if self._anchor_ids is None:
            self.refresh_anchors()
        return self._anchor_ids

    # ---- features -------------------------------------------------------
    def features(self, ent) -> dict[str, float]:
        st, eid, etype = self.store, ent["id"], ent["etype"]
        f: dict[str, float] = {"prior_logit": logit(ent["prior"] or 0.01)}
        obs = st.observations(eid)
        collectors = {o["collector"] for o in obs}
        f["sources"] = float(min(max(len(collectors) - 1, 0), 3))
        parents = st.neighbors(eid, "in")
        trusted = {p["id"] for p in parents if p["confidence"] >= 0.7 and not p["is_third_party"]}
        f["paths"] = float(min(max(len(trusted) - 1, 0), 3))
        children = st.neighbors(eid, "out")
        f["backlink_to_subject"] = 1.0 if any(c["id"] in self.anchor_ids for c in children) else 0.0

        names = [c["value"] for c in children if c["rel"] == "PROFILE_NAME"]
        if etype == EntityType.PERSON.value:
            names.append(ent["value"])
        f["name_match"], f["name_mismatch"] = name_evidence(self.principal, names)

        places = [c["value"] for c in children if c["rel"] == "PROFILE_LOCATION"]
        anchor_places = set()
        for a in st.anchors():
            if a["etype"] == EntityType.ADDRESS.value and a["id"] != eid:
                anchor_places |= _place_tokens(a["value"])
        f["location_match"] = 1.0 if anchor_places and any(_place_tokens(p) & anchor_places for p in places) else 0.0

        handles = [ent["value"]] if etype == EntityType.USERNAME.value else (
            [p["value"] for p in parents if p["etype"] == EntityType.USERNAME.value]
            if etype == EntityType.ACCOUNT.value else [])
        f["username_rarity"] = (max(username_rarity(h) for h in handles) - 0.5) if handles else 0.0

        raws = []
        for o in obs:
            if o["raw_json"]:
                try:
                    raws.append(json.loads(o["raw_json"]))
                except ValueError:
                    pass
        f["similar_match"] = 1.0 if raws and all(r.get("is_similar") for r in raws) else 0.0
        f["site_unreliable"] = 1.0 if raws and all(r.get("site_unreliable") for r in raws) else 0.0
        f["same_image"] = 1.0 if self._shares_image(eid, children) else 0.0

        from .faces import feature as face_feature, similarity_for
        f["face_match"] = face_feature(similarity_for(st, ent))  # only ever positive: a non-match proves nothing

        verdict = st.latest_assessment(eid, "resolver")
        f["llm_adjudication"] = LLM_BUCKETS.get((verdict or {}).get("verdict", "neutral"), 0.0)
        doubt = st.latest_assessment(eid, "skeptic")
        f["skeptic_doubt"] = 1.0 if (doubt or {}).get("verdict") == "doubtful" else 0.0
        return f

    def _shares_image(self, eid: str, children) -> bool:
        """Account -> image URL -> content hash <- other image URL <- anchored/strong account."""
        for img in children:
            if img["etype"] != EntityType.IMAGE.value or img["value"].startswith(("sha256:", "dhash:")):
                continue
            for content in self.store.neighbors(img["id"], "out"):
                if not content["value"].startswith(("sha256:", "dhash:")):
                    continue
                users = self.store.neighbors(content["id"], "in")
                if len(users) > MAX_IMAGE_SHARERS:
                    continue  # a default/placeholder avatar, shared by unrelated accounts
                for other_img in users:
                    if other_img["id"] == img["id"]:
                        continue
                    for owner in self.store.neighbors(other_img["id"], "in"):
                        if owner["id"] != eid and not owner["is_third_party"] and (
                                owner["id"] in self.anchor_ids or owner["confidence"] >= 0.9):
                            return True
        return False

    # ---- scoring ----------------------------------------------------------
    def score(self, eid: str) -> float:
        ent = self.store.entity(eid)
        if ent["is_subject"]:
            self.store.set_score(eid, 1.0, {"seed": True})
            return 1.0
        verdict = self.store.label(eid)
        ent = self._rederive(ent, verdict)
        x = self.features(ent)
        contrib = {k: round(self.weights.get(k, 0.0) * v, 4) for k, v in x.items() if v}
        z = self.weights.get("bias", 0.0) + sum(contrib.values())
        p = round(sigmoid(z), 4)
        if verdict in LABEL_SCORE:
            p = LABEL_SCORE[verdict]
        self.store.set_score(eid, p, {"x": x, "contrib": contrib, "label": verdict})
        return p

    def _rederive(self, ent, verdict):
        """Recompute prior and depth from the parents' *current* state, so a parent that is
        later rejected, labelled a namesake or downgraded by the skeptic drags its children
        down with it (priors are not frozen at ingest time). If every parent is now excluded,
        the child is someone else's data too: it becomes third-party."""
        parents = self.store.in_links(ent["id"])
        if not parents:
            return ent
        prior = round(max(p["confidence"] * p["hit_confidence"] for p in parents), 4)
        depth = min(p["depth"] for p in parents) + 1
        excluded = all(p["is_third_party"] or p["verdict"] in ("rejected", "namesake") for p in parents)
        third = True if (excluded and verdict != "confirmed" and not ent["is_third_party"]) else None
        if prior != ent["prior"] or depth != ent["depth"] or third:
            self.store.set_derived(ent["id"], prior, depth, third)
            ent = self.store.entity(ent["id"])
        return ent

    def rescore_all(self, passes: int = 2) -> int:
        """Score every entity, shallowest first; repeat so evidence propagates across the graph."""
        changed = 0
        for _ in range(passes):
            self.refresh_anchors()
            ents = self.store.conn.execute(
                "SELECT id, confidence FROM entity WHERE merged_into IS NULL ORDER BY depth, first_seen").fetchall()
            for e in ents:
                if abs(self.score(e["id"]) - e["confidence"]) > 1e-4:
                    changed += 1
        self.store.conn.commit()
        return changed


def explain(features_json: str | None, top: int = 4) -> str:
    """Human-readable top reasons from a stored score, e.g. 'name match +1.50, backlink +2.50'."""
    if not features_json:
        return ""
    data = json.loads(features_json)
    if data.get("seed"):
        return "seed"
    if data.get("label") in LABEL_SCORE:
        return f"analyst: {data['label']}"
    contrib = sorted((data.get("contrib") or {}).items(), key=lambda kv: -abs(kv[1]))
    return ", ".join(f"{k.replace('_', ' ')} {v:+.2f}" for k, v in contrib[:top])
