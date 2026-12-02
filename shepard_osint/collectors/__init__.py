"""Collector registry. Add a collector by importing it and adding it to ALL."""
from .base import Collector
from .bbot import Bbot
from .crtsh import CrtSh
from .derive import DeriveSelectors
from .hibp import HIBP
from .holehe import Holehe
from .image import ExifMeta, ImageMeta
from .llm_extract import LLMExtract
from .maigret import Maigret
from .page import PageFetch
from .pdl import PeopleDataLabs
from .search import BraveSearch
from .twilio import TwilioLookup
from .wayback import Wayback

ALL: dict[str, type[Collector]] = {c.name: c for c in (
    DeriveSelectors, CrtSh, Wayback, Bbot, HIBP, Holehe, Maigret, PeopleDataLabs, TwilioLookup,
    BraveSearch, PageFetch, ImageMeta, ExifMeta, LLMExtract,
)}
# Collectors that send data to an LLM provider: only loaded with `run --llm`.
LLM_COLLECTORS = {LLMExtract.name}

__all__ = ["ALL", "LLM_COLLECTORS", "Collector"]
