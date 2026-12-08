"""Brand claim detection and claimed-brand vs destination-domain consistency checks."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .domains import ParsedUrl, osa_distance, registered_domain_of

BRANDS_FILE = Path(__file__).resolve().parent.parent / "data" / "brands.json"


@dataclass(frozen=True)
class Brand:
    name: str
    aliases: tuple[str, ...]
    tokens: tuple[str, ...]
    official_domains: tuple[str, ...]
    official_tlds: tuple[str, ...]

    def owns(self, host_or_domain: str) -> bool:
        host = host_or_domain.lower().rstrip(".")
        reg = registered_domain_of(host)
        for d in self.official_domains:
            if host == d or host.endswith("." + d) or reg == d:
                return True
        return any(host.endswith("." + t) or host == t for t in self.official_tlds)


@lru_cache(maxsize=1)
def load_brands() -> tuple[Brand, ...]:
    data = json.loads(BRANDS_FILE.read_text(encoding="utf-8"))
    return tuple(
        Brand(
            name=b["name"],
            aliases=tuple(a.lower() for a in b.get("aliases", [])),
            tokens=tuple(t.lower() for t in b.get("tokens", [])),
            official_domains=tuple(d.lower() for d in b.get("official_domains", [])),
            official_tlds=tuple(t.lower() for t in b.get("official_tlds", [])),
        )
        for b in data["brands"]
    )


def brands_claimed_in_text(text: str) -> list[Brand]:
    """Brands named in message text (whole-word alias match)."""
    low = text.lower()
    hits: list[Brand] = []
    for brand in load_brands():
        for alias in brand.aliases:
            if re.search(r"(?<![a-z0-9])" + re.escape(alias) + r"(?![a-z0-9])", low):
                hits.append(brand)
                break
    return hits


def official_brand_for(parsed: ParsedUrl) -> Brand | None:
    if not parsed.valid or parsed.is_ip:
        return None
    for brand in load_brands():
        if brand.owns(parsed.host):
            return brand
    return None


@dataclass
class LookalikeHit:
    brand: Brand
    kind: str  # "token" | "typosquat"
    detail: str


def lookalike_brand_in_url(parsed: ParsedUrl) -> LookalikeHit | None:
    """Brand name embedded in, or typo-squatted by, a host that the brand does not own."""
    if not parsed.valid or parsed.is_ip or official_brand_for(parsed):
        return None
    labels = [l for l in re.split(r"[.\-]", f"{parsed.subdomain}.{parsed.domain}".lower()) if l]
    joined = parsed.domain.lower() + "." + parsed.subdomain.lower()
    path_low = parsed.path.lower()
    for brand in load_brands():
        for token in brand.tokens:
            # Short tokens (sbi, pnb, jio) must be whole labels; longer ones may appear inside a label.
            if (len(token) <= 4 and token in labels) or (len(token) > 4 and token in joined):
                return LookalikeHit(brand, "token", f"'{token}' appears in host {parsed.host}")
        for official in brand.official_domains:
            off_label = official.split(".")[0]
            if len(off_label) >= 5 and parsed.domain and parsed.domain != off_label:
                if osa_distance(parsed.domain.lower(), off_label) == 1:
                    return LookalikeHit(brand, "typosquat", f"{parsed.domain} is one character away from {off_label}")
        for token in brand.tokens:
            if len(token) > 4 and f"/{token}" in path_low:
                return LookalikeHit(brand, "token", f"'{token}' appears in the URL path on {parsed.host}")
    return None
