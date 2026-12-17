"""Deterministic offline GeoIP lookup for synthetic demonstration IPs."""

import hashlib
from typing import List, Tuple

_GEO_LOCATIONS: List[Tuple[str, float, float]] = [
    ("United States", 40.7128, -74.0060),
    ("Germany", 50.1109, 8.6821),
    ("United Kingdom", 51.5074, -0.1278),
    ("Singapore", 1.3521, 103.8198),
    ("Netherlands", 52.3676, 4.9041),
    ("Canada", 43.6532, -79.3832),
    ("Japan", 35.6762, 139.6503),
    ("Brazil", -23.5505, -46.6333),
    ("France", 48.8566, 2.3522),
    ("United Arab Emirates", 25.2048, 55.2708),
    ("Australia", -33.8688, 151.2093),
    ("India", 19.0760, 72.8777),
]


def lookup_geo(source_ip: str) -> Tuple[str, float, float]:
    """Return deterministic synthetic (country, latitude, longitude) for an IP."""
    if not source_ip or source_ip == "distributed":
        return ("Distributed (Multiple Regions)", 20.0, 0.0)

    digest = hashlib.sha256(source_ip.encode("utf-8")).digest()
    idx = int.from_bytes(digest[:2], "big") % len(_GEO_LOCATIONS)
    country, base_lat, base_lon = _GEO_LOCATIONS[idx]

    # Small deterministic jitter (+/- ~0.8 deg) so multiple IPs in one region don't overlap identically
    lat_offset = ((digest[2] / 255.0) - 0.5) * 1.6
    lon_offset = ((digest[3] / 255.0) - 0.5) * 1.6
    return (
        country,
        round(base_lat + lat_offset, 4),
        round(base_lon + lon_offset, 4),
    )
