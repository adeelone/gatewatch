"""About 25 home cities. ASNs are private-use 32-bit numbers, not real operators."""

from __future__ import annotations

from typing import NamedTuple


class City(NamedTuple):
    name: str
    country: str
    lat: float
    lon: float


CITIES: list[City] = [
    City("New York", "US", 40.71, -74.01),
    City("Los Angeles", "US", 34.05, -118.24),
    City("Chicago", "US", 41.88, -87.63),
    City("Houston", "US", 29.76, -95.37),
    City("Seattle", "US", 47.61, -122.33),
    City("Miami", "US", 25.76, -80.19),
    City("Toronto", "CA", 43.65, -79.38),
    City("Mexico City", "MX", 19.43, -99.13),
    City("Sao Paulo", "BR", -23.55, -46.63),
    City("London", "GB", 51.51, -0.13),
    City("Paris", "FR", 48.86, 2.35),
    City("Berlin", "DE", 52.52, 13.40),
    City("Madrid", "ES", 40.42, -3.70),
    City("Stockholm", "SE", 59.33, 18.07),
    City("Lagos", "NG", 6.52, 3.38),
    City("Nairobi", "KE", -1.29, 36.82),
    City("Cairo", "EG", 30.04, 31.24),
    City("Dubai", "AE", 25.20, 55.27),
    City("Mumbai", "IN", 19.08, 72.88),
    City("Bangalore", "IN", 12.97, 77.59),
    City("Singapore", "SG", 1.35, 103.82),
    City("Tokyo", "JP", 35.68, 139.69),
    City("Seoul", "KR", 37.57, 126.98),
    City("Bucharest", "RO", 44.43, 26.10),
    City("Sydney", "AU", -33.87, 151.21),
    City("Auckland", "NZ", -36.85, 174.76),
]

# Where simulated attackers operate from (hosting providers and proxies).
ATTACKER_CITIES = [c for c in CITIES if c.country in {"RO", "NG", "BR", "IN", "SG", "DE", "GB"}]

ISP_ASN_BASE = 4_200_000_000  # + city_index * 10 + isp (0..2)
VPN_ASNS = [4_200_099_001, 4_200_099_002, 4_200_099_003, 4_200_099_004]
HOSTING_ASN_BASE = 4_200_090_000
