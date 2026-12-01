import json
from pathlib import Path

import requests

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
CACHE = Path("data")


def load_kev(refresh: bool = False) -> dict:
    """Return the CISA KEV catalogue as {cve_id: entry}, cached locally."""
    CACHE.mkdir(exist_ok=True)
    path = CACHE / "kev.json"
    if refresh or not path.exists():
        r = requests.get(KEV_URL, timeout=60)
        r.raise_for_status()
        path.write_text(r.text, encoding="utf-8")
    data = json.loads(path.read_text(encoding="utf-8"))
    return {v["cveID"]: v for v in data["vulnerabilities"]}


def load_epss(cves: list[str], refresh: bool = False) -> dict[str, float]:
    """Return {cve_id: epss_probability}, fetching only CVEs not already cached."""
    CACHE.mkdir(exist_ok=True)
    path = CACHE / "epss.json"
    cache = {} if refresh or not path.exists() else json.loads(path.read_text(encoding="utf-8"))
    missing = sorted({c for c in cves if c.startswith("CVE-") and c not in cache})
    for i in range(0, len(missing), 100):
        batch = missing[i:i + 100]
        r = requests.get(EPSS_URL, params={"cve": ",".join(batch)}, timeout=60)
        r.raise_for_status()
        for row in r.json().get("data", []):
            cache[row["cve"]] = float(row["epss"])
        for c in batch:
            cache.setdefault(c, 0.0)
    path.write_text(json.dumps(cache), encoding="utf-8")
    return cache