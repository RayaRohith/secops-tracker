from collections import Counter
from datetime import date, timedelta
from pathlib import Path

import yaml

from secops_tracker.ingest import ingest_all
from secops_tracker.models import Finding, PrioritisedFinding
from secops_tracker.threat_intel import load_epss, load_kev


def load_policy(path: str = "policy.yaml") -> dict:
    return yaml.safe_load(Path(path).read_text())


def assign_priority(f: Finding, in_kev: bool, epss: float, policy: dict) -> tuple[str, str]:
    """Apply the remediation policy. Returns (priority, plain-English reason)."""
    exposed = f.internet_facing or f.criticality == "critical"
    if in_kev and exposed:
        return "P1", "Actively exploited (CISA KEV) on an internet-facing or critical service"
    if in_kev:
        return "P2", "Actively exploited (CISA KEV)"
    if epss >= policy["epss_threshold"] and exposed:
        return "P2", f"High exploit likelihood (EPSS {epss:.0%}) on an exposed or critical service"
    if f.severity in ("CRITICAL", "HIGH") and f.fixed_version:
        return "P3", f"{f.severity.title()} severity with a fix available"
    return "P4", "Low exploitation evidence; fix in routine patching"


def prioritise_all(found_date: date | None = None) -> list[PrioritisedFinding]:
    found_date = found_date or date.today()
    policy = load_policy()
    findings = ingest_all()
    kev = load_kev()
    epss = load_epss([f.cve_id for f in findings])

    results = []
    for f in findings:
        entry = kev.get(f.cve_id)
        score = epss.get(f.cve_id, 0.0)
        priority, reason = assign_priority(f, entry is not None, score, policy)
        results.append(PrioritisedFinding(
            **f.model_dump(exclude={"fingerprint"}),
            in_kev=entry is not None,
            kev_ransomware=bool(entry and entry.get("knownRansomwareCampaignUse") == "Known"),
            epss=score,
            priority=priority,
            reason=reason,
            found_date=found_date,
            due_date=found_date + timedelta(days=policy["sla_days"][priority]),
        ))
    return sorted(results, key=lambda r: (r.priority, -r.epss))


if __name__ == "__main__":
    results = prioritise_all()
    print("Findings by priority:", dict(sorted(Counter(r.priority for r in results).items())))
    print(f"In CISA KEV: {sum(r.in_kev for r in results)} "
          f"(ransomware-linked: {sum(r.kev_ransomware for r in results)})\n")
    print("Top 10 to fix first:")
    for r in results[:10]:
        print(f"  {r.priority} | {r.service:<13} | {r.cve_id:<16} | {r.package:<12} | "
              f"EPSS {r.epss:.2f} | due {r.due_date} | owner {r.owner}")