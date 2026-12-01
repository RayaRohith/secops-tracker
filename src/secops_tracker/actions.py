import hashlib
from collections import defaultdict
from datetime import date
from pathlib import Path

import yaml

from secops_tracker.models import RemediationAction
from secops_tracker.prioritise import prioritise_all


def load_suppressions(path: str = "suppressions.yaml") -> list[dict]:
    """Return only suppressions that haven't expired."""
    p = Path(path)
    if not p.exists():
        return []
    entries = yaml.safe_load(p.read_text())["suppressions"]
    return [s for s in entries if s["expires"] >= date.today()]


def build_actions(priorities=("P1", "P2")):
    suppressions = load_suppressions()
    groups, suppressed = defaultdict(list), []

    for f in prioritise_all():
        if f.priority not in priorities:
            continue
        match = next((s for s in suppressions if f.package.startswith(s["package_prefix"])), None)
        if match:
            suppressed.append((f, match["id"]))
            continue
        groups[(f.service, f.cve_id)].append(f)

    actions = []
    for (service, cve), items in groups.items():
        top = min(items, key=lambda x: (x.priority, x.due_date))
        actions.append(RemediationAction(
            action_key=hashlib.sha256(f"{service}|{cve}".encode()).hexdigest()[:12],
            service=service,
            owner=top.owner,
            cve_id=cve,
            packages=sorted({x.package for x in items}),
            fixed_versions=sorted({x.fixed_version for x in items if x.fixed_version}),
            priority=top.priority,
            reason=top.reason,
            due_date=top.due_date,
            epss=max(x.epss for x in items),
            in_kev=any(x.in_kev for x in items),
        ))
    return sorted(actions, key=lambda a: (a.priority, -a.epss)), suppressed


if __name__ == "__main__":
    actions, suppressed = build_actions()
    print(f"Fix actions: {len(actions)}  |  Suppressed findings: {len(suppressed)}")
    for a in actions[:10]:
        print(f"  {a.priority} | {a.service:<13} | {a.cve_id:<16} | {len(a.packages)} pkg(s) | due {a.due_date} | {a.owner}")