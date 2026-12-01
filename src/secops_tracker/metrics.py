from collections import Counter, defaultdict
from datetime import date

import duckdb

from secops_tracker.actions import build_actions
from secops_tracker.jira_client import JiraClient
from secops_tracker.prioritise import load_policy
from secops_tracker.risks import assess, load_register, risk_for_service
from secops_tracker.sla import sla_status
from secops_tracker.tracker import FIELDS, to_date


def collect(today: date) -> dict:
    policy, register, jira = load_policy(), load_register(), JiraClient()
    actions, suppressed = build_actions()
    kev_labels = {f"sec-{a.action_key}" for a in actions if a.in_kev}
    issues = jira.search(f'project = {jira.project} AND labels = "secops-tracker"', FIELDS + ["created"])

    status_counts, open_by_priority, overdue_by_owner = Counter(), Counter(), Counter()
    open_per_risk, breached_per_risk = defaultdict(int), defaultdict(int)
    days_to_fix, overdue_items, kev_open = [], [], 0

    for issue in issues:
        f, labels = issue["fields"], set(issue["fields"]["labels"])
        due = to_date(f.get("duedate"))
        if not due:
            continue
        done = f["status"]["statusCategory"]["key"] == "done"
        done_on = to_date(f.get("resolutiondate") or f.get("statuscategorychangedate")) if done else None
        status, days = sla_status(due, today, done, done_on, policy["at_risk_days"])
        status_counts[status] += 1

        priority = next((l.upper() for l in labels if l in ("p1", "p2")), "P?")
        owner = next((l.removeprefix("owner-") for l in labels if l.startswith("owner-")), "unknown")
        service = next((l.removeprefix("svc-") for l in labels if l.startswith("svc-")), None)
        risk = risk_for_service(service, register) if service else None

        if done:
            created = to_date(f.get("created"))
            if created and done_on:
                days_to_fix.append((done_on - created).days)
            continue
        open_by_priority[priority] += 1
        kev_open += bool(labels & kev_labels)
        if risk:
            open_per_risk[risk["id"]] += 1
        if status == "Breached":
            overdue_by_owner[owner] += 1
            overdue_items.append({"key": issue["key"], "summary": f["summary"], "owner": owner, "days": days})
            if risk:
                breached_per_risk[risk["id"]] += 1

    risks = [assess(r, open_per_risk[r["id"]], breached_per_risk[r["id"]], policy["risk_appetite_score"])
             for r in register]
    total = sum(status_counts.values())
    not_late = total - status_counts["Breached"] - status_counts["Missed"]

    return {
        "as_of": today,
        "kris": {
            "open_p1": open_by_priority["P1"],
            "open_p2": open_by_priority["P2"],
            "breached": status_counts["Breached"],
            "sla_compliance_pct": round(100 * not_late / total, 1) if total else 100.0,
            "mttr_days": round(sum(days_to_fix) / len(days_to_fix), 1) if days_to_fix else None,
            "kev_exposure": kev_open,
            "risks_above_appetite": sum(r["above_appetite"] for r in risks),
            "suppressed_findings": len(suppressed),
        },
        "overdue_by_owner": dict(overdue_by_owner),
        "overdue_items": sorted(overdue_items, key=lambda x: -x["days"]),
        "risks": risks,
    }


def save_snapshot(metrics: dict, db: str = "secops.duckdb") -> dict:
    """Store today's KRIs and return the previous snapshot's values for trend comparison."""
    con = duckdb.connect(db)
    con.execute("CREATE TABLE IF NOT EXISTS kri_snapshots (snapshot_date DATE, kri VARCHAR, value DOUBLE)")
    con.execute("DELETE FROM kri_snapshots WHERE snapshot_date = ?", [metrics["as_of"]])
    for kri, value in metrics["kris"].items():
        if value is not None:
            con.execute("INSERT INTO kri_snapshots VALUES (?, ?, ?)", [metrics["as_of"], kri, float(value)])
    previous = dict(con.execute(
        "SELECT kri, value FROM kri_snapshots WHERE snapshot_date = "
        "(SELECT max(snapshot_date) FROM kri_snapshots WHERE snapshot_date < ?)",
        [metrics["as_of"]]).fetchall())
    con.close()
    return previous