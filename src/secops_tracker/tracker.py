import argparse
from collections import Counter
from datetime import date

from secops_tracker.jira_client import JiraClient
from secops_tracker.prioritise import load_policy
from secops_tracker.sla import sla_status

FIELDS = ["summary", "status", "duedate", "labels", "resolutiondate", "statuscategorychangedate"]


def to_date(value: str | None) -> date | None:
    return date.fromisoformat(value[:10]) if value else None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="Post labels and comments to Jira")
    parser.add_argument("--as-of", help="Simulate a different date, e.g. 2026-12-10")
    args = parser.parse_args()

    today = date.fromisoformat(args.as_of) if args.as_of else date.today()
    sim = f" (simulated date {today})" if args.as_of else ""
    policy = load_policy()
    jira = JiraClient()
    issues = jira.search(f'project = {jira.project} AND labels = "secops-tracker"', FIELDS)

    counts = Counter()
    for issue in issues:
        f, key = issue["fields"], issue["key"]
        due = to_date(f.get("duedate"))
        if not due:
            continue
        done = f["status"]["statusCategory"]["key"] == "done"
        done_on = to_date(f.get("resolutiondate") or f.get("statuscategorychangedate")) if done else None
        status, days = sla_status(due, today, done, done_on, policy["at_risk_days"])
        counts[status] += 1

        labels = set(f["labels"])
        owner = next((l.removeprefix("owner-") for l in labels if l.startswith("owner-")), "owner")
        add, remove, comment = [], [], None

        if status == "At risk" and "sla-at-risk" not in labels:
            add, comment = ["sla-at-risk"], (
                f"Reminder for {owner}: due in {days} day(s) on {due}. "
                f"Please update progress or flag any blocker{sim}.")
        elif status == "Breached" and "sla-breached" not in labels:
            add, remove = ["sla-breached"], ["sla-at-risk"]
            comment = (f"SLA breached by {days} day(s). Escalated to {owner}'s manager and the "
                       f"Security lead under Remediation Policy v1.0{sim}.")
        elif (status == "Breached" and days >= policy["risk_acceptance_after_days"]
              and "risk-acceptance-required" not in labels):
            add = ["risk-acceptance-required"]
            comment = (f"Overdue {days} days. Fix immediately or submit a formal risk acceptance "
                       f"for CISO approval{sim}.")

        if add:
            print(f"  {key} | {status:<9} | {days} day(s) | {f['summary']}")
            if args.apply:
                jira.update_labels(key, add=add, remove=[r for r in remove if r in labels])
                jira.add_comment(key, comment)

    print(f"\nSLA status as of {today}: {dict(counts)}")
    if not args.apply:
        print("Dry run only. Re-run with --apply to post reminders and escalations.")


if __name__ == "__main__":
    main()