import argparse

from secops_tracker.actions import build_actions
from secops_tracker.jira_client import JiraClient


def adf(lines: list[str]) -> dict:
    """Jira API v3 needs descriptions in Atlassian Document Format (ADF)."""
    return {"type": "doc", "version": 1,
            "content": [{"type": "paragraph", "content": [{"type": "text", "text": line}]} for line in lines]}


def to_fields(a, project: str) -> dict:
    fix = ", ".join(a.fixed_versions) or "no fixed version yet; raise a risk acceptance"
    return {
        "project": {"key": project},
        "issuetype": {"name": "Task"},
        "summary": f"[{a.priority}] {a.cve_id} in {a.service}",
        "description": adf([
            f"Why: {a.reason}",
            f"Service: {a.service} | Owner: {a.owner}",
            f"CVE: {a.cve_id} | EPSS: {a.epss:.2f} | CISA KEV: {'Yes' if a.in_kev else 'No'}",
            f"Affected packages: {', '.join(a.packages)}",
            f"Fix: upgrade to {fix}",
            f"Due: {a.due_date} under NorthBridge Remediation Policy v1.0",
        ]),
        "labels": ["secops-tracker", f"sec-{a.action_key}", a.priority.lower(),
                   f"owner-{a.owner}", f"svc-{a.service}"],
        "duedate": a.due_date.isoformat(),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="Create tickets (default is a dry run)")
    args = parser.parse_args()

    actions, suppressed = build_actions()
    jira = JiraClient()
    existing = jira.search(f'project = {jira.project} AND labels = "secops-tracker"', ["labels"])
    known = {label for i in existing for label in i["fields"]["labels"] if label.startswith("sec-")}
    new = [a for a in actions if f"sec-{a.action_key}" not in known]

    print(f"Actions: {len(actions)} | already in Jira: {len(actions) - len(new)} | "
          f"to create: {len(new)} | suppressed findings: {len(suppressed)}")
    for a in new:
        if args.apply:
            issue = jira.create_issue(to_fields(a, jira.project))
            print(f"  created {issue['key']}: [{a.priority}] {a.cve_id} in {a.service}")
        else:
            print(f"  would create: [{a.priority}] {a.cve_id} in {a.service} (due {a.due_date})")
    if not args.apply:
        print("\nDry run only. Re-run with --apply to create the tickets.")


if __name__ == "__main__":
    main()