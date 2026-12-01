import argparse
import csv
from collections import defaultdict
from pathlib import Path

from secops_tracker.jira_client import JiraClient
from secops_tracker.jira_sync import adf
from secops_tracker.prioritise import load_policy
from secops_tracker.risks import assess, load_register, risk_for_service


def risk_description(r: dict, a: dict) -> dict:
    return adf([
        f"Risk owner: {r['risk_owner']} | Treatment: {r['treatment']}",
        r["description"],
        (f"Inherent: {a['inherent']} ({a['inherent_rating']}) | Current: {a['current']} "
        f"({a['current_rating']}) | Target: {a['target']}"),
        (f"Open fix actions: {a['open_actions']} | Breached: {a['breached']} | "
        f"Above appetite: {'YES' if a['above_appetite'] else 'No'}"),
        f"Controls: {'; '.join(r['controls'])}",
        f"ISO 27001: {'; '.join(r['iso27001'])} | NIST CSF 2.0: {', '.join(r['nist_csf'])}",
        f"Next review: {r['review_date']}",
    ])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="Create or update risk epics in Jira")
    args = parser.parse_args()

    policy, register, jira = load_policy(), load_register(), JiraClient()
    tasks = jira.search(f'project = {jira.project} AND labels = "secops-tracker"',
                        ["labels", "status", "parent"])
    epics = jira.search(f'project = {jira.project} AND labels = "risk-register"', ["labels"])
    epic_key = {l.removeprefix("risk-"): e["key"] for e in epics
                for l in e["fields"]["labels"] if l.startswith("risk-R-")}

    linked, open_n, breached_n = defaultdict(list), defaultdict(int), defaultdict(int)
    for t in tasks:
        labels = t["fields"]["labels"]
        service = next((l.removeprefix("svc-") for l in labels if l.startswith("svc-")), None)
        risk = risk_for_service(service, register) if service else None
        if not risk:
            continue
        linked[risk["id"]].append(t)
        if t["fields"]["status"]["statusCategory"]["key"] != "done":
            open_n[risk["id"]] += 1
            breached_n[risk["id"]] += "sla-breached" in labels

    rows = []
    print(f"{'Risk':<6} {'Inherent':<14} {'Current':<14} {'Target':<7} {'Open':<5} {'Breached':<9} Appetite")
    for r in register:
        a = assess(r, open_n[r["id"]], breached_n[r["id"]], policy["risk_appetite_score"])
        rows.append(a)
        print(f"{a['id']:<6} {a['inherent']:>2} {a['inherent_rating']:<11} {a['current']:>2} "
              f"{a['current_rating']:<11} {a['target']:<7} {a['open_actions']:<5} {a['breached']:<9} "
              f"{'ABOVE' if a['above_appetite'] else 'within'}")

        if args.apply:
            fields = {"summary": f"{r['id']}: {r['title']}", "description": risk_description(r, a)}
            if r["id"] in epic_key:
                jira.update_fields(epic_key[r["id"]], fields)
            else:
                new = jira.create_issue({**fields, "project": {"key": jira.project},
                                         "issuetype": {"name": "Epic"},
                                         "labels": ["risk-register", f"risk-{r['id']}"]})
                epic_key[r["id"]] = new["key"]
                print(f"   created epic {new['key']} for {r['id']}")
            for t in linked[r["id"]]:
                parent = (t["fields"].get("parent") or {}).get("key")
                if parent != epic_key[r["id"]]:
                    jira.update_fields(t["key"], {"parent": {"key": epic_key[r["id"]]}})

    Path("outputs").mkdir(exist_ok=True)
    with open("outputs/risk_register.csv", "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    print("\nRisk register exported to outputs/risk_register.csv")
    if not args.apply:
        print("Dry run only. Re-run with --apply to create or update risk epics in Jira.")


if __name__ == "__main__":
    main()