import argparse
import html
import os
import webbrowser
from datetime import date
from pathlib import Path

from secops_tracker.confluence_client import ConfluenceClient
from secops_tracker.metrics import collect, save_snapshot

KRI_NAMES = {
    "open_p1": "Open P1 fixes (7-day SLA)",
    "open_p2": "Open P2 fixes (14-day SLA)",
    "breached": "Fixes past deadline",
    "sla_compliance_pct": "SLA compliance (%)",
    "mttr_days": "Mean time to remediate (days)",
    "kev_exposure": "Open fixes for actively exploited CVEs (KEV)",
    "risks_above_appetite": "Risks above appetite",
    "suppressed_findings": "Approved suppressions (false positives)",
}
HIGHER_IS_BETTER = {"sla_compliance_pct"}


def trend(kri: str, value, previous: dict) -> str:
    if value is None or kri not in previous:
        return "First reading"
    diff = round(value - previous[kri], 1)
    if diff == 0:
        return "No change"
    better = (diff > 0) == (kri in HIGHER_IS_BETTER)
    return f"{'Up' if diff > 0 else 'Down'} {abs(diff):g} ({'better' if better else 'worse'})"


def build_html(m: dict, previous: dict) -> str:
    e, k = html.escape, m["kris"]
    above = [r for r in m["risks"] if r["above_appetite"]]
    parts = [
        (f"<p><strong>Reporting date:</strong> {m['as_of']} | <strong>Source:</strong> "
        "SecOps Tracker (Trivy, CISA KEV, EPSS, Jira)</p>"),
        "<h2>Headline</h2>",
        (f"<p>{k['open_p1']} P1 and {k['open_p2']} P2 fixes are open, and {k['breached']} are past their "
        f"deadline. SLA compliance is {k['sla_compliance_pct']}%. {len(above)} of {len(m['risks'])} "
        "business risks are above appetite.</p>"),
        "<h2>Key risk indicators</h2>",
        "<table><tbody><tr><th>KRI</th><th>Value</th><th>Trend vs last report</th></tr>",
    ]
    for kri, name in KRI_NAMES.items():
        value = k[kri]
        parts.append(f"<tr><td>{e(name)}</td><td>{'n/a' if value is None else value}</td>"
                     f"<td>{trend(kri, value, previous)}</td></tr>")
    parts.append("</tbody></table>")

    parts += ["<h2>Risk register</h2>",
              ("<table><tbody><tr><th>Risk</th><th>Owner</th><th>Inherent</th><th>Current</th>"
              "<th>Target</th><th>Appetite</th></tr>")]
    for r in m["risks"]:
        parts.append(f"<tr><td>{e(r['id'])}: {e(r['title'])}</td><td>{e(r['owner'])}</td>"
                     f"<td>{r['inherent']} ({r['inherent_rating']})</td>"
                     f"<td>{r['current']} ({r['current_rating']})</td><td>{r['target']}</td>"
                     f"<td>{'ABOVE' if r['above_appetite'] else 'Within'}</td></tr>")
    parts.append("</tbody></table>")

    parts.append("<h2>Overdue fixes</h2>")
    if m["overdue_items"]:
        parts.append("<table><tbody><tr><th>Ticket</th><th>Summary</th><th>Owner</th><th>Days overdue</th></tr>")
        for item in m["overdue_items"][:10]:
            parts.append(f"<tr><td>{e(item['key'])}</td><td>{e(item['summary'])}</td>"
                         f"<td>{e(item['owner'])}</td><td>{item['days']}</td></tr>")
        parts.append("</tbody></table>")
    else:
        parts.append("<p>No fixes are past their deadline.</p>")

    actions = []
    if m["overdue_by_owner"]:
        owners = ", ".join(f"{o} ({n})" for o, n in sorted(m["overdue_by_owner"].items()))
        actions.append(f"Owners with overdue fixes to confirm fix dates by Friday: {e(owners)}.")
    if above:
        actions.append("Risk owners for " + ", ".join(e(r["id"]) for r in above) +
                       " to agree additional controls or a formal risk acceptance with the CISO.")
    if not actions:
        actions.append("No escalations needed this week.")
    parts += ["<h2>Actions required</h2>", "<ul>" + "".join(f"<li>{a}</li>" for a in actions) + "</ul>"]
    return "".join(parts)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--as-of", help="Report as if on this date, e.g. 2026-12-10")
    parser.add_argument("--publish", action="store_true", help="Publish the page to Confluence")
    args = parser.parse_args()

    today = date.fromisoformat(args.as_of) if args.as_of else date.today()
    metrics = collect(today)
    previous = save_snapshot(metrics)
    body = build_html(metrics, previous)

    preview = Path("outputs/weekly_report.html")
    preview.parent.mkdir(exist_ok=True)
    preview.write_text(f"<html><body style='font-family:sans-serif'>{body}</body></html>", encoding="utf-8")
    print(f"KRIs: {metrics['kris']}")
    print(f"Preview saved to {preview}")

    if not os.getenv("CI"):
        webbrowser.open(preview.resolve().as_uri())

    if args.publish:
        year, week, _ = today.isocalendar()
        url = ConfluenceClient().publish(f"SecOps Weekly Report {year}-W{week:02d}", body)
        print(f"Published to Confluence: {url}")
    else:
        print("Preview only. Re-run with --publish to post it to Confluence.")


if __name__ == "__main__":
    main()