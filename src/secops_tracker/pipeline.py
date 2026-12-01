import argparse
import subprocess
import sys

DAILY = [
    ["secops_tracker.scan"],
    ["secops_tracker.jira_sync", "--apply"],
    ["secops_tracker.tracker", "--apply"],
]
WEEKLY = [
    ["secops_tracker.risk_sync", "--apply"],
    ["secops_tracker.report", "--publish"],
]


def main():
    parser = argparse.ArgumentParser(description="Run the SecOps Tracker pipeline")
    parser.add_argument("--weekly", action="store_true", help="Also update the risk register and report")
    args = parser.parse_args()
    for step in DAILY + (WEEKLY if args.weekly else []):
        print(f"\n=== {' '.join(step)} ===", flush=True)
        subprocess.run([sys.executable, "-m", *step], check=True)
    print("\nPipeline complete.")


if __name__ == "__main__":
    main()