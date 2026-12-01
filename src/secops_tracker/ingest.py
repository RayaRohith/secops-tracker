import json
from collections import Counter
from pathlib import Path

import yaml

from secops_tracker.models import Finding


def load_assets(path: str = "assets.yaml") -> dict:
    return yaml.safe_load(Path(path).read_text())["services"]


def parse_trivy(scan_file: Path, service: str, asset: dict) -> list[Finding]:
    data = json.loads(scan_file.read_text(encoding="utf-8"))
    findings = []
    for result in data.get("Results", []):
        for v in result.get("Vulnerabilities") or []:
            cvss = (v.get("CVSS") or {}).get("nvd", {}).get("V3Score")
            findings.append(Finding(
                service=service,
                owner=asset["owner"],
                criticality=asset["criticality"],
                internet_facing=asset["internet_facing"],
                cve_id=v["VulnerabilityID"],
                package=v["PkgName"],
                installed_version=v["InstalledVersion"],
                fixed_version=v.get("FixedVersion"),
                severity=v["Severity"],
                cvss=cvss,
            ))
    return findings


def ingest_all(scan_dir: str = "scans") -> list[Finding]:
    assets = load_assets()
    findings = []
    for service, asset in assets.items():
        scan_file = Path(scan_dir) / f"{service}.json"
        if scan_file.exists():
            findings += parse_trivy(scan_file, service, asset)
    # Keep one copy of each finding, using the fingerprint
    return list({f.fingerprint: f for f in findings}.values())


if __name__ == "__main__":
    findings = ingest_all()
    print(f"Total unique findings: {len(findings)}")
    print("By service: ", dict(Counter(f.service for f in findings)))
    print("By severity:", dict(Counter(f.severity for f in findings)))
    fixable = sum(1 for f in findings if f.fixed_version)
    print(f"Fixable (a patched version exists): {fixable}")