import subprocess
from pathlib import Path

from secops_tracker.ingest import load_assets


def scan_all(out_dir: str = "scans") -> None:
    """Scan every service listed in assets.yaml with Trivy."""
    Path(out_dir).mkdir(exist_ok=True)
    for service, asset in load_assets().items():
        out = Path(out_dir) / f"{service}.json"
        print(f"Scanning {service} ({asset['image']})...")
        subprocess.run(["trivy", "image", "--quiet", "--format", "json", "-o", str(out), asset["image"]],
                       check=True)


if __name__ == "__main__":
    scan_all()