import hashlib
from datetime import date

from pydantic import BaseModel, computed_field


class Finding(BaseModel):
    service: str
    owner: str
    criticality: str
    internet_facing: bool
    cve_id: str
    package: str
    installed_version: str
    fixed_version: str | None = None
    severity: str
    cvss: float | None = None

    @computed_field
    @property
    def fingerprint(self) -> str:
        """Stable ID so the same issue never creates two Jira tickets."""
        raw = f"{self.service}|{self.cve_id}|{self.package}|{self.installed_version}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]








class PrioritisedFinding(Finding):
    in_kev: bool = False
    kev_ransomware: bool = False
    epss: float = 0.0
    priority: str
    reason: str
    found_date: date
    due_date: date

class RemediationAction(BaseModel):
    action_key: str
    service: str
    owner: str
    cve_id: str
    packages: list[str]
    fixed_versions: list[str]
    priority: str
    reason: str
    due_date: date
    epss: float
    in_kev: bool