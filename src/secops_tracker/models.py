import hashlib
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