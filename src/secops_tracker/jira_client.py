import os

import requests
from dotenv import load_dotenv

load_dotenv()


class JiraClient:
    """Small wrapper around the Jira Cloud REST API v3."""

    def __init__(self):
        self.base = os.environ["JIRA_BASE_URL"].rstrip("/")
        self.project = os.environ["JIRA_PROJECT_KEY"]
        self.session = requests.Session()
        self.session.auth = (os.environ["JIRA_EMAIL"], os.environ["JIRA_API_TOKEN"])
        self.session.headers.update({"Accept": "application/json", "Content-Type": "application/json"})

    def _request(self, method: str, path: str, **kwargs) -> dict:
        r = self.session.request(method, f"{self.base}{path}", timeout=30, **kwargs)
        if r.status_code >= 400:
            raise RuntimeError(f"Jira {method} {path} failed: {r.status_code} {r.text[:400]}")
        return r.json() if r.text else {}

    def whoami(self) -> dict:
        return self._request("GET", "/rest/api/3/myself")

    def search(self, jql: str, fields: list[str]) -> list[dict]:
        """Search with the current endpoint (/search/jql), following nextPageToken pages."""
        issues, token = [], None
        while True:
            body = {"jql": jql, "fields": fields, "maxResults": 100}
            if token:
                body["nextPageToken"] = token
            data = self._request("POST", "/rest/api/3/search/jql", json=body)
            issues += data.get("issues", [])
            token = data.get("nextPageToken")
            if not token:
                return issues

    def create_issue(self, fields: dict) -> dict:
        return self._request("POST", "/rest/api/3/issue", json={"fields": fields})

    def update_labels(self, key: str, add=(), remove=()) -> None:
        ops = [{"add": label} for label in add] + [{"remove": label} for label in remove]
        self._request("PUT", f"/rest/api/3/issue/{key}", json={"update": {"labels": ops}})

    def add_comment(self, key: str, text: str) -> None:
        body = {"type": "doc", "version": 1,
                "content": [{"type": "paragraph", "content": [{"type": "text", "text": text}]}]}
        self._request("POST", f"/rest/api/3/issue/{key}/comment", json={"body": body})
    
    def update_fields(self, key: str, fields: dict) -> None:
        self._request("PUT", f"/rest/api/3/issue/{key}", json={"fields": fields})

if __name__ == "__main__":
    me = JiraClient().whoami()
    print(f"Connected to Jira as {me['displayName']}")