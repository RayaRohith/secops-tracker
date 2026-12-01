import os

import requests
from dotenv import load_dotenv

load_dotenv()


class ConfluenceClient:
    """Small wrapper around the Confluence Cloud REST API v2."""

    def __init__(self):
        self.base = os.environ["JIRA_BASE_URL"].rstrip("/") + "/wiki"
        self.space_key = os.environ["CONFLUENCE_SPACE_KEY"]
        self.session = requests.Session()
        self.session.auth = (os.environ["JIRA_EMAIL"], os.environ["JIRA_API_TOKEN"])
        self.session.headers.update({"Accept": "application/json", "Content-Type": "application/json"})

    def _request(self, method: str, path: str, **kwargs) -> dict:
        r = self.session.request(method, f"{self.base}{path}", timeout=30, **kwargs)
        if r.status_code >= 400:
            raise RuntimeError(f"Confluence {method} {path} failed: {r.status_code} {r.text[:400]}")
        return r.json() if r.text else {}

    def space_id(self) -> str:
        results = self._request("GET", "/api/v2/spaces", params={"keys": self.space_key}).get("results", [])
        if not results:
            raise RuntimeError(f"Confluence space {self.space_key} not found")
        return results[0]["id"]

    def find_page(self, space_id: str, title: str) -> dict | None:
        params = {"space-id": space_id, "title": title, "status": "current"}
        results = self._request("GET", "/api/v2/pages", params=params).get("results", [])
        return results[0] if results else None

    def publish(self, title: str, storage_html: str) -> str:
        """Create the page, or update it as a new version if it already exists. Returns the page URL."""
        sid = self.space_id()
        body = {"representation": "storage", "value": storage_html}
        page = self.find_page(sid, title)
        if page:
            result = self._request("PUT", f"/api/v2/pages/{page['id']}", json={
                "id": page["id"], "status": "current", "title": title, "body": body,
                "version": {"number": page["version"]["number"] + 1, "message": "Automated weekly update"},
            })
        else:
            result = self._request("POST", "/api/v2/pages",
                                   json={"spaceId": sid, "status": "current", "title": title, "body": body})
        return self.base + result.get("_links", {}).get("webui", "")


if __name__ == "__main__":
    print(f"Connected. Space {ConfluenceClient().space_key} has id {ConfluenceClient().space_id()}")