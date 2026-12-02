"""Reused in-memory synthetic API; no network access."""
import json
USERS = {"alice-token": ("alice", "user"), "bob-token": ("bob", "user"), "admin-token": ("admin", "admin")}

DOCUMENTS = {"doc-alice": {"owner": "alice", "title": "Demo Alice", "internal_note": "SYNTHETIC-INTERNAL"}, "doc-bob": {"owner": "bob", "title": "Demo Bob", "internal_note": "SYNTHETIC-INTERNAL"}}

class DemoAPI:
    def __init__(self):
        self.counts = {}

    def request(self, method, path, token=None, body=None):
        if method not in ("GET", "POST"):
            return 405, {"error": "method_not_allowed"}
        if token not in USERS:
            return 401, {"error": "unauthorized"}
        user, role = USERS[token]
        self.counts[token] = self.counts.get(token, 0) + 1
        if self.counts[token] > 5:
            return 429, {"error": "rate_limited"}
        if body is not None and len(json.dumps(body).encode("utf-8")) > 1024:
            return 413, {"error": "payload_too_large"}
        if path.startswith("/documents/") and method == "GET":
            doc = DOCUMENTS.get(path.split("/")[-1])
            if doc is None:
                return 404, {"error": "not_found"}
            if user != doc["owner"] and role != "admin":
                return 403, {"error": "forbidden"}
            return 200, {"title": doc["title"], "owner": doc["owner"]}
        if path == "/documents" and method == "POST":
            if not isinstance(body, dict) or not isinstance(body.get("title"), str) or not body["title"].strip() or set(body) - {"title"}:
                return 400, {"error": "invalid_input"}
            return 201, {"title": body["title"], "owner": user}
        if path == "/admin/audit" and method == "GET":
            if role != "admin":
                return 403, {"error": "forbidden"}
            return 200, {"events": 0}
        return 404, {"error": "not_found"}