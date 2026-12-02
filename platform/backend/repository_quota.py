"""Shared GitHub scan quota keyed by the authenticated account."""
import hashlib
import json
import os
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import Request

from fastapi import HTTPException

from platform_integrations import OPENER

WINDOW_SECONDS = 60
BATCH_LIMIT = 6
INCREMENT = """
local count = redis.call('INCR', KEYS[1])
if count == 1 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
end
return count
"""


def _redis(command: list[str]):
    origin = os.getenv("KV_REST_API_URL", "").rstrip("/")
    token = os.getenv("KV_REST_API_TOKEN", "")
    if not origin and not token and os.getenv("VERCEL_ENV") != "production":
        return

    try:
        parsed = urlsplit(origin)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or not parsed.hostname.endswith(".upstash.io")
            or parsed.username or parsed.password or parsed.port
            or parsed.path or parsed.query or parsed.fragment
            or not token
        ):
            raise ValueError("Invalid quota configuration")
        request = Request(
            origin,
            data=json.dumps(command).encode("utf-8"),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            method="POST",
        )
        with OPENER.open(request, timeout=3) as response:
            payload = json.loads(response.read(4096))
        if not isinstance(payload, dict) or "result" not in payload:
            raise ValueError("Invalid quota response")
        return payload["result"]
    except (URLError, OSError, ValueError, AttributeError):
        raise HTTPException(503, "Repository scan quota is temporarily unavailable.") from None


def github_quota_ready() -> bool:
    try:
        result = _redis(["PING"])
        return result == "PONG" or (result is None and os.getenv("VERCEL_ENV") != "production")
    except HTTPException:
        return False


def limit_github_account(login: str) -> None:
    account = hashlib.sha256(login.casefold().encode("utf-8")).hexdigest()
    count = _redis(["EVAL", INCREMENT, "1", f"website:github-scan-quota:v1:{account}", str(WINDOW_SECONDS)])
    if count is None and os.getenv("VERCEL_ENV") != "production":
        return
    if type(count) is not int or count < 1:
        raise HTTPException(503, "Repository scan quota is temporarily unavailable.")

    if count > BATCH_LIMIT:
        raise HTTPException(
            429,
            "GitHub account scan quota reached. Retry in one minute.",
            headers={"Retry-After": str(WINDOW_SECONDS)},
        )
