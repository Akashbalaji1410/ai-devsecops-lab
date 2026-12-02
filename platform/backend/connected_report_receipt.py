"""Authenticate connected scan results without retaining repository findings."""
import hashlib
import hmac
import json
import time

from fastapi import HTTPException

from main import signing_key

TTL = 3600


def _signature(result: dict, expires: int) -> str:
    payload = json.dumps([expires, result], sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(signing_key(), b"github-report-v1\0" + payload, hashlib.sha256).hexdigest()


def attach_receipt(result: dict) -> dict:
    expires = int(time.time()) + TTL
    return {**result, "report_proof": f"{expires}.{_signature(result, expires)}"}


def verified_batch(batch: dict, login: str) -> dict:
    result = {key: value for key, value in batch.items() if key != "report_proof"}
    proof = batch.get("report_proof")
    if not isinstance(proof, str) or len(proof) != 75 or proof[10] != "." or not proof[:10].isascii() or not proof[:10].isdecimal():
        raise HTTPException(403, "Valid repository report proof required.")
    expires = int(proof[:10])
    if expires <= time.time():
        raise HTTPException(410, "Repository report proof expired. Run the assessment again.")
    if not hmac.compare_digest(_signature(result, expires), proof[11:]):
        raise HTTPException(403, "Valid repository report proof required.")
    if result.get("connected_account") != login or result.get("provider") != "github":
        raise HTTPException(403, "Repository report belongs to a different account.")
    return result
