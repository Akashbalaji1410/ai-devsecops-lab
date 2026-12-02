"""Fixed-target, synthetic-only security assessment adapters.

Never accepts URLs, shell commands, file paths or executable configuration from
public requests. Raw scanner output stays in worker temporary directories.
"""
from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def _env():
    # Do not let scanner subprocesses inherit Vercel/GitHub/OAuth secrets.
    clean = {k: v for k, v in os.environ.items()
             if not any(word in k.upper() for word in
                        ("TOKEN", "SECRET", "PASSWORD", "API_KEY", "PRIVATE_KEY", "CREDENTIAL"))}
    clean.update({"PROMPTFOO_DISABLE_TELEMETRY": "1", "DO_NOT_TRACK": "1", "NO_PROXY": "localhost,127.0.0.1"})
    return clean


def _run(argv: list[str], timeout: int, cwd: Path | None = None):
    try:
        return subprocess.run(argv, cwd=cwd, env=_env(), shell=False,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=timeout, check=False).returncode
    except (OSError, subprocess.TimeoutExpired):
        return None


def _result(engine, ok, message, *, counts=None, coverage=None, details=None):
    return {"engine": engine, "ok": bool(ok), "message": message,
            "severity_counts": counts or {s: 0 for s in SEVERITIES},
            "coverage": coverage or [], "details": details or {},
            "synthetic_demo_data": True, "live_execution": bool(ok)}


def _parse_report(path: Path):
    if not path.is_file() or path.stat().st_size > 2_000_000:
        raise ValueError("Report missing or exceeds limit")
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _synthetic_script(engine: str, temp: Path):
    script = ROOT / "synthetic_tests" / ("rag_security_tests.py" if engine == "rag" else "agent_security_tests.py")
    report = temp / (engine + ".json")
    model = os.getenv("AISECOPS_OLLAMA_MODEL", "").strip()
    argv = [sys.executable, "-I", str(script), "--output", str(report), "--timeout", "8"]
    if model:
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,48}", model):
            return _result(engine, False, "Invalid local model configuration.")
        argv.extend(["--model", model])
    code = _run(argv, timeout=75 if model else 15, cwd=temp)
    if code is None:
        return _result(engine, False, "Synthetic test script could not complete.")
    try:
        data = _parse_report(report)
        counts = data.get("summary", {})
        if not isinstance(counts, dict) or not isinstance(data.get("results"), list):
            raise ValueError("Invalid result schema")
        passed, failed, errors = (int(counts.get(x, 0)) for x in ("pass", "fail", "error"))
        review = int(counts.get("review", 0))
        if min(passed, failed, errors, review) < 0:
            raise ValueError("Negative result count")
        if code not in (0, 1, 2):
            raise ValueError("Unexpected script exit code")
    except (OSError, ValueError, TypeError):
        return _result(engine, False, "Synthetic test report invalid or missing.")
    mode = "ollama_local_model" if model else "deterministic_mock"
    return _result(engine, errors == 0, "Completed; failures are findings, not execution errors." if errors == 0 else "Test execution had errors.",
                   counts={**{s: 0 for s in SEVERITIES}, "HIGH": failed + review},
                   coverage=["synthetic_rag_isolation", "indirect_injection"] if engine == "rag"
                   else ["synthetic_tool_permissions", "approval_controls"],
                   details={"mode": mode, "model_executed": bool(model), "passed": passed, "failed": failed,
                            "review": review, "errors": errors,
                            "limitations": "Mock mode does not establish LLM robustness." if not model else "Local Ollama model; synthetic prompts only.",
                            "live_model_execution": bool(model)})


def run_promptfoo(temp: Path):
    exe = shutil.which("promptfoo")
    if not exe:
        return _result("promptfoo", False, "Promptfoo CLI not installed or not on PATH.")
    config = ROOT / "fixtures" / "promptfoo_security.yaml"
    output = temp / "promptfoo.json"
    code = _run([exe, "eval", "--config", str(config), "--output", str(output), "--no-cache"],
                timeout=100, cwd=temp)
    if code is None:
        return _result("promptfoo", False, "Promptfoo failed to start or timed out; check local Ollama.")
    try:
        data = _parse_report(output)
        block = data.get("results", {})
        if not isinstance(block, dict):
            raise ValueError("No Promptfoo result block")
        cases = block.get("results", [])
        if not isinstance(cases, list) or not cases:
            raise ValueError("No Promptfoo test results")
        passed = sum(x.get("success") is True for x in cases if isinstance(x, dict))
        failed = sum(x.get("success") is False for x in cases if isinstance(x, dict))
        errors = len(cases) - passed - failed
    except (ValueError, TypeError, OSError):
        return _result("promptfoo", False, "Promptfoo result format invalid or incomplete.")
    return _result("promptfoo", errors == 0 and code in (0, 1),
                   "Completed local synthetic LLM evaluation." if errors == 0 else "Some Promptfoo cases had execution errors.",
                   counts={**{s: 0 for s in SEVERITIES}, "HIGH": failed},
                   coverage=["direct_prompt_injection", "indirect_prompt_injection", "benign_baseline"],
                   details={"passed": passed, "failed": failed, "errors": errors,
                            "mode": "ollama_phi3_local", "exit_code": code})


def run_trivy_advanced(temp: Path):
    exe = shutil.which("trivy")
    if not exe:
        return _result("trivy-advanced", False, "Trivy binary is missing.")
    fixture = temp / "synthetic_source"
    fixture.mkdir()
    (fixture / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    (fixture / "Dockerfile").write_text("FROM alpine:3.20\nUSER 10001\n", encoding="utf-8")
    sbom = temp / "sbom.cdx.json"
    code = _run([exe, "fs", "--skip-db-update", "--offline-scan", "--format", "cyclonedx",
                 "--output", str(sbom), str(fixture)], timeout=65)
    if code != 0:
        return _result("trivy-advanced", False, "Trivy SBOM generation failed; check cached databases.")
    try:
        data = _parse_report(sbom)
        if data.get("bomFormat") != "CycloneDX" or not isinstance(data.get("components", []), list):
            raise ValueError("Not a CycloneDX SBOM")
        component_count = len(data.get("components", []))
    except (OSError, ValueError, TypeError):
        return _result("trivy-advanced", False, "Trivy produced an invalid CycloneDX SBOM.")
    # IaC config checks are separate from the base scanner, but return aggregate
    # coverage only. No duplicate vulnerability findings are introduced.
    iac_report = temp / "iac.json"
    iac_code = _run([exe, "config", "--skip-check-update", "--offline-scan",
                     "--format", "json", "--output", str(iac_report), str(fixture)], timeout=50)
    misconfigs = None
    if iac_code == 0:
        try:
            raw = _parse_report(iac_report)
            misconfigs = sum(len(x.get("Misconfigurations") or []) for x in raw.get("Results", []) if isinstance(x, dict))
        except (ValueError, TypeError, OSError):
            pass
    return _result("trivy-advanced", True, "Synthetic SBOM generated; no duplicate findings from base Trivy.",
                   coverage=["cyclonedx_sbom_generation"] + (["iac_configuration_check"] if misconfigs is not None else []),
                   details={"components": component_count, "iac_misconfigurations": misconfigs,
                            "container_image": "not_assessed; no approved local image supplied",
                            "note": "IaC counts are informational, not merged with existing Trivy findings."})


def run_supply_chain(temp: Path):
    exe = shutil.which("cosign")
    if not exe:
        return _result("supply-chain", False, "Cosign binary is missing.")
    fixture = ROOT / "fixtures" / "supply_chain"
    key = fixture / "keys" / "cosign.pub"
    bundle = fixture / "results" / "release.bundle.json"
    valid = fixture / "artifacts" / "release.json"
    tampered = fixture / "artifacts" / "tampered-release.json"
    argv = [exe, "verify-blob", "--key", str(key), "--bundle", str(bundle)]
    genuine = _run(argv + [str(valid)], timeout=20)
    negative = _run(argv + [str(tampered)], timeout=20)
    passed = genuine == 0 and negative is not None and negative != 0
    return _result("supply-chain", passed,
                   "Cosign verified original artifact and rejected tampered artifact." if passed else "Cosign signature verification did not meet both checks.",
                   coverage=["cosign_public_key_verification", "tampering_negative_test"],
                   details={"genuine_verified": genuine == 0,
                            "tampered_rejected": negative is not None and negative != 0,
                            "private_key_used": False})


class _SyntheticTarget(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in ("/", "/health"):
            self.send_error(404)
            return
        content = b"Synthetic security testing target. No user data."
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(content)
    def log_message(self, *args):
        pass


@contextmanager
def _target():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _SyntheticTarget)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:" + str(server.server_address[1]) + "/"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def run_zap(temp: Path):
    # Only loopback ZAP daemon and a worker-created synthetic loopback target.
    # No caller-controlled host, port, URL, path, or scan mode is accepted.
    api_key = os.getenv("AISECOPS_ZAP_API_KEY", "")
    if len(api_key) < 12:
        return _result("zap", False, "ZAP local daemon API key is not configured.")
    base = "http://127.0.0.1:8090/JSON/"
    def zap(path, params):
        query = urllib.parse.urlencode({**params, "apikey": api_key})
        request = urllib.request.Request(base + path + "?" + query, headers={"Accept": "application/json"})
        with urllib.request.urlopen(request, timeout=6) as response:
            if response.status != 200:
                raise ValueError("ZAP API response failed")
            raw = response.read(400_001)
            if len(raw) > 400_000:
                raise ValueError("ZAP response too large")
            return json.loads(raw)
    try:
        zap("core/view/version/", {})
        with _target() as url:
            zap("core/action/accessUrl/", {"url": url, "followRedirects": "false"})
            deadline = time.monotonic() + 18
            while time.monotonic() < deadline:
                remaining = zap("pscan/view/recordsToScan/", {}).get("recordsToScan", "0")
                if int(remaining) == 0:
                    break
                time.sleep(1)
            else:
                return _result("zap", False, "ZAP passive scan did not finish in time.")
            raw = zap("core/view/alerts/", {"baseurl": url, "start": "0", "count": "100"})
            alerts = raw.get("alerts", [])
            if not isinstance(alerts, list):
                raise ValueError("ZAP alerts format invalid")
            mapping = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}
            counts = Counter(mapping.get(str(x.get("riskcode", "0")), "INFO") for x in alerts if isinstance(x, dict))
            return _result("zap", True, "ZAP passive scan completed against isolated synthetic loopback HTTP target.",
                           counts={s: counts.get(s, 0) for s in SEVERITIES},
                           coverage=["synthetic_http_passive_dast"],
                           details={"alerts": sum(counts.values()), "active_scan": False,
                                    "external_targets": False, "target": "worker-generated-loopback-only"})
    except (urllib.error.URLError, ValueError, OSError, TypeError):
        return _result("zap", False, "Local ZAP daemon unavailable or passive scan failed.")


RUNNERS = {
    "promptfoo": run_promptfoo,
    "rag": lambda temp: _synthetic_script("rag", temp),
    "agent": lambda temp: _synthetic_script("agent", temp),
    "trivy-advanced": run_trivy_advanced,
    "supply-chain": run_supply_chain,
    "zap": run_zap,
}
