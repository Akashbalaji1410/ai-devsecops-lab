import base64
import hashlib
import hmac
import json
import os
import time
from pathlib import Path

from fastapi.testclient import TestClient
from scanner_worker.app import app, safe_path
from scanner_worker.adapters import normalize_gitleaks, normalize_trivy

client=TestClient(app)
SECRET="test-worker-secret-is-at-least-thirty-two-bytes"


def signed(data,secret=SECRET):
    body=json.dumps(data,separators=(",",":")).encode()
    stamp=str(int(time.time()))
    digest=hmac.new(secret.encode(),stamp.encode()+b"."+body,hashlib.sha256).hexdigest()
    return body,{"X-Scanner-Timestamp":stamp,"X-Scanner-Signature":digest,"Content-Type":"application/json"}


def test_authentication_required(monkeypatch):
    monkeypatch.setenv("SCANNER_WORKER_SHARED_SECRET",SECRET)
    assert client.post("/scan",json={}).status_code==401


def test_path_traversal_rejected():
    for path in ("../secret", "/etc/passwd", "a/../b", "C:/file", "a\\b", ".git/config"):
        try:safe_path(path)
        except Exception as exc:assert exc.status_code==422
        else:raise AssertionError("Unsafe path accepted: "+path)
    assert safe_path(".github/workflows/security.yml").as_posix()==".github/workflows/security.yml"


def test_normalization_never_leaks_secret(tmp_path):
    data=[{"RuleID":"generic-api-key","File":str(tmp_path/"app.py"),"StartLine":3,
           "Secret":"DO-NOT-DISCLOSE-THIS-SECRET","Match":"DO-NOT-DISCLOSE-THIS-SECRET"}]
    findings=normalize_gitleaks(data,tmp_path)
    assert len(findings)==1
    assert "DO-NOT-DISCLOSE" not in json.dumps(findings)
    assert findings[0]["location"]=="app.py"


def test_trivy_normalizes_vulns_misconfigs_and_secrets(tmp_path):
    raw={"Results":[{"Target":str(tmp_path/"requirements.txt"),
        "Vulnerabilities":[{"VulnerabilityID":"CVE-2099-1234","PkgName":"example", "Severity":"HIGH", "FixedVersion":"2.0"}],
        "Misconfigurations":[{"ID":"AVD-TEST","Title":"Misconfiguration","Severity":"MEDIUM","CauseMetadata":{"StartLine":4}}],
        "Secrets":[{"RuleID":"test-key","Secret":"NEVER-LEAK","Severity":"HIGH"}]}]}
    findings=normalize_trivy(raw,tmp_path)
    assert len(findings)==3
    assert "NEVER-LEAK" not in json.dumps(findings)


def test_actual_scan_flow_with_mocked_binaries(monkeypatch):
    monkeypatch.setenv("SCANNER_WORKER_SHARED_SECRET",SECRET)
    from scanner_worker import app as module
    def fake_gitleaks(root,report):
        assert (root/"requirements.txt").exists()
        return {"ok":True,"message":"Completed"},[{"scanner":"gitleaks","severity":"HIGH","title":"Potential secret","location":"test.txt","line":1,"remediation":"Rotate"}]
    def fake_trivy(root,report):
        assert (root/"requirements.txt").exists()
        return {"ok":True,"message":"Completed"},[{"scanner":"trivy","severity":"CRITICAL","title":"CVE-2099-1234","location":"requirements.txt","line":None,"remediation":"Upgrade"}]
    monkeypatch.setattr(module,"run_gitleaks",fake_gitleaks)
    monkeypatch.setattr(module,"run_trivy",fake_trivy)
    data={"engines":["gitleaks","trivy"],"files":[{"path":"requirements.txt","content_b64":base64.b64encode(b"example==1.0\n").decode()}]}
    body,headers=signed(data)
    response=client.post("/scan",content=body,headers=headers)
    assert response.status_code==200,response.text
    output=response.json()
    assert output["schema_version"]=="real-scanners-v1"
    assert output["severity_counts"]["HIGH"]==1
    assert output["severity_counts"]["CRITICAL"]==1
    assert output["engines"]["gitleaks"]["ok"] is True


def test_duplicate_paths_rejected(monkeypatch):
    monkeypatch.setenv("SCANNER_WORKER_SHARED_SECRET",SECRET)
    entry={"path":"same.txt","content_b64":base64.b64encode(b"demo").decode()}
    body,headers=signed({"engines":["gitleaks"],"files":[entry,entry]})
    assert client.post("/scan",content=body,headers=headers).status_code==422


def test_scanner_failure_does_not_appear_clean(monkeypatch):
    monkeypatch.setenv("SCANNER_WORKER_SHARED_SECRET",SECRET)
    from scanner_worker import app as module
    monkeypatch.setattr(module,"run_trivy",lambda root,report:({"ok":False,"message":"Missing Trivy DB"},[]))
    body,headers=signed({"engines":["trivy"],"files":[{"path":"requirements.txt","content_b64":base64.b64encode(b"test==1.0").decode()}]})
    r=client.post("/scan",content=body,headers=headers)
    assert r.status_code==200
    assert r.json()["engines"]["trivy"]["ok"] is False


def test_gitleaks_adapter_uses_real_cli_and_redacts(monkeypatch,tmp_path):
    from scanner_worker import adapters
    root=tmp_path/"repo";root.mkdir()
    report=tmp_path/"gitleaks.json"
    def fake_process(cmd,timeout):
        assert cmd[0:2]==["gitleaks","dir"]
        assert "--redact=100" in cmd
        assert "--exit-code" in cmd
        report.write_text(json.dumps([{"RuleID":"generic-secret","File":str(root/"main.py"),"Secret":"NEVER-PUBLISH","StartLine":2}]))
        return True,"Completed"
    monkeypatch.setattr(adapters,"run_process",fake_process)
    status,findings=adapters.run_gitleaks(root,report)
    assert status["ok"] is True
    assert findings[0]["location"]=="main.py"
    assert "NEVER-PUBLISH" not in json.dumps(findings)


def test_trivy_adapter_uses_real_cli_and_normalizes(monkeypatch,tmp_path):
    from scanner_worker import adapters
    root=tmp_path/"repo";root.mkdir()
    report=tmp_path/"trivy.json"
    def fake_process(cmd,timeout):
        assert cmd[0:2]==["trivy","fs"]
        assert "vuln,misconfig,secret" in cmd
        assert "--offline-scan" in cmd
        report.write_text(json.dumps({"Results":[{"Target":str(root/"requirements.txt"),
           "Vulnerabilities":[{"VulnerabilityID":"CVE-2099-9999","PkgName":"testpkg","Severity":"HIGH"}]}]}))
        return True,"Completed"
    monkeypatch.setattr(adapters,"run_process",fake_process)
    status,findings=adapters.run_trivy(root,report)
    assert status["ok"] is True
    assert findings[0]["title"]=="CVE-2099-9999: testpkg"
