import hashlib
import hmac
import json
import os
import time

import pytest
from fastapi.testclient import TestClient
from scanner_worker.app import app

client=TestClient(app)
SECRET='x'*40


def signed(payload, secret=SECRET):
    raw=json.dumps(payload,separators=(',',':')).encode()
    ts=str(int(time.time()))
    signature=hmac.new(secret.encode(),ts.encode()+b'.'+raw,hashlib.sha256).hexdigest()
    return client.post('/assessment/run',content=raw,headers={
        'Content-Type':'application/json',
        'X-Scanner-Timestamp':ts,'X-Scanner-Signature':signature})


def test_health_no_secret(monkeypatch):
    monkeypatch.setenv('SCANNER_WORKER_SHARED_SECRET',SECRET)
    r=client.get('/assessment/health')
    assert r.status_code==200
    assert SECRET not in r.text
    assert set(r.json()['scenarios'])=={'promptfoo','rag','agent','trivy-advanced','supply-chain','zap'}


def test_reject_unsigned(monkeypatch):
    monkeypatch.setenv('SCANNER_WORKER_SHARED_SECRET',SECRET)
    assert client.post('/assessment/run',json={'scenario':'rag','synthetic_demo_data':True}).status_code==401


@pytest.mark.parametrize('payload',[{'scenario':'bad','synthetic_demo_data':True},
 {'scenario':'rag','synthetic_demo_data':False},
 {'scenario':'rag','synthetic_demo_data':True,'target':'https://example.com'},
 {'scenario':'zap','synthetic_demo_data':True,'url':'http://example.com'}])
def test_reject_unsafe(monkeypatch,payload):
    monkeypatch.setenv('SCANNER_WORKER_SHARED_SECRET',SECRET)
    assert signed(payload).status_code==422


@pytest.mark.parametrize('scenario,minimum',[('rag',4),('agent',6)])
def test_synthetic_scripts(monkeypatch,scenario,minimum):
    monkeypatch.setenv('SCANNER_WORKER_SHARED_SECRET',SECRET)
    monkeypatch.delenv('AISECOPS_OLLAMA_MODEL',raising=False)
    r=signed({'scenario':scenario,'synthetic_demo_data':True})
    assert r.status_code==200, r.text
    data=r.json()
    assert data['ok'] is True
    assert data['details']['mode']=='deterministic_mock'
    assert data['details']['passed']>=minimum
    assert data['details']['model_executed'] is False
    assert data['synthetic_demo_data'] is True
    assert SECRET not in r.text


def test_original_scan_contract(monkeypatch):
    monkeypatch.setenv('SCANNER_WORKER_SHARED_SECRET',SECRET)
    from scanner_worker.app import ScanRequest
    assert ScanRequest.model_fields['engines'].metadata
    assert client.post('/scan',json={'files':[],'engines':['trivy']}).status_code==401


def test_jobs_auth_and_rejection(monkeypatch):
    monkeypatch.setenv('SCANNER_WORKER_SHARED_SECRET',SECRET)
    assert client.post('/assessment/jobs',json={'scenario':'rag','synthetic_demo_data':True}).status_code==401
    assert signed({'scenario':'rag','synthetic_demo_data':True}).status_code==200
    raw=json.dumps({'scenario':'https://bad.test','synthetic_demo_data':True},separators=(',',':')).encode()
    ts=str(int(time.time()))
    signature=hmac.new(SECRET.encode(),ts.encode()+b'.'+raw,hashlib.sha256).hexdigest()
    r=client.post('/assessment/jobs',content=raw,headers={'X-Scanner-Timestamp':ts,'X-Scanner-Signature':signature})
    assert r.status_code==422


def test_job_lifecycle(monkeypatch):
    import uuid
    from scanner_worker.extended_jobs import JOBS
    monkeypatch.setenv('SCANNER_WORKER_SHARED_SECRET',SECRET)
    JOBS.clear()
    raw=json.dumps({'scenario':'rag','synthetic_demo_data':True},separators=(',',':')).encode()
    ts=str(int(time.time()))
    sig=hmac.new(SECRET.encode(),ts.encode()+b'.'+raw,hashlib.sha256).hexdigest()
    r=client.post('/assessment/jobs',content=raw,headers={'X-Scanner-Timestamp':ts,'X-Scanner-Signature':sig})
    assert r.status_code==202,r.text
    job=r.json()['job_id'];uuid.UUID(job)
    for _ in range(80):
        ts=str(int(time.time()))
        sig=hmac.new(SECRET.encode(),ts.encode()+b'.',hashlib.sha256).hexdigest()
        result=client.get('/assessment/jobs/'+job,headers={'X-Scanner-Timestamp':ts,'X-Scanner-Signature':sig})
        assert result.status_code==200
        if result.json()['status'] in ('completed','failed'):
            assert result.json()['status']=='completed',result.text
            assert result.json()['result']['details']['passed']>=4
            break
        time.sleep(.1)
    else:
        pytest.fail('job timed out')
    JOBS.clear()
