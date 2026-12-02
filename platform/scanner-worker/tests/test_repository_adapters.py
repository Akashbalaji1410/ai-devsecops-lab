import base64
import json
from scanner_worker import repository_adapters as ra
from scanner_worker import app as worker
from test_worker import client, signed, SECRET

def test_osv_normalization_no_untrusted_description(tmp_path):
    raw={'results':[{'source':{'path':str(tmp_path/'requirements.txt')},'packages':[{'package':{'name':'demo'},'vulnerabilities':[{'id':'GHSA-TEST','summary':'PRIVATE-EXAMPLE'}]}]}]}
    findings=ra.normalize_osv(raw,tmp_path)
    assert findings[0]['location']=='requirements.txt'
    assert 'PRIVATE-EXAMPLE' not in json.dumps(findings)

def test_actionlint_redacts_messages(tmp_path):
    payload=b'{"message":"SENSITIVE-EXAMPLE", "kind":"expression", "filepath":".github/workflows/ci.yml", "line":5}\n'
    findings=ra.normalize_actionlint(payload,tmp_path)
    assert findings[0]['line']==5
    assert 'SENSITIVE-EXAMPLE' not in json.dumps(findings)

def test_syft_reports_inventory_not_vulnerabilities(monkeypatch,tmp_path):
    root=tmp_path/'source';root.mkdir()
    monkeypatch.setattr(ra,'_execute',lambda *a,**k:({'ok':True},json.dumps({'artifacts':[{'name':'demo'}]}).encode()))
    status, findings=ra.run_syft(root,tmp_path/'sbom.json')
    assert status['ok'] and '1 packages' in status['message']
    assert findings==[]

def test_osv_missing_manifest_is_not_clean(tmp_path):
    status,findings=ra.run_osv(tmp_path,tmp_path/'osv.json')
    assert status['ok'] is False and findings==[]

def test_actionlint_missing_workflow_is_not_clean(tmp_path):
    status,findings=ra.run_actionlint(tmp_path,tmp_path/'actions.json')
    assert status['ok'] is False and findings==[]

def test_signed_new_engines(monkeypatch):
    monkeypatch.setenv('SCANNER_WORKER_SHARED_SECRET',SECRET)
    for name in ('run_osv','run_syft','run_actionlint'):
        monkeypatch.setattr(worker,name,lambda root,report:({'ok':True,'message':'Mocked'},[]))
    files=[{'path':'.github/workflows/ci.yml','content_b64':base64.b64encode(b'name: CI\non: push\n').decode()}]
    body,headers=signed({'engines':['osv-scanner','syft','actionlint'],'files':files})
    response=client.post('/scan',content=body,headers=headers)
    assert response.status_code==200,response.text
    assert all(response.json()['engines'][e]['ok'] for e in ('osv-scanner','syft','actionlint'))


def test_signed_grype_and_hadolint(monkeypatch):
    monkeypatch.setenv('SCANNER_WORKER_SHARED_SECRET', SECRET)

    def scanner_output(command, **kwargs):
        if command[0] == 'grype':
            assert command[1] == f"dir:{kwargs['cwd']}"
            data = {'matches': [{'vulnerability': {'id': 'TEST-ADVISORY', 'severity': 'High'},
                                 'artifact': {'name': 'fixture'}}]}
        else:
            assert command[-1].endswith('/Dockerfile')
            data = [{'file': command[-1], 'line': 1, 'code': 'DL3007',
                     'level': 'warning', 'message': 'RAW-OUTPUT'}]
        return {'ok': True}, json.dumps(data).encode()

    monkeypatch.setattr(ra, '_execute', scanner_output)
    files = [{'path': 'Dockerfile', 'content_b64': base64.b64encode(b'FROM alpine:latest\n').decode()}]
    body, headers = signed({'engines': ['grype', 'hadolint'], 'files': files})
    response = client.post('/scan', content=body, headers=headers)
    assert response.status_code == 200, response.text
    result = response.json()
    assert result['severity_counts']['HIGH'] == 1
    assert result['severity_counts']['MEDIUM'] == 1
    assert result['findings'][1]['location'] == 'Dockerfile'
    assert 'RAW-OUTPUT' not in response.text
    assert all(result['engines'][engine]['ok'] for engine in ['grype', 'hadolint'])
