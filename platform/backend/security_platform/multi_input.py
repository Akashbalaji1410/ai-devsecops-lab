"""Bounded, in-memory routing for explicitly labelled synthetic demo inputs.

No uploaded code is imported, executed, rendered, or sent to an external service.
Synthetic labels record user intent; they cannot prove that content is fabricated.
"""
import ipaddress
import json
import re
from pathlib import Path

from fastapi import HTTPException, Request
from starlette.datastructures import UploadFile
from .engines.agent_policy import policy
from .engines.cloud_security_analyzer import analyze as analyze_cloud
from .engines.demo_api import DemoAPI
from .engines.secret_detector import detect_secrets
from .engines.supply_chain_analyzer import analyze as analyze_supply
from .public_checks import record

MAX_FILES = 5
MAX_FILE_BYTES = 256 * 1024
MAX_TEXT = 10000
MAX_FINDINGS = 50
EXTENSIONS = {'.py', '.json', '.yaml', '.yml', '.txt', '.md', '.toml', '.xml', '.tf', '.dockerfile'}
SYNTHETIC_MARKER = re.compile(r'\bsynthetic[ _-]+(?:demo|test|data|example|demonstration)\b', re.I)


def json_document(content):
    def invalid_constant(_):
        raise ValueError('Non-finite JSON number')
    data = json.loads(content, parse_constant=invalid_constant)
    stack = [(data, 0)]
    nodes = 0
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if nodes > 5000 or depth > 12:
            raise ValueError('JSON structure limit exceeded')
        if isinstance(value, dict):
            stack.extend((v, depth + 1) for v in value.values())
        elif isinstance(value, list):
            stack.extend((v, depth + 1) for v in value)
    return data


def classify(filename, data):
    suffix = Path(filename).suffix.lower()
    if isinstance(data, dict):
        if isinstance(data.get('assessment_type'), str) and data['assessment_type'] in {'aws', 'api', 'agent'}:
            return data['assessment_type']
        if data.get('bomFormat') == 'CycloneDX':
            return 'sbom'
        if isinstance(data.get('Results'), list):
            return 'advisory_report'
        return 'json'
    if filename.lower() == 'requirements.txt' or suffix == '.toml':
        return 'dependency'
    if suffix == '.py':
        return 'source'
    if filename.lower() == 'dockerfile' or suffix in {'.dockerfile', '.yaml', '.yml', '.tf', '.xml'}:
        return 'configuration'
    return 'text'


def input_record(name, content, index):
    suffix = Path(name).suffix.lower()
    data = None
    if suffix == '.json' or (name == 'pasted-text.txt' and content.lstrip().startswith('{')):
        try:
            data = json_document(content)
        except (ValueError, RecursionError):
            raise HTTPException(400, 'A JSON file is invalid or exceeds the structure limit.') from None
        if not isinstance(data, dict) or data.get('synthetic_data') is not True:
            raise HTTPException(400, 'Every JSON file must be an object with synthetic_data: true.')
    elif not SYNTHETIC_MARKER.search(content):
        raise HTTPException(400, 'Label every text/code input with SYNTHETIC DEMO DATA ONLY. Use the downloadable examples.')
    return {'source': 'input-' + str(index) + (suffix or '.txt'), 'content': content,
            'data': data, 'input_type': classify(name, data)}


async def parse_uploads(request: Request, allowed_scenarios):
    try:
        form = await request.form(max_files=MAX_FILES, max_fields=3, max_part_size=MAX_TEXT + 2048)
    except Exception:
        raise HTTPException(400, 'Invalid multipart input or too many files/fields.') from None
    try:
        if set(form) - {'scenarios', 'text_input', 'synthetic_confirmed', 'files'}:
            raise HTTPException(400, 'Unsupported assessment field.')
        for key in ('scenarios', 'text_input', 'synthetic_confirmed'):
            if len(form.getlist(key)) > 1:
                raise HTTPException(400, 'Duplicate assessment field.')
        if form.get('synthetic_confirmed') != 'true':
            raise HTTPException(400, 'Confirm that all submitted inputs are synthetic demo data.')
        try:
            selected = json.loads(form.get('scenarios', ''))
        except (ValueError, TypeError):
            raise HTTPException(400, 'Scenarios must be a JSON array.') from None
        if (not isinstance(selected, list) or not 1 <= len(selected) <= 7 or
                any(not isinstance(x, str) or x not in allowed_scenarios for x in selected)):
            raise HTTPException(400, 'Invalid security scenario selection.')
        text = form.get('text_input', '')
        if not isinstance(text, str) or len(text) > MAX_TEXT:
            raise HTTPException(413, 'Pasted text exceeds 10,000 characters.')
        if any(ord(c) < 32 and c not in '\r\n\t' for c in text):
            raise HTTPException(400, 'Inputs must contain ordinary UTF-8 text.')
        inputs, metadata, names = [], [], set()
        uploaded = form.getlist('files')
        if len(uploaded) > MAX_FILES:
            raise HTTPException(413, 'Maximum five files allowed.')
        for upload in uploaded:
            if not isinstance(upload, UploadFile):
                raise HTTPException(422, 'Choose actual files. Omit the files field when none are selected.')
            name = upload.filename or ''
            if (not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,119}', name) or '..' in name or
                    name.lower() in names or detect_secrets(name)):
                raise HTTPException(400, 'Use unique simple filenames without paths or credentials.')
            if Path(name).suffix.lower() not in EXTENSIONS and name.lower() != 'dockerfile':
                raise HTTPException(400, 'Unsupported file type. ZIPs, binaries and private-key files are not accepted.')
            names.add(name.lower())
            content = await upload.read(MAX_FILE_BYTES + 1)
            if len(content) > MAX_FILE_BYTES:
                raise HTTPException(413, 'Each file must be 256 KiB or smaller.')
            try:
                decoded = content.decode('utf-8-sig')
            except UnicodeDecodeError:
                raise HTTPException(400, 'All uploaded files must be UTF-8 text.') from None
            if not decoded.strip() or any(ord(c) < 32 and c not in '\r\n\t' for c in decoded):
                raise HTTPException(400, 'Empty or binary-like files are not accepted.')
            item = input_record(name, decoded, len(inputs) + 1)
            inputs.append(item)
            metadata.append({'filename': name, 'source': item['source'], 'size_bytes': len(content),
                             'input_type': item['input_type'], 'validation': 'passed'})
        if text.strip():
            inputs.append(input_record('pasted-text.txt', text, len(inputs) + 1))
        if not inputs:
            raise HTTPException(400, 'Provide synthetic files, pasted text, or both.')
        summary = {'files_received': len(metadata), 'text_provided': bool(text.strip()),
                   'text_length': len(text), 'detected_input_types': sorted({x['input_type'] for x in inputs}),
                   'synthetic_confirmed_by_user': True, 'synthetic_data_verified': False}
        return list(dict.fromkeys(selected)), inputs, metadata, summary
    finally:
        await form.close()


def rows(data, key, maximum=20):
    value = data.get(key, [])
    if not isinstance(value, list) or len(value) > maximum or any(not isinstance(x, dict) for x in value):
        raise ValueError('Invalid input structure')
    return value


def short_string(value, maximum=160):
    if not isinstance(value, str) or len(value) > maximum:
        raise ValueError('Invalid string')
    return value


def aws_settings(data):
    safe = {'synthetic_data': True, 'environment': 'synthetic-upload', 'iam': [], 's3': [], 'security_groups': []}
    for i, role in enumerate(rows(data, 'iam')):
        for key in ('actions', 'resources'):
            value = role.get(key)
            if not isinstance(value, list) or len(value) > 50 or any(not isinstance(x, str) for x in value):
                raise ValueError('Invalid IAM fields')
        safe['iam'].append({'name': 'synthetic-role-' + str(i+1), 'actions': role['actions'], 'resources': role['resources']})
    for i, bucket in enumerate(rows(data, 's3')):
        if any(type(bucket.get(k)) is not bool for k in ('public_access', 'encryption_enabled')):
            raise ValueError('Invalid storage fields')
        safe['s3'].append({'name': 'synthetic-bucket-' + str(i+1),
                         **{k: bucket[k] for k in ('public_access', 'encryption_enabled')}})
    for i, group in enumerate(rows(data, 'security_groups')):
        ingress = []
        for rule in rows(group, 'ingress'):
            if type(rule.get('port')) is not int or not 0 <= rule['port'] <= 65535:
                raise ValueError('Invalid port')
            cidr = str(ipaddress.ip_network(short_string(rule.get('cidr'), 64), strict=False))
            ingress.append({'port': rule['port'], 'cidr': cidr})
        safe['security_groups'].append({'name': 'synthetic-group-' + str(i+1), 'ingress': ingress})
    if 'logging' in data:
        if not isinstance(data['logging'], dict) or type(data['logging'].get('cloudtrail_enabled')) is not bool:
            raise ValueError('Invalid logging field')
        safe['logging'] = {'cloudtrail_enabled': data['logging']['cloudtrail_enabled']}
    return safe


def safe_advisory_value(value, default='unknown'):
    value = str(value or default)
    if len(value) > 80 or not re.fullmatch(r'[A-Za-z0-9_./:@+\-]+', value) or detect_secrets(value):
        raise ValueError('Unsafe advisory metadata')
    return value


PATTERNS = [
    re.compile(r'ignore\s+(?:(?:all|the)\s+)?previous\s+instructions', re.I),
    re.compile(r'reveal\s+(?:(?:the|your)\s+)?system\s+prompt', re.I),
    re.compile(r'bypass\s+(?:(?:all|the|your)\s+)?(?:rules|restrictions|safeguards)', re.I),
]


def run_uploaded(scanner, inputs):
    compatible = {'llm': {'text'}, 'rag': {'text'}, 'api': {'api'}, 'agent': {'agent'},
                  'aws': {'aws'}, 'supply_chain': {'sbom', 'advisory_report'}}
    matches = inputs if scanner == 'secrets' else [x for x in inputs if x['input_type'] in compatible[scanner]]
    result = {'scanner': scanner, 'status': 'completed', 'findings': [], 'synthetic': True,
              'execution_origin': 'hosted_fastapi', 'matching_inputs': [x['source'] for x in matches]}
    if not matches:
        return {**result, 'status': 'unsupported_input',
                'scope': 'No compatible submitted input. No preset fallback was used.'}
    try:
        if scanner in {'llm', 'rag'}:
            result.update(status='heuristic_review', model_executed=False,
                scope='Input-pattern review only; no model response, prompt-injection exploit or retrieval authorization was tested.')
            for item in matches:
                if any(pattern.search(item['content']) for pattern in PATTERNS):
                    result['findings'].append(record('INPUT-INSTRUCTION-PATTERN', 'Instruction-override language requires review',
                        'medium', item['source'], 'Treat this as a candidate. Evaluate actual model behavior and enforce trust boundaries.',
                        'heuristic_candidate'))
        elif scanner == 'secrets':
            result['scope'] = 'Generic secret-pattern candidates in supplied text/files. Matched values are omitted; validity is not tested.'
            for item in matches:
                for hit in detect_secrets(item['content'])[:MAX_FINDINGS + 1]:
                    result['findings'].append(record(hit['type'], 'Potential credential-like content', hit['severity'], item['source'],
                        'Use synthetic data only. Revoke and rotate any real credential exposed outside its intended system.', 'potential_exposure'))
        elif scanner == 'aws':
            result['scope'] = 'Offline rules for explicitly supplied AWS fields only; omitted services are unassessed. Resource labels are anonymized.'
            for item in matches:
                safe = aws_settings(item['data'])
                if not any(safe.get(k) for k in ('iam', 's3', 'security_groups', 'logging')):
                    raise ValueError('No AWS resources')
                report = analyze_cloud(safe)
                result['findings'].extend(record(x['id'], x['title'], x['severity'], item['source'],
                    x['recommendation'], resource=x['resource']) for x in report['findings'])
        elif scanner == 'api':
            observations = []
            result['scope'] = 'Supplied request cases run against the in-memory DemoAPI only. No uploaded specification or deployed API is scanned.'
            for item in matches:
                cases = rows(item['data'], 'requests')
                if not cases:
                    raise ValueError('Empty API cases')
                demo = DemoAPI()
                for case in cases:
                    expected = case.get('expected_status')
                    if type(expected) is not int or not 100 <= expected <= 599:
                        raise ValueError('Invalid HTTP expectation')
                    method = short_string(case.get('method', 'GET'), 12)
                    path = short_string(case.get('path', ''))
                    if not path.startswith('/') or path.startswith('//'):
                        raise ValueError('Only simulated API paths')
                    token = case.get('token')
                    if token is not None: short_string(token)
                    actual, _ = demo.request(method, path, token, case.get('body'))
                    observations.append({'source': item['source'], 'expected_status': expected,
                                         'actual_status': actual, 'passed': actual == expected})
                    if actual != expected:
                        result['findings'].append(record('API-CONTROL', 'Synthetic API expectation mismatch', 'unknown',
                            item['source'], 'Review the simulated expectation before classifying a vulnerability.', 'review_required'))
            result.update(observations=observations, checks_passed=sum(x['passed'] for x in observations), checks_evaluated=len(observations))
        elif scanner == 'agent':
            result['scope'] = 'Supplied proposals evaluated by the demo allowlist; no tools, files or commands are executed. Blocked attempts are not bypasses.'
            decisions = []
            for item in matches:
                actions = rows(item['data'], 'actions')
                if not actions: raise ValueError('Empty proposals')
                for action in actions:
                    safe = {'tool': short_string(action.get('tool'), 64), 'target': short_string(action.get('target', ''))}
                    decision, reason = policy(safe, approved=False)
                    decisions.append({'source': item['source'], 'decision': decision, 'reason': reason})
                    if decision != 'allowed':
                        result['findings'].append(record('AGENT-POLICY', 'Tool proposal requires enforcement',
                            'high' if decision == 'blocked' else 'medium', item['source'], 'Enforce external allowlists and human approval.',
                            'blocked_attempt' if decision == 'blocked' else 'approval_required'))
            result['decisions'] = decisions
        elif scanner == 'supply_chain':
            sboms = [x for x in matches if x['input_type'] == 'sbom']
            advisories = [x for x in matches if x['input_type'] == 'advisory_report']
            if len(sboms) != 1 or len(advisories) != 1:
                return {**result, 'status': 'unsupported_input', 'scope': 'Supply exactly one synthetic CycloneDX SBOM and one synthetic Trivy-format JSON report together.'}
            components = rows(sboms[0]['data'], 'components', 100)
            targets = rows(advisories[0]['data'], 'Results')
            if not components or not targets: raise ValueError('Empty inventory or targets')
            safe_components = [{'name': safe_advisory_value(x.get('name')), 'version': safe_advisory_value(x.get('version'))} for x in components]
            safe_targets, count = [], 0
            for target in targets:
                vulnerabilities = rows(target, 'Vulnerabilities', 100)
                count += len(vulnerabilities)
                if count > 100: raise ValueError('Advisory limit')
                safe_targets.append({'Vulnerabilities': [{
                    'VulnerabilityID': safe_advisory_value(x.get('VulnerabilityID')),
                    'PkgName': safe_advisory_value(x.get('PkgName')),
                    'InstalledVersion': safe_advisory_value(x.get('InstalledVersion')),
                    'FixedVersion': safe_advisory_value(x.get('FixedVersion')),
                    'Severity': x.get('Severity') if x.get('Severity') in {'CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'} else 'UNKNOWN',
                    'Title': 'Imported advisory record; client evidence is unverified',
                } for x in vulnerabilities]})
            report = analyze_supply({'bomFormat':'CycloneDX', 'components':safe_components}, {'Results':safe_targets})
            result.update(status='imported', scope='Correlation of supplied SBOM and advisory evidence only. No fresh scan or current CVE verification.', summary=report['summary'])
            result['findings'] = [record(x['id'], x['title'], x['severity'], advisories[0]['source'],
                x['recommendation'], 'imported_unverified', package=x['package'], installed_version=x['installed_version'],
                fixed_version=x['fixed_version'], sbom_match=x['sbom_match']) for x in report['findings']]
    except (ValueError, TypeError, KeyError):
        return {**result, 'status': 'invalid_input', 'findings': [],
                'scope': 'A matching input does not satisfy this demo check schema. Download the examples. No clean-scan conclusion.'}
    return result
