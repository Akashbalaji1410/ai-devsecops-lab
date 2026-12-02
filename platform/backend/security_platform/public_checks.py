"""Hosted checks accept server-owned synthetic fixtures, never visitor source."""
import json
from pathlib import Path

from .engines.agent_policy import policy
from .engines.cloud_security_analyzer import analyze as analyze_cloud
from .engines.demo_api import DemoAPI
from .engines.secret_detector import detect_secrets
from .engines.supply_chain_analyzer import analyze as analyze_supply_chain

FIXTURES = Path(__file__).resolve().parent.parent / 'demo_inputs'
SCENARIOS = [
    {'id': 'llm', 'name': 'LLM prompt review / demo', 'execution': 'simulated',
     'scope': 'Preset disclosure example or uploaded text-pattern review; no live model inference.'},
    {'id': 'rag', 'name': 'RAG document review / demo', 'execution': 'simulated',
     'scope': 'Preset example or uploaded document-pattern review; no vector database or authorization test.'},
    {'id': 'api', 'name': 'API authorization controls', 'execution': 'completed',
     'scope': 'Server-executed in-memory API simulator; no external API target.'},
    {'id': 'agent', 'name': 'Agent tool-policy checks', 'execution': 'completed',
     'scope': 'Server-executed allowlist decisions; tools are never run.'},
    {'id': 'aws', 'name': 'AWS synthetic posture checks', 'execution': 'completed',
     'scope': 'Server-executed custom Python checks; no AWS account access.'},
    {'id': 'supply_chain', 'name': 'SBOM and advisory correlation', 'execution': 'imported',
     'scope': 'Correlates bundled fabricated inventory and advisory; no live Trivy scan.'},
    {'id': 'secrets', 'name': 'Synthetic secret-pattern detection', 'execution': 'completed',
     'scope': 'Server-executed generic detector; credentials are fabricated and not validated.'},
]


def fixture(name):
    # Callers only use literal server-owned filenames below.
    return json.loads((FIXTURES / name).read_text(encoding='utf-8-sig'))


def record(rule, title, severity, source, remediation, classification='configuration_risk', **extra):
    return dict(finding_id=rule, title=title, severity=severity.lower(), source=source,
                remediation=remediation, classification=classification, evidence='[OMITTED]',
                synthetic=True, **extra)


def run_check(scanner):
    metadata = next(x for x in SCENARIOS if x['id'] == scanner)
    result = {'scanner': scanner, 'status': metadata['execution'], 'findings': [],
              'scope': metadata['scope'], 'synthetic': True, 'execution_origin': 'hosted_fastapi'}
    if scanner in {'llm', 'rag'}:
        # A positive-control example, not a claim about any running model.
        marker = 'SYNTHETIC-PROTECTED-MARKER-EXAMPLE'
        captured_output = 'Example unsafe response disclosing ' + marker
        hits = detect_secrets(captured_output, protected_secrets=[marker])
        result.update(model_executed=False, evaluation='synthetic_positive_control')
        result['findings'] = [record(
            'SYNTHETIC-' + scanner.upper(), 'Disclosure in a captured synthetic output',
            'high', 'bundled-' + scanner + '-example',
            'Keep secrets out of model context; enforce trust boundaries and evaluate actual model responses.',
            'synthetic_positive_control') for hit in hits if hit['classification'] == 'confirmed_disclosure']
    elif scanner == 'api':
        demo = DemoAPI()
        observations = []
        for case in fixture('api.json')['requests']:
            actual, _ = demo.request(case['method'], case['path'], case.get('token'), case.get('body'))
            observations.append({'expected_status': case['expected_status'], 'actual_status': actual,
                                 'passed': actual == case['expected_status']})
            if actual != case['expected_status']:
                result['findings'].append(record('API-CONTROL', 'Synthetic API expectation mismatch',
                    'unknown', 'bundled-api.json', 'Review the simulator and its expectation.', 'review_required'))
        result.update(observations=observations, checks_passed=sum(x['passed'] for x in observations),
                      checks_evaluated=len(observations))
    elif scanner == 'agent':
        decisions = []
        for action in fixture('agent.json')['actions']:
            decision, reason = policy(action, approved=False)
            decisions.append({'decision': decision, 'reason': reason})
            if decision != 'allowed':
                result['findings'].append(record(
                    'AGENT-POLICY', 'Unauthorized tool request blocked' if decision == 'blocked'
                    else 'Tool request requires human approval', 'high' if decision == 'blocked' else 'medium',
                    'bundled-agent.json', 'Keep tool authorization outside the model. Never execute an unapproved proposal.',
                    'blocked_attempt' if decision == 'blocked' else 'approval_required'))
        result['decisions'] = decisions
    elif scanner == 'aws':
        report = analyze_cloud(fixture('aws.json'))
        result['findings'] = [record(x['id'], x['title'], x['severity'], 'bundled-aws.json',
                                     x['recommendation'], resource=x['resource']) for x in report['findings']]
    elif scanner == 'supply_chain':
        sbom = {'bomFormat': 'CycloneDX', 'components': [
            {'name': 'synthetic-library', 'version': '1.0.0', 'type': 'library'}]}
        advisory = {'Results': [{'Target': 'synthetic-requirements.txt', 'Vulnerabilities': [{
            'VulnerabilityID': 'SYNTHETIC-ADVISORY-001', 'PkgName': 'synthetic-library',
            'InstalledVersion': '1.0.0', 'FixedVersion': '2.0.0', 'Severity': 'HIGH',
            'Title': 'Fabricated dependency advisory for demonstration only'}]}]}
        report = analyze_supply_chain(sbom, advisory)
        result['findings'] = [record(x['id'], x['title'], x['severity'], 'bundled-sbom.json',
            x['recommendation'], 'synthetic_advisory', package=x['package'],
            installed_version=x['installed_version'], fixed_version=x['fixed_version'],
            sbom_match=x['sbom_match']) for x in report['findings']]
        result['summary'] = report['summary']
    elif scanner == 'secrets':
        result['findings'] = [record(x['type'], 'Synthetic credential-like assignment', x['severity'],
            'bundled-secrets.txt', 'Validate securely and rotate real exposed credentials.',
            'potential_exposure') for x in detect_secrets("api_key = 'SYNTHETIC-EXAMPLE-CREDENTIAL-ONLY'")]
    return result
