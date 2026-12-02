import { DEMO_SCENARIOS, buildDemoAssessment } from './publicDemo.js';
import { createHostedClient } from './hostedApi.js';
export const PUBLIC_DEMO = import.meta.env?.VITE_PUBLIC_DEMO === '1';
export const HOSTED_BACKEND = import.meta.env?.VITE_HOSTED_BACKEND === '1';
const API_BASE = (import.meta.env?.VITE_API_BASE_URL || 'http://127.0.0.1:8000').replace(/\/$/, '');

async function request(path, options) {
  let response;
  try { response = await fetch(`${API_BASE}${path}`, options); }
  catch { throw new Error('Cannot reach the backend. Start FastAPI on port 8000 and check CORS.'); }
  let data;
  try { data = await response.json(); }
  catch { throw new Error(`Backend returned an unreadable response (HTTP ${response.status}).`); }
  if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : `Request failed (HTTP ${response.status}).`);
  return data;
}

export async function getScenarios() {
  if (HOSTED_BACKEND) return createHostedClient().scenarios();
  if (PUBLIC_DEMO) return DEMO_SCENARIOS;
  const data = await request('/api/scenarios');
  if (!Array.isArray(data.scenarios)) throw new Error('Backend returned an invalid scanner list.');
  return data.scenarios.filter(item => !['sast', 'semgrep', 'checkov'].includes(item.id));
}

export async function runAssessment({ scenarios, files = [], textInput = '', inputMode = 'presets', syntheticConfirmed = false }) {
  if (HOSTED_BACKEND) return createHostedClient().assess({ scenarios, files, textInput, inputMode, syntheticConfirmed });
  if (PUBLIC_DEMO) {
    if (files.length || textInput.trim()) throw new Error('Public demo accepts preset synthetic scenarios only.');
    return buildDemoAssessment(scenarios);
  }
  if (!scenarios.length) throw new Error('Select at least one scanner.');
  if (!files.length && !textInput.trim()) throw new Error('Add demonstration text or files.');
  const body = new FormData();
  body.append('scenarios', JSON.stringify(scenarios));
  body.append('text_input', textInput);
  files.forEach(file => body.append('files', file));
  return request('/api/assessments', { method: 'POST', body });
}

export function getReportUrl(assessmentId, kind) {
  if (!['json', 'summary', 'detailed'].includes(kind) || !/^[a-f0-9]{32}$/.test(assessmentId)) throw new Error('Invalid report link.');
  return `${API_BASE}/api/assessments/${assessmentId}/reports/${kind}`;
}
