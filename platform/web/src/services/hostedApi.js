import { saveBlob } from './publicDemo.js';

/** Same-origin requests; never fall back to fabricated client results on failure. */
export function createHostedClient(base = '') {
  async function fetchResponse(path, options = {}) {
    let response;
    try { response = await fetch(base + path, { ...options, signal: AbortSignal.timeout(45000) }); }
    catch { throw new Error('The hosted demo backend is unavailable. Please retry shortly.'); }
    if (!response.ok) {
      let error;
      try { error = await response.json(); } catch { /* Do not display HTML from an upstream error. */ }
      throw new Error(typeof error?.detail === 'string' ? error.detail : `Hosted request failed (HTTP ${response.status}).`);
    }
    return response;
  }
  return {
    async scenarios() {
      const response = await fetchResponse('/api/scenarios');
      const data = await response.json();
      if (!Array.isArray(data.scenarios)) throw new Error('Invalid hosted scenario list.');
      return data.scenarios;
    },
    async assess({ scenarios, files = [], textInput = '', inputMode = 'presets', syntheticConfirmed = false }) {
      if (!['presets','multi_input'].includes(inputMode)) throw new Error('Choose a supported input mode.');
      if (inputMode === 'presets' && (files.length || textInput.trim())) throw new Error('Preset mode accepts bundled synthetic presets only. Switch to Upload files + text.');
      let body, headers;
      if (inputMode === 'multi_input') {
        if (!syntheticConfirmed) throw new Error('Confirm all inputs are synthetic demo data.');
        if (!files.length && !textInput.trim()) throw new Error('Add synthetic files, pasted text, or both.');
        if (files.length > 5 || files.some(file=>file.size > 262144) || textInput.length > 10000) throw new Error('Input size limit exceeded.');
        body = new FormData();
        body.append('scenarios', JSON.stringify(scenarios));
        body.append('synthetic_confirmed', 'true');
        body.append('text_input', textInput);
        files.forEach(file=>body.append('files',file));
      } else {
        headers = { 'Content-Type': 'application/json' };
        body = JSON.stringify({ scenarios });
      }
      const response = await fetchResponse('/api/assessments', {
        method: 'POST', headers, body,
      });
      const report = await response.json();
      if (report.execution_origin !== 'hosted_fastapi' || !report.report_token) throw new Error('Invalid hosted assessment response.');
      return report;
    },
    async report(assessment, kind) {
      if (!['json', 'summary', 'detailed'].includes(kind) || !assessment.report_token) throw new Error('Invalid report selection.');
      const response = await fetchResponse('/api/reports/' + kind, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ report_token: assessment.report_token }),
      });
      const expected = kind === 'json' ? 'application/json' : 'application/pdf';
      if (!response.headers.get('content-type')?.startsWith(expected)) throw new Error('Unexpected hosted report format.');
      return response.blob();
    },
  };
}

export async function downloadHostedReport(assessment, kind) {
  const blob = await createHostedClient().report(assessment, kind);
  saveBlob(blob, `synthetic-${assessment.assessment_id}-${kind}.${kind === 'json' ? 'json' : 'pdf'}`);
}
