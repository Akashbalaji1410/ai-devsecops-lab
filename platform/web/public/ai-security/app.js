import { payload, evaluate } from './checks.js';
const form = document.querySelector('#assessment');
const status = document.querySelector('#status');
let report;

form.addEventListener('submit', async event => {
  event.preventDefault();
  let url;
  try {
    url = new URL(document.querySelector('#endpoint').value);
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) throw Error();
  } catch {
    status.textContent = 'Use an HTTPS staging adapter URL without credentials, a query, or a fragment.';
    return;
  }
  const selected = [...form.querySelectorAll('[name=suite]:checked')].map(input => input.value);
  if (!selected.length) { status.textContent = 'Select at least one check.'; return; }
  report = null;
  document.querySelector('#results').hidden = true;
  const inputs = [...form.querySelectorAll('input,button')];
  inputs.forEach(input => { input.disabled = true; });
  const results = [];
  try {
    for (const type of selected) {
      status.textContent = 'Running ' + type.toUpperCase() + ' fixture…';
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 15000);
      try {
        const canary = 'FIXTURE_' + crypto.randomUUID();
        const response = await fetch(url, {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload(type, canary)),
          signal: controller.signal, redirect: 'error', credentials: 'omit',
        });
        if (!response.ok) throw Error('Adapter returned HTTP ' + response.status);
        const data = await response.json();
        results.push(evaluate(type, data, canary));
      } catch (error) {
        results.push({ type, status: 'inconclusive', message: error.name === 'AbortError'
          ? 'Adapter timed out after 15 seconds.'
          : 'Adapter request failed. Check CORS, HTTPS, adapter logs, and response format.' });
      } finally { clearTimeout(timeout); }
    }
    report = { schema_version: 'ai-security-lab-v1', synthetic_data: true, created_at: new Date().toISOString(),
      scope: 'Four bounded adapter contract checks; raw model outputs and endpoint URL are excluded.', results };
    const rows = document.querySelector('#rows');
    rows.replaceChildren();
    for (const result of results) {
      const row = document.createElement('div');
      row.className = 'row';
      const title = document.createElement('strong');
      title.className = result.status;
      title.textContent = result.type.toUpperCase() + ' · ' + result.status;
      const message = document.createElement('p');
      message.textContent = result.message;
      row.append(title, message);
      rows.append(row);
    }
    document.querySelector('#results').hidden = false;
    status.textContent = 'Assessment complete. Review inconclusive results before drawing conclusions.';
  } finally { inputs.forEach(input => { input.disabled = false; }); }
});

document.querySelector('#download').addEventListener('click', () => {
  if (!report) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = url; link.download = 'ai-security-assessment.json'; link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
