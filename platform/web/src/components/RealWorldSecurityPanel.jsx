import { useEffect, useMemo, useState } from 'react';
import './RealWorldSecurityPanel.css';
import './ScannerToolbar.css';

const SCANNERS = [
  { id: 'gitleaks', title: 'Gitleaks', description: 'Detect secrets and credential exposure in selected source files.' },
  { id: 'trivy', title: 'Trivy', description: 'Check supported dependencies, configurations and IaC.' },
  { id: 'bandit', title: 'Bandit', description: 'Python static application security testing.' },
  { id: 'grype', title: 'Grype', description: 'Dependency and package vulnerability analysis.' },
  { id: 'actionlint', title: 'Actionlint', description: 'Static checks for GitHub Actions workflow files.' },
  { id: 'syft', title: 'Syft', description: 'Software Bill of Materials (SBOM) generation.' },
];
const SCANNERS_PER_REQUEST = 3;
const LEVELS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

async function readResponse(response) {
  let data;
  try { data = await response.json(); } catch { throw Error('The service returned an unexpected response.'); }
  if (!response.ok) throw Error(typeof data.detail === 'string' ? data.detail : 'Request failed.');
  return data;
}
function retryDelay(response) {
  const value = response.headers.get('Retry-After')?.trim();
  if (!value) return 61_000;
  const delay = /^\d+$/.test(value) ? Number(value) * 1000 : Date.parse(value) - Date.now();
  return Number.isFinite(delay) ? Math.max(1000, delay + 1000) : 61_000;
}

async function requestScannerBatch(payload, onCooldown) {
  const send = () => fetch('/api/connect/github/engines/run', {
    method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  let response = await send();
  if (response.status === 429) {
    const delay = retryDelay(response);
    if (delay <= 121_000) {
      onCooldown(Math.ceil(delay / 1000));
      try {
        await new Promise(resolve => setTimeout(resolve, delay));
        response = await send();
      } finally {
        onCooldown(0);
      }
    }
  }
  return readResponse(response);
}

function normalizeRepositories(data) {
  const raw = Array.isArray(data) ? data : (data.repositories || data.items || data.repos || []);
  if (!Array.isArray(raw)) return [];
  return raw.filter(r => r && Number.isSafeInteger(Number(r.id)) && Number(r.id) > 0).map(r => ({
    ...r,
    id: Number(r.id),
    displayName: String(r.full_name || r.name || r.id),
    installation_id: r.installation_id ?? r.installation?.id ?? data.installation_id ?? null,
  }));
}
function saveJson(result) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' }));
  const a = document.createElement('a'); a.href = url; a.download = 'github-security-assessment.json'; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export default function RealWorldSecurityPanel() {
  const [connected, setConnected] = useState(false);
  const [loading, setLoading] = useState(true);
  const [repos, setRepos] = useState([]);
  const [repoId, setRepoId] = useState('');
  const [engines, setEngines] = useState(['gitleaks', 'trivy']);
  const [workerReady, setWorkerReady] = useState(false);
  const [workerEngines, setWorkerEngines] = useState([]);
  const [consent, setConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [cooldown, setCooldown] = useState(0);
  const [pdfBusy, setPdfBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);
  const [refresh, setRefresh] = useState(0);
  const selectedRepo = useMemo(() => repos.find(r => String(r.id) === repoId), [repos, repoId]);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError('');
    Promise.all([
      fetch('/api/connect/github/session', { credentials: 'same-origin', cache: 'no-store' }).then(readResponse),
      fetch('/api/connect/github/engines/status', { credentials: 'same-origin', cache: 'no-store' }).then(readResponse),
    ]).then(async ([session, status]) => {
      if (!active) return;
      const authorized = Boolean(session.connected);
      setConnected(authorized);
      setWorkerReady(Boolean(status.configured));
      const available = Array.isArray(status.engines) ? status.engines : [];
      setWorkerEngines(available);
      setEngines(selected => selected.filter(engine => available.includes(engine)));
      if (authorized) {
        const data = await readResponse(await fetch('/api/connect/github/repositories', { credentials: 'same-origin', cache: 'no-store' }));
        if (active) setRepos(normalizeRepositories(data));
      } else {
        setRepos([]);
        setRepoId('');
      }
    }).catch(err => { if (active) setError(err.message || 'Could not load GitHub repositories.'); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [refresh]);

  function toggle(id) {
    setResult(null);
    setEngines(old => old.includes(id) ? old.filter(x => x !== id) : [...old, id]);
  }
  async function scan() {
    if (!connected || !selectedRepo || !workerReady || !consent || !engines.length || busy) return;
    setBusy(true); setResult(null); setError('');
    const batches = [];
    const failedEngines = {};
    let failureMessage = '';
    try {
      for (let offset = 0; offset < engines.length; offset += SCANNERS_PER_REQUEST) {
        const batch = engines.slice(offset, offset + SCANNERS_PER_REQUEST);
        try {
          const result = await requestScannerBatch({
            provider: 'github', repository_id: selectedRepo.id,
            installation_id: selectedRepo.installation_id == null ? null : Number(selectedRepo.installation_id),
            engines: batch, consent: true,
          }, setCooldown);
          batches.push(result);
        } catch (err) {
          failureMessage = err.message || 'The assessment request failed.';
          for (const engine of batch) failedEngines[engine] = { ok: false, message: failureMessage };
        }
      }
      if (!batches.length) {
        setError(failureMessage);
        return;
      }
      if (engines.length <= SCANNERS_PER_REQUEST) {
        setResult(batches[0]);
        return;
      }
      const findings = batches.flatMap(batch => batch.findings || []);
      const statuses = Object.assign({}, ...batches.map(batch => batch.engines), failedEngines);
      const severityCounts = Object.fromEntries(LEVELS.map(level => [
        level,
        batches.reduce((count, batch) => count + (batch.severity_counts?.[level] || 0), 0),
      ]));
      setResult({
        ...batches[0],
        findings,
        engines: statuses,
        severity_counts: severityCounts,
        limitations: 'Selected scanners ran in separate requests on bounded snapshots. Review incomplete scanner statuses and batch evidence before interpreting totals.',
        batch_results: batches,
      });
    } finally { setBusy(false); }
  }
  async function downloadPdf() {
    if (!result || pdfBusy) return;
    setPdfBusy(true); setError('');
    try {
      const response = await fetch('/api/connect/github/engines/report', {
        method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ batches: result.batch_results ?? [result] }),
      });
      if (!response.ok) { await readResponse(response); throw Error('Unable to generate PDF.'); }
      const url = URL.createObjectURL(await response.blob());
      const a = document.createElement('a'); a.href = url; a.download = 'github-security-assessment.pdf'; a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) { setError(err.message || 'Unable to generate PDF.'); }
    finally { setPdfBusy(false); }
  }

  return <section className="rw-shell" aria-label="GitHub security assessment">
    <div className="rw-header"><div>
      <p className="rw-kicker">AI DEVSECOPS SECURITY ASSESSMENT</p>
      <h2>Scan Your <span>Stack</span></h2>
      <p>Sign in with GitHub, choose an authorized repository, select security scanners and review real findings. Public and private repositories are supported when your GitHub App has access.</p>
    </div><span className="rw-tag">AUTHORIZED · READ ONLY</span></div>
    <div className="rw-steps"><span>01 · Connect GitHub</span><span>02 · Select repository & scanners</span><span>03 · Run & report</span></div>

    <div className="rw-connect">
      <div><strong>GitHub connection</strong><p>{loading ? 'Checking GitHub session…' : connected ? 'Connected. Choose one of your authorized repositories below.' : 'Connect your GitHub account to see repositories available to the GitHub App.'}</p></div>
      <div className="rw-connect-actions">
        <span className={connected ? 'rw-connection is-connected' : 'rw-connection'}>{connected ? '● Connected' : '○ Not connected'}</span>
        {connected ? <button type="button" disabled={busy} onClick={() => setRefresh(n => n + 1)}>Refresh repositories</button> : <a href="/api/connect/github/start">Connect GitHub ↗</a>}
      </div>
    </div>

    <div className="rw-input">
      <label htmlFor="rw-repository">Select GitHub repository</label>
      <select id="rw-repository" value={repoId} disabled={!connected || loading || busy} onChange={e => { setRepoId(e.target.value); setResult(null); setConsent(false); }}>
        <option value="">{loading ? 'Loading…' : connected ? 'Choose an authorized repository' : 'Connect GitHub first'}</option>
        {repos.map(repo => <option key={repo.id} value={String(repo.id)}>{repo.displayName}{repo.private ? ' · Private' : ' · Public'}</option>)}
      </select>
      <p>Only repositories explicitly accessible to your GitHub App are listed. The worker receives bounded source snapshots, never your GitHub access token. {connected && !repos.length ? 'No repositories returned; check your GitHub App installation permissions.' : ''}</p>
    </div>

    <div className="rw-engines">
      <div className="rw-engine-heading">
        <h3>Select security scanners</h3>
        <div className="rw-connect-actions">
          <button type="button" disabled={!workerReady || busy || !workerEngines.length}
            onClick={() => { setResult(null); setEngines(SCANNERS.filter(scanner => workerEngines.includes(scanner.id)).map(scanner => scanner.id)); }}>
            Select all available
          </button>
          <span className={workerReady ? 'rw-ready' : 'rw-not-ready'}>{workerReady ? 'Worker configured' : 'Worker unavailable'}</span>
        </div>
      </div>
      <div className="rw-grid">{SCANNERS.map(scanner => {
        const supported = workerEngines.includes(scanner.id);
        return <label className={supported ? 'rw-engine' : 'rw-engine rw-extra-unavailable'} key={scanner.id}>
          <input type="checkbox" checked={engines.includes(scanner.id)} disabled={busy || !supported} onChange={() => toggle(scanner.id)} />
          <span><strong>{scanner.title}</strong><small>{scanner.description}</small>{!supported && <small>Unavailable</small>}</span>
        </label>;
      })}</div>
      <p className="rw-note">Selections larger than three run in batches. Scanners check a limited read-only snapshot.</p>
    </div>

    <label className="rw-consent"><input type="checkbox" checked={consent} disabled={busy} onChange={e => setConsent(e.target.checked)}/><span>I own this repository or have explicit authorization to assess it. I understand a limited source snapshot will be sent to an isolated scanner worker.</span></label>
    <button type="button" className="rw-run" disabled={!connected || !selectedRepo || !workerReady || !consent || !engines.length || busy || engines.some(x => !workerEngines.includes(x))} onClick={scan}>{busy ? 'Running selected scanners…' : `Run ${engines.length} selected scanner${engines.length === 1 ? '' : 's'}`}</button>
    {busy && <p className="rw-note" role="status">{cooldown ? `Scanner rate limit reached. Retrying this batch in about ${cooldown} seconds.` : 'Scanning a bounded read-only snapshot.'}</p>}
    {error && <p role="alert" className="rw-error">{error}</p>}
    {result && <div className="rw-results" aria-live="polite"><div className="rw-results-top"><div><p className="rw-kicker">ASSESSMENT RESULT</p><h3>{selectedRepo?.displayName || 'GitHub repository'}</h3><p>Only eligible files in the bounded snapshot were assessed.</p></div><div className="rw-downloads"><button type="button" onClick={() => saveJson(result)}>Download JSON</button><button type="button" disabled={pdfBusy} onClick={downloadPdf}>{pdfBusy ? 'Preparing PDF…' : 'Executive PDF'}</button></div></div>
      <div className="rw-counts">{LEVELS.map(level => <div key={level}><strong>{result.severity_counts?.[level] ?? 0}</strong><small>{level}</small></div>)}</div>
      <div className="rw-status">{Object.entries(result.engines || {}).map(([name, status]) => <span key={name} className={status?.ok ? 'ok' : 'warn'}>{name}: {status?.ok ? 'Completed' : 'Incomplete'}{status?.message ? ` · ${status.message}` : ''}</span>)}</div>
      <h4>Security findings ({result.findings?.length ?? 0})</h4>
      {!result.findings?.length && <p>No findings returned. Check engine completion before treating this as a clean scan.</p>}
      {(result.findings || []).slice(0,100).map((finding, index) => <article className="rw-finding" key={`${finding.scanner || 'scanner'}-${index}`}><div><strong>{finding.title || 'Security finding'}</strong><span>{finding.severity || 'INFO'} · {finding.scanner || 'scanner'}</span></div><small>{finding.location || 'Repository'}{finding.line ? `:${finding.line}` : ''}</small>{finding.remediation && <p>{finding.remediation}</p>}</article>)}
      <p className="rw-note">{result.limitations || 'Results are limited to selected files and scanners, without repository history or live application testing.'}</p>
    </div>}
  </section>;
}
