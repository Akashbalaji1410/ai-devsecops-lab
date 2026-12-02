import { useState } from 'react';
import './IntegrationPanel.css';

const PROVIDERS = [
  { id: 'github', label: 'GitHub', hint: 'owner/repo', sample: 'owner/repository' },
  { id: 'gitlab', label: 'GitLab', hint: 'group/repo', sample: 'group/repository' },
  { id: 'bitbucket', label: 'Bitbucket', hint: 'workspace/repo', sample: 'workspace/repository' },
  { id: 'azure_devops', label: 'Azure DevOps', hint: 'org/project/repo', sample: 'organization/project/repository' },
  { id: 'docker_hub', label: 'Docker Hub', hint: 'namespace/image:tag', sample: 'namespace/image:tag' },
  { id: 'sonarqube_cloud', label: 'SonarQube Cloud', hint: 'project key', sample: 'organization_project-key' },
];
const levels = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
function download(data, name, type) {
  const url = URL.createObjectURL(new Blob([data], { type }));
  const anchor = document.createElement('a');
  anchor.href = url; anchor.download = name; anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export default function IntegrationPanel() {
  const [provider, setProvider] = useState('github');
  const [mode, setMode] = useState('demo');
  const [target, setTarget] = useState('');
  const [key, setKey] = useState('');
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [reportBusy, setReportBusy] = useState(false);
  const current = PROVIDERS.find((item) => item.id === provider);
  const reset = () => { setResult(null); setError(''); };
  const headers = { 'Content-Type': 'application/json', ...(mode === 'real' ? { 'X-Integration-Key': key } : {}) };
  async function assess(event) {
    event.preventDefault();
    reset(); setBusy(true);
    try {
      const response = await fetch('/api/integrations/assess', {
        method: 'POST', headers, cache: 'no-store',
        body: JSON.stringify({ provider, mode, target: mode === 'demo' ? '' : target.trim() }),
      });
      const body = await response.json();
      if (!response.ok) throw new Error(typeof body.detail === 'string' ? body.detail : 'Assessment failed (HTTP ' + response.status + ')');
      setResult(body);
    } catch (err) {
      setError(err.message || 'Unable to complete assessment.');
    } finally { setBusy(false); }
  }
  async function pdf() {
    if (!result) return;
    setReportBusy(true); setError('');
    try {
      const response = await fetch('/api/integrations/report', {
        method: 'POST', headers, cache: 'no-store', body: JSON.stringify({ assessment: result }),
      });
      if (!response.ok) {
        let detail = 'PDF generation failed.';
        try { const data = await response.json(); detail = data.detail || detail; } catch { /* no-op */ }
        throw new Error(detail);
      }
      download(await response.blob(), 'integration-security-report.pdf', 'application/pdf');
    } catch (err) { setError(err.message || 'PDF generation failed.'); }
    finally { setReportBusy(false); }
  }
  return (
    <section className="integration-section" aria-labelledby="integration-title">
      <div className="integration-shell">
        <div className="integration-heading">
          <div>
            <span className="integration-eyebrow">CONNECTED SECURITY ASSESSMENT / 06 PLATFORMS</span>
            <h2 id="integration-title">Connect your <span>security ecosystem</span></h2>
            <p>Explore six platform integrations using safe synthetic fixtures, or run bounded read-only checks with administrator-authorized access.</p>
          </div>
          <span className="integration-label">NO AWS · NO PUBLIC CREDENTIAL UPLOADS</span>
        </div>
        <div className="integration-mode" role="group" aria-label="Integration mode">
          <button type="button" className={mode === 'demo' ? 'active' : ''} onClick={() => { setMode('demo'); reset(); }}>Synthetic demo</button>
          <button type="button" className={mode === 'real' ? 'active' : ''} onClick={() => { setMode('real'); reset(); }}>Secured real integration</button>
        </div>
        <div className="integration-providers" role="group" aria-label="Select platform">
          {PROVIDERS.map((item) => (
            <button type="button" key={item.id} className={provider === item.id ? 'selected' : ''}
              aria-pressed={provider === item.id} onClick={() => { setProvider(item.id); setTarget(''); reset(); }}>
              <span className="integration-provider-icon">{item.label.slice(0, 1)}</span>{item.label}
            </button>
          ))}
        </div>
        <form className="integration-form" onSubmit={assess}>
          {mode === 'real' ? (
            <>
              <div className="integration-notice">
                <strong>Administrator-only · Read-only</strong>
                <span>Requires server-side INTEGRATION_ACCESS_KEY and provider credentials where needed. No OAuth account linking. Only enter repositories and accounts you are authorized to assess. Tokens must be configured on the backend, never pasted into the public website.</span>
              </div>
              <label htmlFor="integration-target">Repository, image or project identifier</label>
              <input id="integration-target" value={target} onChange={(event) => setTarget(event.target.value)}
                placeholder={current.sample} maxLength={350} required autoComplete="off" />
              <small>Expected format: {current.hint}. Official provider domains only.</small>
              <label htmlFor="integration-key">Administrator integration access key</label>
              <input id="integration-key" type="password" value={key} onChange={(event) => setKey(event.target.value)}
                placeholder="Configured separately on the server" autoComplete="off" required />
            </>
          ) : (
            <div className="integration-notice">
              <strong>Synthetic demo data only</strong>
              <span>Run a safe example for {current.label}. No external repository, registry or cloud account is accessed.</span>
            </div>
          )}
          <button className="integration-run" type="submit" disabled={busy}>{busy ? 'Assessing…' : mode === 'demo' ? 'Run synthetic assessment ↗' : 'Run authorized read-only assessment ↗'}</button>
        </form>
        {error && <p className="integration-error" role="alert">{error}</p>}
        {result && (
          <div className="integration-results" aria-live="polite">
            <div className="integration-result-top">
              <div><span className="integration-eyebrow">ASSESSMENT RESULTS</span>
                <h3>{current.label} <small>{result.mode === 'demo' ? 'Synthetic demo' : 'Read-only assessment'}</small></h3>
              </div>
              <div className="integration-downloads">
                <button type="button" onClick={() => download(JSON.stringify(result, null, 2), 'integration-security-results.json', 'application/json')}>Download JSON</button>
                <button type="button" onClick={pdf} disabled={reportBusy}>{reportBusy ? 'Generating PDF…' : 'Executive PDF'}</button>
              </div>
            </div>
            <p className="integration-scope">{result.scope}</p>
            <div className="integration-counts">
              {levels.map((level) => <div key={level}><strong>{result.severity_counts?.[level] ?? 0}</strong><span>{level}</span></div>)}
            </div>
            {result.findings?.length ? (
              <div className="integration-findings">
                {result.findings.map((item, index) => (
                  <article key={index}>
                    <div><span className={'integration-severity sev-' + item.severity.toLowerCase()}>{item.severity}</span><strong>{item.title}</strong></div>
                    <small>{item.location}</small><p>{item.remediation}</p>
                  </article>
                ))}
              </div>
            ) : <p className="integration-scope">No indicators found in the limited files or metadata checked. This does not establish that the target is secure.</p>}
            <p className="integration-disclaimer">{result.limitations}</p>
          </div>
        )}
      </div>
    </section>
  );
}
