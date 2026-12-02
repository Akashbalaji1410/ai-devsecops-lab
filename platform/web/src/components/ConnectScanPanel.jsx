import { useEffect, useState } from 'react';
import './ConnectScanPanel.css';

const fileTypes = ['Python .py', 'JavaScript .js/.jsx', 'TypeScript .ts/.tsx', 'Java .java',
  'Go .go / go.mod', 'Ruby .rb', 'Shell .sh', 'JSON .json', 'YAML .yaml/.yml',
  'Terraform .tf', 'Dockerfile', 'Requirements / lockfiles', 'Maven / Gradle',
  'TOML .toml', 'XML .xml', 'Markdown .md', 'Properties .properties'];
const base = '/api/connect/github';
async function json(response) {
  let data;
  try { data = await response.json(); } catch { throw new Error('Backend returned an invalid response.'); }
  if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'Request failed.');
  return data;
}
function download(content, name, type) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement('a');
  link.href = url; link.download = name; link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export default function ConnectScanPanel() {
  const [tab, setTab] = useState('demo');
  const [configured, setConfigured] = useState(false);
  const [loading, setLoading] = useState(true);
  const [session, setSession] = useState({ connected: false });
  const [repos, setRepos] = useState([]);
  const [selected, setSelected] = useState('');
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [pdfBusy, setPdfBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => {
    let live = true;
    Promise.all([
      fetch(base + '/status').then(json),
      fetch(base + '/session', { credentials: 'same-origin' }).then(json),
    ]).then(([status, auth]) => {
      if (!live) return;
      setConfigured(Boolean(status.configured));
      setSession(auth);
      if (auth.connected) setTab('connected');
    }).catch(() => { if (live) setError('The connection service is temporarily unavailable.'); })
      .finally(() => { if (live) setLoading(false); });
    return () => { live = false; };
  }, []);
  useEffect(() => {
    if (!session.connected) return;
    let live = true;
    fetch(base + '/repositories', { credentials: 'same-origin' }).then(json)
      .then((data) => {
        if (!live) return;
        const list = data.repositories || [];
        setRepos(list);
        setSelected(list[0] ? String(list[0].id) : '');
      }).catch((err) => { if (live) setError(err.message); });
    return () => { live = false; };
  }, [session.connected]);
  async function run() {
    const repo = repos.find((r) => String(r.id) === selected);
    if (!repo) return;
    setBusy(true); setResult(null); setError('');
    try {
      const response = await fetch(base + '/scan', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ installation_id: repo.installation_id, repository_id: repo.id }),
      });
      setResult(await json(response));
    } catch (err) { setError(err.message); }
    finally { setBusy(false); }
  }
  async function exportPdf() {
    if (!result) return;
    setPdfBusy(true); setError('');
    try {
      const response = await fetch(base + '/report', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ assessment: result }),
      });
      if (!response.ok) await json(response);
      download(await response.blob(), 'github-connected-assessment.pdf', 'application/pdf');
    } catch (err) { setError(err.message); }
    finally { setPdfBusy(false); }
  }
  async function logout() {
    try {
      await json(await fetch(base + '/logout', { method: 'POST', credentials: 'same-origin' }));
      setSession({ connected: false }); setRepos([]); setSelected(''); setResult(null);
    } catch (err) { setError(err.message); }
  }
  return <section className="connectscan" aria-labelledby="connectscan-heading"><div className="connectscan-inner">
    <div className="connectscan-top"><div>
      <span className="connectscan-kicker">ACCOUNT-CONNECTED REPOSITORY ASSESSMENT</span>
      <h2 id="connectscan-heading">Connect. Select. <span>Assess.</span></h2>
      <p>Connect GitHub once, choose an authorized repository and inspect supported files without pasting an access token.</p>
    </div><span className="connectscan-shield">READ-ONLY · BOUNDED</span></div>
    <div className="connectscan-tabs" role="tablist" aria-label="Assessment options">
      {[['demo','Try demo'],['connected','Connect & scan'],['files','Supported files']].map(([id,label]) =>
        <button key={id} role="tab" aria-selected={tab === id} className={tab === id ? 'selected' : ''} onClick={() => setTab(id)}>{label}</button>)}
    </div>
    {tab === 'demo' && <div className="connectscan-panel">
      <h3>Explore without connecting an account</h3>
      <p>The existing Multi-Input Assessment and six-platform synthetic demos remain available above. No external repository or credentials are accessed.</p>
      <button className="connectscan-primary" onClick={() => setTab('connected')}>Explore account connection</button>
    </div>}
    {tab === 'files' && <div className="connectscan-panel">
      <h3>Supported repository files</h3>
      <p>Connected inspection reads up to <strong>24 text files</strong>, <strong>60 KB per file</strong> and <strong>480 KB total</strong>, prioritizing manifests, CI/CD, Docker and Terraform. Binary and private-key files are excluded.</p>
      <div className="connectscan-types">{fileTypes.map((item) => <span key={item}>{item}</span>)}</div>
      <p className="connectscan-muted">This is bounded heuristic inspection, not a full repository clone, dependency CVE scan, container layer scan or code execution. Existing synthetic file uploads remain available in Multi-Input Assessment.</p>
    </div>}
    {tab === 'connected' && <div className="connectscan-panel">
      {loading ? <p>Checking connection…</p> : session.connected ? <>
        <div className="connectscan-status"><span>● Connected as <strong>{session.login}</strong></span><button onClick={logout}>Disconnect</button></div>
        <label htmlFor="connectscan-repo">Authorized repository</label>
        <select id="connectscan-repo" value={selected} onChange={(e) => { setSelected(e.target.value); setResult(null); }}>
          {!repos.length && <option value="">No authorized repositories found</option>}
          {repos.map((r) => <option key={r.id} value={r.id}>{r.full_name}{r.private ? ' (private)' : ''}</option>)}
        </select>
        <p className="connectscan-muted">Only repositories authorized for your GitHub App installation are listed.</p>
        <button className="connectscan-primary" onClick={run} disabled={!selected || busy}>{busy ? 'Inspecting selected files…' : 'Run read-only assessment'}</button>
      </> : <>
        <h3>Connect GitHub</h3>
        <p>Authorize a GitHub App for only the repositories you choose. The session uses an encrypted, short-lived HttpOnly cookie.</p>
        {configured ? <a className="connectscan-primary" href={base + '/start'}>Connect GitHub account</a> :
          <div className="connectscan-warning">Awaiting administrator configuration: GITHUB_APP_CLIENT_ID, GITHUB_APP_CLIENT_SECRET, GITHUB_APP_SESSION_SECRET and PUBLIC_BASE_URL. The synthetic demo is still available.</div>}
      </>}
    </div>}
    {error && <p className="connectscan-error" role="alert">{error}</p>}
    {tab === 'connected' && result && <div className="connectscan-results">
      <div className="connectscan-result-head"><div><span className="connectscan-kicker">CONNECTED ASSESSMENT</span><h3>{result.target}</h3></div>
        <div className="connectscan-actions">
          <button onClick={() => download(JSON.stringify(result, null, 2), 'github-repository-assessment.json', 'application/json')}>Download JSON</button>
          <button onClick={exportPdf} disabled={pdfBusy}>{pdfBusy ? 'Generating…' : 'Executive PDF'}</button>
        </div>
      </div>
      <p className="connectscan-muted">{result.checked.length} files inspected · {result.inspected_bytes} bytes · {result.eligible_files} eligible files</p>
      <div className="connectscan-stats">{Object.entries(result.severity_counts).map(([level,count]) =>
        <div key={level}><strong>{count}</strong><small>{level}</small></div>)}</div>
      {result.findings.length ? result.findings.map((f,i) => <article className="connectscan-finding" key={i}>
        <span>{f.severity}</span><strong>{f.title}</strong><small>{f.location}</small><p>{f.remediation}</p>
      </article>) : <p>No indicators found in the selected files. This does not mean the repository is secure.</p>}
      <p className="connectscan-muted">{result.limitations}</p>
    </div>}
    <div className="connectscan-footer"><span>GitHub App connection first</span><span>GitLab · Bitbucket · Azure DevOps · Docker Hub · SonarQube Cloud remain in the existing integration section</span></div>
  </div></section>;
}
