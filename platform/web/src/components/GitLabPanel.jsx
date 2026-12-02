import { useEffect, useState } from 'react';
import './ConnectScanPanel.css';
const base='/api/connect/gitlab';
async function parse(response){const data=await response.json();if(!response.ok)throw Error(data.detail||'Request failed');return data;}
function saveJson(result){const url=URL.createObjectURL(new Blob([JSON.stringify(result,null,2)],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download='gitlab-repository-assessment.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
export default function GitLabPanel(){
 const [configured,setConfigured]=useState(false),[session,setSession]=useState({connected:false});
 const [repos,setRepos]=useState([]),[selected,setSelected]=useState(''),[busy,setBusy]=useState(false);
 const [error,setError]=useState(''),[result,setResult]=useState(null),[loading,setLoading]=useState(true);
 useEffect(()=>{let alive=true;Promise.all([fetch(base+'/status').then(parse),fetch(base+'/session').then(parse)])
 .then(([status,auth])=>{if(alive){setConfigured(status.configured);setSession(auth);}})
 .catch(e=>{if(alive)setError(e.message)}).finally(()=>{if(alive)setLoading(false)});return()=>{alive=false}},[]);
 useEffect(()=>{if(!session.connected)return;let alive=true;fetch(base+'/repositories').then(parse)
 .then(data=>{if(alive){setRepos(data.repositories||[]);setSelected(data.repositories?.[0]?String(data.repositories[0].id):'')}})
 .catch(e=>{if(alive)setError(e.message)});return()=>{alive=false}},[session.connected]);
 async function run(){if(!selected)return;setBusy(true);setError('');setResult(null);
 try{const r=await fetch(base+'/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({repository_id:Number(selected)})});setResult(await parse(r))}
 catch(e){setError(e.message)}finally{setBusy(false)}}
 async function logout(){try{await parse(await fetch(base+'/logout',{method:'POST'}));setSession({connected:false});setRepos([]);setSelected('');setResult(null)}catch(e){setError(e.message)}}
 return <section className="connectscan" aria-labelledby="gitlab-heading"><div className="connectscan-inner">
 <div className="connectscan-top"><div><span className="connectscan-kicker">SECOND CONNECTED PROVIDER · READ ONLY</span>
 <h2 id="gitlab-heading">Connect <span>GitLab.</span></h2>
 <p>Authorize GitLab.com once, choose a project you can access, and inspect selected repository files without copying personal access tokens into the website.</p></div><span className="connectscan-shield">OAUTH · READ-ONLY</span></div>
 <div className="connectscan-panel">
 {loading?<p>Checking GitLab connection…</p>:session.connected?<><div className="connectscan-status"><span>● Connected as <strong>{session.login}</strong></span><button onClick={logout}>Disconnect</button></div>
 <label htmlFor="gitlab-project">Authorized GitLab project</label><select id="gitlab-project" value={selected} onChange={e=>{setSelected(e.target.value);setResult(null)}}>
 {!repos.length&&<option value="">No projects found</option>}{repos.map(r=><option key={r.id} value={r.id}>{r.full_name}{r.private?' (private)':''}</option>)}</select>
 <p className="connectscan-muted">Up to 12 supported text files, 48 KB per file and 240 KB total. No clone, code execution or package installation.</p>
 <button className="connectscan-primary" onClick={run} disabled={busy||!selected}>{busy?'Inspecting files…':'Assess selected GitLab project'}</button></>:
 <><h3>Connect your GitLab account</h3><p>Use a GitLab OAuth application with read_api permission. Repository content is fetched only from projects your account can access.</p>
 {configured?<a className="connectscan-primary" href={base+'/start'}>Connect GitLab account</a>:
 <div className="connectscan-warning">Awaiting GitLab OAuth setup: GITLAB_OAUTH_CLIENT_ID, GITLAB_OAUTH_CLIENT_SECRET and GITLAB_SESSION_SECRET. The existing synthetic demo is still available.</div>}</>}
 </div>{error&&<p className="connectscan-error" role="alert">{error}</p>}
 {result&&<div className="connectscan-results"><div className="connectscan-result-head"><div><span className="connectscan-kicker">GITLAB ASSESSMENT</span><h3>{result.target}</h3></div>
 <button onClick={()=>saveJson(result)}>Download JSON</button></div><p className="connectscan-muted">{result.checked.length} files inspected · {result.inspected_bytes} bytes</p>
 <div className="connectscan-stats">{Object.entries(result.severity_counts).map(([level,count])=><div key={level}><strong>{count}</strong><small>{level}</small></div>)}</div>
 {result.findings.length?result.findings.map((f,i)=><article className="connectscan-finding" key={i}><span>{f.severity}</span><strong>{f.title}</strong><small>{f.location}</small><p>{f.remediation}</p></article>):<p>No heuristic indicators detected in selected files; this is not a complete security scan.</p>}
 <p className="connectscan-muted">{result.limitations}</p></div>}
 </div></section>
}
