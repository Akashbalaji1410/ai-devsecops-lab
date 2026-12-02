import { useEffect, useState } from 'react';
import './ConnectScanPanel.css';
import './RepositoryScansPanel.css';
const providers=[{id:'github',label:'GitHub'},{id:'gitlab',label:'GitLab'}];
const options=[
 {id:'secrets',name:'Secrets indicators',detail:'Pattern-based credential exposure checks'},
 {id:'code',name:'Code security',detail:'Dynamic evaluation, unsafe deserialization and TLS indicators'},
 {id:'configuration',name:'Docker configuration',detail:'Base image tags, runtime user and remote ADD'},
 {id:'iac',name:'Infrastructure as Code',detail:'Terraform and YAML exposure indicators'},
 {id:'ci_cd',name:'CI/CD security',detail:'GitHub Actions, GitLab CI and pipeline indicators'},
 {id:'dependencies',name:'Dependency advisories',detail:'OSV lookup for pinned Python and npm dependencies'},
 {id:'sbom',name:'SBOM advisories',detail:'OSV lookup for CycloneDX package URLs'},
];
async function parse(r){let data;try{data=await r.json()}catch{throw Error('Invalid backend response')};if(!r.ok)throw Error(data.detail||'Request failed');return data}
function save(content,name,type){const url=URL.createObjectURL(new Blob([content],{type}));const a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)}
export default function RepositoryScansPanel(){
 const [provider,setProvider]=useState('github'),[states,setStates]=useState({}),[repos,setRepos]=useState([]),[selected,setSelected]=useState(''),[checks,setChecks]=useState(['secrets','code','configuration','iac','ci_cd','dependencies','sbom']);
 const [busy,setBusy]=useState(false),[error,setError]=useState(''),[result,setResult]=useState(null),[pdfBusy,setPdfBusy]=useState(false);
 const [loading,setLoading]=useState(true);
 useEffect(()=>{let alive=true;Promise.all(providers.map(async p=>{
   try{const [status,session]=await Promise.all([fetch('/api/connect/'+p.id+'/status').then(parse),fetch('/api/connect/'+p.id+'/session').then(parse)]);
   return [p.id,{...status,...session}]}catch(e){return [p.id,{configured:false,connected:false,error:e.message}]}
 })).then(all=>{if(alive){setStates(Object.fromEntries(all));if(all.find(x=>x[1].connected)?.[0])setProvider(all.find(x=>x[1].connected)[0])}})
 .finally(()=>{if(alive)setLoading(false)});return()=>{alive=false}},[]);
 useEffect(()=>{setRepos([]);setSelected('');setResult(null);setError('');
  if(!states[provider]?.connected)return;let alive=true;
  fetch('/api/connect/'+provider+'/repositories').then(parse).then(data=>{
   if(alive){const list=data.repositories||[];setRepos(list);setSelected(list[0]?String(list[0].id):'')}
  }).catch(e=>{if(alive)setError(e.message)});return()=>{alive=false};
 },[provider,states]);
 async function run(){const repo=repos.find(r=>String(r.id)===selected);if(!repo||!checks.length)return;
  setBusy(true);setError('');setResult(null);
  try{const data=await parse(await fetch('/api/connect/'+provider+'/scans/run',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({provider,repository_id:repo.id,installation_id:provider==='github'?repo.installation_id:null,checks})}));setResult(data)}
  catch(e){setError(e.message)}finally{setBusy(false)}
 }
 async function logout(){try{await parse(await fetch('/api/connect/'+provider+'/logout',{method:'POST',credentials:'same-origin'}));
  setStates(old=>({...old,[provider]:{...old[provider],connected:false}}));setResult(null);setRepos([]);setSelected('');setError('')}
  catch(e){setError(e.message)}
 }
 async function pdf(){if(!result)return;setPdfBusy(true);setError('');
  try{const r=await fetch('/api/connect/'+provider+'/scans/report',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({assessment:result})});
   if(!r.ok)await parse(r);save(await r.blob(),'connected-repository-assessment.pdf','application/pdf')}
  catch(e){setError(e.message)}finally{setPdfBusy(false)}
 }
 const current=states[provider]||{};
 return <section className="connectscan" aria-labelledby="repo-scans-heading"><div className="connectscan-inner">
 <div className="connectscan-top"><div><span className="connectscan-kicker">CONNECTED REPOSITORY SECURITY</span>
 <h2 id="repo-scans-heading">Connect. Select. <span>Assess.</span></h2>
 <p>Choose an authorized GitHub or GitLab repository, select security checks and generate consolidated findings. No repository code is executed.</p>
 </div><span className="connectscan-shield">READ-ONLY · BOUNDED</span></div>
 <div className="connectscan-tabs" role="tablist" aria-label="Connected provider">
 {providers.map(p=><button role="tab" aria-selected={provider===p.id} className={provider===p.id?'selected':''} key={p.id} onClick={()=>setProvider(p.id)}>{p.label}{states[p.id]?.connected?' · Connected':''}</button>)}
 </div>
 <div className="connectscan-panel">{loading?<p>Checking account connections…</p>:current.connected?<>
 <div className="connectscan-status"><span>● Connected as <strong>{current.login}</strong></span><button onClick={logout}>Disconnect</button></div>
 <label htmlFor="connected-repo">Authorized repository</label>
 <select id="connected-repo" value={selected} onChange={e=>{setSelected(e.target.value);setResult(null)}}>
 {!repos.length&&<option value="">No authorized repositories found</option>}
 {repos.map(r=><option key={r.id} value={r.id}>{r.full_name}{r.private?' (private)':''}</option>)}</select>
 {!repos.length&&<p className="connectscan-muted">{provider==='github'?'Install the GitHub App, grant Contents: Read-only and select repositories in GitHub settings.':'Check GitLab project membership and OAuth read_api permission.'}</p>}
 </>:<><h3>Connect {provider==='github'?'GitHub':'GitLab'}</h3>
 <p>{provider==='github'?'Install and authorize the GitHub App with read-only Contents access to selected repositories.':'Authorize GitLab.com with the read_api scope. Only projects your account can read will be listed.'}</p>
 {current.configured?<a className="connectscan-primary" href={'/api/connect/'+provider+'/start'}>Connect {provider==='github'?'GitHub':'GitLab'} account</a>:
 <div className="connectscan-warning">{provider==='github'?'GitHub App connection requires administrator configuration.':'GitLab OAuth requires GITLAB_OAUTH_CLIENT_ID, GITLAB_OAUTH_CLIENT_SECRET and GITLAB_SESSION_SECRET in Vercel.'} The synthetic demo remains available.</div>}
 </>}
 {current.connected&&<><h3 style={{marginTop:24}}>Select security checks</h3>
 <div className="repo-scan-options">{options.map(o=><label className="repo-scan-option" key={o.id}>
 <input type="checkbox" checked={checks.includes(o.id)} onChange={e=>setChecks(prev=>e.target.checked?[...prev,o.id]:prev.filter(x=>x!==o.id))}/>
 <span><strong>{o.name}</strong><small>{o.detail}</small></span></label>)}</div>
 <p className="connectscan-muted">OSV dependency checks send package names and pinned versions to osv.dev; no source code is sent. Limit: 12 text files, 48 KB each, 240 KB total.</p>
 <button className="connectscan-primary" disabled={busy||!selected||!checks.length} onClick={run}>{busy?'Running read-only checks…':'Run selected security checks'}</button>
 </>}
 </div>
 {error&&<p className="connectscan-error" role="alert">{error}</p>}
 {result&&<div className="connectscan-results"><div className="connectscan-result-head"><div><span className="connectscan-kicker">CONSOLIDATED ASSESSMENT</span><h3>{result.target}</h3></div>
 <div className="repo-scan-actions"><button onClick={()=>save(JSON.stringify(result,null,2),'connected-repository-assessment.json','application/json')}>Download JSON</button>
 <button onClick={pdf} disabled={pdfBusy}>{pdfBusy?'Generating…':'Executive PDF'}</button></div></div>
 <p className="connectscan-muted">{result.checked.length} files · {result.inspected_bytes} bytes · {result.checks.join(', ')}</p>
 <div className="connectscan-stats">{Object.entries(result.severity_counts).map(([level,count])=><div key={level}><strong>{count}</strong><small>{level}</small></div>)}</div>
 {result.findings.length?result.findings.map((f,i)=><article className="connectscan-finding" key={i}><span>{f.severity}</span><strong>{f.title}</strong><small>{f.location} · {f.scanner}</small><p>{f.remediation}</p></article>):<p>No indicators detected in inspected files. This does not prove the repository is secure.</p>}
 <p className="connectscan-muted">{result.advisory_status}</p><p className="connectscan-muted">{result.limitations}</p></div>}
 <div className="connectscan-footer"><span>GitHub & GitLab · Account-based OAuth</span><span>Bitbucket, Azure DevOps, Docker Hub and SonarQube Cloud retain the existing integration interface</span></div>
 </div></section>
}
