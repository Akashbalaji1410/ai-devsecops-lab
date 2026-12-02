import {useEffect,useRef,useState} from 'react';
const SCENARIOS=[
 ['promptfoo','Promptfoo','Local Phi-3 LLM evaluation'],
 ['zap','OWASP ZAP','Synthetic loopback passive DAST'],
 ['trivy-advanced','Advanced Trivy','Synthetic CycloneDX SBOM and IaC'],
 ['rag','RAG security','Synthetic retrieval isolation and injection'],
 ['agent','Agent security','Synthetic tool authorization and approval'],
 ['supply-chain','Supply chain','Cosign signature and tamper verification']
];
const root='/api/security/worker/extended';
async function jsonResponse(response){let body;try{body=await response.json()}catch{throw Error('Unexpected service response')};if(!response.ok)throw Error(typeof body.detail==='string'?body.detail:'Request failed');return body}
export default function ExtendedWorkerPanel(){
 const [status,setStatus]=useState(null),[scenario,setScenario]=useState('rag'),[key,setKey]=useState(''),[running,setRunning]=useState(false),[result,setResult]=useState(null),[error,setError]=useState(''),[job,setJob]=useState(null);
 const active=useRef(true);
 useEffect(()=>{active.current=true;fetch(root+'/status',{cache:'no-store'}).then(jsonResponse).then(s=>{if(active.current)setStatus(s)}).catch(()=>{if(active.current)setError('Worker status could not be checked')});return()=>{active.current=false}},[]);
 async function execute(){
  if(!key||!status?.admin_configured||!status?.worker_reachable||running)return;
  setRunning(true);setError('');setResult(null);setJob(null);
  const headers={'Content-Type':'application/json','X-Integration-Access-Key':key};
  try{
   const created=await jsonResponse(await fetch(root+'/jobs',{method:'POST',headers,body:JSON.stringify({scenario,synthetic_demo_data:true})}));
   setJob(created.job_id);
   let completed=false;
   for(let i=0;i<90&&active.current;i++){
    await new Promise(resolve=>setTimeout(resolve,2000));
    if(!active.current)break;
    const current=await jsonResponse(await fetch(root+'/jobs/'+encodeURIComponent(created.job_id),{headers:{'X-Integration-Access-Key':key},cache:'no-store'}));
    if(current.status==='completed'||current.status==='failed'){
     setResult(current.result||null);completed=true;break;
    }
   }
   if(!completed&&active.current)setError('Job is still pending or polling timed out; rerun the status check later.');
  }catch(e){if(active.current)setError(e.message||'Assessment failed')}
  finally{if(active.current)setRunning(false)}
 }
 const ready=Boolean(status?.worker_reachable);
 const canRun=ready&&status?.admin_configured&&status?.scenarios?.[scenario]&&key.length>0&&!running;
 return <section aria-label="Isolated scanner execution" style={{marginTop:20,padding:24,border:'1px solid #32685b',borderRadius:18,background:'#10252a',color:'#eafff8'}}>
  <p style={{fontSize:11,letterSpacing:2,color:'#82dfc6',margin:'0 0 6px'}}>ISOLATED SECURITY TEST RUNNER</p>
  <h3 style={{fontSize:22,margin:'0 0 8px'}}>Run approved synthetic security tests</h3>
  <p style={{fontSize:13,lineHeight:1.7,color:'#aac8bf'}}>Tests execute on your authenticated external worker, not in Vercel. Only a configured administrator can launch a fixed synthetic scenario. No arbitrary target URLs or files are accepted.</p>
  <p style={{fontSize:12,color:ready?'#9ae7d0':'#f2c2a2'}}>Worker: {ready?'Reachable':'Not connected or not updated'} · Operator access: {status?.admin_configured?'Configured':'Not configured'}</p>
  <div style={{display:'grid',gridTemplateColumns:'repeat(auto-fit,minmax(190px,1fr))',gap:9,margin:'18px 0'}}>{SCENARIOS.map(([id,name,description])=><label key={id} style={{border:scenario===id?'1px solid #83e6c8':'1px solid #345b52',background:'#0b2126',padding:12,borderRadius:10,cursor:'pointer',display:'flex',gap:9}}><input type="radio" name="extended-scenario" value={id} checked={scenario===id} onChange={()=>{setScenario(id);setResult(null)}} style={{accentColor:'#81e6c8'}}/><span><strong style={{fontSize:13}}>{name}</strong><small style={{display:'block',color:'#9cbeb4',fontSize:11,marginTop:5}}>{description}</small><small style={{display:'block',fontSize:10,color:status?.scenarios?.[id]?'#8de8cb':'#d8b692',marginTop:6}}>{status?.scenarios?.[id]?'Worker tool available':'Not ready'}</small></span></label>)}</div>
  <label style={{display:'block',fontSize:12,color:'#d5ede3',marginBottom:8}}>Operator access key (kept only in this page session)</label>
  <input type="password" autoComplete="off" placeholder="Configured separately in Vercel" value={key} onChange={e=>setKey(e.target.value)} style={{boxSizing:'border-box',maxWidth:420,width:'100%',padding:12,border:'1px solid #4b766a',borderRadius:10,background:'#081d23',color:'#f1fff9'}}/>
  <div style={{marginTop:13}}><button type="button" disabled={!canRun} onClick={execute} style={{padding:'12px 18px',background:canRun?'#7be7c6':'#31554c',color:canRun?'#08251c':'#adcac0',border:0,borderRadius:10,cursor:canRun?'pointer':'not-allowed',fontWeight:700}}>{running?'Running selected scenario…':'Run synthetic assessment'}</button></div>
  {job&&<p style={{fontSize:11,color:'#9cbeb4'}}>Job submitted: {job}</p>}
  {error&&<p role="alert" style={{fontSize:12,color:'#ffc1c4'}}>{error}</p>}
  {result&&<div aria-live="polite" style={{marginTop:18,padding:15,borderRadius:12,background:'#0b2025',border:'1px solid #376256'}}><strong style={{color:result.ok?'#91ebcc':'#ffc1c4'}}>{result.engine}: {result.ok?'Completed':'Incomplete'}</strong><p style={{fontSize:12,color:'#c6e0d6'}}>{result.message}</p><pre style={{whiteSpace:'pre-wrap',overflowWrap:'anywhere',fontSize:11,color:'#b3d5c9'}}>{JSON.stringify({coverage:result.coverage,severity_counts:result.severity_counts,details:result.details},null,2)}</pre></div>}
  <p style={{fontSize:11,color:'#9cbeb4',lineHeight:1.7,marginTop:16}}>Availability is not a passing scan. RAG and agent mock-mode results do not prove model safety. ZAP uses a worker-created local target and passive checks only.</p>
 </section>
}
