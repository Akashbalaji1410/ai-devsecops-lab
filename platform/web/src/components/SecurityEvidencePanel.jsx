import {useEffect,useState} from 'react';
export default function SecurityEvidencePanel(){
 const [evidence,setEvidence]=useState(null);
 useEffect(()=>{let active=true;fetch('/api/security/evidence/summary',{cache:'no-store'}).then(r=>r.ok?r.json():null).then(v=>{if(active)setEvidence(v)}).catch(()=>{});return()=>{active=false}},[]);
 if(!evidence)return null;
 return <section aria-label="Historical synthetic lab evidence" style={{marginTop:20,padding:24,border:'1px solid #32685b',borderRadius:18,background:'#10252a',color:'#eafff8'}}>
 <p style={{fontSize:11,letterSpacing:2,color:'#82dfc6',margin:'0 0 6px'}}>VERIFIED HISTORICAL TEST OUTPUT</p>
 <h3 style={{fontSize:22,margin:'0 0 8px'}}>Synthetic security lab evidence</h3>
 <p style={{color:'#a7c7bd',fontSize:13,lineHeight:1.7}}>Aggregated results from earlier local test runs. These are not live scans or evidence of a current clean assessment.</p>
 <div style={{display:'grid',gridTemplateColumns:'repeat(auto-fit,minmax(190px,1fr))',gap:12,margin:'20px 0'}}>
 {evidence.tests.map(t=><article key={t.tool} style={{background:'#0c2025',border:'1px solid #345c52',borderRadius:12,padding:14}}>
 <strong style={{fontSize:14}}>{t.tool}</strong>
 <p style={{fontSize:13,color:t.failed?'#f2c2a2':'#9ae7d0',margin:'9px 0'}}>{t.passed} passed · {t.failed} failed · {t.errors} errors</p>
 <small style={{color:'#9cbeb4',fontSize:11}}>{t.timestamp.slice(0,10)} · {t.mode}</small>
 </article>)}</div>
 <p style={{fontSize:12,color:'#f2c2a2'}}>One advanced LLM indirect prompt-injection test failed.</p>
 <p style={{fontSize:12,color:'#a7c7bd'}}>Historical supply-chain assessment: {evidence.trivy_supply_chain.total_components} components, {evidence.trivy_supply_chain.total_findings} Trivy findings (1 critical, 9 high, 15 medium, 1 low).</p>
 <small style={{color:'#91afa6'}}>No raw scan outputs, prompts, credentials, or signing keys are published.</small>
 </section>
}
