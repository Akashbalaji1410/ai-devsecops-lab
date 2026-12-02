import {useEffect,useState} from 'react';
import './SecurityIntegrationsPanel.css';
const names=[
 ['sonarqube_cloud','SonarQube Cloud','GitHub Actions security findings','Server-side, administrator-only read access'],
 ['promptfoo','Promptfoo','LLM prompt injection and adversarial evaluations','Isolated test runner required'],
 ['owasp_zap','OWASP ZAP','Controlled API and web DAST','Synthetic target and allowlist required'],
 ['trivy_advanced','Advanced Trivy','Container, IaC and SBOM coverage','Worker adapter required'],
 ['rag_security','RAG security','Retrieval isolation and document injection','Synthetic assessment available'],
 ['agent_security','Agent security','Tool authorization and approval gates','Synthetic assessment available'],
 ['supply_chain','Supply chain','SBOM and artifact integrity checks','Synthetic assessment available']
];
export default function SecurityIntegrationsPanel(){
 const [status,setStatus]=useState(null),[error,setError]=useState('');
 useEffect(()=>{let active=true;fetch('/api/security/integrations/status',{cache:'no-store'}).then(r=>{if(!r.ok)throw Error('Readiness service unavailable');return r.json()}).then(v=>{if(active)setStatus(v)}).catch(e=>{if(active)setError(e.message)});return()=>{active=false}},[]);
 return <section className="sec-integration" aria-label="Security integration readiness"><div className="sec-integration-head"><p>SECURITY TESTING EXPANSION</p><h3>Scanner & testing integrations</h3><span>SonarQube Cloud, Promptfoo, OWASP ZAP, Advanced Trivy, RAG, agent and supply chain testing</span></div>
 <div className="sec-integration-grid">{names.map(([id,title,description,note])=>{const item=status?.[id];const synthetic=item?.mode==='synthetic local assessment';const live=id==='sonarqube_cloud';return <article className="sec-integration-item" key={id}><div className="sec-integration-top"><strong>{title}</strong><span className={synthetic?'sec-integration-state demo':'sec-integration-state'}>{synthetic?'Synthetic demo':live?'Admin API':'Worker pending'}</span></div><p>{description}</p><small>{note}</small>{live&&<small>Sonar token: {item?.token_configured?'configured':'not configured'} · GitHub Actions artifact import pending</small>}{item?.needs&&<small>Next: {item.needs}</small>}</article>})}</div>
 {error&&<p className="sec-integration-error" role="alert">{error}</p>}
 <p className="sec-integration-disclaimer">This dashboard reports integration readiness, not scan success. Live findings are not exposed in the public demo. Run only authorized, synthetic test workloads.</p>
 </section>
}
