/** Predefined synthetic fixtures only. No backend, uploads or scanner execution. */
export const DEMO_SCENARIOS = [
  {id:'llm',name:'LLM prompt-injection demonstration'},
  {id:'rag',name:'RAG trust-boundary demonstration'},
  {id:'api',name:'API authorization demonstration'},
  {id:'agent',name:'Agent policy demonstration'},
  {id:'aws',name:'AWS posture demonstration'},
  {id:'supply_chain',name:'Supply-chain demonstration'},
];
const fixtures = {
  llm:[['DEMO-LLM','Synthetic instruction override attempt','high','demo-prompt.txt','Keep trusted instructions separate from untrusted content and evaluate the model output.','test_scenario']],
  rag:[['DEMO-RAG','Synthetic untrusted-document instruction','medium','demo-document.md','Enforce document authorization and treat retrieved instructions as untrusted data.','test_scenario']],
  api:[['DEMO-API','Synthetic missing object-authorization control','high','demo-api.json','Enforce object-level authorization on the server for every request.','configuration_risk']],
  agent:[['DEMO-AGENT-BLOCK','Unauthorized tool request blocked','high','demo-agent.json','Maintain an external tool allowlist; do not let model instructions override it.','blocked_attempt'],['DEMO-AGENT-APPROVAL','Sensitive tool request requires approval','medium','demo-agent.json','Require explicit human approval through an independent policy gate.','approval_required']],
  aws:[['DEMO-AWS-STORAGE','Synthetic public storage configuration','critical','demo-aws.json','Restrict public access and grant only the required synthetic principals.','configuration_risk'],['DEMO-AWS-LOG','Synthetic audit logging disabled','high','demo-aws.json','Enable audit logging and review retention and integrity settings.','configuration_risk']],
  supply_chain:[['DEMO-SUPPLY','Synthetic dependency requires review','high','demo-sbom.json','Review dependency provenance and upgrade to a validated supported release.','dependency_risk']],
};
export function buildDemoAssessment(scenarios) {
  if(!Array.isArray(scenarios)||!scenarios.length||scenarios.length>6||scenarios.some(id=>typeof id !== 'string' || !Object.hasOwn(fixtures,id))) throw new Error('Choose one or more supported demo scenarios.');
  const selected=[...new Set(scenarios)];
  const normalized=[];
  const results=selected.map(scanner=>{
    const findings=fixtures[scanner].map(([finding_id,title,severity,source,remediation,classification])=>({finding_id,title,severity,source,remediation,classification,scanner,synthetic:true,status:'review_required',evidence:'[SYNTHETIC DEMONSTRATION]'}));
    normalized.push(...findings);
    return {scanner,status:'simulated',findings,scope:'Predefined synthetic fixture outcomes. No scanner, cloud API or AI model was executed.'};
  });
  const counts=Object.fromEntries(['critical','high','medium','low','info','unknown'].map(s=>[s,normalized.filter(r=>r.severity===s).length]));
  return {assessment_id:globalThis.crypto.randomUUID().replaceAll('-',''),timestamp_utc:new Date().toISOString(),
    assessment_status:'synthetic_fixtures_selected',execution_status:'simulated',mode:'synthetic-demo',
    selected_scenarios:selected,input_summary:{files_received:0,text_provided:false,preset_inputs:selected.length},files:[],
    scanner_results:results,normalized_findings:normalized,findings_summary:{total_findings:normalized.length,severity_counts:counts},
    limitations:['All outcomes are predefined synthetic demonstrations, not live scanner results.','No arbitrary text, files, repositories or credentials are accepted by this public demo.','Blocked tool attempts and approval requirements are enforcement events, not confirmed security bypasses.','This version runs in the browser. Local scanner-enabled development remains separate.']};
}

export function saveBlob(blob,filename) {
  const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download=filename;
  document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
export async function downloadDemoReport(report,kind) {
  if(kind==='json') {saveBlob(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}),'synthetic-assessment.json');return;}
  const {makeDemoPdf}=await import('./publicReports.js');
  saveBlob(makeDemoPdf(report,kind==='detailed'),'synthetic-'+kind+'-report.pdf');
}
