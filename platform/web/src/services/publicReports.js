import {jsPDF} from 'jspdf';

export function makeDemoPdf(report,detailed=false) {
  const doc=new jsPDF({unit:'mm',format:'a4'});
  const bg=[10,17,23],ink=[237,245,243],mint=[105,240,194],muted=[173,190,202];
  let y=32;let page=1;
  function backdrop() {
    doc.setFillColor(...bg);doc.rect(0,0,210,297,'F');
    doc.setTextColor(...mint);doc.setFont('helvetica','bold');doc.setFontSize(10);doc.text('AI DEVSECOPS SECURITY PLATFORM',16,16);
    doc.setTextColor(...muted);doc.setFontSize(7);doc.text('SYNTHETIC DEMONSTRATION | NO LIVE SCANNING',16,286);doc.text(String(page),194,286,{align:'right'});
  }
  function room(h){if(y+h>274){doc.addPage();page++;backdrop();y=32;}}
  function text(value,size=10,color=ink,bold=false) {
    doc.setFont('helvetica',bold?'bold':'normal');doc.setFontSize(size);
    const lines=doc.splitTextToSize(String(value ?? ''),178);
    for(const line of lines){room(size*.45+3);doc.setTextColor(...color);doc.text(line,16,y);y+=size*.45+2;}
    y+=3;
  }
  function heading(value){room(20);y+=5;text(value,15,mint,true);}
  backdrop();text(detailed?'Detailed demonstration report':'Executive demonstration report',22,ink,true);
  text('One Pipeline. Complete Security Visibility.',11,mint);
  text('Assessment: '+report.assessment_id,8,muted);text('Generated: '+report.timestamp_utc,8,muted);
  text('These records come from bundled synthetic fixtures. They do not establish a vulnerability in any actual system.',10);
  heading('Severity summary');
  for(const [level,count] of Object.entries(report.findings_summary.severity_counts))text(level.toUpperCase()+'    '+count,11);
  heading('Scenario coverage');
  for(const row of report.scanner_results)text(row.scanner.toUpperCase()+' | SIMULATED | '+row.findings.length+' records',10);
  if(!detailed){heading('Review priorities');text('Review high-severity records in context, distinguish policy events from vulnerabilities, and verify remediation through genuine tests in a separate authorized environment.');}
  heading(detailed?'Original synthetic records':'Top synthetic records');
  const rows=detailed?report.normalized_findings:report.normalized_findings.slice(0,5);
  for(const row of rows){room(35);text(row.title,11,ink,true);text(row.severity.toUpperCase()+' | '+row.scanner+' | '+row.finding_id,8,mint);
    text('Classification: '+row.classification,8,muted);text(row.remediation,9);
    if(['blocked_attempt','approval_required'].includes(row.classification))text('Policy event only. No successful bypass is demonstrated.',8,muted);
  }
  heading('Limitations');for(const limit of report.limitations)text(limit,9,muted);
  text('Browser-only simulated remediation is not included in this original fixture report. Export Simulation JSON for the separate demo history.',9,muted);
  return doc.output('blob');
}
