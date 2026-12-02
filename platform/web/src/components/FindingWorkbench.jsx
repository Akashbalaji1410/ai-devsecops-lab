import { useReducer, useState } from 'react';
import { createSimulation, simulationReducer, severityCounts, simulationSnapshot, isPolicyEvent, LEVELS } from '../services/remediation';

const words = value => String(value || 'unknown').replaceAll('_', ' ');

export default function FindingWorkbench({ assessment }) {
  const [state, dispatch] = useReducer(simulationReducer, assessment, createSimulation);
  const [view, setView] = useState('active');
  const [severity, setSeverity] = useState('all');
  const [scanner, setScanner] = useState('all');
  const [notice, setNotice] = useState('');
  const active = state.entries.filter(entry => entry.workflow !== 'resolved');
  const resolved = state.entries.length - active.length;
  const staged = state.entries.filter(entry => entry.workflow === 'staged').length;
  const counts = severityCounts(active);
  const before = severityCounts(state.entries);
  const policyEvents = state.entries.filter(entry => isPolicyEvent(entry.record)).length;
  const visible = state.entries.filter(entry =>
    (view === 'all' || (view === 'active' ? entry.workflow !== 'resolved' : entry.workflow === view)) &&
    (severity === 'all' || entry.record.severity === severity) &&
    (scanner === 'all' || entry.record.scanner === scanner));

  function act(type, key) {
    dispatch({ type, key, timestamp: new Date().toISOString() });
    if (type === 'simulate') setNotice(`Rescan simulation finished for ${staged} staged record${staged === 1 ? '' : 's'}. No scanner was run; no fix was verified.`);
    else if (type === 'stage') setNotice('Simulated change staged. Run the rescan simulation to update the demo status.');
    else setNotice('Original demo status restored. The audit history is retained.');
  }

  function download() {
    const data = simulationSnapshot(assessment, state);
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url; link.download = `remediation-simulation-${state.assessmentId}.json`;
    document.body.appendChild(link); link.click(); link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return <section className="finding-workbench" aria-label="Findings investigation and simulated remediation">
    <div className="workbench-heading"><div><h3>Investigate &amp; simulate remediation</h3><p>Active records include findings and policy events. Resolution below is a demonstration status, never a verified security fix.</p></div><span className="assessment-pill">BROWSER-ONLY SIMULATION</span></div>
    <div className="workbench-totals"><span><strong>{state.entries.length}</strong> Original records</span><span><strong>{active.length}</strong> Active in demo</span><span><strong>{resolved}</strong> Resolved in simulation</span><span><strong>{policyEvents}</strong> Policy events</span></div>
    <p className="assessment-note">Severity counters below reflect active demo records. Staged changes stay active until you run the rescan simulation.</p>
    <div className="assessment-counts">{LEVELS.map(level => <div key={level} className={`severity-${level}`}><strong>{counts[level]}</strong><span>{level}</span><small>Original: {before[level]}</small></div>)}</div>
    <div className="workbench-simulation"><div><strong>Stage a change → Run rescan simulation → Review the comparison</strong><p>No uploaded files, system permissions or scanner evidence are modified. No model or scanner is called by these controls.</p></div><div className="workbench-controls"><button type="button" disabled={!staged} onClick={() => act('simulate')}>Run rescan simulation ({staged})</button><button type="button" disabled={!state.history.length || !state.entries.some(entry => entry.workflow !== 'active')} onClick={() => act('reset')}>Restore all demo statuses</button><button type="button" onClick={download}>↓ Simulation JSON</button></div></div>
    {notice && <p className="workbench-notice" role="status">{notice}</p>}
    <div className="workbench-views" aria-label="Finding views">{[['active','Active'],['staged','Staged'],['resolved','Resolved (simulation)'],['all','All records']].map(([value,text]) => <button key={value} type="button" aria-pressed={view === value} onClick={() => setView(value)}>{text}</button>)}</div>
    <div className="assessment-filters"><label>Severity<select value={severity} onChange={event => setSeverity(event.target.value)}><option value="all">All severities</option>{LEVELS.map(level => <option key={level}>{level}</option>)}</select></label><label>Scanner<select value={scanner} onChange={event => setScanner(event.target.value)}><option value="all">All scanners</option>{assessment.scanner_results.map(item => <option key={item.scanner}>{item.scanner}</option>)}</select></label><span>{visible.length} of {state.entries.length} records</span></div>
    {!state.entries.length && <p className="assessment-empty">No findings were returned. Check scanner coverage and limitations; this is not proof of security.</p>}
    {state.entries.length > 0 && !visible.length && <p className="assessment-empty">No records in this view. Try another status or clear your filters.</p>}
    {visible.map(entry => {
      const row = entry.record;
      const policy = isPolicyEvent(row);
      const eligible = state.synthetic && row.synthetic === true;
      return <details className={`assessment-finding workflow-${entry.workflow}`} key={entry.key}>
        <summary><span className={`assessment-severity severity-${row.severity}`}>{row.severity}</span><strong>{row.title}</strong><span>{row.scanner}</span><span className="workbench-state">{entry.workflow === 'resolved' ? (policy ? 'Handled (simulated)' : 'Resolved (simulated)') : words(entry.workflow)}</span></summary>
        {policy && <p className="workbench-event">Policy-enforcement event: {row.classification === 'blocked_attempt' ? 'the proposed action was blocked. This is not a demonstrated bypass.' : 'the proposed action requires approval. This is not a confirmed vulnerability.'} Simulated handling does not grant approval or execute the tool.</p>}
        <dl>{[['Rule',row.finding_id],['Occurrence',entry.key],['Source',row.source],['Classification',row.classification],['Remediation',row.remediation],['Original scanner status',row.status],['Simulation status',entry.workflow],['Fix verification','Not verified by a scanner']].filter(([,value]) => value).map(([name,value]) => <div key={name}><dt>{name}</dt><dd>{String(value)}</dd></div>)}</dl>
        <div className="workbench-controls">{entry.workflow === 'active' ? <button type="button" disabled={!eligible} onClick={() => act('stage',entry.key)}>{policy ? 'Stage simulated handling' : 'Apply simulated fix'}</button> : <button type="button" onClick={() => act('restore',entry.key)}>{entry.workflow === 'staged' ? 'Undo staged change' : 'Restore active demo status'}</button>}</div>
        {!eligible && <p className="assessment-note">Simulation is available only for explicitly synthetic records.</p>}
      </details>;
    })}
    <details className="workbench-history"><summary>Simulation history · {state.history.length} actions</summary>
      {!state.history.length && <p>No simulated changes yet.</p>}
      <ol>{state.history.map(event => <li key={event.sequence}><strong>{words(event.action)}</strong> · {new Date(event.timestamp).toLocaleString()}<ul>{event.changes.map(change => <li key={change.key}>{change.scanner} / {change.finding_id} · occurrence {change.key.split(':').pop()} · {change.from} → {change.to}</li>)}</ul></li>)}</ol>
    </details>
    <div className="workbench-report-note"><strong>Reports stay traceable.</strong> Original JSON and PDFs describe the original assessment. Simulation JSON includes those original results plus this separate demo history. Browser simulation resets on reload or a new assessment.</div>
  </section>;
}
