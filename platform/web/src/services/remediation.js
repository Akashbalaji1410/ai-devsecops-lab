/** Browser-only simulation overlay. Original scanner records are never changed. */
export const LEVELS = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];
export const isPolicyEvent = record => ['blocked_attempt', 'approval_required'].includes(record.classification);

export function createSimulation(assessment) {
  return {
    assessmentId: assessment.assessment_id,
    synthetic: assessment.mode === 'synthetic-demo',
    entries: assessment.normalized_findings.map((record, index) => ({
      key: `${assessment.assessment_id}:${index}`,
      record,
      workflow: 'active',
    })),
    history: [],
    revision: 0,
  };
}

export function simulationReducer(state, action) {
  const eligible = entry => state.synthetic && entry.record.synthetic === true;
  const timestamp = action.timestamp;
  if (!timestamp) return state;
  let changed = [];
  const entries = state.entries.map(entry => {
    if (!eligible(entry)) return entry;
    let workflow = entry.workflow;
    if (action.type === 'stage' && entry.key === action.key && workflow === 'active') workflow = 'staged';
    if (action.type === 'restore' && entry.key === action.key && workflow !== 'active') workflow = 'active';
    if (action.type === 'reset' && workflow !== 'active') workflow = 'active';
    if (action.type === 'simulate' && workflow === 'staged') workflow = 'resolved';
    if (workflow === entry.workflow) return entry;
    changed.push({ key: entry.key, finding_id: entry.record.finding_id,
      scanner: entry.record.scanner, from: entry.workflow, to: workflow,
      event_type: isPolicyEvent(entry.record) ? 'policy_enforcement' : 'finding' });
    return { ...entry, workflow };
  });
  if (!changed.length) return state;
  return { ...state, entries, revision: state.revision + (action.type === 'simulate' ? 1 : 0),
    history: [...state.history, { sequence: state.history.length + 1,
      timestamp, action: action.type, changes: changed, simulated: true,
      scanner_verification: false }] };
}

export function severityCounts(entries) {
  const counts = Object.fromEntries(LEVELS.map(level => [level, 0]));
  entries.forEach(({ record }) => {
    const severity = record.severity === 'informational' ? 'info' : record.severity;
    counts[LEVELS.includes(severity) ? severity : 'unknown'] += 1;
  });
  return counts;
}

export function simulationSnapshot(assessment, state) {
  if (assessment.assessment_id !== state.assessmentId) throw new Error('Assessment mismatch');
  const active = state.entries.filter(entry => entry.workflow !== 'resolved');
  return {
    report_type: 'synthetic_remediation_simulation',
    scanner_verified: false,
    notice: 'Browser-only simulation. No files, credentials, permissions or scanner results were changed. Original JSON and PDFs remain original evidence.',
    original_assessment: assessment,
    simulation: {
      assessment_id: state.assessmentId, revision: state.revision,
      original_severity_counts: severityCounts(state.entries),
      active_severity_counts: severityCounts(active),
      resolved_count: state.entries.length - active.length,
      records: state.entries.map(entry => ({ occurrence_key: entry.key,
        finding_id: entry.record.finding_id, scanner: entry.record.scanner,
        classification: entry.record.classification || null,
        simulation_status: entry.workflow,
        resolution_verified: false })),
      history: state.history,
    },
  };
}
