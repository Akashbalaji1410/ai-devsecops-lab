"""Original assessment PDFs and a separate, explicitly unverified simulation PDF.

Drop-in API: normalize(results), pdf(report, path, detailed=False).
Optional: simulation_pdf(snapshot, path), or use the command-line interface.
Only ReportLab and the Python standard library are required.
"""
from collections import Counter
from datetime import datetime, timezone
from html import escape
from pathlib import Path
import argparse
import json
import threading
import reportlab
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Table, TableStyle, Spacer, PageBreak, KeepTogether

SEVERITIES = ('critical', 'high', 'medium', 'low', 'info', 'unknown')


def normalize(results):
    # Existing normalization contract is intentionally preserved.
    records = []
    for response in results:
        for raw in response.get('findings', []):
            row = dict(raw)
            severity = str(row.get('severity', 'unknown')).lower()
            row['severity'] = 'info' if severity == 'informational' else severity if severity in SEVERITIES else 'unknown'
            row.update(scanner=response['scanner'], synthetic=True, status='review_required', evidence='[OMITTED]')
            records.append(row)
    counts = Counter(x['severity'] for x in records)
    return records, {'total_findings': len(records), 'severity_counts': {x: counts[x] for x in SEVERITIES}}


BG = colors.HexColor('#0A1117')
SURFACE = colors.HexColor('#121E26')
SURFACE_ALT = colors.HexColor('#172630')
INK = colors.HexColor('#EDF5F3')
MUTED = colors.HexColor('#ADBECA')
MINT = colors.HexColor('#69F0C2')
CYAN = colors.HexColor('#83DCEB')
LINE = colors.HexColor('#30434F')
PALETTE = dict(zip(SEVERITIES, map(colors.HexColor,
    ('#FF9395', '#FFBF91', '#EAD58E', '#A0D1FF', '#69F0C2', '#BAC5D0'))))
WIDTH = A4[0] - 84
FONT_LOCK = threading.Lock()
POLICY = {'blocked_attempt', 'approval_required'}
GOOD_STATUSES = {'completed', 'imported'}


def _fonts():
    with FONT_LOCK:
        if 'SecuritySans' not in pdfmetrics.getRegisteredFontNames():
            root = Path(reportlab.__file__).parent / 'fonts'
            pdfmetrics.registerFont(TTFont('SecuritySans', str(root / 'Vera.ttf')))
            pdfmetrics.registerFont(TTFont('SecurityBold', str(root / 'VeraBd.ttf')))


def _styles():
    _fonts()
    return {
        'body': ParagraphStyle('SecurityBody', fontName='SecuritySans', fontSize=9, leading=14, textColor=INK, spaceAfter=5, splitLongWords=True),
        'small': ParagraphStyle('SecuritySmall', fontName='SecuritySans', fontSize=7.7, leading=11.5, textColor=MUTED, spaceAfter=3, splitLongWords=True),
        'eyebrow': ParagraphStyle('SecurityEyebrow', fontName='SecurityBold', fontSize=8, leading=12, textColor=MINT, spaceAfter=9),
        'title': ParagraphStyle('SecurityTitle', fontName='SecurityBold', fontSize=29, leading=35, textColor=INK, spaceAfter=9),
        'h2': ParagraphStyle('SecurityHeading', fontName='SecurityBold', fontSize=15, leading=21, textColor=INK, spaceBefore=13, spaceAfter=9, keepWithNext=True),
        'h3': ParagraphStyle('SecuritySubheading', fontName='SecurityBold', fontSize=11, leading=16, textColor=CYAN, spaceBefore=9, spaceAfter=6, keepWithNext=True),
        'number': ParagraphStyle('SecurityNumber', fontName='SecurityBold', fontSize=22, leading=28, textColor=MINT),
        'tablehead': ParagraphStyle('SecurityTableHead', fontName='SecurityBold', fontSize=7.5, leading=11, textColor=CYAN),
    }


def _clean(value):
    return str(value if value is not None else '').replace('\x00', '').replace('\u2011', '-').replace('\u2013', '-').replace('\u2014', '-')


def _p(value, styles, style='body'):
    return Paragraph(escape(_clean(value)).replace('\n', '<br/>'), styles[style])


def _short(value, limit=200):
    value = _clean(value)
    return value if len(value) <= limit else value[:limit - 3].rstrip() + '...'


def _severity(row):
    severity = str(row.get('severity', 'unknown')).lower()
    return 'info' if severity == 'informational' else severity if severity in SEVERITIES else 'unknown'


def _counts(rows):
    counts = Counter(_severity(row) for row in rows)
    return {level: counts[level] for level in SEVERITIES}


def _is_event(row):
    return row.get('classification') in POLICY


def _timestamp(value):
    try:
        date = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        if date.tzinfo:
            return date.astimezone(timezone.utc).strftime('%d %b %Y | %H:%M UTC')
        return date.strftime('%d %b %Y | %H:%M (timezone unspecified)')
    except (ValueError, TypeError):
        return _clean(value) or 'Not provided'


def _table(headers, rows, widths, styles):
    data = [[_p(header, styles, 'tablehead') for header in headers]]
    data.extend([[_p(cell, styles, 'small') for cell in row] for row in rows])
    table = Table(data, colWidths=widths, repeatRows=1, hAlign='LEFT')
    table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), SURFACE_ALT),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [SURFACE, BG]),
        ('LINEBELOW', (0, 0), (-1, 0), 0.8, MINT),
        ('LINEBELOW', (0, 1), (-1, -1), 0.35, LINE),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('LEFTPADDING', (0, 0), (-1, -1), 10),
        ('RIGHTPADDING', (0, 0), (-1, -1), 10),
        ('TOPPADDING', (0, 0), (-1, -1), 9),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 9),
    ]))
    return table


def _paragraphs(value, styles, style='body'):
    # Keep long technical text out of unbreakable table rows.
    text = _clean(value)
    return [_p(text[offset:offset + 900], styles, style) for offset in range(0, len(text), 900)]


def _document(path, story, title, simulation=False):
    destination = path
    if not hasattr(path, 'write'):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        destination = str(path)
    document = SimpleDocTemplate(destination, pagesize=A4, leftMargin=42, rightMargin=42,
        topMargin=78, bottomMargin=55, title=title, author='AI DevSecOps Security Platform',
        pageCompression=1)

    def page(canvas, doc):
        canvas.saveState()
        w, h = A4
        canvas.setFillColor(BG); canvas.rect(0, 0, w, h, fill=1, stroke=0)
        canvas.setFillColor(MINT); canvas.roundRect(42, h - 48, 25, 25, 6, fill=1, stroke=0)
        canvas.setFillColor(BG); canvas.setFont('SecurityBold', 9); canvas.drawString(47, h - 39, 'AD')
        canvas.setFillColor(INK); canvas.setFont('SecurityBold', 8.5); canvas.drawString(77, h - 32, 'AI DEVSECOPS')
        canvas.setFillColor(MUTED); canvas.setFont('SecuritySans', 7); canvas.drawString(77, h - 44, 'One Pipeline. Complete Security Visibility.')
        canvas.setFillColor(MINT); canvas.setFont('SecurityBold', 7)
        canvas.drawRightString(w - 42, h - 36, 'SIMULATION / UNVERIFIED' if simulation else 'SYNTHETIC DEMO DATA')
        canvas.setStrokeColor(LINE); canvas.line(42, 40, w - 42, 40)
        canvas.setFillColor(MUTED); canvas.setFont('SecuritySans', 7)
        canvas.drawString(42, 26, 'Unverified simulation | Original evidence preserved' if simulation else 'Original assessment | No simulated resolution applied')
        canvas.drawRightString(w - 42, 26, f'{doc.page:02d}')
        canvas.restoreState()

    document.build(story, onFirstPage=page, onLaterPages=page)


def _overview(report, rows, results, styles, detailed):
    counts = _counts(rows)
    policy_count = sum(_is_event(row) for row in rows)
    gaps = sum(result.get('status') not in GOOD_STATUSES | {'simulated', 'heuristic_review'} or result.get('truncated', False) for result in results)
    completed = sum(result.get('status') == 'completed' for result in results)
    imported = sum(result.get('status') == 'imported' for result in results)
    simulated = sum(result.get('status') == 'simulated' for result in results)
    reviewed = sum(result.get('status') == 'heuristic_review' for result in results)
    story = [_p('ORIGINAL ASSESSMENT / ' + ('TECHNICAL REPORT' if detailed else 'EXECUTIVE REPORT'), styles, 'eyebrow'),
             _p('Security assessment', styles, 'title'),
             _p('Detailed findings and evidence boundaries' if detailed else 'Executive overview', styles, 'h3'),
             _p('Synthetic demonstration data. This report is not a certification or proof of security.', styles), Spacer(1, 14)]
    info = [
        ['Assessment ID', report.get('assessment_id', 'Not provided')],
        ['Assessment time', _timestamp(report.get('timestamp_utc'))],
        ['Execution outcome', str(report.get('execution_status', 'unknown')).replace('_', ' ')],
        ['Recorded mode', report.get('mode', 'Not provided')],
        ['Scanner outcomes', f'{completed} completed | {imported} imported | {simulated} simulated | {reviewed} heuristic reviews | {gaps} gaps / errors'],
    ]
    story.append(_table(['Assessment summary', 'Value'], info, [155, WIDTH - 155], styles))
    story.append(_p('Severity distribution', styles, 'h2'))
    story.append(_p('Counts include both findings and policy-enforcement events; severity is as supplied by the scanner.', styles, 'small'))
    cards = []
    for level in SEVERITIES:
        style = ParagraphStyle('Count' + level, parent=styles['number'], textColor=PALETTE[level])
        cards.append([Paragraph(str(counts[level]), style), _p(level.upper(), styles, 'small')])
    tiles = Table([cards], colWidths=[WIDTH / 6] * 6)
    tiles.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,-1),SURFACE),('BOX',(0,0),(-1,-1),.4,LINE),
        ('TOPPADDING',(0,0),(-1,-1),12),('BOTTOMPADDING',(0,0),(-1,-1),12),('LEFTPADDING',(0,0),(-1,-1),10)]))
    story.extend([tiles, Spacer(1, 12), _p('Management reading', styles, 'h2')])
    reading = (f'{len(rows)} records were returned, including {policy_count} policy-enforcement events. '
        f'{counts["critical"] + counts["high"]} records carry critical or high scanner severity. '
        'Blocked attempts and approval requests do not establish a security bypass. '
        'Severity ordering is a review aid, not a validated business-risk score.')
    if not rows:
        reading = 'No finding records were returned. This does not prove the inputs are secure. Review the scanner coverage, execution gaps and supplied input scope before drawing conclusions.'
    story.extend([_p(reading, styles), _p('Priority: investigate higher-severity records, distinguish enforcement events from vulnerabilities, and resolve missing coverage before relying on this assessment.', styles)])
    supplied = report.get('findings_summary', {})
    if supplied.get('total_findings', len(rows)) != len(rows) or (supplied.get('severity_counts') is not None and supplied.get('severity_counts') != counts):
        story.append(_p('Data consistency note: supplied summary totals differ from the normalized records. This PDF recomputes counts from those records without modifying the source JSON.', styles, 'small'))
    story.append(_p('Evidence boundary: original scanner results are preserved. Browser-only simulated remediation is excluded from this report.', styles, 'small'))
    return story


def _priorities(rows, styles):
    story = [_p('Review priorities', styles, 'title'),
        _p('Top records ordered by original severity. Unknown severity remains unknown. This is not an exploitability assessment.', styles)]
    ranked = sorted(enumerate(rows), key=lambda pair: SEVERITIES.index(_severity(pair[1])))
    if not ranked:
        story.append(_p('No finding records to rank. Address coverage gaps and validate detection before declaring a clean result.', styles))
    else:
        table_rows = []
        for index, row in ranked[:5]:
            event = 'Policy event' if _is_event(row) else 'Finding / candidate'
            table_rows.append([f'F{index + 1:04d}\n{_severity(row).upper()}',
                _short(row.get('scanner', 'unknown'), 50),
                _short(row.get('title', 'Untitled'), 145) + '\n' + event,
                _short(row.get('remediation') or row.get('recommendation') or 'Review original scanner guidance.', 200)])
        story.append(_table(['Record / severity', 'Scanner', 'Observation', 'Next action'], table_rows,
            [72, 75, 160, WIDTH - 307], styles))
        if len(rows) > 5:
            story.append(_p(f'Showing 5 of {len(rows)} records. The detailed report contains every original record.', styles, 'small'))
    story.extend([_p('Recommended management actions', styles, 'h2'),
        _table(['Priority', 'Action'], [
            ['1 / Review', 'Validate high-severity records and their affected sources. Confirm context and false positives before escalation.'],
            ['2 / Coverage', 'Resolve failed, unavailable, unsupported and inconclusive scanner outcomes. Imported evidence is not a fresh scan.'],
            ['3 / Remediation', 'Assign an owner and corrective action after validation. Verify changes through a fresh assessment.'],
            ['4 / Traceability', 'Keep original evidence and any simulation history separate. Do not treat simulated resolution as a verified fix.'],
        ], [100, WIDTH - 100], styles)])
    return story


def _coverage(report, results, styles, detailed=False):
    story = [_p('Coverage & limitations', styles, 'title'),
        _p('Execution status describes the adapter workflow; it does not certify comprehensive security coverage.', styles)]
    scanner_rows = [[_short(item.get('scanner','unknown'), 70),
                     _short(str(item.get('status','unknown')).replace('_',' '), 70),
                     str(len(item.get('findings') or []))] for item in results]
    story.append(_table(['Scanner', 'Execution status', 'Records'], scanner_rows or [['None reported','Coverage unverified','0']], [175, WIDTH - 235, 60], styles))
    if report.get('input_mode') == 'multi_input':
        inputs = report.get('input_summary', {})
        story.append(_p('Submitted input coverage', styles, 'h2'))
        story.append(_p(f"Files: {inputs.get('files_received', 0)} | Pasted text: {'yes' if inputs.get('text_provided') else 'no'} | Detected types: {', '.join(inputs.get('detected_input_types', []))}", styles, 'small'))
        file_rows = [[item.get('filename',''), item.get('source',''), item.get('input_type','')] for item in report.get('files', [])]
        if file_rows:
            story.append(_table(['Filename', 'Report reference', 'Input type'], file_rows, [210,130,WIDTH-340], styles))
        story.append(_p('Raw inputs and matched secret values are omitted. Synthetic labels and user confirmation are declarations, not verification that input is fabricated.', styles, 'small'))
    story.append(_p('Scope by scanner', styles, 'h2'))
    for item in results:
        name = item.get('scanner', 'unknown')
        scope = item.get('scope') or item.get('reason') or item.get('error') or 'Scope was not supplied; coverage is unverified.'
        story.extend(_paragraphs(str(name) + ': ' + (str(scope) if detailed else _short(scope, 450)), styles, 'small'))
        if item.get('matching_inputs'):
            story.append(_p('Matched inputs: ' + ', '.join(item['matching_inputs']), styles, 'small'))
        if item.get('truncated'):
            story.append(_p('Coverage gap: finding output was truncated by the assessment record limit. Do not treat this as a complete scan.', styles, 'small'))
        if item.get('evaluation'):
            story.append(_p('Model evaluation: ' + str(item['evaluation']) + '. Applies only to the configured checks.', styles, 'small'))
        if item.get('verification'):
            story.append(_p('Verification: ' + str(item['verification']) + '. Trust and identity require separate evaluation.', styles, 'small'))
    story.append(_p('Assessment limitations', styles, 'h2'))
    limitations = list(report.get('limitations') or []) + [
        'Only the supplied inputs and selected scanner scopes are represented. A completed status or zero findings does not establish security.',
        'Candidate detections and imported reports require contextual validation. Policy events are not automatically vulnerabilities.',
        'No browser simulation result is applied to original scanner evidence. A real remediation requires a fresh scanner assessment.',
    ]
    for index, limitation in enumerate(limitations, 1):
        story.extend(_paragraphs(f'{index}. {limitation}', styles, 'small'))
    return story


def pdf(report, path, detailed=False):
    """Generate original evidence report; compatible with existing FastAPI calls."""
    if not isinstance(report, dict) or not isinstance(report.get('normalized_findings'), list) or not isinstance(report.get('scanner_results'), list):
        raise ValueError('Expected an assessment with normalized_findings and scanner_results arrays')
    styles = _styles()
    rows, results = report['normalized_findings'], report['scanner_results']
    story = _overview(report, rows, results, styles, detailed)
    story.append(PageBreak())
    if detailed:
        story.extend([_p('Technical findings', styles, 'title'),
            _p('Record references are occurrence IDs within this assessment. Original rule IDs are retained even when repeated. Matched secret values and raw model responses are omitted.', styles)])
        if not rows:
            story.append(_p('No original finding records were returned. See coverage and limitations.', styles))
        for index, row in enumerate(rows, 1):
            record_story = []
            event = _is_event(row)
            opening = [_p(f'F{index:04d} / {_severity(row).upper()} / ' + ('POLICY EVENT' if event else 'FINDING OR CANDIDATE'), styles, 'h3'),
                       _p(_short(row.get('title', 'Untitled record'), 350), styles)]
            record_story.extend(opening)
            if len(_clean(row.get('title',''))) > 350:
                record_story.extend(_paragraphs(row['title'], styles))
            if event:
                record_story.append(_p('This is a blocked attempt or approval requirement. It does not demonstrate a successful bypass. Simulated handling does not grant approval or execute tools.', styles, 'small'))
            metadata = []
            for key in ('scanner','finding_id','source','resource','path','line','classification','status','package','installed_version','fixed_version','sbom_match'):
                if row.get(key) is not None and row.get(key) != '':
                    # Short metadata uses compact rows; unusually long values flow separately.
                    if len(_clean(row[key])) > 350:
                        record_story.append(_p(key.replace('_',' ').title(), styles, 'eyebrow'))
                        record_story.extend(_paragraphs(row[key],styles))
                    else:
                        metadata.append([key.replace('_',' ').title(),row[key]])
            if metadata:
                record_story.append(_table(['Field','Original value'], metadata, [130,WIDTH-130], styles))
            for key in ('remediation','recommendation'):
                if row.get(key):
                    record_story.append(_p(key.title(), styles, 'h3'))
                    record_story.extend(_paragraphs(row[key], styles))
            record_story.append(Spacer(1, 14))
            story.append(KeepTogether(record_story))
    else:
        story.extend(_priorities(rows, styles))
    story.append(PageBreak())
    story.extend(_coverage(report, results, styles, detailed))
    _document(path, story, 'AI DevSecOps - ' + ('Detailed Assessment' if detailed else 'Executive Assessment'))


def simulation_pdf(snapshot, path):
    """Render a browser-exported simulation separately; never updates originals.

    This function is optional. Current FastAPI endpoints keep returning original
    assessment PDFs. A snapshot can be exported by the frontend Simulation JSON
    button and rendered offline with this module's CLI.
    """
    if not isinstance(snapshot, dict) or snapshot.get('report_type') != 'synthetic_remediation_simulation':
        raise ValueError('Expected a synthetic remediation simulation export')
    report = snapshot.get('original_assessment')
    simulation = snapshot.get('simulation')
    if not isinstance(report, dict) or not isinstance(simulation, dict) or report.get('assessment_id') != simulation.get('assessment_id'):
        raise ValueError('Simulation assessment identity mismatch')
    if report.get('mode') != 'synthetic-demo':
        raise ValueError('Simulation requires a synthetic-demo assessment')
    rows = report.get('normalized_findings')
    records = simulation.get('records')
    if not isinstance(rows, list) or not isinstance(records, list) or len(rows) != len(records):
        raise ValueError('Simulation must contain one occurrence record per original finding')
    if any(not isinstance(row, dict) for row in rows) or any(not isinstance(record, dict) for record in records):
        raise ValueError('Simulation records must be objects')
    statuses = []
    for index, (row, record) in enumerate(zip(rows, records)):
        if (record.get('occurrence_key') != f'{report["assessment_id"]}:{index}'
            or record.get('finding_id') != row.get('finding_id') or record.get('scanner') != row.get('scanner')
            or record.get('simulation_status') not in {'active','staged','resolved'}):
            raise ValueError('Invalid simulation occurrence mapping')
        status = record['simulation_status']
        if status != 'active' and row.get('synthetic') is not True:
            raise ValueError('Non-synthetic records cannot be simulated')
        statuses.append(status)
    styles = _styles()
    active = [row for row, status in zip(rows, statuses) if status != 'resolved']
    original_counts, active_counts = _counts(rows), _counts(active)
    story = [_p('SIMULATION REPORT / NOT SCANNER VERIFIED', styles, 'eyebrow'),
        _p('Remediation simulation', styles, 'title'),
        _p('Browser-exported demonstration history. No security fix is verified by this report.', styles),
        _table(['Context','Value'], [['Assessment ID', report['assessment_id']],
            ['Original assessment', _timestamp(report.get('timestamp_utc'))],
            ['Verification', 'Unverified user-supplied simulation export'],
            ['Resolved in simulation', str(statuses.count('resolved'))]], [160, WIDTH-160], styles),
        _p('Before / after comparison', styles, 'h2'),
        _table(['Severity','Original records','Active in simulation'],
            [[level.upper(),str(original_counts[level]),str(active_counts[level])] for level in SEVERITIES],
            [170,170,WIDTH-340], styles),
        _p('Counts are recomputed from occurrence records. Staged items remain active. Policy events can be handled in simulation without representing a fixed vulnerability.', styles),
        _p('Original assessment JSON and PDFs remain unchanged. This export is not authenticated evidence and can be edited by its supplier.', styles, 'small'),
        PageBreak(), _p('Simulation records',styles,'title')]
    if not rows:
        story.append(_p('No records were supplied.', styles))
    for index, (row, status) in enumerate(zip(rows, statuses), 1):
        story.append(_p(f'F{index:04d} / {_severity(row).upper()}', styles, 'h3'))
        story.extend(_paragraphs(row.get('title','Untitled'),styles))
        story.append(_p(f'Original rule: {row.get("finding_id","unknown")} | Scanner: {row.get("scanner","unknown")}',styles,'small'))
        story.append(_p('Simulation status: ' + ('handled (simulated policy event)' if status=='resolved' and _is_event(row) else status + ' (simulation only)'),styles))
    story.append(_p('Audit history - supplied by browser export',styles,'h2'))
    history = simulation.get('history') or []
    if not isinstance(history, list):
        raise ValueError('Simulation history must be an array')
    if not history:
        story.append(_p('No simulation actions recorded.',styles))
    for event in history:
        if not isinstance(event,dict): raise ValueError('Invalid history entry')
        story.append(_p(f'Action {event.get("sequence","?")}: {event.get("action","unknown")} | {_timestamp(event.get("timestamp"))}',styles,'h3'))
        changes = event.get('changes') or []
        if not isinstance(changes, list) or any(not isinstance(change, dict) for change in changes):
            raise ValueError('Invalid simulation change history')
        for change in changes:
            story.extend(_paragraphs(f'{change.get("key","unknown")}: {change.get("from","unknown")} -> {change.get("to","unknown")}',styles))
    _document(path, story, 'AI DevSecOps - Unverified Remediation Simulation', simulation=True)


def main():
    parser = argparse.ArgumentParser(description='Render existing assessment evidence or a separate simulation export. No scanners run.')
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--input', help='Original assessment JSON')
    group.add_argument('--simulation', help='Frontend Simulation JSON export')
    parser.add_argument('--output', required=True, help='Destination PDF')
    parser.add_argument('--detailed', action='store_true', help='Detailed original report')
    args = parser.parse_args()
    if args.simulation and args.detailed:
        parser.error('--detailed applies only to --input')
    source = Path(args.simulation or args.input)
    if source.resolve() == Path(args.output).resolve():
        parser.error('Output must not overwrite the input JSON')
    data = json.loads(source.read_text(encoding='utf-8-sig'))
    if args.simulation: simulation_pdf(data, args.output)
    else: pdf(data, args.output, detailed=args.detailed)
    print(f'PDF saved: {Path(args.output).resolve()}')


if __name__ == '__main__':
    main()
