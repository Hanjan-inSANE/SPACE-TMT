"""M3: every cross-KB link of the SPARTA mapping graph, one row per link instance.

Output: M3_crosswalk/crosswalk_pairs_v1.0.xlsx
  - sheet "Index": one row per cross-KB edge of sparta_mapping_graph.json (an edge whose two ends are in different knowledge bases)
  - one sheet per edge, named "<edge ID> <source KB>-<target KB>": one row per link written in the source files

The rows come from the same pair lists the graph builder uses for its counts (scripts/m3_build_mapping_graph.py, P[...]);
the builder asserts that every edge count equals its number of rows.
"""
import collections, json, re, sys
from pathlib import Path
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter

sys.path.insert(0, str(Path(__file__).resolve().parent))
import m3_build_mapping_graph as B

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'M3_crosswalk' / 'crosswalk_pairs_v1.0.xlsx'
G = json.load(open(ROOT / 'M3_crosswalk' / 'sparta_mapping_graph.json'))
KBV = {k['id']: k for k in G['knowledge_bases']}
NODE = {n['id']: n for n in G['nodes']}
KEY2ID = {k: f'E{i:03d}' for i, (k, *_) in enumerate(B.E, 1)}
EDGE = {e['id']: e for e in G['edges']}

# ---------------- catalogs: ID -> (name, status) per node kind ----------------
CAT = {k: {} for k in NODE}
CUR, DEP, REV = 'Current', 'Deprecated', 'Revoked'
for o in B.sp:
    c, i = B.sp_cat(o), B.sp_id(o)
    if c in ('sparta_tech', 'aero_threat', 'sparta_cm') and i:
        CAT[c][i] = (o['name'], DEP if '[DEPRECATED]' in o['name'] else CUR)
for b in B.AB:
    for o in b['objects']:
        k = B.ATT_T.get(o['type']) or ('atk_datasrc' if o['type'] == 'x-mitre-data-source' else None)
        i = B.atk_eid(o)
        if k and i:
            st = REV if o.get('revoked') else DEP if o.get('x_mitre_deprecated') else CUR
            if i not in CAT[k] or CAT[k][i][1] != CUR: CAT[k][i] = (o['name'], st)
for o in B.ss:
    k = {'attack-pattern': 'ss_tech', 'course-of-action': 'ss_mit'}.get(o['type'])
    i = next((e['external_id'] for e in o.get('external_references', []) if e.get('source_name') == 'mitre-attack' and e.get('external_id')), None)
    if k and i: CAT[k][i] = (o['name'], DEP if o.get('x_mitre_deprecated') else CUR)
for k_, d_ in B.XP.CATALOG.items(): CAT[k_].update(d_)   # SPARTA site entries not in STIX; NIST 800-160 names as shown by SPARTA
for o in B.em_thr: CAT['emb_thr'][o['x_mitre_emb3d_threat_id']] = (o['name'], CUR)
for o in B.em_mit: CAT['emb_mit'][o['x_mitre_emb3d_mitigation_id']] = (o['name'], CUR)
for o in B.ca:
    if o['type'] == 'attack-pattern' and B.ca_id(o):
        CAT['capec'][B.ca_id(o)] = (o['name'], DEP if (o.get('revoked') or o.get('x_capec_status') == 'Deprecated') else CUR)
for sec in B.root:
    for ent in sec:
        if ent.get('ID') and ent.get('Name'):
            k = {'Weakness': 'cwe', 'Grouping': 'cwe_group', 'View': 'cwe_view'}.get(ent.tag.replace(B.ns, ''))
            if k: CAT[k]['CWE-' + ent.get('ID')] = (ent.get('Name'), {'Deprecated': DEP, 'Obsolete': 'Obsolete'}.get(ent.get('Status'), CUR))   # CWE status Obsolete is shown as such
# D3FEND entries (and the copies D3FEND carries of other catalogs), by local name and by D3FEND ID (D3-xx)
DSLN = {k: {B.ln(u) for u in v} for k, v in B.DS.items()}   # D3FEND classes of each node type, by local name
D3LABEL, D3BYID, D3BYLABEL = {}, {}, collections.defaultdict(list)
for s_, o_ in sorted(B.DG.subject_objects(B.RDFS.label)):
    x = B.ln(s_)
    if x: D3LABEL[x] = str(o_); D3BYLABEL[str(o_).lower().replace(' ', '_')].append(x)
for s_, o_ in B.DG.subject_objects(B.rdflib.URIRef(B.D3NS + 'd3fend-id')): D3BYID[str(o_)] = B.ln(s_)
D3DEP = {B.ln(s_) for s_ in B.DG.subjects(B.OWL.deprecated, None)}
IDFMT = {'nist53': r'[A-Z]{2}-\d+(\(\d+\))?', 'cve': r'CVE-\d{4}-\d{4,}', 'csf2': r'[A-Z]{2}\.[A-Z]{2}-\d{2}',
         'iso27001': r'(A\.)?\d+(\.\d+)*'}   # ID formats of boundary catalogs (NIST 800-53 Rev.5 control, CVE, CSF 2.0 subcategory, ISO/IEC 27001 clause)
NOT_DL = {k for k, n in NODE.items() if n['count'] is None and not k.startswith('d3f_')}   # boundary nodes: catalog not downloaded

def look(kind, i, from_d3fend=False):
    """(name, status) of entry i of node kind."""
    if kind.startswith('d3f_'):
        if i.startswith('d3f:'): x = i[4:]
        elif i.startswith('D3-'): x = D3BYID.get(i)
        else:   # a name: prefer an entry of the node's own type (e.g. an Artifact), else any D3FEND entry with that label
            cands = D3BYLABEL.get(i.lower().replace(' ', '_'), [])
            x = next((c for c in cands if c in DSLN.get(kind, ())), cands[0] if cands else None)
        if x and x in D3LABEL:
            st_ = DEP if x in D3DEP else CUR
            if kind in DSLN and x not in DSLN[kind] and not (kind == 'd3f_kb' and any(B.ln(t) in DSLN['d3f_kb'] for t in B.DG.objects(B.rdflib.URIRef(B.D3NS + x), B.RDF.type))):   # reference records are individuals of a reference class
                lab = NODE[kind]['label']; st_ += f" (a D3FEND entry, but not {'an' if lab[0] in 'AEIOU' else 'a'} {lab})"
            return D3LABEL[x], st_
        return '', f'Not found in {KBV["D3FEND"]["name"]}'
    if i in CAT.get(kind, {}): return CAT[kind][i]
    if kind == 'cwe':   # the ID may be a CWE Grouping or View rather than a Weakness
        for k2, what in (('cwe_group', 'Grouping'), ('cwe_view', 'View')):
            if i in CAT[k2]: return CAT[k2][i][0], f'{CAT[k2][i][1]} (a CWE {what}, not a Weakness)'
    if from_d3fend and i in D3LABEL: return D3LABEL[i], 'Only as carried in D3FEND'
    if kind in NOT_DL:
        if kind in IDFMT and not re.fullmatch(IDFMT[kind], i): return '', 'Not found: not a valid ID (catalog not downloaded)'
        return '', 'Catalog not downloaded'
    return '', f'Not found in {KBV[NODE[kind]["kb"]]["name"]} {KBV[NODE[kind]["kb"]]["version"]}'

# ---------------- workbook ----------------
F = 'Arial'
TITLE, BOLD, NORM = Font(name=F, bold=True, size=13), Font(name=F, bold=True), Font(name=F)
HEAD = PatternFill('solid', fgColor='D9D9D9')
wb = Workbook(); ix = wb.active; ix.title = 'Index'
cross = [(k, s, t, rel, pub, where, cnt, note, st) for (k, s, t, rel, pub, where, cnt, note, st) in B.E if NODE[s]['kb'] != NODE[t]['kb']]
kbname = lambda node: f'{KBV[NODE[node]["kb"]]["name"]} {KBV[NODE[node]["kb"]]["version"]}'
COLS = ['Source ID', 'Source Name', 'Source Status', 'Relation', 'Target ID', 'Target Name', 'Target Status', 'Detail']
WID = [16, 44, 22, 26, 22, 44, 30, 50]
sheets = []
for key, s, t, rel, pub, where, cnt, note, st in cross:
    eid = KEY2ID[key]; name = f'{eid} {NODE[s]["kb"]}-{NODE[t]["kb"]}'[:31]
    ws = wb.create_sheet(name); sheets.append((eid, name, key, s, t, rel, pub, where, st, note))
    d3 = pub == 'D3FEND'
    rows = B.P.get(key, [])
    if d3: rows = sorted(rows, key=lambda r: tuple(str(x) for x in r))   # the ontology has no order; sort so every build is identical
    n = max(len(rows), 1); last = 8 + n
    ws['A1'] = f'{NODE[s]["kb"]} {NODE[s]["label"]} → {NODE[t]["kb"]} {NODE[t]["label"]}: "{rel}" ({eid})'; ws['A1'].font = TITLE
    ws['A2'] = (f'Published by {pub}. Written in: {where}. Source: {kbname(s)}; target: {kbname(t)}. '
                f'One row = one link as written in the source file (repeated links are kept). Status of data: {st}.' + (f' Note: {note}.' if note else ''))
    ws['A2'].alignment = Alignment(wrap_text=True, vertical='top'); ws.merge_cells('A2:H2'); ws.row_dimensions[2].height = 45
    rng = lambda c: f'${c}$9:${c}${last}'
    for r_, (lab, fml) in enumerate((
            ('Links', f'=COUNTA({rng("A")})'),
            ('Distinct source entries', f'=IF(C3=0,0,SUMPRODUCT(1/COUNTIF({rng("A")},{rng("A")})))'),
            ('Distinct target entries', f'=IF(C3=0,0,SUMPRODUCT(1/COUNTIF({rng("E")},{rng("E")})))'),
            ('Rows whose target is not in its catalog', f'=COUNTIF({rng("G")},"Not found*")')), 3):
        ws.cell(r_, 1, lab).font = BOLD; ws.cell(r_, 3, fml).font = NORM
    for c_, h in enumerate(COLS, 1):
        x = ws.cell(8, c_, h); x.font = BOLD; x.fill = HEAD
    for r_, (a, b_, det) in enumerate(rows, 9):
        a, b_ = a or '(empty in source)', b_ or '(empty in source)'
        sn, ss_ = look(s, a, d3); tn, ts_ = look(t, b_, d3)
        if not tn and det and t in ('iec62443', 'cwe_tax', 'wasc') and 'no Entry_ID' not in det: tn = det.split(' | ')[-1]
        if b_ == '(empty in source)': ts_ = 'Not found: ID empty in source'
        vals = [a, sn, ss_, det if d3 else rel, b_, tn, ts_, '' if d3 else det]
        for c_, v in enumerate(vals, 1): ws.cell(r_, c_, v).font = NORM
    if not rows: ws.cell(9, 1, None); ws.cell(9, 2, 'No links in the source file' if st != 'not acquired' else 'Not downloaded').font = NORM
    for c_, w in enumerate(WID, 1): ws.column_dimensions[get_column_letter(c_)].width = w
    ws.freeze_panes = 'A9'; ws.auto_filter.ref = f'A8:H{last}'

# Index
ix['A1'] = 'Crosswalk pairs v1.0 — every cross-knowledge-base link of the SPARTA mapping graph'; ix['A1'].font = TITLE
ix['A2'] = ('Source: sparta_mapping_graph.json (same build). One row = one edge whose two ends are in different knowledge bases. '
            'Each edge has its own sheet with one row per link. Counts are formulas over that sheet.')
ix['A2'].alignment = Alignment(wrap_text=True, vertical='top'); ix.merge_cells('A2:N2'); ix.row_dimensions[2].height = 30
end = 8 + len(sheets)
for r_, (lab, fml) in enumerate((('Edges', f'=COUNTA($A$9:$A${end})'), ('Links (all edges)', f'=SUM($I$9:$I${end})'),
                                 ('Rows whose target is not in its catalog', f'=SUM($L$9:$L${end})')), 3):
    ix.cell(r_, 1, lab).font = BOLD; ix.cell(r_, 3, fml).font = NORM
IH = ['Edge ID', 'Publisher', 'Source KB', 'Source Type', 'Relation', 'Target KB', 'Target Type', 'Where Written',
      'Links', 'Distinct Sources', 'Distinct Targets', 'Targets Not in Catalog', 'Data Status', 'Note']
for c_, h in enumerate(IH, 1):
    x = ix.cell(8, c_, h); x.font = BOLD; x.fill = HEAD
for r_, (eid, name, key, s, t, rel, pub, where, st, note) in enumerate(sheets, 9):
    q = "'" + name.replace("'", "''") + "'"
    vals = [eid, pub, kbname(s), NODE[s]['label'], rel, kbname(t), NODE[t]['label'], where,
            f'={q}!$C$3', f'={q}!$C$4', f'={q}!$C$5', f'={q}!$C$6', st, note]
    for c_, v in enumerate(vals, 1): ix.cell(r_, c_, v).font = NORM
    ix.cell(r_, 1).hyperlink = f'#{q}!A1'; ix.cell(r_, 1).font = Font(name=F, color='0563C1', underline='single')
for c_, w in enumerate([9, 13, 30, 26, 26, 30, 26, 50, 9, 10, 10, 12, 12, 50], 1): ix.column_dimensions[get_column_letter(c_)].width = w
ix.freeze_panes = 'A9'; ix.auto_filter.ref = f'A8:N{end}'
wb.save(OUT)
print(json.dumps({'file': str(OUT.relative_to(ROOT)), 'edges': len(sheets), 'links': sum(len(B.P.get(k, [])) for k, *_ in cross)}))
