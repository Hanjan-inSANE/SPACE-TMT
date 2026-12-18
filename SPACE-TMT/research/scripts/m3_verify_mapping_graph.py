"""Verify sparta_mapping_graph.json and its figure.

Check 1 — no gaps: every link-bearing element found by the independent inventory (scripts/m3_inventory_links.py)
          is assigned by exactly one coverage rule; every rule matches something; counts add up where a rule says so;
          every edge is backed by at least one rule (except edges marked "not acquired").
Check 2 — figure = JSON: the drawn SVG has exactly the JSON's nodes and edges, with the same direction, relation and count.
Check 3 — the same SPARTA link shown on two different page types: are the two lists the same? (report only)
Check 4 — crosswalk pairs workbook = JSON: one sheet per cross-KB edge, row count = edge count, Index lists exactly those edges.
"""
import json, re, html, gzip, collections, sys
import xml.etree.ElementTree as ET
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from m3_inventory_links import inventory

ROOT = Path(__file__).resolve().parents[1]; D = ROOT / 'M3_crosswalk'; M0 = ROOT / 'M0_inputs'
g = json.load(open(D / 'sparta_mapping_graph.json'))
E = {e['id']: e for e in g['edges']}; NID = {n['id'] for n in g['nodes']}
problems = []

# ---------- Check 1 ----------
inv = inventory(); rules = g['coverage_rules']
hits = collections.defaultdict(list)
for key in inv:
    m = [i for i, r in enumerate(rules) if re.search(r['pattern'], key)]
    if len(m) != 1: problems.append(f'[gap] inventory key matched by {len(m)} rules: {key}')
    for i in m: hits[i].append(key)
edge_backed = set()
for i, r in enumerate(rules):
    if not hits[i]: problems.append(f'[rule] matches nothing: {r["pattern"]}'); continue
    for eid in r['covered_by']:
        if eid not in E: problems.append(f'[rule] unknown edge {eid}')
        edge_backed.add(eid)
    if r['node'] and r['node'] in NID: pass
    if r['count_check'] == 'equal':
        inv_sum = sum(inv[k] for k in hits[i])
        graph_sum = sum(E[x]['count'] or 0 for x in r['covered_by']) + r['excluded_count']
        if inv_sum != graph_sum: problems.append(f'[count] {r["pattern"]}: source {inv_sum} vs graph {graph_sum}')
for eid, e in E.items():
    if eid not in edge_backed and e['status'] != 'not acquired': problems.append(f'[edge] {eid} not backed by any source element')
c1 = len(problems)
print(f'Check 1 (no gaps): {len(inv)} inventory elements, {len(rules)} rules, {len(E)} edges -> {c1} problems')

# ---------- Check 2 ----------
fmt = lambda c: '—' if c is None else f'{c:,}'
def cnt_text(e):
    return {'not acquired': 'not downloaded', 'empty': '0 links (section empty)'}.get(e['status'], fmt(e['count']) + ' links')
svg = ET.parse(D / 'sparta_mapping_graph.svg').getroot(); ns = {'s': 'http://www.w3.org/2000/svg'}
fn, fe = {}, {}
for el in svg.iter('{http://www.w3.org/2000/svg}g'):
    t = ' '.join(html.unescape(x.text or '') for x in el.iter('{http://www.w3.org/2000/svg}text'))
    ti = el.find('s:title', ns); ti = html.unescape(ti.text) if ti is not None else ''
    if el.get('class') == 'node': fn[el.get('id')] = t
    if el.get('class') == 'edge': fe[el.get('id')] = (ti, t)
for n in g['nodes']:
    if n['id'] not in fn: problems.append(f'[figure] node missing {n["id"]}'); continue
    for part in (n['label'], 'catalog not downloaded' if n['count'] is None else fmt(n['count']) + ' items'):
        if part not in fn[n['id']]: problems.append(f'[figure] node {n["id"]}: "{part}" not drawn')
for e in g['edges']:
    if e['id'] not in fe: problems.append(f'[figure] edge missing {e["id"]}'); continue
    ti, t = fe[e['id']]
    if ti != f'{e["source"]}->{e["target"]}': problems.append(f'[figure] edge {e["id"]} drawn as {ti}')
    for part in (e['relation'], cnt_text(e)):
        if part not in t: problems.append(f'[figure] edge {e["id"]}: "{part}" not drawn')
extra = (set(fn) - NID - {'legend'}) | (set(fe) - set(E))
if extra: problems.append(f'[figure] extra elements {sorted(extra)}')
for kb in {n['kb'] for n in g['nodes']}:
    k = next(x for x in g['knowledge_bases'] if x['id'] == kb)
    if not any(k['name'] in html.unescape(''.join(t.text or '' for t in el.iter('{http://www.w3.org/2000/svg}text'))) and k['version'] in html.unescape(''.join(t.text or '' for t in el.iter('{http://www.w3.org/2000/svg}text')))
               for el in svg.iter('{http://www.w3.org/2000/svg}g') if el.get('class') == 'cluster'):
        problems.append(f'[figure] knowledge base frame without name+version: {kb}')
c2 = len(problems) - c1
print(f'Check 2 (figure = JSON): nodes {len(fn)}/{len(g["nodes"])}, edges {len(fe)}/{len(g["edges"])} -> {c2} problems')

# ---------- Check 3 (report) ----------
site = json.load(gzip.open(M0 / 'sparta' / 'sparta_site_sections_v4.0.1.json.gz'))['pages']
cms = json.load(gzip.open(M0 / 'sparta' / 'sparta_countermeasure_sections_v4.0.1.json.gz'))['countermeasures']
raw = json.load(gzip.open(M0 / 'sparta' / 'sparta_related_raw_v4.0.1.json.gz'))['techniques']
niso = json.load(gzip.open(M0 / 'sparta' / 'sparta_nist_iso_all_v4.0.1.json.gz'))['controls']
pairs = lambda pages, sec, rev=False: {((t, p) if rev else (p, t)) for p, v in pages.items() for t in (v.get(sec) or [])}
nrm = lambda s: {(a, b.replace('ISO:', '')) for a, b in s}
cmp = [('countermeasure → technique', 'technique pages "Countermeasures"', pairs(site['technique'], 'Countermeasures', True),
        'countermeasure pages "Techniques Addressed"', pairs(cms, 'Techniques Addressed by Countermeasure')),
       ('technique → space threat', 'technique pages (first extraction)', pairs(raw, 'Related Aerospace Threat ID'),
        'space threat pages "Related SPARTA Techniques"', pairs(site['space_threat'], 'Related SPARTA Techniques and Sub-Techniques', True)),
       ('countermeasure → space threat', 'countermeasure pages', pairs(cms, 'Space Threats Addressed by Countermeasure'),
        'space threat pages "Related SPARTA Countermeasures"', pairs(site['space_threat'], 'Related SPARTA Countermeasures', True)),
       ('countermeasure → NIST control', 'countermeasure pages', pairs(cms, 'NIST Rev5 Controls'),
        'control pages "Countermeasures Related to Control"', pairs(site['nist_control'], 'Countermeasures Related to Control', True)),
       ('countermeasure → D3FEND artifact', 'countermeasure pages', {(c, a.replace('ART:', '')) for c, v in cms.items() for a in (v.get('D3FEND Artifacts') or [])},
        'artifact pages "SPARTA Countermeasures"', {(c, a.replace('ART:', '')) for a, v in site['d3fend_artifact'].items() for c in (v.get('SPARTA Countermeasures') or [])})]
PT = json.load(gzip.open(M0 / 'sparta' / 'sparta_page_tables_v4.0.1.json.gz'))['pages']
def ptp(typ, sec_, rev=False):
    out = set()
    for p_, v in PT.items():
        if v['type'] != typ: continue
        k = re.sub(r'^([A-Z]{2}-\d+)/(\d+)$', r'\1(\2)', p_.split('/references/')[1]) if typ == 'nist_control' else p_.rstrip('/').split('/')[-1]
        for i in v['sections'].get(sec_, {}).get('ids', []): out.add((i, k) if rev else (k, i))
    return out
import openpyxl
_rq = list(openpyxl.load_workbook(M0 / 'sparta' / 'SPARTA-Requirements_v4.0.1.xlsx', read_only=True).worksheets[0].iter_rows(values_only=True))
_col = lambda name: {(r[0], x.strip()) for r in _rq[1:] for x in (r[_rq[0].index(name)] or '').split(',') if x.strip()}
_rp = json.load(gzip.open(M0 / 'sparta' / 'sparta_related_pages_v4.0.1.json.gz'))['pages']['/countermeasures/requirements']['tables'][0]['rows'][1:]
_web = {(r[0]['text'].strip(), re.sub(r'^/countermeasures/references/([A-Z]{2}-\d+)/(\d+)/?$', r'\1(\2)', h).replace('/countermeasures/references/', '').strip('/')) for r in _rp for h in r[5]['hrefs']}
_sp = json.load(open(M0 / 'sparta' / 'sparta_data_v4.0.1.json'))['objects']; _by = {o['id']: o for o in _sp}
_sid = lambda o: next((e['external_id'] for e in o.get('external_references', []) if e.get('source_name') == 'sparta' and e.get('external_id')), None)
cmp += [('IOB → technique', 'STIX "indicates"', {(_by[o['source_ref']]['name'].split(':')[0], _sid(_by[o['target_ref']])) for o in _sp if o['type'] == 'relationship' and o['relationship_type'] == 'indicates'},
         'IOB pages "SPARTA TTPs"', ptp('iob', 'SPARTA TTPs')),
        ('requirement → space threat', 'Requirements download (xlsx)', _col('Relevant Space Threats'), 'space threat pages "Low-Level Requirements"', ptp('space_threat', 'Low-Level Requirements', True)),
        ('requirement → NIST control', 'Requirements web table', _web, 'Requirements download (xlsx)', _col('NIST 800-53 Rev5 Controls')),
        ('requirement → NIST control', 'Requirements download (xlsx)', _col('NIST 800-53 Rev5 Controls'), 'NIST control pages "Sample Requirements"', ptp('nist_control', 'Sample Requirements', True)),
        ('countermeasure → NASA BPG', 'countermeasure pages', pairs(cms, 'NASA Best Practice Guide'), 'NASA BPG pages "Related Countermeasures"', ptp('nasabpg', 'Related Countermeasures', True)),
        ('NIST control → ISO 27001', 'control pages "ISO 27001"', {(c, i) for c, v in niso.items() for i in (v or [])},
         'ISO pages (page tables crawl)', {(n, re.sub(r'^A_', 'A.', i).replace('_', '.')) for i, n in ptp('iso', 'NIST SP 800-53 Revision 5 Mapping')})]
print('Check 3 (same link on two page types; report only):')
report = []
for name, la, A_, lb, B_ in cmp:
    row = {'link': name, 'list_a': la, 'n_a': len(A_), 'list_b': lb, 'n_b': len(B_), 'only_in_a': len(A_ - B_), 'only_in_b': len(B_ - A_),
           'examples_only_in_a': sorted(A_ - B_)[:3], 'examples_only_in_b': sorted(B_ - A_)[:3]}
    report.append(row)
    print(f'  {name}: {la} {len(A_)} | {lb} {len(B_)} | only in first {len(A_ - B_)}, only in second {len(B_ - A_)}')
# ---------- Check 4: crosswalk pairs workbook = JSON ----------
import openpyxl
c3 = len(problems)
X = D / 'crosswalk_pairs_v1.0.xlsx'
kbof = {n['id']: n['kb'] for n in g['nodes']}
cross = {e['id']: e for e in g['edges'] if kbof[e['source']] != kbof[e['target']]}
wbv = openpyxl.load_workbook(X, data_only=True)
seen = {}
for ws in wbv.worksheets[1:]:
    eid = ws.title.split(' ')[0]; seen[eid] = ws
    rows = sum(1 for r in ws.iter_rows(min_row=9, max_col=1, values_only=True) if r[0] is not None)
    e = cross.get(eid)
    if e is None: problems.append(f'[pairs] sheet {ws.title}: not a cross-KB edge of the JSON'); continue
    if rows != (e['count'] or 0): problems.append(f'[pairs] {eid}: {rows} rows, JSON count {e["count"]}')
    if ws['C3'].value != rows: problems.append(f'[pairs] {eid}: formula C3 = {ws["C3"].value}, rows {rows}')
for eid in cross:
    if eid not in seen: problems.append(f'[pairs] cross-KB edge {eid} has no sheet')
idx = [r[0] for r in wbv['Index'].iter_rows(min_row=9, max_col=1, values_only=True) if r[0]]
if sorted(idx) != sorted(cross): problems.append('[pairs] Index rows differ from the cross-KB edges')
c4 = len(problems) - c3
print(f'Check 4 (pairs workbook = JSON): {len(seen)} sheets, {len(cross)} cross-KB edges, '
      f'{sum((e["count"] or 0) for e in cross.values())} links -> {c4} problems')
(D / 'sparta_mapping_graph_checks.json').write_text(json.dumps({'check1_problems': problems[:c1], 'check2_problems': problems[c1:c3],
    'check3': report, 'check4_problems': problems[c3:]}, ensure_ascii=False, indent=2))
for p in problems[:40]: print(' ', p)
print('PASS' if not problems else f'FAIL ({len(problems)} problems)')
