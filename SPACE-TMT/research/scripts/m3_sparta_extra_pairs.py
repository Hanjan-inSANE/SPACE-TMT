"""Link lists from the SPARTA site data that the STIX bundle does not carry (read 2026-11-28).

Inputs (M0): sparta_sc_decomp_v4.0.1.json.gz (Spacecraft Functional Decomposition) and
sparta_related_pages_v4.0.1.json.gz (Requirements, Space Segment Control Tailoring, Questionnaire, Risk Assessment,
Threats by DiD layer, Threat Levels). Every link is taken from the page's own hyperlinks (href), not from free text.

PAIRS[key] = [(source ID, target ID, detail)]; CATALOG[kind] = {ID: (name, status)}; EXCLUDED = {reason: count}.
"""
import collections, gzip, json, re
from pathlib import Path

M0 = Path(__file__).resolve().parent.parent / 'M0_inputs'
SCD = json.load(gzip.open(M0 / 'sparta' / 'sparta_sc_decomp_v4.0.1.json.gz'))
RPG = json.load(gzip.open(M0 / 'sparta' / 'sparta_related_pages_v4.0.1.json.gz'))['pages']
import openpyxl
_wb = openpyxl.load_workbook(M0 / 'sparta' / 'SPARTA-Requirements_v4.0.1.xlsx', read_only=True)
REQX = list(_wb.worksheets[0].iter_rows(values_only=True))          # SPARTA ID, Top Category, Subcategory, Requirement, Notes, Relevant Space Threats, NIST 800-53 Rev5 Controls
_wv = openpyxl.load_workbook(M0 / 'sparta' / 'VTR-2026-00702_RevA_Attachment1_Combined.xlsx', read_only=True)
VTR = {ws.title: list(ws.iter_rows(values_only=True)) for ws in _wv.worksheets}

PAIRS, CATALOG, EXCLUDED = collections.defaultdict(list), collections.defaultdict(dict), collections.Counter()
CUR = 'Current'

def nist_from_href(h):
    """'/countermeasures/references/AC-3/11' -> 'AC-3(11)'."""
    m = re.match(r'^/countermeasures/references/([A-Z]{2}-\d+)(?:/(\d+))?/?$', h)
    if m: return m.group(1) + (f'({m.group(2)})' if m.group(2) else '')
    if h.startswith('/countermeasures/references/'): return h[len('/countermeasures/references/'):].strip('/')   # malformed: kept as written (may be empty)
    return None

# ---------- Spacecraft Functional Decomposition ----------
sd_id = lambda num: 'SD-' + num
for n in SCD['nodes']:
    i = sd_id(n['num'])
    CATALOG['sparta_subsys'][i] = (n['label'], CUR)
    if '_' in n['num']: PAIRS['sd_sub'].append((i, sd_id(n['num'].rsplit('_', 1)[0]), ''))
    for t in n['ttp'] or []: PAIRS['sd_tech'].append((i, t, ''))
    for c in n['cm'] or []: PAIRS['sd_cm'].append((i, c, ''))
    for p in n['nist160v1'] or []: PAIRS['sd_v1'].append((i, p, ''))
    for p in n['nist160v2'] or []: PAIRS['sd_v2'].append((i, p, ''))
    for cw, shown, prio in n['cwe'] or []: PAIRS['sd_cwe'].append((i, cw, (prio or '').lower()))
for k, kind in (('v1', 'nist160_v1'), ('v2', 'nist160_v2')):
    for name in SCD['nist160_definitions'][k]: CATALOG[kind][name] = (name, 'As shown by SPARTA')

# ---------- SPARTA Requirements ----------
rq = RPG['/countermeasures/requirements']['tables'][0]['rows']
for r in rq[1:]:
    i = r[0]['text'].strip()
    CATALOG['sparta_req'][i] = (r[3]['text'].strip()[:200], 'Deprecated' if r[1]['text'].strip() == 'Deprecated' else CUR)
    for h in r[5]['hrefs']:
        c = nist_from_href(h)
        if c is not None: PAIRS['req_nist'].append((i, c, f"{r[1]['text'].strip()} | {r[2]['text'].strip()}"))
        else: EXCLUDED['requirements: link that is not a NIST control page'] += 1

# ---------- Space Segment Control Tailoring ----------
tl = RPG['/countermeasures/space-segment-control-tailoring']['tables'][0]['rows']
TL_HEAD = [c['text'] for c in tl[0]]          # ID, Name, SPARTA Countermeasures, MIN, CNSS Space Platform Control Tailoring
for r in tl[1:]:
    ctl = next((nist_from_href(h) for c in r for h in c['hrefs'] if nist_from_href(h)), None)   # control or enhancement, from its link
    if not ctl: EXCLUDED['tailoring: row without a control link'] += 1; continue
    mn, cnss = r[-2]['text'].strip(), r[-1]['text'].strip()
    for c in r:
        for h in c['hrefs']:
            m = re.match(r'^/countermeasures/(CM\d{4})/?$', h)
            if m: PAIRS['tl_cm'].append((ctl, m.group(1), f'MIN={mn}; CNSS={cnss}'))
    for b, v in (('MIN', mn), ('CNSS', cnss)):   # YES = control is in that baseline; NA = not in it
        if v == 'YES': PAIRS['tl_base'].append((ctl, b, ''))
        elif v != 'NA': EXCLUDED[f'tailoring: unexpected {b} value {v!r}'] += 1
CATALOG['sparta_baseline'] = {'MIN': ('SPARTA "MIN" space segment baseline (TOR-2023-02161 Rev A)', CUR),
                              'CNSS': ('CNSS Space Platform Control Tailoring (CNSSI 1253 Att. 2 App. F)', CUR)}

# ---------- Space System Cybersecurity Questionnaire ----------
q = RPG['/related-work/questionnaire']['tables'][0]['rows']
for k, r in enumerate(q[1:], 1):
    i = f'Q-{k:02d}'
    CATALOG['sparta_question'][i] = (r[0]['text'].strip()[:200], CUR)
    for j, c in enumerate(r):
        for h in c['hrefs']:
            if (m := re.match(r'^/countermeasures/(CM\d{4})/?$', h)): PAIRS['q_cm'].append((i, m.group(1), ''))
            elif (m := re.match(r'^/technique/([A-Z]{2,3}-\d{4})(?:[./](\d+))?/?$', h)): PAIRS['q_tech'].append((i, m.group(1) + ('.' + m.group(2) if m.group(2) else ''), ''))   # sub-technique pages are /technique/IA-0001/02/
            elif (m := re.match(r'^/related-work/threats/(SV-[A-Z]{2,3}-\d+)/?$', h)): PAIRS['q_aero'].append((i, m.group(1), ''))
            elif nist_from_href(h) is not None: PAIRS['q_nist'].append((i, nist_from_href(h), ''))
            elif 'csf.tools/reference/nist-sp-800-53' in h: EXCLUDED['questionnaire: link to a NIST 800-53 control family page on csf.tools (family, not a control)'] += 1
            elif re.match(r'^/[A-Z]{2,3}-\d{4}/', h): EXCLUDED['questionnaire: broken link (technique path without /technique/), e.g. /PER-0002/01/'] += 1
            elif h.startswith('/'): EXCLUDED['questionnaire: link to a SPARTA overview page, not an entry'] += 1
            else: EXCLUDED['questionnaire: citation of an external document or web page'] += 1

# ---------- Risk Assessment: category -> space threats ----------
ra = RPG['/related-work/risk-assessment']['tables'][0]['rows']
cat = None
for r in ra[1:]:
    if len(r) == 2: cat = re.sub(r'[\s* ]+$', '', r[0]['text']).strip(); cells = r[1:]
    else: cells = r
    CATALOG['sparta_riskcat'].setdefault('RA-' + cat, (cat, CUR))
    for c in cells:
        for h in c['hrefs']:
            m = re.match(r'^/related-work/threats/(SV-[A-Z]{2,3}-\d+)/?$', h)
            if m: PAIRS['ra_aero'].append(('RA-' + cat, m.group(1), ''))
            else: EXCLUDED['risk assessment: other link'] += 1

# ---------- Threats by Defense-in-Depth layer ----------
th = RPG['/related-work/threats']['tables']
layers = [c['text'].strip() for c in th[0]['rows'][0]]
for j, c in enumerate(th[0]['rows'][1]):
    lid = 'DiD-' + layers[j]
    CATALOG['sparta_did'][lid] = (layers[j], CUR)
    for h in c['hrefs']:
        m = re.match(r'^/related-work/threats/(SV-[A-Z]{2,3}-\d+)/?$', h)
        if m: PAIRS['did_aero'].append((lid, m.group(1), ''))
        else: EXCLUDED['threats by DiD layer: other link'] += 1
# the other tables on that page are the nested cell tables of the matrix: their links must be a subset of the matrix cells
_outer = collections.Counter(h for c in th[0]['rows'][1] for h in c['hrefs'])
_inner = collections.Counter(h for t in th[1:] for r in t['rows'] for c in r for h in c['hrefs'])
NESTED_SUBSET = all(_inner[h] <= _outer[h] * len(th) for h in _inner) and set(_inner) <= set(_outer)
# the first table's own rows after the matrix row are the nested rows again (each threat twice)
_nested_rows = sum(len(c['hrefs']) for r in th[0]['rows'][2:] for c in r)
EXCLUDED['threats by DiD layer: nested rows inside the matrix table (repeat the matrix links)'] = _nested_rows
EXCLUDED['threats by DiD layer: nested cell tables (repeat the matrix links)'] = sum(_inner.values())
EXCLUDED['threat levels page: adversary tiers, no links'] = len(RPG['/related-work/threat-levels']['tables'][0]['rows']) - 1


# ---------- SPARTA Requirements download (xlsx): requirement -> space threat ----------
RQ_HEAD = list(REQX[0])
for r in REQX[1:]:
    d = dict(zip(RQ_HEAD, r))
    for t in (d['Relevant Space Threats'] or '').split(','):
        if t.strip(): PAIRS['req_aero'].append((d['SPARTA ID'], t.strip(), ''))
# the same file's NIST column repeats the Requirements page column (E178); kept for comparison only
REQX_NIST = [(dict(zip(RQ_HEAD, r))['SPARTA ID'], c.strip()) for r in REQX[1:] for c in (dict(zip(RQ_HEAD, r))['NIST 800-53 Rev5 Controls'] or '').split(',') if c.strip()]

# ---------- Ground System Cyber Defenses (VTR-2026-00702 Rev A, Attachment 1 combined workbook) ----------
_t3 = VTR['Attachment1_App_C_Tbl_3']; _layers = list(_t3[0][5:])
area = fg = None
for r in _t3[2:]:
    if r[0]: area = r[0].strip(); CATALOG['gnd_area']['GA:' + area] = (area, CUR)
    if r[1]:
        fg = r[1].strip(); fid = 'GFG:' + fg
        CATALOG['gnd_fg'][fid] = (fg, CUR); PAIRS['gfg_area'].append((fid, 'GA:' + area, ''))
        for line in (r[4] or '').splitlines():
            m = re.match(r'^\s*(T\d{4}(?:\.\d{3})?)\s*(\(ICS\))?\s*-\s*(.*?)\s*$', line)
            if m: PAIRS['gfg_atk'].append((fid, m.group(1), (m.group(2) or '').strip('()') + (' | ' if m.group(2) else '') + 'shown as: ' + m.group(3)))
            elif line.strip(): EXCLUDED['ground: representative-technique line without an ATT&CK ID'] += 1
        for j, c in enumerate(r[5:]):
            for t in re.findall(r'T\d{4}(?:\.\d{3})?', str(c or '')): PAIRS['gdid_atk'].append((_layers[j], t, 'function group: ' + fg))
    if r[3]:
        fn = r[3].split(':')[0].strip(); i = f'GF:{fg}/{fn}'
        CATALOG['gnd_func'][i] = (r[3].strip()[:200], CUR); PAIRS['gf_fg'].append((i, 'GFG:' + fg, ''))
for r in VTR['App_A_Tbl_1'][1:]:
    if r[0]: CATALOG['gnd_did'][r[0]] = (r[1], CUR)
EXCLUDED['ground: App_B baseline/enhanced requirement text per sub-layer (text, no links)'] = sum(1 for r in VTR['App_B_Tbl_2'][1:] if r[0])
EXCLUDED['ground: App_D Viasat case study (service columns empty; text only)'] = sum(1 for r in VTR['App_D_viasat'][1:] if r[0])

if __name__ == '__main__':
    print(json.dumps({'pairs': {k: len(v) for k, v in PAIRS.items()}, 'catalog': {k: len(v) for k, v in CATALOG.items()},
                      'excluded': dict(EXCLUDED), 'nested_subset': NESTED_SUBSET, 'tailoring_header': TL_HEAD}, indent=1, ensure_ascii=False))
