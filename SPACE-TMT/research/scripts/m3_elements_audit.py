"""Audit of M3_elements/ against the received files, column by column and row by row.

Written apart from m3_elements_build.py and sharing no code with it (it does not import it). It reads the sources again,
rebuilds what each table should hold, and counts the rows that agree. Read only. Writes M3_elements/element_audit.json (LF).
Run: python -I -X utf8 scripts/m3_elements_audit.py
"""
import collections
import csv
import gzip
import json
import pathlib
import re
import sys
import zipfile
import xml.etree.ElementTree as ET

import openpyxl

sys.dont_write_bytecode = True
ROOT = pathlib.Path(__file__).resolve().parents[1]
M0, M3, TB = ROOT / 'M0_inputs', ROOT / 'M3_crosswalk', ROOT / 'M3_elements'
sys.path.insert(0, str(ROOT / 'scripts'))
import m3_sparta_extra_pairs as XP  # noqa: E402  v1.0's reader of the SPARTA site tables and the Aerospace VTR (catalog names only)

read_tsv = lambda p: list(csv.DictReader(p.open(encoding='utf-8', newline=''), delimiter='\t'))
EL = {r['element_id']: r for r in read_tsv(TB / 'element.tsv')}
VA = read_tsv(TB / 'element_value.tsv')
PUB_ROWS, S1_ROWS = [], []      # published rows as dicts; stage-1 rows as tuples in the file's column order
with (TB / 'link.tsv').open(encoding='utf-8', newline='') as f_:
    rd_ = csv.reader(f_, delimiter='\t')
    LK_COLS = next(rd_)
    for r_ in rd_:
        if r_[0].startswith('S1#'):
            S1_ROWS.append(tuple(r_))
        else:
            PUB_ROWS.append(dict(zip(LK_COLS, r_)))
LK = {r['link_id']: r for r in PUB_ROWS}
TYPE_ROWS = read_tsv(ROOT / 'scripts' / 'm3_item_types.tsv')
# not a stage-1 step, and inside one KB not taken: class hierarchy, generality order, containment (D3FEND's definitions)
STEP_NOT = {'rdfs:subClassOf', 'rdf:type', 'd3f:broader', 'd3f:narrower', 'd3f:contains', 'd3f:may-contain', 'd3f:contained-by',
            'd3f:may-be-contained-by', 'd3f:has-member', 'd3f:member-of'}
G = json.loads((M3 / 'sparta_mapping_graph.json').read_text(encoding='utf-8'))
NODE = {n['id']: n for n in G['nodes']}
EDGE = {e['id']: e for e in G['edges']}
KBV = {k['id']: k['version'] for k in G['knowledge_bases']}
with zipfile.ZipFile(M0 / 'estm' / 'ESTM-Stix-2.1attack-patterns_full.zip') as z_:
    d_ = re.findall(r'\d+', z_.namelist()[0])[:6]          # 2025-09-30t19_51_52... -> export time
KBV['ESTM'] = f'STIX export {d_[0]}-{d_[1]}-{d_[2]}T{d_[3]}:{d_[4]}:{d_[5]}Z'
END_ONLY = ('not found', 'catalog not received')
TALLY = collections.defaultdict(lambda: [0, 0, []])   # check -> [rows checked, rows equal, first mismatches]


def tally(name, ok, what):
    t = TALLY[name]
    t[0] += 1
    t[1] += bool(ok)
    if not ok and len(t[2]) < 5:
        t[2].append(str(what)[:200])


def put_count(name, source, tables, what=''):
    TALLY[name] = [source, tables if source == tables else min(source, tables), [] if source == tables else [f'{source} vs {tables} {what}'[:200]]]


def stix(path):
    if path.suffix == '.zip':
        with zipfile.ZipFile(path) as z:
            return json.loads(z.read(z.namelist()[0]))['objects']
    return json.loads(path.read_text(encoding='utf-8'))['objects']


def stix_status(o):
    return 'revoked' if o.get('revoked') else 'deprecated' if o.get('x_mitre_deprecated') else 'current'


def check_entry(eid, kind, name, level, status, alt='', replaced=''):
    e = EL.get(eid)
    tally('element: source entry present', e is not None, eid)
    if e is None:
        return
    tally('element.kb_version', e['kb_version'] == KBV[e['kb']], eid)
    tally('element.element_id', e['element_id'] == f"{e['kb']}:{e['local_id']}", eid)
    tally('element.item_kind', e['item_kind'] == kind, (eid, e['item_kind'], kind))
    tally('element.name', e['name'] == name, (eid, e['name'][:40], name[:40]))
    tally('element.level', e['level'] == level, (eid, e['level'], level))
    tally('element.status', e['status'] == status, (eid, e['status'], status))
    tally('element.alt_ids', e['alt_ids'] == alt, (eid, e['alt_ids'], alt))
    tally('element.replaced_by', e['replaced_by'] == replaced, (eid, e['replaced_by'], replaced))


seen = set()
want_values = collections.Counter()
want_inside = {}      # link_id -> (edge, subject, predicate_id, predicate_label, object, ext_detail); an end may be ('SPARTA', ID) etc.
inside_out = collections.Counter()   # edge -> links of the source not taken (withdrawn, rule 17)
# ---------------------------------------------------------------- the type table (entry types are checked at the end)
allowed = {'threat actor', 'TTP', 'asset', 'mitigation', 'vulnerability'}
tally('types: every item kind of the tables has rows', {e['item_kind'] for e in EL.values()} <= {r['item_kind'] for r in TYPE_ROWS},
      sorted({e['item_kind'] for e in EL.values()} - {r['item_kind'] for r in TYPE_ROWS}))
for r in TYPE_ROWS:
    tally('types: allowed type, known selector, a ground', r['type'] in allowed and len(r['ground']) > 20
          and (r['selector'] == '' or r['selector'].split('=', 1)[0] in ('entry', 'd3fend_under', 'cwe_taxonomy')), r)

# ---------------------------------------------------------------- ATT&CK
ATT_T = {'attack-pattern': 'atk_tech', 'course-of-action': 'atk_mit', 'intrusion-set': 'atk_group', 'malware': 'atk_soft',
         'tool': 'atk_soft', 'campaign': 'atk_camp', 'x-mitre-detection-strategy': 'atk_ds', 'x-mitre-analytic': 'atk_an',
         'x-mitre-data-component': 'atk_dc', 'x-mitre-asset': 'atk_asset', 'x-mitre-tactic': 'atk_tactic', 'x-mitre-data-source': 'atk_datasrc'}
bundles = {lab: stix(M0 / 'attack' / fn) for fn, lab in (('enterprise-attack-20.1.json.zip', 'enterprise-attack-20.1.json'),
                                                         ('ics-attack-20.1.json', 'ics-attack-20.1.json'), ('mobile-attack-20.1.json', 'mobile-attack-20.1.json'))}
att, ext = {}, {}
for lab, objs in bundles.items():
    for o in objs:
        if o['type'] in ATT_T:
            att.setdefault(o['id'], o)
            ext[o['id']] = next(r['external_id'] for r in o['external_references'] if r.get('source_name', '').startswith('mitre') and r.get('external_id'))
eid_of = {s: (f'ATTACK:{s}' if f'ATTACK:{s}' in EL else f'ATTACK:{ext[s]}') for s in att}
revoked_by = {o['source_ref']: o['target_ref'] for objs in bundles.values() for o in objs
              if o['type'] == 'relationship' and o['relationship_type'] == 'revoked-by'}
for s, o in att.items():
    eid = eid_of[s]
    seen.add(eid)
    level = ('sub-technique' if o.get('x_mitre_is_subtechnique') else 'technique') if o['type'] == 'attack-pattern' else ''
    check_entry(eid, ATT_T[o['type']], o.get('name', ''), level, stix_status(o), ext[s] if eid.endswith(s) else '',
                eid_of.get(revoked_by.get(s), '') if revoked_by.get(s) in att else '')
for eid in (eid_of[s] for s in att if eid_of[s].endswith(s)):
    s = eid.split(':', 1)[1]
    tally('element: ATT&CK entries named by STIX id share their ID with another object and are withdrawn',
          sum(1 for x in att if ext[x] == ext[s]) > 1 and stix_status(att[s]) != 'current', eid)
# ATT&CK relationships by STIX types -> v1.0 graph edge (the graph's own edge definitions)
A_EDGE = {('attack-pattern', 'subtechnique-of', 'attack-pattern'): 'E029', ('attack-pattern', 'revoked-by', 'attack-pattern'): 'E030',
          ('course-of-action', 'mitigates', 'attack-pattern'): 'E032', ('intrusion-set', 'uses', 'attack-pattern'): 'E033',
          ('malware', 'uses', 'attack-pattern'): 'E034', ('tool', 'uses', 'attack-pattern'): 'E034', ('campaign', 'uses', 'attack-pattern'): 'E035',
          ('intrusion-set', 'uses', 'malware'): 'E036', ('intrusion-set', 'uses', 'tool'): 'E036', ('campaign', 'uses', 'malware'): 'E037',
          ('campaign', 'uses', 'tool'): 'E037', ('campaign', 'attributed-to', 'intrusion-set'): 'E038',
          ('intrusion-set', 'revoked-by', 'intrusion-set'): 'E039', ('malware', 'revoked-by', 'malware'): 'E040', ('malware', 'revoked-by', 'tool'): 'E040',
          ('tool', 'revoked-by', 'tool'): 'E040', ('tool', 'revoked-by', 'malware'): 'E040',
          ('x-mitre-detection-strategy', 'detects', 'attack-pattern'): 'E041', ('attack-pattern', 'targets', 'x-mitre-asset'): 'E044'}
withdrawn = lambda o: bool(o.get('revoked')) or bool(o.get('x_mitre_deprecated'))
done_rel = set()
for lab, objs in bundles.items():
    for o in objs:
        if o['type'] == 'attack-pattern':
            for p in o.get('kill_chain_phases', []):
                want_values[(eid_of[o['id']], 'kill_chain_phases', p['phase_name'], f'{lab}#{o["id"]}')] += 1
        if o['type'] == 'relationship' and o['id'] not in done_rel:
            done_rel.add(o['id'])
            e_ = A_EDGE[(att[o['source_ref']]['type'], o['relationship_type'], att[o['target_ref']]['type'])]
            if withdrawn(o) or e_ == 'E029':
                inside_out[e_] += 1
            else:
                want_inside[f'{e_}#{o["id"]}'] = (e_, eid_of[o['source_ref']], 'rdfs:seeAlso', o['relationship_type'], eid_of[o['target_ref']], '')
for s, o in att.items():
    if o['type'] == 'x-mitre-analytic':
        for k, r in enumerate(o.get('x_mitre_log_source_references', []), 1):
            want_inside[f'E043#{s}/{k}'] = ('E043', eid_of[s], 'rdfs:seeAlso', 'uses log source', eid_of[r['x_mitre_data_component_ref']],
                                            f"{r.get('name', '')} | {r.get('channel', '')}")

# ---------------------------------------------------------------- SPARTA, AERO, site tables, VTR
TECH = re.compile(r'^(REC|RD|IA|EX|PER|DE|LM|EXF|IMP)-\d{4}(\.\d{2})?$')
sp = stix(M0 / 'sparta' / 'sparta_data_v4.0.1.json')
for o in sp:
    i = o.get('x_mitre_id') or ''
    if o['type'] == 'attack-pattern' and TECH.match(i):
        args = (f'SPARTA:{i}', 'sparta_tech', o['name'], 'sub-technique' if str(o.get('x_sparta_is_subtechnique')).lower() == 'true' else 'technique',
                'deprecated' if '[DEPRECATED]' in o['name'] else 'current')
        for p in o.get('kill_chain_phases', []):
            want_values[(f'SPARTA:{i}', 'kill_chain_phases', p['phase_name'], f'sparta_data_v4.0.1.json#{o["id"]}')] += 1
    elif o['type'] == 'attack-pattern' and i.startswith('SV-'):
        args = (f'AERO:{i}', 'aero_threat', o['name'], '', 'current')
        if o.get('x_aerospace_did_layer'):
            want_values[(f'AERO:{i}', 'x_aerospace_did_layer', o['x_aerospace_did_layer'], f'sparta_data_v4.0.1.json#{o["id"]}')] += 1
    elif o['type'] == 'course-of-action' and re.fullmatch(r'CM\d{4}', i):
        args = (f'SPARTA:{i}', 'sparta_cm', o['name'], '', 'current')
    elif o['type'] == 'indicator':
        args = (f'SPARTA:{o["name"].split(":", 1)[0]}', 'sparta_iob', o['name'], '', 'current')
    else:
        continue
    seen.add(args[0])
    check_entry(*args)
# SPARTA's tactic pages, read straight from the received page tables; the name is the one kill_chain_phases name that every
# technique of the page carries in SPARTA's STIX file
sp_phase = collections.defaultdict(set)
for o in sp:
    if o['type'] == 'attack-pattern' and TECH.match(o.get('x_mitre_id') or ''):
        sp_phase[o['x_mitre_id']].update(p['phase_name'] for p in o.get('kill_chain_phases', []))
ptab = json.load(gzip.open(M0 / 'sparta' / 'sparta_page_tables_v4.0.1.json.gz'))['pages']
for page in ptab:
    m = re.fullmatch(r'/tactic/(ST\d{4})', page)
    if m:
        ids = ptab[page]['sections']['Techniques']['ids']
        common = set.intersection(*(sp_phase.get(t, set()) for t in ids)) if ids else set()
        tally('SPARTA TTP sparta_tactic: the sparta_tech of each page share exactly one kill_chain_phases name', len(common) == 1, (page, sorted(common)))
        seen.add(f'SPARTA:{m.group(1)}')
        check_entry(f'SPARTA:{m.group(1)}', 'sparta_tactic', next(iter(common)) if len(common) == 1 else '?', '', 'not stated')
# SPARTA's DiD layers (rule 20 c): the page's layer -> threat pairs against the layer each threat's own record names
did_groups = collections.defaultdict(set)
for lay, thr, _ in XP.PAIRS['did_aero']:
    did_groups[lay].add(thr)
own_layer = collections.defaultdict(set)
for o in sp:
    if o['type'] == 'attack-pattern' and (o.get('x_mitre_id') or '').startswith('SV-') and o.get('x_aerospace_did_layer'):
        own_layer[o['x_aerospace_did_layer']].add(o['x_mitre_id'])
DID_SAME = sorted(map(sorted, did_groups.values())) == sorted(map(sorted, own_layer.values()))
CAT_PENDING = []          # site-table catalog entries, checked once rule 20 is known
for kind, cat in XP.CATALOG.items():
    kb = NODE[kind]['kb']
    if kb != 'NIST160':
        for i, (name, st) in cat.items():
            CAT_PENDING.append((f'{kb}:{i}', kind, name, ('deprecated' if st == 'Deprecated' else 'current') if kind == 'sparta_req' else 'not stated'))
scd = json.load(gzip.open(M0 / 'sparta' / 'sparta_sc_decomp_v4.0.1.json.gz'))   # E173 / E174 read straight from the file
k173 = k174 = 0
for n in scd['nodes']:
    for t in n['ttp'] or []:
        k173 += 1
        want_inside[f'E173#{k173}'] = ('E173', f'SPARTA:SD-{n["num"]}', 'rdfs:seeAlso', 'related techniques', ('SPARTA', t), '')
    for c in n['cm'] or []:
        k174 += 1
        want_inside[f'E174#{k174}'] = ('E174', f'SPARTA:SD-{n["num"]}', 'rdfs:seeAlso', 'countermeasures for subsystem', ('SPARTA', c), '')
    inside_out['E172'] += '_' in n['num']               # part of: the node above it (rule 17)
spo = {o['id']: o for o in sp}


def sp_eid(o):
    i = o.get('x_mitre_id') or ''
    if o['type'] == 'indicator':
        return f'SPARTA:{o["name"].split(":", 1)[0]}'
    return f'SPARTA:{i}' if TECH.match(i) or re.fullmatch(r'CM\d{4}', i) else None


for o in sp:
    if o['type'] == 'relationship':
        a, b = spo[o['source_ref']], spo[o['target_ref']]
        if not (sp_eid(a) and sp_eid(b)):
            continue                                    # an end in another KB (space threat, SPARTA's D3FEND copies): crosswalk v1.0
        kinds = (a['type'], o['relationship_type'], b['type'])
        e_ = {('attack-pattern', 'related-to', 'attack-pattern'): 'E009', ('indicator', 'indicates', 'attack-pattern'): 'E011',
              ('course-of-action', 'related-to', 'attack-pattern'): 'E012'}[kinds]
        if e_ == 'E009' or withdrawn(o):
            inside_out[e_] += 1
        else:
            want_inside[f'{e_}#{o["id"]}'] = (e_, sp_eid(a), 'rdfs:seeAlso', o['relationship_type'], sp_eid(b), '')
    elif o['type'] == 'course-of-action' and not re.fullmatch(r'CM\d{4}', o.get('x_mitre_id') or '') and o.get('x_d3fend_artifacts'):
        d3 = [r['external_id'] for r in o.get('external_references', []) if r.get('source_name') == 'D3FEND']
        for k, a in enumerate(o['x_d3fend_artifacts'], 1):
            want_inside[f'E020#{o["id"]}/{k}'] = ('E020', ('D3ID', d3[0] if len(d3) == 1 else ''), 'rdfs:seeAlso', 'artifact list (SPARTA copy of D3FEND)',
                                                  ('D3LABEL', a), '')
techpages = json.load(gzip.open(M0 / 'sparta' / 'sparta_site_sections_v4.0.1.json.gz'))['pages']['technique']
k = 0
for tid in sorted(techpages):
    for x in techpages[tid].get('Associated SPARTA Techniques', []):
        k += 1
        want_inside[f'E010#{k}'] = ('E010', ('SPARTA', tid), 'rdfs:seeAlso', 'associated with', ('SPARTA', x), '')
qrows = json.load(gzip.open(M0 / 'sparta' / 'sparta_related_pages_v4.0.1.json.gz'))['pages']['/related-work/questionnaire']['tables'][0]['rows']
k = 0
for qi, row in enumerate(qrows[1:], 1):
    for cell in row:
        for h in cell['hrefs']:
            m = re.fullmatch(r'/technique/([A-Z]{2,3}-\d{4})(?:[./](\d+))?/?', h)
            if m:
                k += 1
                want_inside[f'E182#{k}'] = ('E182', ('SPARTA', f'Q-{qi:02d}'), 'rdfs:seeAlso', 'informative resource',
                                            ('SPARTA', m.group(1) + (f'.{m.group(2)}' if m.group(2) else '')), '')

# ---------------------------------------------------------------- SPACE-SHIELD, EMB3D, CAPEC, CWE
ss_objs = stix(M0 / 'spaceshield' / 'space-attack.json')
ss_id = {}
for o in ss_objs:
    k = {'attack-pattern': 'ss_tech', 'course-of-action': 'ss_mit', 'x-mitre-tactic': 'ss_tactic'}.get(o['type'])
    if k:
        i = next(r['external_id'] for r in o['external_references'] if r.get('source_name') == 'mitre-attack' and r.get('external_id'))
        ss_id[o['id']] = f'SPACESHIELD:{i}'
        seen.add(f'SPACESHIELD:{i}')
        check_entry(f'SPACESHIELD:{i}', k, o.get('name', ''), ('sub-technique' if o.get('x_mitre_is_subtechnique') else 'technique') if k == 'ss_tech' else '', stix_status(o))
        for p in o.get('kill_chain_phases', []):
            want_values[(f'SPACESHIELD:{i}', 'kill_chain_phases', p['phase_name'], f'space-attack.json#{o["id"]}')] += 1
for o in ss_objs:
    if o['type'] == 'relationship':
        if o['relationship_type'] == 'subtechnique-of' or withdrawn(o):
            inside_out['E145' if o['relationship_type'] == 'subtechnique-of' else 'E144'] += 1
        elif o['relationship_type'] == 'mitigates':
            want_inside[f'E144#{o["id"]}'] = ('E144', ss_id[o['source_ref']], 'rdfs:seeAlso', 'mitigates', ss_id[o['target_ref']], '')
        else:
            tally('SPACE-SHIELD relationship of a known type', False, o['relationship_type'])
emb = stix(M0 / 'emb3d' / 'emb3d-stix-2.0.1.json')
emb_id = {}
for o in emb:
    if o['type'] == 'vulnerability':
        a = (f"EMB3D:{o['x_mitre_emb3d_threat_id']}", 'emb_thr', '')
    elif o['type'] == 'course-of-action' and o.get('x_mitre_emb3d_mitigation_id'):
        a = (f"EMB3D:{o['x_mitre_emb3d_mitigation_id']}", 'emb_mit', '')
    elif o['type'] == 'x-mitre-emb3d-property':
        a = (f"EMB3D:{o['x_mitre_emb3d_property_id']}", 'emb_prop', 'sub-property' if str(o.get('is_subproperty')) == 'True' else 'property')
    else:
        continue
    emb_id[o['id']] = a[0]
    seen.add(a[0])
    check_entry(a[0], a[1], o.get('name', ''), a[2], stix_status(o))
etype = {o['id']: o['type'] for o in emb}
for o in emb:
    if o['type'] == 'relationship' and o['relationship_type'] == 'relates-to' and etype.get(o['source_ref']) == 'x-mitre-emb3d-property' and etype.get(o['target_ref']) == 'vulnerability':
        if withdrawn(o):
            inside_out['E148'] += 1
        else:
            want_inside[f'E148#{o["id"]}'] = ('E148', emb_id[o['source_ref']], 'rdfs:seeAlso', 'relates-to', emb_id[o['target_ref']], '')
    elif o['type'] == 'relationship' and o['relationship_type'] == 'subproperty-of':
        inside_out['E149'] += 1
with zipfile.ZipFile(M0 / 'estm' / 'ESTM-Stix-2.1attack-patterns_full.zip') as z:
    es = json.loads(z.read(z.namelist()[0]).decode('utf-8'))['objects']
tally('estm: no relationship and no reference to another KB in the file',
      not any(o['type'] == 'relationship' or any(r.get('source_name') != 'ESTM' for r in o.get('external_references', [])) for o in es), '')
for o in es:
    if o['type'] == 'attack-pattern':
        i = f"ESTM:{o['x_mitre_id']}"
        seen.add(i)
        check_entry(i, 'estm_tactic' if o.get('labels') and 'tactic' in o['labels'] else 'estm_tech', o.get('name', ''), '',
                    'revoked' if o.get('revoked') else 'deprecated' if o.get('name', '').strip() == 'Deprecated' else 'current')
        for p in o.get('kill_chain_phases', []):
            want_values[(i, 'kill_chain_phases', p['phase_name'], f'ESTM-Stix-2.1attack-patterns_full.zip#{o["id"]}')] += 1
# UAS reports: the items of M3_elements/uas_item.tsv (checked against the PDFs by m3_uas_items_audit.py); kinds by report and level
man_ = {f['id']: f['version'] for f in json.loads((M0 / 'manifest.json').read_text(encoding='utf-8'))['files']}
KBV.update({'A38': man_['faa-assure-a38'], 'MITRE-OG0067': man_['mitre-og0067'], 'NASA-UAM': man_['nasa-ntrs-20205011059']})
UAS_K = {'A38': {'component category': 'a38_component', 'hardware component': 'a38_hw_component', 'attack': 'a38_attack',
                 'attack on a component': 'a38_attack', 'mitigation strategy': 'a38_strategy', 'defense strategy': 'a38_defense'},
         'MITRE-OG0067': {'mitigation': 'og0067_mitigation'}, 'NASA-UAM': {'threat': 'uam_threat', 'safeguard': 'uam_safeguard'}}
UAS_ITEMS = read_tsv(TB / 'uas_item.tsv')
for r in UAS_ITEMS:
    seen.add(r['item_id'])
    check_entry(r['item_id'], UAS_K[r['report']][r['level']], r['name'], r['level'], 'current')
UAS_LINKS = read_tsv(TB / 'uas_link.tsv')
ca = stix(M0 / 'capec' / 'stix-capec.json')
capec_of = {o['id']: f"CAPEC:{next(r['external_id'] for r in o['external_references'] if r.get('source_name') == 'capec')}" for o in ca
            if o['type'] == 'attack-pattern' and any(r.get('source_name') == 'capec' for r in o.get('external_references', []))}
capec_of.update({o['id']: f'CAPEC:{o["id"]}' for o in ca if o['type'] == 'course-of-action'})
for o in ca:
    if o['type'] == 'relationship':
        if withdrawn(o):
            inside_out['E157'] += 1
        else:
            want_inside[f'E157#{o["id"]}'] = ('E157', capec_of[o['source_ref']], 'rdfs:seeAlso', o['relationship_type'], capec_of[o['target_ref']], '')
    if o['type'] == 'attack-pattern' and o['id'] in capec_of:
        inside_out['E158'] += len(o.get('x_capec_child_of_refs', []))          # child of: parent-child (rule 17)
        for fld, lab in (('x_capec_can_precede_refs', 'can precede'), ('x_capec_peer_of_refs', 'peer of')):
            for t in o.get(fld, []):
                a, b = capec_of[o['id']], capec_of.get(t, ('CAPEC', t))
                want_inside[f"E158#{a.split(':', 1)[1]}/{fld}/{b.split(':', 1)[1] if isinstance(b, str) else t}"] = ('E158', a, 'rdfs:seeAlso', lab, b, '')
for o in ca:
    if o['type'] == 'attack-pattern':
        i = next(r['external_id'] for r in o['external_references'] if r.get('source_name') == 'capec')
        st = 'revoked' if o.get('revoked') else {'Deprecated': 'deprecated', 'Obsolete': 'obsolete'}.get(o.get('x_capec_status'), 'current')
        seen.add(f'CAPEC:{i}')
        check_entry(f'CAPEC:{i}', 'capec', o.get('name', ''), o.get('x_capec_abstraction', ''), st)
        for key in (o.get('x_capec_consequences') or {}):
            want_values[(f'CAPEC:{i}', 'x_capec_consequences', key, f'stix-capec.json#{o["id"]}')] += 1
    elif o['type'] == 'course-of-action':
        seen.add(f'CAPEC:{o["id"]}')
        check_entry(f'CAPEC:{o["id"]}', 'capec_mit', o.get('name', ''), '', stix_status(o))
with zipfile.ZipFile(M0 / 'cwe' / 'cwec_latest.xml.zip') as z:
    root = ET.fromstring(z.read([n for n in z.namelist() if n.endswith('.xml')][0]))
ns = root.tag.split('}')[0] + '}'
for tag, kind in (('Weakness', 'cwe'), ('Grouping', 'cwe_group'), ('View', 'cwe_view')):
    for x in root.iter(ns + tag):
        seen.add(f"CWE:CWE-{x.get('ID')}")
        check_entry(f"CWE:CWE-{x.get('ID')}", kind, x.get('Name', ''), x.get('Abstraction', '') if kind == 'cwe' else '',
                    {'Deprecated': 'deprecated', 'Obsolete': 'obsolete'}.get(x.get('Status'), 'current'))
        if kind == 'cwe':
            for s in {s.text.strip() for cc in x.iter(ns + 'Common_Consequences') for s in cc.iter(ns + 'Scope') if s.text and s.text.strip()}:
                want_values[(f"CWE:CWE-{x.get('ID')}", 'Common_Consequences/Consequence/Scope', s, f"cwec_latest.xml Weakness ID={x.get('ID')}")] += 1

# ---------------------------------------------------------------- D3FEND: a fresh reading of the Turtle file
ttl = re.sub(r'"""(?:.|\n)*?"""', '""', (M0 / 'd3fend' / 'd3fend-protege.ttl').read_text(encoding='utf-8'))
heads = [m.start() for m in re.finditer(r'(?m)^(?::\S+|<[^>]+>|\[\]) ', ttl)]
blocks = {}
for k, st in enumerate(heads):
    b = ttl[st: heads[k + 1] if k + 1 < len(heads) else len(ttl)]
    iri = re.match(r'<http://d3fend\.mitre\.org/ontologies/d3fend\.owl#([^>]+)> ', b)   # a name written as a full IRI
    if b.startswith(':') or iri:
        blocks[iri.group(1) if iri else b.split(' ', 1)[0][1:]] = b


def named_after(b, pred):
    i = b.find(pred)
    if i < 0:
        return []
    out, depth = [], 0
    for c in b[i + len(pred):]:
        if c == '[':
            depth += 1
        elif c == ']':
            depth -= 1
        elif depth == 0 and c in ';.' and out and out[-1] == ' ':
            break
        out.append(c if depth == 0 else ' ')
    return [x.rstrip('.') for x in re.findall(r'(?<![\w\[]):([A-Za-z][\w\-.]*)', ''.join(out))]


COPY = re.compile(r'^(T\d{4}(\.\d{3})?|TA\d{4}|DS\d{4}|M\d{4}|ST\d{4}|(REC|RD|IA|EX|PER|DE|LM|EXF|IMP)-\d{4}(\.\d{2})?|AML\..*|CWE-\d+|CAPEC-\d+)$')
parents = {n: named_after(b, 'rdfs:subClassOf') for n, b in blocks.items()}
head_of = {n: b.split(';', 1)[0] for n, b in blocks.items()}
is_class = {n: 'owl:Class' in h for n, h in head_of.items()}
types_of = {n: re.findall(r'(?<![\w\[]):([A-Za-z][\w\-.]*)', h.split(' a ', 1)[1] if ' a ' in h else '') for n, h in head_of.items()}
kids = collections.defaultdict(set)
for n, ps in parents.items():
    if is_class[n]:
        for p in ps:
            kids[p].add(n)


def below(r):
    out, todo = set(), [r]
    while todo:
        c = todo.pop()
        if c not in out:
            out.add(c)
            todo.extend(kids.get(c, ()))
    return out


TREE = [('d3f_art', below('Artifact')), ('d3f_tactic', below('DefensiveTactic')), ('d3f_event', below('DigitalEvent')),
        ('d3f_agent', below('Agent')), ('d3f_tech', below('DefensiveTechnique')), ('d3f_kb', below('D3FENDKBThing'))]
EXT = below('ExternalThing')


def d3kind(n, depth=0):
    if COPY.match(n) or re.search(r'owl:(?:Object|Datatype|Annotation)Property', head_of.get(n, '')):
        return None
    for k, s in TREE:
        if n in s:
            return k
    if n in EXT:
        return 'd3f_group'
    if not is_class.get(n) and depth < 5:
        for t in types_of.get(n, []):
            if t in blocks:
                return d3kind(t, depth + 1)
    return 'd3f_core_other' if n in blocks else None


label = {n: (re.search(r'rdfs:label\s+"((?:[^"\\]|\\.)*)"', b) or [None, ''])[1] for n, b in blocks.items()}
d3id = {n: m.group(1).strip() for n, b in blocks.items() if (m := re.search(r':d3fend-id\s+"([^"]+)"', b))}
for n in blocks:
    k = d3kind(n)
    if k in dict(TREE):
        seen.add(f'D3FEND:{n}')
        check_entry(f'D3FEND:{n}', k, label[n], '', 'deprecated' if re.search(r'owl:deprecated\s+true', blocks[n]) else 'current',
                    d3id.get(n, '') if d3id.get(n, '').startswith('D3-') else '')
# D3FEND statements between two named entries of one KB: restrictions, direct statements with a D3FEND relation, rdfs:seeAlso.
# Read token by token (IRIs, literals, punctuation, names); the restriction pattern as written in the file.
d3props = {n for n, h in head_of.items() if re.search(r'owl:(?:Object|Datatype|Annotation)Property', h)}
TOK = re.compile(r'<[^>]*>|"(?:[^"\\]|\\.)*"(?:@[A-Za-z\-]+|\^\^\S+)?|[\[\]();,]|[^\s\[\]();,"<>]+')
COPY_KIND = [(r'T\d{4}(\.\d{3})?', 'ATTACK', 'atk_tech'), (r'TA\d{4}', 'ATTACK', 'atk_tactic'), (r'DS\d{4}', 'ATTACK', 'atk_datasrc'),
             (r'M\d{4}', 'ATTACK', 'atk_mit'), (r'ST\d{4}', 'SPARTA', 'sparta_tactic'), (r'(REC|RD|IA|EX|PER|DE|LM|EXF|IMP)-\d{4}(\.\d{2})?', 'SPARTA', 'sparta_tech'),
             (r'AML\.TA.*', 'ATLAS', 'atlas_tactic'), (r'AML\..*', 'ATLAS', 'atlas_tech'), (r'CWE-\d+', 'CWE', 'cwe'), (r'CAPEC-\d+', 'CAPEC', 'capec')]


def d3name(tk):
    m = re.fullmatch(r'<http://d3fend\.mitre\.org/ontologies/d3fend\.owl#([^>]+)>', tk)
    return m.group(1) if m else tk[1:] if tk.startswith(':') and len(tk) > 1 else None


def d3_end(n):
    for pat, kb, kind in COPY_KIND:
        if re.fullmatch(pat, n):
            return f'{kb}:{n}', kind
    return f'D3FEND:{n}', d3kind(n)


d3_stmts = []
for n, b in blocks.items():
    if n in d3props:
        continue
    body = b.rstrip()
    body = body[:-1] if body.endswith('.') else body
    depth, pred, want_pred = 0, None, True
    for tk in TOK.findall(body)[1:]:
        if tk in ('[', '('):
            depth += 1
        elif tk in (']', ')'):
            depth -= 1
        elif depth:
            continue
        elif tk == ';':
            want_pred = True
        elif tk == ',':
            continue
        elif want_pred:
            pred, want_pred = tk, False
        elif pred.startswith(':') and pred[1:] in d3props and d3name(tk):
            d3_stmts.append(('statement between named entries', n, 'd3f:' + pred[1:], d3name(tk)))
        elif pred == 'rdfs:seeAlso' and (d3name(tk) or re.fullmatch(r'"T\d{4}(\.\d{3})?"', tk)):
            d3_stmts.append(('rdfs:seeAlso', n, 'rdfs:seeAlso', d3name(tk) or tk.strip('"')))
    for prop, filler in re.findall(r'\[\s*a owl:Restriction ;\s*owl:onProperty :(\S+?) ;\s*owl:someValuesFrom :([^\s\],;]+)\s*\]', b):
        d3_stmts.append(('OWL someValuesFrom restriction', n, 'd3f:' + prop, filler))
D3E = {(e['where_written'], e['source'], e['target']): e['id'] for e in G['edges'] if e['publisher'] == 'D3FEND'
       and NODE[e['source']]['kb'] == NODE[e['target']]['kb'] and e['where_written'] in ('OWL someValuesFrom restriction', 'statement between named entries', 'rdfs:seeAlso')}
for where, s, pid, o in d3_stmts:
    (si, sk), (oi, ok) = d3_end(s), d3_end(o)
    if sk not in NODE or ok not in NODE or NODE[sk]['kb'] != NODE[ok]['kb']:
        continue                                        # between two KBs: crosswalk v1.0
    e_ = D3E[(where, sk, ok)]
    if pid in STEP_NOT:
        inside_out[e_] += 1
        continue
    rel = pid[4:] if pid.startswith('d3f:') else pid
    want_inside[f'{e_}#{s}/{rel}/{o}'] = (e_, si, pid, rel, oi, '')

# ---------------------------------------------------------------- published links: v1.0 rows
wb = openpyxl.load_workbook(M3 / 'crosswalk_pairs_v1.0.xlsx', read_only=True, data_only=True)
v1, v1_not_taken = [], collections.Counter()
NOT_TAKEN_ENTRY = {'D3FEND:procedure-1'}   # Joon, 2026-12-01: "이거 빼 D3FEND에서"
NOT_TAKEN_KB = {'WASC', 'ATLAS'}   # Joon, 2026-11-30: WASC is web-focused, left out; 2026-12-01: ATLAS left out ("atlas는 하나이면 그냥 없애라")
for sheet in wb.sheetnames[1:]:
    e = sheet.split(' ')[0]
    for r_i, r in enumerate(wb[sheet].iter_rows(values_only=True), 1):
        if r_i >= 9 and not (r[0] is None and r[4] is None):
            if {NODE[EDGE[e]['source']]['kb'], NODE[EDGE[e]['target']]['kb']} & NOT_TAKEN_KB:
                v1_not_taken[e] += 1
                continue
            v1.append((f'{e}#{r_i}', e, ['' if x is None else str(x) for x in r[:8]]))
tally('link: no row and no entry of a KB not taken', not any(l.split('#')[0] in v1_not_taken for l in LK) and not any(x['kb'] in NOT_TAKEN_KB for x in EL.values()),
      dict(v1_not_taken))
by_label = collections.defaultdict(set)
for n in blocks:
    if d3kind(n) and label[n]:
        by_label[label[n]].add(n)
by_d3id = collections.defaultdict(set)
for n, i in d3id.items():
    by_d3id[i].add(n)
src = json.loads((M0 / 'sources.json').read_text(encoding='utf-8'))
srcs = {s['id']: s for s in src['sources'] + src['browser_sources']}
PROV = {'SPARTA': 'https://sparta.aerospace.org/', 'NIST': 'https://sparta.aerospace.org/', 'Aerospace': srcs['aero_vtr_2026_00702']['url'],
        'ATT&CK': 'https://github.com/' + srcs['attack-enterprise']['repo'], 'D3FEND': 'https://github.com/' + srcs['d3fend-src']['repo'],
        'EMB3D': 'https://github.com/' + srcs['emb3d']['repo'], 'CAPEC': 'https://github.com/' + srcs['capec']['repo'],
        'CWE': srcs['cwe']['url'], 'CTID': 'https://github.com/' + srcs['ctid-nist80053']['repo'], 'SPACE-SHIELD': srcs['spaceshield-stix']['url']}
props ={n for n, h in head_of.items() if re.search(r'owl:(?:Object|Datatype|Annotation)Property', h)}
ctid = {'E170': json.loads((M0 / 'ctid_mappings' / 'nist_800_53-rev5_attack-16.1-enterprise.json').read_text(encoding='utf-8'))['metadata'],
        'E171': json.loads((M0 / 'ctid_mappings' / 'kev-07.28.2025_attack-16.1-enterprise.json').read_text(encoding='utf-8'))['metadata']}


def expected_end(kb, raw, name, detail):
    i = raw.strip()
    if kb == 'D3FEND':
        c = {i[4:]} & set(blocks) if i.startswith('d3f:') else by_d3id.get(i, set()) if i.startswith('D3-') else by_label.get(name, set()) if name else set()
        return f'D3FEND:{next(iter(c))}' if len(c) == 1 else f'D3FEND:{i}'
    if kb == 'CWETAX':
        return f"CWETAX:{detail.split(' | ')[0]}:{i}"
    if kb == 'IEC62443':
        m = re.search(r'\bRE \((\d+)\)', name)
        return f'IEC62443:{i} RE ({m.group(1)})' if m else f'IEC62443:{i}'
    if kb == 'NIST53':
        m = re.fullmatch(r'([A-Z]{2})-(\d+)(?:\((\d+)\))?', i)
        return f'NIST53:{m.group(1)}-{int(m.group(2))}' + (f'({int(m.group(3))})' if m.group(3) else '') if m else f'NIST53:{i}'
    return f'{kb}:{i}'


INSIDE_E = {e['id'] for e in G['edges'] if NODE[e['source']]['kb'] == NODE[e['target']]['kb']}   # the graph's edges inside one KB


def p_of(e, r):
    if EDGE[e]['publisher'] == 'D3FEND':
        head = r[3].split(' ')[0]
        rr = r[3].split(':', 1)[1] if r[3].startswith(('d3f:', ':')) else r[3]
        return {'subClassOf': 'rdfs:subClassOf', 'rdf:type': 'rdf:type', 'rdfs:seeAlso': 'rdfs:seeAlso', 'rdfs:isDefinedBy': 'rdfs:isDefinedBy'}.get(
            head, 'd3f:' + rr if rr in props else '?')
    return 'rdfs:seeAlso'


V1X = [(lid, e, r, expected_end(NODE[EDGE[e]['source']]['kb'], r[0], r[1], r[7]), expected_end(NODE[EDGE[e]['target']]['kb'], r[4], r[5], r[7]), p_of(e, r))
       for lid, e, r in v1]


# rule 20, rebuilt from the sources: D3FEND's classes under ExternalThing, and every entry whose every published link files an entry of
# another KB under it (rdfs:subClassOf / rdf:type, the entry as the class), counted over the v1.0 rows and the inside links whose two
# ends are entries before the rule (catalog entries and v1.0 ends)
def any_end(x):
    if isinstance(x, str):
        return x
    how, v = x
    if how in ('D3ID', 'D3LABEL'):
        c = (by_d3id if how == 'D3ID' else by_label).get(v, set())
        return f'D3FEND:{next(iter(c))}' if len(c) == 1 else None
    return f'{how}:{v}'


before_rule = set(seen) | {x for x, _, _, _ in CAT_PENDING} | {x for _, _, _, s, o, _ in V1X for x in (s, o)}
ends_all = [(s, p, o) for _, _, _, s, o, p in V1X]
for e_, s, pid, plab, o, det in want_inside.values():
    s2, o2 = any_end(s), any_end(o)
    if s2 in before_rule and o2 in before_rule:
        ends_all.append((s2, pid, o2))
deg20, fil20 = collections.Counter(), collections.Counter()
for s, p, o in ends_all:
    deg20[s] += 1
    deg20[o] += 1
    fil20[o] += p in ('rdfs:subClassOf', 'rdf:type') and s.split(':', 1)[0] != o.split(':', 1)[0]
R20 = {f'D3FEND:{n}' for n in blocks if d3kind(n) == 'd3f_group'} | {x for x in deg20 if fil20[x] == deg20[x]}
if DID_SAME:
    R20 |= {x for x, kind, _, _ in CAT_PENDING if kind == 'sparta_did'}
tally('rule 20 c: SPARTA mitigation sparta_did groups the AERO TTP aero_threat exactly as their own x_aerospace_did_layer', DID_SAME,
      {k: len(v) for k, v in did_groups.items()})
for x, kind, name, st in CAT_PENDING:
    if x in R20:
        tally('element: rule 20, a site-table entry taken out is not in the table', x not in EL, x)
    else:
        seen.add(x)
        check_entry(x, kind, name, '', st)
tally('element: no source entry checked as present is in rule 20', not (R20 & seen), sorted(R20 & seen)[:5])
v1_kept = [x for x in V1X if x[3] not in R20 and x[4] not in R20 and not ({x[3], x[4]} & NOT_TAKEN_ENTRY)]
tally('element: entries not taken (rule 18) are not in the table, and no link has an end in them',
      not (NOT_TAKEN_ENTRY & set(EL)) and not any(r['subject_id'] in NOT_TAKEN_ENTRY or r['object_id'] in NOT_TAKEN_ENTRY for r in PUB_ROWS),
      sorted(NOT_TAKEN_ENTRY & set(EL)))
v1_r20 = [x for x in V1X if x[3] in R20 or x[4] in R20]
tally('link: rule 20, no row with an end in an entry that only files entries of another KB', not any(x[0] in LK for x in v1_r20)
      and not any(r['subject_id'] in R20 or r['object_id'] in R20 for r in PUB_ROWS), len(v1_r20))
tally('element: rule 20, no such entry in the table', not (R20 & set(EL)), sorted(R20 & set(EL))[:5])
TALLY['link: rule 20, v1.0 links not taken by edge; entries whose every link files another KB entry under them'] = [0, 0, [
    str(dict(sorted(collections.Counter(x[1] for x in v1_r20).items()))), str(sorted(x for x in R20 if not x.startswith('D3FEND:') or d3kind(x[7:]) != 'd3f_group'))]]
tally('link: every v1.0 link present', len(v1_kept) == sum(1 for l in LK if l.split('#')[0] in EDGE and l.split('#')[0] not in INSIDE_E)
      and all(x[0] in LK for x in v1_kept), len(v1_kept))
for lid, e, r, s_exp, o_exp, p_exp in v1_kept:
    L, E = LK[lid], EDGE[e]
    tally('link.subject_id (v1.0 rows)', L['subject_id'] == s_exp, (lid, L['subject_id']))
    tally('link.object_id (v1.0 rows)', L['object_id'] == o_exp, (lid, L['object_id']))
    tally('link.labels, predicate_label, ext_detail as written (v1.0 rows)',
          (L['subject_label'], L['object_label'], L['predicate_label'], L['ext_detail']) == (r[1], r[5], r[3], r[7]), lid)
    tally('link.ext_where_written (v1.0 rows)', L['ext_where_written'] == E['where_written'], lid)
    tally('link.predicate_id (v1.0 rows)', L['predicate_id'] == p_exp, (lid, L['predicate_id'], p_exp))
    sv, ov = (ctid[e]['mapping_framework_version'], ctid[e]['attack_version']) if e in ctid else ('', '')
    tally('link.justification, provider, versions, empty stage-1 columns (v1.0 rows)',
          (L['mapping_justification'], L['mapping_provider'], L['subject_source_version'], L['object_source_version'], L['ext_via'], L['ext_link_1'], L['ext_link_2'])
          == ('semapv:UnspecifiedMatching', PROV[E['publisher']], sv, ov, '', '', ''), lid)
    for eid in (L['subject_id'], L['object_id']):
        if eid not in seen:
            n = eid.split(':', 1)[1]
            if EL[eid]['kb'] == 'D3FEND' and n in blocks and d3kind(n) in ('d3f_group', 'd3f_core_other'):
                dep = 'deprecated' if re.search(r'owl:deprecated\s+true', blocks[n]) else 'current'
                tally('element: D3FEND grouping class or core concept used by a link: kind, name, status from D3FEND',
                      (EL[eid]['item_kind'], EL[eid]['name'], EL[eid]['status']) == (d3kind(n), label[n], dep), eid)
            else:
                tally('element: link-end entry has an end status and no name', EL[eid]['status'] in END_ONLY and EL[eid]['name'] == '', eid)
            seen.add(eid)

tally('element: every row is a source entry or a link end', not (set(EL) - seen), sorted(set(EL) - seen)[:5])

# ---------------------------------------------------------------- values inside entries
have_values = collections.Counter((r['element_id'], r['field'], r['value'], r['source']) for r in VA)
put_count('element_value: rows rebuilt from the sources', sum(want_values.values()), sum((want_values & have_values).values()),
          str(list((want_values - have_values) + (have_values - want_values))[:3]))

# ---------------------------------------------------------------- entry types, recomputed from the type table
pub = PUB_ROWS


def above(n):
    out, todo = set(), [n]
    while todo:
        c = todo.pop()
        if c in out:
            continue
        out.add(c)
        todo.extend(parents.get(c, []))
        if c in blocks and not is_class.get(c):
            todo.extend(t for t in types_of.get(c, []) if t in blocks)
    return out


def table_type(eid):
    e = EL[eid]
    mine = [r for r in TYPE_ROWS if r['item_kind'] == e['item_kind']]

    def picks(sel):
        k, v = sel.split('=', 1)
        return {'entry': lambda: eid == v, 'd3fend_under': lambda: e['kb'] == 'D3FEND' and v in above(e['local_id']),
                'cwe_taxonomy': lambda: e['local_id'].startswith(v + ':')}[k]()
    hit = [r for r in mine if r['selector'] and picks(r['selector'])]
    hit = hit if hit else [r for r in mine if not r['selector']]
    return hit[0]['type'] if len(hit) == 1 else None


TYPE_OF = {eid: table_type(eid) for eid in EL}
for eid, e in EL.items():
    tally('element.type (one row of the type table applies)', TYPE_OF[eid] is not None and e['type'] == TYPE_OF[eid], (eid, e['type'], TYPE_OF[eid]))

# ---------------------------------------------------------------- published links inside one KB (taken: both ends entries, a TTP or asset end)
def entry(x):
    if isinstance(x, str):
        return x if x in EL else None
    how, v = x
    if how in ('D3ID', 'D3LABEL'):
        c = (by_d3id if how == 'D3ID' else by_label).get(v, set())
        x = f'D3FEND:{next(iter(c))}' if len(c) == 1 else ''
    else:
        x = f'{how}:{v}'
    return x if x in EL else None


want_taken = {}
# rule 20 d: a link D3FEND writes between two entries of another KB that restates that KB: the same pair as a link the KB itself
# publishes, or a technique and a tactic of the KB (tactic membership, kept as kill_chain_phases values)
own_pairs20 = set()
for e_, s, pid, plab, o, det in want_inside.values():
    s2, o2 = any_end(s), any_end(o)
    if EDGE[e_]['publisher'] != 'D3FEND' and s2 and o2 and s2.split(':', 1)[0] == o2.split(':', 1)[0]:
        own_pairs20.add((s2, o2))
TACTICS20 = {'atk_tactic', 'sparta_tactic', 'ss_tactic', 'estm_tactic', 'atlas_tactic'}
for lid, (e_, s, pid, plab, o, det) in want_inside.items():
    s2, o2 = any_end(s), any_end(o)
    if s2 in before_rule and o2 in before_rule and (s2 in R20 or o2 in R20):
        inside_out[f'{e_} rule 20'] += 1
        continue
    if (s2 in before_rule and o2 in before_rule and EDGE[e_]['publisher'] == 'D3FEND' and s2.split(':', 1)[0] == o2.split(':', 1)[0] != 'D3FEND'
            and ((s2, o2) in own_pairs20 or EL.get(o2, {}).get('item_kind') in TACTICS20)):
        inside_out[f'{e_} rule 20 d'] += 1
        continue
    s_id, o_id = entry(s), entry(o)
    if s_id and o_id and {TYPE_OF[s_id], TYPE_OF[o_id]} & {'TTP', 'asset'}:
        want_taken[lid] = (s_id, pid, plab, o_id, det)
have_inside = {l: r for l, r in LK.items() if l.split('#')[0] in INSIDE_E}
put_count('link: rows inside one KB (rule 10)', len(want_taken), len(have_inside), str(sorted(set(want_taken) ^ set(have_inside))[:3]))
for lid, w in want_taken.items():
    L = have_inside.get(lid)
    if L is None:
        tally('link: inside-KB row present', False, lid)
        continue
    E = EDGE[lid.split('#')[0]]
    tally('link: inside-KB row as in the source (subject, predicate, relation as written, object, detail)',
          (L['subject_id'], L['predicate_id'], L['predicate_label'], L['object_id'], L['ext_detail']) == w, (lid, w))
    tally('link: inside-KB row labels, provider and place', (L['subject_label'], L['object_label'], L['mapping_justification'], L['mapping_provider'],
          L['ext_where_written'], L['subject_source_version'], L['object_source_version'], L['ext_via'], L['ext_link_1'], L['ext_link_2'])
          == (EL[w[0]]['name'], EL[w[3]]['name'], 'semapv:UnspecifiedMatching', PROV[E['publisher']], E['where_written'], '', '', '', '', ''), lid)
tally('link: no inside-KB row with a hierarchy, generality or containment relation', not any(r['predicate_id'] in STEP_NOT for r in have_inside.values()), '')
# rule 20 c, over what is left: no item kind whose entries link only to one other KB and group its entries exactly as one field
ends_now = collections.defaultdict(set)
for r in PUB_ROWS:
    ends_now[r['subject_id']].add(r['object_id'])
    ends_now[r['object_id']].add(r['subject_id'])
vgroups = collections.defaultdict(lambda: collections.defaultdict(set))
for r in VA:
    vgroups[(r['element_id'].split(':', 1)[0], r['field'])][r['value']].add(r['element_id'])
kinds_now = collections.defaultdict(list)
for x in EL:
    kinds_now[EL[x]['item_kind']].append(x)
left_c = []
for k, xs in sorted(kinds_now.items()):
    sets = [ends_now.get(x, set()) for x in xs]
    kbs = {y.split(':', 1)[0] for s in sets for y in s}
    if all(sets) and len(kbs) == 1 and kbs != {xs[0].split(':', 1)[0]}:
        left_c += [(k, f) for (kb2, f), g in vgroups.items() if kb2 in kbs and sorted(map(sorted, sets)) == sorted(map(sorted, g.values()))]
tally('rule 20 c: no item kind left whose links group another KB entries exactly as one of their fields', not left_c, left_c)
TALLY['link: inside-KB links of the sources not taken (withdrawn by the publisher, or rule 17), by edge'] = [0, 0, [str(dict(sorted(inside_out.items())))]]

# ---------------------------------------------------------------- stage 1, recomputed from the published rows: T (TTP) - M (any) - X (asset)
etype_of = lambda eid: TYPE_OF[eid]
ends_of = collections.defaultdict(list)
for r in pub:
    if r['predicate_id'] not in STEP_NOT and r['subject_id'] != r['object_id']:
        ends_of[r['subject_id']].append((r['object_id'], r['link_id']))
        ends_of[r['object_id']].append((r['subject_id'], r['link_id']))
want_s1 = set()
for m, ends in ends_of.items():
    xs = [(x, l) for x, l in ends if etype_of(x) == 'asset']
    for t, l1 in ends:
        if etype_of(t) == 'TTP':
            want_s1.update((t, x, m, l1, l2) for x, l2 in xs)
C = {c: i for i, c in enumerate(LK_COLS)}
have_s1 = {(r[C['subject_id']], r[C['object_id']], r[C['ext_via']], r[C['ext_link_1']], r[C['ext_link_2']]) for r in S1_ROWS}
put_count('stage 1: rows rebuilt from the published links and the type table', len(want_s1), len(want_s1 & have_s1),
          str(list((want_s1 - have_s1) | (have_s1 - want_s1))[:2]))
order = sorted(want_s1)
for k, r in enumerate(S1_ROWS, 1):
    tally('stage 1: numbering follows the sorted order and fixed columns',
          r[C['link_id']] == f'S1#{k}' and k <= len(order)
          and (r[C['subject_id']], r[C['object_id']], r[C['ext_via']], r[C['ext_link_1']], r[C['ext_link_2']]) == order[k - 1]
          and (r[C['predicate_id']], r[C['predicate_label']], r[C['mapping_justification']], r[C['mapping_provider']]) == ('rdfs:seeAlso', '', 'semapv:MappingChaining', '')
          and r[C['subject_label']] == EL[r[C['subject_id']]]['name'] and r[C['object_label']] == EL[r[C['object_id']]]['name'], r[C['link_id']])
# links the UAS reports state: edge U## per (report of the subject, relation as written) in sorted order, numbered as listed
kb_of_ = lambda x: x.split(':', 1)[0]
uas_edges = sorted({(kb_of_(l['subject_id']), l['relation_as_written']) for l in UAS_LINKS})
uas_e = {k: 'U%02d' % (i + 1) for i, k in enumerate(uas_edges)}
n_ = collections.Counter()
want_uas = {}
for l in UAS_LINKS:
    e_ = uas_e[(kb_of_(l['subject_id']), l['relation_as_written'])]
    n_[e_] += 1
    want_uas[f'{e_}#{n_[e_]}'] = (l['subject_id'], 'rdfs:seeAlso', l['relation_as_written'], l['object_id'], l['place'])
have_uas = {k: v for k, v in LK.items() if re.fullmatch(r'U\d\d', k.split('#')[0])}
put_count('link: rows the UAS reports state', len(want_uas), len(set(want_uas) & set(have_uas)), str(sorted(set(want_uas) ^ set(have_uas))[:3]))
for lid, w in want_uas.items():
    L = have_uas.get(lid)
    tally('link: UAS row as in uas_link.tsv (subject, predicate, relation, object, place) with both ends entries',
          L is not None and (L['subject_id'], L['predicate_id'], L['predicate_label'], L['object_id'], L['ext_where_written']) == w
          and w[0] in EL and w[3] in EL and L['mapping_justification'] == 'semapv:UnspecifiedMatching'
          and L['subject_label'] == EL[w[0]]['name'] and L['object_label'] == EL[w[3]]['name'], lid)
put_count('link: total rows = v1.0 + inside one KB + UAS reports + stage 1', len(v1_kept) + len(want_taken) + len(want_uas) + len(want_s1),
          len(PUB_ROWS) + len(S1_ROWS))

out = {'checks': {k: {'rows_checked': v[0], 'rows_equal': v[1], 'first_mismatches': v[2]} for k, v in sorted(TALLY.items())}}
out['all_equal'] = all(v['rows_checked'] == v['rows_equal'] for v in out['checks'].values())
(TB / 'element_audit.json').write_bytes((json.dumps(out, indent=1, ensure_ascii=False) + '\n').encode('utf-8'))
for k, v in out['checks'].items():
    print(f"{v['rows_equal']:>8,} / {v['rows_checked']:>8,}  {k}  {v['first_mismatches'][:2] if v['first_mismatches'] else ''}")
print('all_equal', out['all_equal'])
