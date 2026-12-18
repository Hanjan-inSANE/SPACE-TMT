"""Build the tables of docs/STAGE1_v0.1.md: entries, values written inside entries, and links (published + stage 1).

Read only: M0_inputs/ (KB files) and M3_crosswalk/ (crosswalk v1.0 links, graph JSON, D3FEND Artifact Hierarchy sheet),
plus scripts/m3_item_types.tsv (the type of each item kind, with its ground).
Writes M3_elements/element.tsv, element_value.tsv, link.tsv and element_checks.json; LF line ends; fixed orders.
Run twice and compare sha256:  python -I -X utf8 scripts/m3_elements_build.py

  element.tsv        one row per KB entry: the entries of every received catalog (the v1.0 node definitions of
                     scripts/m3_build_mapping_graph.py, all statuses) and every link end; with its type (TTP, asset,
                     mitigation, vulnerability, threat actor) from scripts/m3_item_types.tsv: a row with an empty selector types every
                     entry of its item kind, a row with a selector (entry=, d3fend_under=, cwe_taxonomy=)
                     types the entries it selects; exactly one row must apply to each entry.
  element_value.tsv  one row per value that a KB writes inside its own record of an entry: kill_chain_phases (ATT&CK,
                     SPARTA, SPACE-SHIELD), CWE Common_Consequences Scope, CAPEC x_capec_consequences. As written.
  link.tsv           one row per link between two entries:
                     - the published cross-KB links of crosswalk v1.0 (without the KBs not taken, and without the links
                       with an end that only files another KB's entries, rule 20);
                     - the published links inside one KB (the v1.0 graph's edges inside one KB, read from the received
                       files) that a stage-1 step can use: both ends are entries, one end is a TTP or an asset entry, and
                       the relation is not a class hierarchy, a generality order, containment, part-of or parent-child;
                     - stage 1: for a TTP entry T, an asset entry X and any entry M, where a published link joins T and M
                       and a published link joins M and X, one row T -> X that names M and both links. Links whose
                       relation is a class hierarchy, a generality order or containment (HIERARCHY) are not used as a step.
Every value is read from one field or one published link; the only rules of ours are the ones named in the
document, each with its ground.
"""
import collections
import csv
import gzip
import hashlib
import io
import json
import pathlib
import re
import sys
import zipfile
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

sys.dont_write_bytecode = True
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT / 'scripts' / 'analysis_parts'))
import link_inspection as li  # noqa: E402  loaders checked in docs/CROSSWALK_ANALYSIS_v0.1.md §0
import m3_sparta_extra_pairs as XP  # noqa: E402  SPARTA site tables and the Aerospace VTR (reads M0 only)

M0, M3, OUT = ROOT / 'M0_inputs', ROOT / 'M3_crosswalk', ROOT / 'M3_elements'
TECH = re.compile(r'^(REC|RD|IA|EX|PER|DE|LM|EXF|IMP)-\d{4}(\.\d{2})?$')  # SPARTA technique IDs, as in v1.0
ATT_T = {'attack-pattern': 'atk_tech', 'course-of-action': 'atk_mit', 'intrusion-set': 'atk_group', 'malware': 'atk_soft',
         'tool': 'atk_soft', 'campaign': 'atk_camp', 'x-mitre-detection-strategy': 'atk_ds', 'x-mitre-analytic': 'atk_an',
         'x-mitre-data-component': 'atk_dc', 'x-mitre-asset': 'atk_asset', 'x-mitre-tactic': 'atk_tactic',
         'x-mitre-data-source': 'atk_datasrc'}
ATT_FILES = (('enterprise-attack-20.1.json.zip', 'enterprise-attack-20.1.json'), ('ics-attack-20.1.json', 'ics-attack-20.1.json'),
             ('mobile-attack-20.1.json', 'mobile-attack-20.1.json'))
D3_KINDS = ('d3f_art', 'd3f_tactic', 'd3f_event', 'd3f_agent', 'd3f_tech', 'd3f_kb')  # order of v1.0 kind()
D3_ROOTS = {'d3f_art': 'Artifact', 'd3f_tech': 'DefensiveTechnique', 'd3f_tactic': 'DefensiveTactic',
            'd3f_event': 'DigitalEvent', 'd3f_agent': 'Agent', 'd3f_kb': 'D3FENDKBThing', 'd3f_ext': 'ExternalThing'}
COPY_RULES = [(r'T\d{4}(\.\d{3})?', 'ATTACK', 'atk_tech'), (r'TA\d{4}', 'ATTACK', 'atk_tactic'), (r'DS\d{4}', 'ATTACK', 'atk_datasrc'),
              (r'M\d{4}', 'ATTACK', 'atk_mit'), (r'ST\d{4}', 'SPARTA', 'sparta_tactic'), (TECH.pattern, 'SPARTA', 'sparta_tech'),
              (r'AML\.TA.*', 'ATLAS', 'atlas_tactic'), (r'AML\..*', 'ATLAS', 'atlas_tech'), (r'CWE-\d+', 'CWE', 'cwe'),
              (r'CAPEC-\d+', 'CAPEC', 'capec')]  # names of D3FEND's copies of other catalogs (v1.0 kind())
W3C = {'subClassOf': 'rdfs:subClassOf', 'rdfs:subClassOf': 'rdfs:subClassOf', 'type': 'rdf:type', 'rdf:type': 'rdf:type',
       'seeAlso': 'rdfs:seeAlso', 'rdfs:seeAlso': 'rdfs:seeAlso', 'isDefinedBy': 'rdfs:isDefinedBy', 'rdfs:isDefinedBy': 'rdfs:isDefinedBy'}
# publisher (graph JSON) -> where its URL is read in M0_inputs/sources.json: a GitHub source by repository, a browser
# source by URL; SPARTA's links come from several pages of one site, so the site origin is used.
PROVIDER = {'SPARTA': ('origin', 'sparta-stix'), 'NIST': ('origin', 'sparta-nist-iso'), 'Aerospace': ('url', 'aero_vtr_2026_00702'),
            'ATT&CK': ('repo', 'attack-enterprise'), 'D3FEND': ('repo', 'd3fend-src'), 'SPACE-SHIELD': ('url', 'spaceshield-stix'),
            'EMB3D': ('repo', 'emb3d'), 'CAPEC': ('repo', 'capec'), 'CWE': ('url', 'cwe'), 'CTID': ('repo', 'ctid-nist80053')}
CTID_FILES = {'E170': 'nist_800_53-rev5_attack-16.1-enterprise.json', 'E171': 'kev-07.28.2025_attack-16.1-enterprise.json'}
# links inside one KB (rule 10). Joon, 2026-12-01: "기존에 있는 링크는 기본적으로 다 사용한다고 생각하면 됨".
# Edges of the v1.0 graph inside one KB whose relation is a class hierarchy, a generality order, containment, part-of or
# parent-child (rule 17): their links are not taken.
RULE17_EDGES = {
    'E009': 'sub-technique of: SPARTA writes each sub-technique -> its technique (related-to); D3FEND writes the same pairs as rdfs:subClassOf (E143)',
    'E029': 'sub-technique of: ATT&CK subtechnique-of; D3FEND writes these pairs as rdfs:subClassOf (E117)',
    'E145': 'sub-technique of: SPACE-SHIELD subtechnique-of, the STIX relationship type ATT&CK uses for its sub-techniques',
    'E149': 'subproperty-of: EMB3D property -> parent property (the sub-property carries is_subproperty)',
    'E172': 'part of: SPARTA Spacecraft Functional Decomposition, node -> node above it',
    'E188': 'part of: VTR function -> function group', 'E189': 'part of: VTR function group -> mission area'}
# Edges of the v1.0 graph inside one KB that are not read: no entry at either end can be a TTP or an asset entry
# (scripts/m3_item_types.tsv types their item kinds mitigation or vulnerability only), or the KB writes them inside its own
# record of the entry as values (element_value.tsv)
NOT_READ_EDGES = {
    'E008': 'kill_chain_phases: values (element_value.tsv)', 'E031': 'kill_chain_phases: values (element_value.tsv)',
    'E146': 'kill_chain_phases: values (element_value.tsv)',
    'E021': 'D3FEND technique -> D3FEND tactic (SPARTA copy): mitigation and mitigation',
    'E042': 'detection strategy -> analytic: mitigation and mitigation', 'E147': 'EMB3D mitigation -> threat: mitigation and vulnerability',
    'E160': 'CWE -> CWE: vulnerability and vulnerability', 'E165': 'CWE view -> CWE: vulnerability and vulnerability',
    'E166': 'CWE grouping -> CWE: vulnerability and vulnerability', 'E169': 'CWE -> CWE: vulnerability and vulnerability',
    'E181': 'questionnaire question -> countermeasure: mitigation and mitigation'}
# ATT&CK STIX relationship (source kind, relationship_type, target kind) -> v1.0 graph edge
ATT_REL_EDGE = {('atk_tech', 'subtechnique-of', 'atk_tech'): 'E029', ('atk_tech', 'revoked-by', 'atk_tech'): 'E030',
                ('atk_mit', 'mitigates', 'atk_tech'): 'E032', ('atk_group', 'uses', 'atk_tech'): 'E033',
                ('atk_soft', 'uses', 'atk_tech'): 'E034', ('atk_camp', 'uses', 'atk_tech'): 'E035',
                ('atk_group', 'uses', 'atk_soft'): 'E036', ('atk_camp', 'uses', 'atk_soft'): 'E037',
                ('atk_camp', 'attributed-to', 'atk_group'): 'E038', ('atk_group', 'revoked-by', 'atk_group'): 'E039',
                ('atk_soft', 'revoked-by', 'atk_soft'): 'E040', ('atk_ds', 'detects', 'atk_tech'): 'E041',
                ('atk_tech', 'targets', 'atk_asset'): 'E044'}
D3_WHERE = {'restriction': 'OWL someValuesFrom restriction', 'direct': 'statement between named entries', 'see also': 'rdfs:seeAlso'}
EL_COLS = ['element_id', 'kb', 'kb_version', 'local_id', 'item_kind', 'type', 'name', 'alt_ids', 'level', 'status', 'replaced_by']
VA_COLS = ['element_id', 'field', 'value', 'source']
LK_COLS = ['link_id', 'subject_id', 'subject_label', 'predicate_id', 'predicate_label', 'object_id', 'object_label',
           'mapping_justification', 'mapping_provider', 'subject_source_version', 'object_source_version',
           'ext_where_written', 'ext_detail', 'ext_via', 'ext_link_1', 'ext_link_2']

G = json.loads((M3 / 'sparta_mapping_graph.json').read_text(encoding='utf-8'))
NODES = {n['id']: n for n in G['nodes']}
EDGES = {e['id']: e for e in G['edges']}
KBV = {k['id']: k['version'] for k in G['knowledge_bases']}
# KBs received after crosswalk v1.0 (not in its graph): M0_inputs/sources.json gives file and version
ESTM_ZIP = 'ESTM-Stix-2.1attack-patterns_full.zip'
with zipfile.ZipFile(M0 / 'estm' / ESTM_ZIP) as _z:   # version = export time in the name of the file inside the zip
    _t = re.match(r'(\d{4}-\d{2}-\d{2})t(\d{2})_(\d{2})_(\d{2})', _z.namelist()[0])
KBV['ESTM'] = f'STIX export {_t.group(1)}T{_t.group(2)}:{_t.group(3)}:{_t.group(4)}Z'
# the UAS reports (M0_inputs/uas_reports), itemized by m3_uas_items_build.py: version as recorded in manifest.json
_MAN = {f['id']: f for f in json.loads((ROOT / 'M0_inputs' / 'manifest.json').read_text(encoding='utf-8'))['files']}
for _kb, _id in (('A38', 'faa-assure-a38'), ('MITRE-OG0067', 'mitre-og0067'), ('NASA-UAM', 'nasa-ntrs-20205011059')):
    KBV[_kb] = _MAN[_id]['version']
UAS_KIND = {('A38', 'component category'): 'a38_component', ('A38', 'hardware component'): 'a38_hw_component',
            ('A38', 'attack'): 'a38_attack', ('A38', 'attack on a component'): 'a38_attack', ('A38', 'mitigation strategy'): 'a38_strategy',
            ('A38', 'defense strategy'): 'a38_defense', ('MITRE-OG0067', 'mitigation'): 'og0067_mitigation',
            ('NASA-UAM', 'threat'): 'uam_threat', ('NASA-UAM', 'safeguard'): 'uam_safeguard'}
UAS_PROVIDER = {'A38': 'https://assure.msstate.edu/wp-content/uploads/2021/06/A38_Literature-Review_FINAL.pdf',
                'MITRE-OG0067': 'http://info.mitre-engenuity.org/hubfs/Open_Generation/Open%20Gen%20Reports/Open_Generation_Overview_of_Security_of_Uncrewed_UAS_Jan2023.pdf',
                'NASA-UAM': 'https://ntrs.nasa.gov/citations/20205011059'}
TYPE_ROWS = list(csv.DictReader((ROOT / 'scripts' / 'm3_item_types.tsv').open(encoding='utf-8', newline=''), delimiter='\t'))
TYPES_ALLOWED = ('threat actor', 'TTP', 'asset', 'mitigation', 'vulnerability')   # Joon's ontology, 2026-12-01
# relations defined as a class hierarchy (RDFS: subClassOf; RDF: type), a generality order (D3FEND: broader "x represents a more
# general or inclusive concept than y", narrower) or containment (D3FEND: contains = has-part, may-contain "to potentially have
# as contents or constituent parts", contained-by "x exists within or is physically or logically enclosed by entity y",
# may-be-contained-by = inverse of may-contain; has-member and its inverse member-of: D3FEND gives them no definition and writes
# group membership as contains, "Agent Group contains Agent"); not a stage-1 step
HIERARCHY = ('rdfs:subClassOf', 'rdf:type', 'd3f:broader', 'd3f:narrower', 'd3f:contains', 'd3f:may-contain',
             'd3f:contained-by', 'd3f:may-be-contained-by', 'd3f:has-member', 'd3f:member-of')
# KBs not taken (Joon, 2026-11-30: "WASC는 Web Application Security Consortium web 중심인거면, 그냥 얘는 제외"):
# their entries and every published link with an end in them are left out
# ATLAS too (Joon, 2026-12-01: "atlas는 하나이면 그냥 없애라 이거는"): after rule 20 one ATLAS entry was left, its catalog not received
EXCLUDED_KB = ('WASC', 'ATLAS')
# entries not taken, with every published link that has an end in them (Joon, 2026-12-01, on D3FEND's procedure-1: "이거 빼 D3FEND에서")
EXCLUDED_ENTRY = ('D3FEND:procedure-1',)
EL, ORIGIN, VALUES = {}, {}, []
CHECK = collections.OrderedDict()
CATALOG_KINDS = set()   # item kinds whose entries were read from a received catalog with IDs
RAW_IDS = collections.defaultdict(set)   # every ID present in a received KB file, whatever its v1.0 node
INSIDE = []             # links inside one KB as read: (link_id, edge, subject, relation as written, object, predicate_id, detail);
                        # an end is an element_id or (how, value) resolved in main(): ('SPARTA', ID), ('D3ID', D3-ID), ('D3LABEL', label)
NOT_TAKEN = collections.Counter()   # (edge, reason) -> links inside one KB not taken
GRAPH_WAY = collections.Counter()   # edge -> links counted as the v1.0 graph counts them (checked against its JSON)


def put(kb, local, kind, name='', alt='', level='', status='', replaced=''):
    eid = f'{kb}:{local}'
    if eid in EL:
        raise SystemExit(f'two catalog entries with one element_id: {eid}')
    EL[eid] = dict(element_id=eid, kb=kb, kb_version=KBV[kb], local_id=local, item_kind=kind, name=name, alt_ids=alt,
                   level=level, status=status, replaced_by=replaced)
    ORIGIN[eid] = 'catalog'
    CATALOG_KINDS.add(kind)
    return eid


def value(eid, field, val, source):
    VALUES.append((eid, field, val, source))


def stix_status(o):
    """Status as a STIX source marks it: revoked (STIX 2.1 common property, default false), deprecated
    (x_mitre_deprecated), otherwise current."""
    return 'revoked' if o.get('revoked') else 'deprecated' if o.get('x_mitre_deprecated') else 'current'


MITRE_STATUS = {'Deprecated': 'deprecated', 'Obsolete': 'obsolete'}   # CWE / CAPEC Status values that withdraw an entry, as written


# ------------------------------------------------------------------ ATT&CK (3 domain bundles)
def attack():
    objs = [(label, o) for fn, label in ATT_FILES for o in li.read_json(M0 / 'attack' / fn)['objects']]
    ext = {}
    for _, o in objs:
        if o['type'] in ATT_T:
            ids = [r['external_id'] for r in o.get('external_references', []) if r.get('source_name', '').startswith('mitre') and r.get('external_id')]
            if not ids:
                raise SystemExit(f'ATT&CK object without an external ID: {o["id"]}')
            ext[o['id']] = ids[0]
            RAW_IDS['ATTACK'].add(ids[0])
    copies = collections.defaultdict(list)          # STIX id -> [(bundle, object)]; one object can sit in several bundles
    for label, o in objs:
        if o['type'] in ATT_T:
            copies[o['id']].append((label, o))
    by_ext = collections.defaultdict(list)
    for s in copies:
        by_ext[ext[s]].append(s)
    retired = lambda o: bool(o.get('revoked')) or bool(o.get('x_mitre_deprecated'))
    prefix = lambda x: re.match(r'[A-Z]+', x).group(0)
    # ATT&CK's ID convention, read from its current objects: each ID prefix belongs to one item kind (T technique, M mitigation ...)
    conv = collections.defaultdict(set)
    for s, cs in copies.items():
        if not all(retired(c) for _, c in cs):
            conv[prefix(ext[s])].add(ATT_T[cs[0][1]['type']])
    if any(len(v) != 1 for v in conv.values()):
        raise SystemExit(f'an ATT&CK ID prefix is used by current objects of two item kinds: {dict(conv)}')
    conv = {p: next(iter(v)) for p, v in conv.items()}
    # an ID given to several objects identifies the one valid under that convention (of the item kind its prefix
    # denotes, and current if one is); the others are identified by their STIX id, with the shared ID in alt_ids
    local_of, shared = {}, collections.Counter()
    for x, stix in by_ext.items():
        if len(stix) == 1:
            local_of[stix[0]] = x
            continue
        cand = [s for s in stix if ATT_T[copies[s][0][1]['type']] == conv.get(prefix(x))]
        if len(cand) > 1:
            cand = [s for s in cand if not all(retired(c) for _, c in copies[s])]
        if len(cand) != 1:
            raise SystemExit(f'ATT&CK ID {x} is shared and no single object keeps it by the rule')
        for s in stix:
            local_of[s] = x if s == cand[0] else s
            if s != cand[0]:
                shared[f'{copies[s][0][1]["type"]} ({"retired" if all(retired(c) for _, c in copies[s]) else "current"})'] += 1
    replaced = {}
    for _, o in objs:
        if o['type'] == 'relationship' and o['relationship_type'] == 'revoked-by' and o['source_ref'] in local_of and o['target_ref'] in local_of:
            replaced[o['source_ref']] = 'ATTACK:' + local_of[o['target_ref']]
    inconsistent = both = 0
    for s in sorted(copies):
        cs = copies[s]
        o = cs[0][1]
        if len({stix_status(c) for _, c in cs}) > 1 or len({c.get('name') for _, c in cs}) > 1:
            inconsistent += 1
        both += any(c.get('revoked') and c.get('x_mitre_deprecated') for _, c in cs)
        kind = ATT_T[o['type']]
        level = ('sub-technique' if any(c.get('x_mitre_is_subtechnique') for _, c in cs) else 'technique') if o['type'] == 'attack-pattern' else ''
        eid = put('ATTACK', local_of[s], kind, o.get('name', ''), ext[s] if local_of[s] == s else '', level,
                  stix_status(o), replaced.get(s, ''))
        if o['type'] == 'attack-pattern':
            for label, c in cs:
                for p in c.get('kill_chain_phases', []):
                    value(eid, 'kill_chain_phases', p['phase_name'], f'{label}#{c["id"]}')
    # links inside ATT&CK (rule 10): every STIX relationship between two ATT&CK objects, once per relationship id, as written.
    # A relationship its publisher marks revoked or deprecated is withdrawn (STIX 2.1 revoked: the object is "no longer considered
    # valid by the object creator"). GRAPH_WAY counts as the v1.0 graph does: once per bundle, revoked-by always, the others when
    # the relationship and both ends (in that bundle) are active.
    in_bundle = lambda s, lab: next((c for b, c in copies.get(s, ()) if b == lab), None)
    seen = set()
    for label, o in objs:
        if o['type'] != 'relationship':
            continue
        s, t = o['source_ref'], o['target_ref']
        if s not in local_of or t not in local_of:
            raise SystemExit(f'ATT&CK relationship with an end that is not an ATT&CK object: {o["id"]}')
        edge = ATT_REL_EDGE[(ATT_T[copies[s][0][1]['type']], o['relationship_type'], ATT_T[copies[t][0][1]['type']])]
        bs, bt = in_bundle(s, label), in_bundle(t, label)
        if o['relationship_type'] == 'revoked-by' or (not retired(o) and bs and bt and not retired(bs) and not retired(bt)):
            GRAPH_WAY[edge] += 1
        if o['id'] in seen:
            continue
        seen.add(o['id'])
        if retired(o):
            NOT_TAKEN[(edge, 'relationship withdrawn by its publisher (revoked or deprecated)')] += 1
        elif edge in RULE17_EDGES:
            NOT_TAKEN[(edge, 'rule 17')] += 1
        else:
            INSIDE.append((f'{edge}#{o["id"]}', edge, 'ATTACK:' + local_of[s], o['relationship_type'], 'ATTACK:' + local_of[t], 'rdfs:seeAlso', ''))
    # E043: analytic -> data component, one link per entry of x_mitre_log_source_references (log source name | channel as written)
    seen = set()
    for label, o in objs:
        if o['type'] == 'x-mitre-analytic':
            if not retired(o):
                GRAPH_WAY['E043'] += len(o.get('x_mitre_log_source_references', []))
            if o['id'] in seen:
                continue
            seen.add(o['id'])
            for k, r in enumerate(o.get('x_mitre_log_source_references', []), 1):
                INSIDE.append((f'E043#{o["id"]}/{k}', 'E043', 'ATTACK:' + local_of[o['id']], 'uses log source',
                               'ATTACK:' + local_of[r['x_mitre_data_component_ref']], 'rdfs:seeAlso', f"{r.get('name', '')} | {r.get('channel', '')}"))
    # v1.0 node counts: active objects counted once per bundle (m3_build_mapping_graph.py); data sources all
    v1 = collections.Counter(ATT_T[o['type']] for _, o in objs if o['type'] in ATT_T and o['type'] != 'x-mitre-data-source' and not retired(o))
    v1['atk_datasrc'] = sum(1 for _, o in objs if o['type'] == 'x-mitre-data-source')
    CHECK['attack'] = {'objects_in_bundles_by_v1_rule': dict(sorted(v1.items())), 'stix_objects': len(copies),
                       'ids_in_more_than_one_bundle': sum(1 for v in copies.values() if len({b for b, _ in v}) > 1),
                       'objects_whose_copies_differ_in_status_or_name': inconsistent,
                       'objects_both_revoked_and_deprecated': both,
                       'id_prefix_convention_of_current_objects': dict(sorted(conv.items())),
                       'ids_given_to_more_than_one_object': sum(1 for v in by_ext.values() if len(v) > 1),
                       'objects_identified_by_stix_id_because_their_id_is_shared': dict(sorted(shared.items())),
                       'revoked_by_relationships_used': len(replaced)}


# ------------------------------------------------------------------ SPARTA STIX, SPARTA site tables, Aerospace VTR
def sp_cat(o):  # as m3_build_mapping_graph.py
    i = o.get('x_mitre_id') or ''
    if o['type'] == 'attack-pattern':
        return 'sparta_tech' if TECH.match(i) else ('aero_threat' if i.startswith('SV-') else None)
    if o['type'] == 'course-of-action':
        if re.fullmatch(r'CM\d{4}', i):
            return 'sparta_cm'
        if any(e.get('source_name') == 'D3FEND' for e in o.get('external_references', [])):
            return 'sparta_d3f_copy'
        return 'cm_other'
    if o['type'] == 'indicator':
        return 'sparta_iob'
    return o['type']


def sparta():
    sp = li.read_json(M0 / 'sparta' / 'sparta_data_v4.0.1.json')['objects']
    skipped = collections.Counter()
    sid2eid = {}
    for o in sp:
        if o.get('x_mitre_id'):
            RAW_IDS['AERO' if o['x_mitre_id'].startswith('SV-') else 'SPARTA'].add(o['x_mitre_id'])
        cat = sp_cat(o)
        if cat == 'sparta_tech':
            eid = sid2eid[o['id']] = put('SPARTA', o['x_mitre_id'], cat, o['name'], '',
                                         'sub-technique' if str(o.get('x_sparta_is_subtechnique')).lower() == 'true' else 'technique',
                                         'deprecated' if '[DEPRECATED]' in o['name'] else 'current')   # SPARTA STIX has no status field
            for p in o.get('kill_chain_phases', []):
                value(eid, 'kill_chain_phases', p['phase_name'], f'sparta_data_v4.0.1.json#{o["id"]}')
        elif cat == 'aero_threat':
            eid = sid2eid[o['id']] = put('AERO', o['x_mitre_id'], cat, o['name'], status='current')
            if o.get('x_aerospace_did_layer'):          # the defense-in-depth layer the threat's own record names
                value(eid, 'x_aerospace_did_layer', o['x_aerospace_did_layer'], f'sparta_data_v4.0.1.json#{o["id"]}')
        elif cat == 'sparta_cm':
            sid2eid[o['id']] = put('SPARTA', o['x_mitre_id'], cat, o['name'], status='current')
        elif cat == 'sparta_iob':
            # SPARTA's own IoB ID: its IoB pages are addressed by the code that starts each name ("SIUU-2: ...")
            m = re.match(r'^([A-Z]{2,6}-\d+[a-z]?):', o['name'])
            if not m:
                raise SystemExit(f'SPARTA indicator without an IoB code: {o["id"]}')
            RAW_IDS['SPARTA'].add(m.group(1))
            sid2eid[o['id']] = put('SPARTA', m.group(1), cat, o['name'], status='current')
        elif cat in ('sparta_d3f_copy', 'cm_other'):
            skipped[cat] += 1
    for kind in sorted(XP.CATALOG):
        kb = NODES[kind]['kb']
        if kb == 'NIST160':
            continue   # NIST SP 800-160 entries as shown by SPARTA: not a received catalog; added as link ends
        for i, (name, st) in sorted(XP.CATALOG[kind].items()):
            RAW_IDS[kb].add(i)
            status = ('deprecated' if st == 'Deprecated' else 'current') if kind == 'sparta_req' else 'not stated'
            put(kb, i, kind, name, status=status)
    PT = json.load(gzip.open(M0 / 'sparta' / 'sparta_page_tables_v4.0.1.json.gz'))['pages']
    # SPARTA's tactics (rule 21): one page per tactic, /tactic/ST0001 ... , each listing the tactic's techniques by ID. The page
    # gives no name; the name is the kill_chain_phases name that every technique of the page carries in SPARTA's STIX file.
    phases = collections.defaultdict(set)
    for eid, field, val, src in VALUES:
        if field == 'kill_chain_phases' and EL[eid]['kb'] == 'SPARTA':
            phases[eid].add(val)
    tac_pages = {}
    for k in sorted(p for p in PT if re.fullmatch(r'/tactic/ST\d{4}', p)):
        tid, techs = k.rsplit('/', 1)[1], PT[k]['sections']['Techniques']['ids']
        common = set.intersection(*(phases.get('SPARTA:' + t, set()) for t in techs)) if techs else set()
        if len(common) != 1:
            raise SystemExit(f'SPARTA tactic page {k}: its techniques do not share exactly one kill_chain_phases name: {sorted(common)}')
        RAW_IDS['SPARTA'].add(tid)
        put('SPARTA', tid, 'sparta_tactic', next(iter(common)), status='not stated')
        tac_pages[tid] = (next(iter(common)), len(techs))
    pages = {k.rsplit('/', 1)[1] for k in PT if k.startswith('/related-work/iob/')}
    iob = {EL[e]['local_id'] for e in EL if EL[e]['item_kind'] == 'sparta_iob'}
    CHECK['sparta'] = {'stix_objects_not_elements': dict(sorted(skipped.items())),
                       'iob_codes_that_are_sparta_iob_page_ids': [len(iob & pages), len(iob)],
                       'iob_pages_without_a_stix_indicator': sorted(pages - iob),
                       'tactic pages (ID: name from kill_chain_phases, techniques listed)': {t: list(v) for t, v in sorted(tac_pages.items())}}
    # links inside SPARTA (rule 10). STIX relationships between two SPARTA entries, as written (the ones to the space threats
    # and to SPARTA's copies of D3FEND techniques join two KBs: crosswalk v1.0 E006, E018)
    spb = {o['id']: o for o in sp}
    for o in sp:
        if o['type'] != 'relationship':
            continue
        key = (sp_cat(spb[o['source_ref']]), o['relationship_type'], sp_cat(spb[o['target_ref']]))
        edge = {('sparta_tech', 'related-to', 'sparta_tech'): 'E009', ('sparta_iob', 'indicates', 'sparta_tech'): 'E011',
                ('sparta_cm', 'related-to', 'sparta_tech'): 'E012'}.get(key)
        if edge is None:
            if key not in (('aero_threat', 'related-to', 'sparta_tech'), ('sparta_cm', 'related-to', 'sparta_d3f_copy')):
                raise SystemExit(f'SPARTA relationship of an unexpected kind: {key}')
            continue
        GRAPH_WAY[edge] += 1
        if o.get('revoked') or o.get('x_mitre_deprecated'):
            NOT_TAKEN[(edge, 'relationship withdrawn by its publisher (revoked or deprecated)')] += 1
        elif edge == 'E009':
            s_i, t_i = spb[o['source_ref']]['x_mitre_id'], spb[o['target_ref']]['x_mitre_id']
            if not re.fullmatch(re.escape(t_i) + r'\.\d{2}', s_i):
                raise SystemExit(f'SPARTA technique -> technique link that is not sub-technique -> its technique: {s_i} {t_i}')
            NOT_TAKEN[(edge, 'rule 17')] += 1
        else:
            INSIDE.append((f'{edge}#{o["id"]}', edge, sid2eid[o['source_ref']], o['relationship_type'], sid2eid[o['target_ref']], 'rdfs:seeAlso', ''))
    # E010: technique pages, "Associated SPARTA Techniques" (in page order, pages sorted by ID)
    site = json.load(gzip.open(M0 / 'sparta' / 'sparta_site_sections_v4.0.1.json.gz'))['pages']['technique']
    k = 0
    for tid in sorted(site):
        for x in site[tid].get('Associated SPARTA Techniques', []):
            k += 1
            GRAPH_WAY['E010'] += 1
            INSIDE.append((f'E010#{k}', 'E010', ('SPARTA', tid), 'associated with', ('SPARTA', x), 'rdfs:seeAlso', ''))
    # E173, E174: subsystem pages -> related techniques, countermeasures; E182: questionnaire -> technique (v1.0's reading of the
    # pages, in page order); E172 (subsystem -> subsystem above it), E188, E189 (VTR): part of, rule 17
    for edge, key, label in (('E173', 'sd_tech', 'related techniques'), ('E174', 'sd_cm', 'countermeasures for subsystem'),
                             ('E182', 'q_tech', 'informative resource')):
        for k, (s, target, _) in enumerate(XP.PAIRS[key], 1):
            GRAPH_WAY[edge] += 1
            INSIDE.append((f'{edge}#{k}', edge, ('SPARTA', s), label, ('SPARTA', target), 'rdfs:seeAlso', ''))
    for edge, key in (('E172', 'sd_sub'), ('E188', 'gf_fg'), ('E189', 'gfg_area')):
        GRAPH_WAY[edge] += len(XP.PAIRS[key])
        NOT_TAKEN[(edge, 'rule 17')] += len(XP.PAIRS[key])
    # E020: x_d3fend_artifacts on SPARTA's copies of D3FEND techniques; the technique is named by its D3FEND ID, the artifact by
    # its D3FEND label
    for o in sp:
        if sp_cat(o) == 'sparta_d3f_copy':
            d3 = next(e['external_id'] for e in o['external_references'] if e.get('source_name') == 'D3FEND')
            for k, a in enumerate(o.get('x_d3fend_artifacts') or [], 1):
                GRAPH_WAY['E020'] += 1
                INSIDE.append((f'E020#{o["id"]}/{k}', 'E020', ('D3ID', d3), 'artifact list (SPARTA copy of D3FEND)', ('D3LABEL', a), 'rdfs:seeAlso', ''))


# ------------------------------------------------------------------ SPACE-SHIELD, EMB3D, CAPEC, CWE
def spaceshield():
    ss = li.read_json(M0 / 'spaceshield' / 'space-attack.json')['objects']
    kinds = {'attack-pattern': 'ss_tech', 'course-of-action': 'ss_mit', 'x-mitre-tactic': 'ss_tactic'}
    ext = {}
    for o in ss:
        ids = [r['external_id'] for r in o.get('external_references', []) if r.get('source_name') == 'mitre-attack' and r.get('external_id')]
        if o['type'] in kinds:
            if not ids:
                raise SystemExit(f'SPACE-SHIELD object without an ID: {o["id"]}')
            ext[o['id']] = ids[0]
            RAW_IDS['SPACESHIELD'].add(ids[0])
    for o in sorted((o for o in ss if o['type'] in kinds), key=lambda o: o['id']):
        level = ('sub-technique' if o.get('x_mitre_is_subtechnique') else 'technique') if o['type'] == 'attack-pattern' else ''
        eid = put('SPACESHIELD', ext[o['id']], kinds[o['type']], o.get('name', ''), '', level, stix_status(o))
        for p in o.get('kill_chain_phases', []):
            value(eid, 'kill_chain_phases', p['phase_name'], f'space-attack.json#{o["id"]}')
    # links inside SPACE-SHIELD (rule 10): STIX relationships, as written; subtechnique-of is rule 17
    ssb = {o['id']: o for o in ss}
    for o in ss:
        if o['type'] == 'relationship':
            edge = {('course-of-action', 'mitigates', 'attack-pattern'): 'E144', ('attack-pattern', 'subtechnique-of', 'attack-pattern'): 'E145'}[
                (ssb[o['source_ref']]['type'], o['relationship_type'], ssb[o['target_ref']]['type'])]
            GRAPH_WAY[edge] += 1
            if o.get('revoked') or o.get('x_mitre_deprecated'):
                NOT_TAKEN[(edge, 'relationship withdrawn by its publisher (revoked or deprecated)')] += 1
            elif edge in RULE17_EDGES:
                NOT_TAKEN[(edge, 'rule 17')] += 1
            else:
                INSIDE.append((f'{edge}#{o["id"]}', edge, 'SPACESHIELD:' + ext[o['source_ref']], o['relationship_type'],
                               'SPACESHIELD:' + ext[o['target_ref']], 'rdfs:seeAlso', ''))


def emb3d():
    objs = li.read_json(M0 / 'emb3d' / 'emb3d-stix-2.0.1.json')['objects']
    local = {}
    for o in objs:
        if o['type'] == 'vulnerability':
            lid, kind, level = o['x_mitre_emb3d_threat_id'], 'emb_thr', ''
        elif o['type'] == 'course-of-action' and o.get('x_mitre_emb3d_mitigation_id'):
            lid, kind, level = o['x_mitre_emb3d_mitigation_id'], 'emb_mit', ''
        elif o['type'] == 'x-mitre-emb3d-property':
            lid, kind = o['x_mitre_emb3d_property_id'], 'emb_prop'
            level = 'sub-property' if str(o.get('is_subproperty')) == 'True' else 'property'
        else:
            continue
        RAW_IDS['EMB3D'].add(lid)
        local[o['id']] = lid
        put('EMB3D', lid, kind, o.get('name', ''), '', level, stix_status(o))
    # links inside EMB3D (rule 10): E148 device property -> threat (relates-to), as written; E149 subproperty-of is rule 17;
    # E147 mitigation -> threat is not read (NOT_READ_EDGES)
    etype = {o['id']: o['type'] for o in objs}
    for o in objs:
        if o['type'] != 'relationship':
            continue
        key = (etype.get(o['source_ref']), o['relationship_type'], etype.get(o['target_ref']))
        edge = {('x-mitre-emb3d-property', 'relates-to', 'vulnerability'): 'E148', ('x-mitre-emb3d-property', 'subproperty-of', 'x-mitre-emb3d-property'): 'E149',
                ('course-of-action', 'mitigates', 'vulnerability'): 'E147'}[key]
        GRAPH_WAY[edge] += 1
        if edge == 'E147':
            continue
        if o.get('revoked') or o.get('x_mitre_deprecated'):
            NOT_TAKEN[(edge, 'relationship withdrawn by its publisher (revoked or deprecated)')] += 1
        elif edge in RULE17_EDGES:
            NOT_TAKEN[(edge, 'rule 17')] += 1
        else:
            INSIDE.append((f'E148#{o["id"]}', 'E148', 'EMB3D:' + local[o['source_ref']], 'relates-to', 'EMB3D:' + local[o['target_ref']], 'rdfs:seeAlso', ''))


def estm():
    """MITRE ESTM: every attack-pattern of the STIX export. ESTM labels its tactics "tactic"; the techniques carry
    kill_chain_phases "mitre-estm". ESTM marks its withdrawn techniques by the name and description "Deprecated"."""
    with zipfile.ZipFile(M0 / 'estm' / ESTM_ZIP) as z:
        objs = json.loads(z.read(z.namelist()[0]).decode('utf-8'))['objects']
    mentions = {}
    for o in sorted((o for o in objs if o['type'] == 'attack-pattern'), key=lambda o: o['x_mitre_id']):
        kind = 'estm_tactic' if 'tactic' in o.get('labels', []) else 'estm_tech'
        status = 'revoked' if o.get('revoked') else 'deprecated' if o.get('name', '').strip() == 'Deprecated' else 'current'
        RAW_IDS['ESTM'].add(o['x_mitre_id'])
        eid = put('ESTM', o['x_mitre_id'], kind, o.get('name', ''), '', '', status)
        for p in o.get('kill_chain_phases', []):
            value(eid, 'kill_chain_phases', p['phase_name'], f'{ESTM_ZIP}#{o["id"]}')
        ids = re.findall(r'\bT\d{4}(?:\.\d{3})?\b', o.get('description', ''))
        if ids:
            mentions[eid] = ids
    refs = [r for o in objs for r in o.get('external_references', []) if r.get('source_name') != 'ESTM']
    CHECK['estm'] = {'objects': dict(sorted(collections.Counter(o['type'] for o in objs).items())),
                     'entries': dict(sorted(collections.Counter(v['item_kind'] for v in EL.values() if v['kb'] == 'ESTM').items())),
                     'named_Deprecated': sum(1 for v in EL.values() if v['kb'] == 'ESTM' and v['status'] == 'deprecated'),
                     'relationships': sum(1 for o in objs if o['type'] == 'relationship'),
                     'external_references_to_another_kb': len(refs),
                     'descriptions_that_name_an_ATTACK_ID_in_prose (not used as links)': mentions}


def uas():
    """The items of the UAS reports: M3_elements/uas_item.tsv, made from M0_inputs/uas_reports/ by m3_uas_items_build.py under
    the criteria and places of scripts/m3_uas_places.tsv, and checked against the PDFs by m3_uas_items_audit.py."""
    with (ROOT / 'M3_elements' / 'uas_item.tsv').open(encoding='utf-8', newline='') as f:
        for r in csv.DictReader(f, delimiter='\t'):
            put(r['report'], r['item_id'].split(':', 1)[1], UAS_KIND[(r['report'], r['level'])], r['name'], '', r['level'], 'current')
    CHECK['uas'] = {'entries': dict(sorted(collections.Counter(v['item_kind'] for v in EL.values() if v['kb'] in UAS_PROVIDER).items()))}


def capec():
    no_id = 0
    objs = li.read_json(M0 / 'capec' / 'stix-capec.json')['objects']
    cid = {}                                           # STIX id -> element_id
    for o in objs:
        if o['type'] == 'attack-pattern':
            ids = [r['external_id'] for r in o.get('external_references', []) if r.get('source_name') == 'capec']
            if not ids:
                no_id += 1
                continue
            RAW_IDS['CAPEC'].add(ids[0])
            eid = cid[o['id']] = put('CAPEC', ids[0], 'capec', o.get('name', ''), '', o.get('x_capec_abstraction', ''),
                                     'revoked' if o.get('revoked') else MITRE_STATUS.get(o.get('x_capec_status'), 'current'))
            for k in sorted(o.get('x_capec_consequences') or {}):
                value(eid, 'x_capec_consequences', k, f'stix-capec.json#{o["id"]}')
        elif o['type'] == 'course-of-action':
            cid[o['id']] = put('CAPEC', o['id'], 'capec_mit', o.get('name', ''), status=stix_status(o))
    # links inside CAPEC (rule 10): E157 mitigation -> attack pattern (STIX relationships, as written); E158 the attack pattern's
    # x_capec_can_precede_refs and x_capec_peer_of_refs; its x_capec_child_of_refs are parent-child (rule 17). GRAPH_WAY counts
    # E158 as the v1.0 graph does: refs of attack patterns that are not revoked and not Deprecated.
    for o in objs:
        if o['type'] == 'relationship':
            kinds = tuple(EL[cid[x]]['item_kind'] if x in cid else None for x in (o['source_ref'], o['target_ref']))
            if (o['relationship_type'], kinds) != ('mitigates', ('capec_mit', 'capec')):
                raise SystemExit(f'CAPEC relationship of an unexpected kind: {o["id"]}')
            GRAPH_WAY['E157'] += 1
            if o.get('revoked') or o.get('x_mitre_deprecated'):
                NOT_TAKEN[('E157', 'relationship withdrawn by its publisher (revoked or deprecated)')] += 1
            else:
                INSIDE.append((f'E157#{o["id"]}', 'E157', cid[o['source_ref']], 'mitigates', cid[o['target_ref']], 'rdfs:seeAlso', ''))
        elif o['type'] == 'attack-pattern' and o['id'] in cid:
            active = not o.get('revoked') and o.get('x_capec_status') != 'Deprecated'
            for field, label in (('x_capec_child_of_refs', 'child of'), ('x_capec_can_precede_refs', 'can precede'), ('x_capec_peer_of_refs', 'peer of')):
                for t in o.get(field, []):
                    GRAPH_WAY['E158'] += active
                    if field == 'x_capec_child_of_refs':
                        NOT_TAKEN[('E158', 'rule 17 (child of)')] += 1
                    elif t not in cid:
                        NOT_TAKEN[('E158', 'an end is not an entry')] += 1
                    else:
                        s_l, t_l = cid[o['id']].split(':', 1)[1], cid[t].split(':', 1)[1]
                        INSIDE.append((f'E158#{s_l}/{field}/{t_l}', 'E158', cid[o['id']], label, cid[t], 'rdfs:seeAlso', ''))
    CHECK['capec'] = {'attack_patterns_without_capec_id': no_id}


def cwe():
    with zipfile.ZipFile(M0 / 'cwe' / 'cwec_latest.xml.zip') as z:
        root = ET.fromstring(z.read(next(n for n in z.namelist() if n.endswith('.xml'))))
    ns = root.tag.split('}')[0] + '}'
    sections = [c.tag[len(ns):] for c in root]
    for sect, tag, kind in (('Weaknesses', 'Weakness', 'cwe'), ('Groupings', 'Grouping', 'cwe_group'), ('Views', 'View', 'cwe_view')):
        for x in root.find(ns + sect).findall(ns + tag):
            lid = 'CWE-' + x.get('ID')
            RAW_IDS['CWE'].add(lid)
            eid = put('CWE', lid, kind, x.get('Name', ''), '', x.get('Abstraction', '') if kind == 'cwe' else '',
                      MITRE_STATUS.get(x.get('Status'), 'current'))
            if kind == 'cwe':
                cc = x.find(ns + 'Common_Consequences')
                scopes = sorted({s.text.strip() for c in (cc.findall(ns + 'Consequence') if cc is not None else [])
                                 for s in c.findall(ns + 'Scope') if s.text and s.text.strip()})
                for s in scopes:
                    value(eid, 'Common_Consequences/Consequence/Scope', s, f'cwec_latest.xml Weakness ID={x.get("ID")}')
    fits = collections.Counter()
    for tm in root.iter(ns + 'Taxonomy_Mapping'):
        f = tm.find(ns + 'Mapping_Fit')
        fits[f.text.strip() if f is not None and f.text else '(none)'] += 1
    CHECK['cwe'] = {'top_level_sections': sections, 'taxonomy_mapping_fit_values': dict(sorted(fits.items()))}


# ------------------------------------------------------------------ D3FEND (Turtle read as text, as in link_inspection.py)
def object_list(block, pred):
    """The objects of one predicate in a subject block, with bracketed restrictions removed."""
    i = block.find(pred)
    if i < 0:
        return ''
    j, depth, out = i + len(pred), 0, []
    while j < len(block):
        c = block[j]
        if c == '[':
            depth += 1
        elif c == ']':
            depth -= 1
        elif depth == 0 and c in ';.' and (j + 1 == len(block) or block[j + 1] in ' \n\r\t'):
            break
        elif depth == 0:
            out.append(c)
        j += 1
    return ''.join(out)


NAME = re.compile(r'(?<![\w\[]):([A-Za-z][\w\-.]*)')
# a D3FEND name written as a full IRI: names with characters a prefixed name cannot hold (e.g. "Reference-...Cymmetria,Inc.")
D3IRI = re.compile(r'<http://d3fend\.mitre\.org/ontologies/d3fend\.owl#([^>]+)>')
D3LIT = re.compile(r'"(?:[^"\\]|\\.)*"(?:@[A-Za-z\-]+|\^\^\S+)?')
D3_STMTS = []   # D3FEND statements between two named entries: (statement, subject name, predicate_id, object name)


def d3_segments(block):
    """(predicate, [objects]) of one Turtle subject block: split at ';' and ',' outside brackets, IRIs and string literals.
    A named object is ':Name', a literal is given as written ("..."), a bracketed or IRI object as written."""
    lits = []

    def hide(m):
        lits.append(m.group(0))
        return f'\x00{len(lits) - 1}\x00'
    b = D3LIT.sub(hide, block)
    body = b.split(None, 1)[1] if len(b.split(None, 1)) > 1 else ''
    segs, cur, depth = [], [], 0
    for c in body:
        if c in '[(<':
            depth += 1
        elif c in '])>':
            depth -= 1
        if c == ';' and depth == 0:
            segs.append(''.join(cur))
            cur = []
        else:
            cur.append(c)
    segs.append(''.join(cur))
    out = []
    for sg in segs:
        sg = sg.strip()
        if sg.endswith('.'):                           # the statement's full stop (a Turtle name cannot end with '.')
            sg = sg[:-1].rstrip()
        if not sg:
            continue
        pred, _, rest = sg.partition(' ')
        objs, cur, depth = [], [], 0
        for c in rest:
            if c in '[(<':
                depth += 1
            elif c in '])>':
                depth -= 1
            if c == ',' and depth == 0:
                objs.append(''.join(cur).strip())
                cur = []
            else:
                cur.append(c)
        objs.append(''.join(cur).strip())
        objs = [re.sub(r'\x00(\d+)\x00', lambda m: lits[int(m.group(1))], x) for x in objs if x]
        out.append((pred, objs))
    return out


def d3fend():
    t = (M0 / 'd3fend' / 'd3fend-protege.ttl').read_text(encoding='utf-8')
    t = re.sub(r'"""(?:.|\n)*?"""', '""', t)
    starts = [m.start() for m in re.finditer(r'(?m)^(?::\S+|<[^>]+>|\[\]) ', t)]
    ent = {}
    for k, st in enumerate(starts):
        b = t[st: starts[k + 1] if k + 1 < len(starts) else len(t)]
        s = b.split(' ', 1)[0]
        m = D3IRI.fullmatch(s)
        if not (m or s.startswith(':')):
            continue
        head = b.split(';', 1)[0]
        types_part = head.split(' a ', 1)[1] if ' a ' in head else ''
        lab = re.search(r'rdfs:label\s+"((?:[^"\\]|\\.)*)"', b)
        did = re.search(r':d3fend-id\s+"([^"]+)"', b)
        ent[m.group(1) if m else s[1:]] = dict(iri=bool(m), prop=bool(re.search(r'owl:(?:Object|Datatype|Annotation)Property', head)),
                          cls='owl:Class' in types_part, indiv='owl:NamedIndividual' in types_part,
                          types=[x.rstrip('.') for x in NAME.findall(types_part)],
                          parents=[x.rstrip('.') for x in NAME.findall(object_list(b, 'rdfs:subClassOf'))],
                          label=lab.group(1) if lab else '', did=did.group(1).strip() if did else '',
                          dep=bool(re.search(r'owl:deprecated\s+true', b)),
                          res=re.findall(r'\[\s*a owl:Restriction ;\s*owl:onProperty :(\S+?) ;\s*owl:someValuesFrom :([^\s\],;]+)\s*\]', b))
    children = collections.defaultdict(set)
    for n, e in ent.items():
        if e['cls']:
            for p in e['parents']:
                children[p].add(n)

    def desc(root):
        seen, stack = set(), [root]
        while stack:
            c = stack.pop()
            if c not in seen:
                seen.add(c)
                stack.extend(children.get(c, ()))
        return seen
    DS = {k: desc(r) for k, r in D3_ROOTS.items()}

    def kind(n, depth=0):
        for pat, kb, k in COPY_RULES:
            if re.fullmatch(pat, n):
                return k
        e = ent.get(n)
        if e is None:
            return 'undeclared name'
        if e['prop']:
            return 'property definition'
        for k in D3_KINDS:
            if n in DS[k]:
                return k
        if n in DS['d3f_ext']:
            return 'd3f_group'
        if e['indiv'] and not e['cls'] and depth < 5:
            ts = [x for x in e['types'] if x not in ('NamedIndividual', 'Class')]
            if ts:
                return kind(ts[0], depth + 1)
        if e['cls'] or e['indiv']:
            return 'd3f_core_other'
        return 'undeclared name'
    KIND = {n: kind(n) for n in ent}
    for n in sorted(ent):
        if KIND[n] in D3_KINDS:
            RAW_IDS['D3FEND'].add(n)
            e = ent[n]
            put('D3FEND', n, KIND[n], e['label'], e['did'] if e['did'].startswith('D3-') else '', '', 'deprecated' if e['dep'] else 'current')
    # D3FEND's statements between two named entries, read per subject block: OWL someValuesFrom restrictions, direct statements
    # with a D3FEND relation, rdfs:seeAlso (a named entry, or a literal ATT&CK technique ID). main() keeps the ones inside one KB.
    props = {n for n, e in ent.items() if e['prop']}
    named = re.compile(r':[^\s,;\[\]()<>"]+')         # one prefixed-name object (local names may hold %-escapes, e.g. %3A)
    for k, st in enumerate(starts):
        b = t[st: starts[k + 1] if k + 1 < len(starts) else len(t)]
        s = b.split(' ', 1)[0]
        m = D3IRI.fullmatch(s)
        n = m.group(1) if m else s[1:] if s.startswith(':') else None
        if n is None or n in props:
            continue
        name_of = lambda x: x[1:] if named.fullmatch(x) else (D3IRI.fullmatch(x).group(1) if D3IRI.fullmatch(x) else None)
        for prop, filler in re.findall(r'\[\s*a owl:Restriction ;\s*owl:onProperty :(\S+?) ;\s*owl:someValuesFrom :([^\s\],;]+)\s*\]', b):
            D3_STMTS.append(('restriction', n, 'd3f:' + prop, filler))
        for pred, objs in d3_segments(b):
            if pred.startswith(':') and pred[1:] in props:
                D3_STMTS.extend(('direct', n, 'd3f:' + pred[1:], name_of(x)) for x in objs if name_of(x))
            elif pred == 'rdfs:seeAlso':
                for x in objs:
                    if name_of(x):
                        D3_STMTS.append(('see also', n, 'rdfs:seeAlso', name_of(x)))
                    elif re.fullmatch(r'"T\d{4}(\.\d{3})?"', x):
                        D3_STMTS.append(('see also', n, 'rdfs:seeAlso', x.strip('"')))
    sheet = set(li.d3fend_artifacts())
    arts = {n for n, k in KIND.items() if k == 'd3f_art'}
    dep_by_kind = collections.Counter(KIND[n] for n, e in ent.items() if e['dep'])
    CHECK['d3fend'] = {
        'class_counts_vs_v1_nodes': {k: [sum(1 for n in DS[k] if ent.get(n, {}).get('cls')), NODES[k]['count']]
                                     for k in ('d3f_art', 'd3f_tech', 'd3f_tactic', 'd3f_event', 'd3f_agent', 'd3f_kb')},
        'artifacts_vs_v1_sheet': {'here': len(arts), 'sheet': len(sheet), 'only_here': sorted(arts - {i[4:] for i in sheet})[:10],
                                  'only_sheet': sorted({i[4:] for i in sheet} - arts)[:10]},
        'owl_deprecated_by_kind': dict(sorted(dep_by_kind.items())),
        'entries_without_label': sum(1 for n in ent if KIND[n] in D3_KINDS and not ent[n]['label']),
        'entries_written_as_a_full_IRI': sorted(n for n in ent if KIND[n] in D3_KINDS and ent[n]['iri']),
    }
    kb_ind = {n for n in ent if KIND[n] == 'd3f_kb' and not ent[n]['cls']}
    tied = {o for _, s, p, o in D3_STMTS if p == 'd3f:kb-reference' and KIND.get(s) == 'd3f_tech'} | \
           {s for _, s, p, o in D3_STMTS if p == 'd3f:kb-reference-of' and KIND.get(o) == 'd3f_tech'}
    CHECK['d3fend']['kb_reference_records (individuals), attached to a defensive technique by kb-reference or kb-reference-of'] = [
        len(kb_ind), len(kb_ind & tied)]
    by_id = collections.defaultdict(set)
    by_label = collections.defaultdict(set)
    for n, e in ent.items():
        if e['did'].startswith('D3-'):
            by_id[e['did']].add(n)
        if e['label'] and KIND[n] in D3_KINDS + ('d3f_group', 'd3f_core_other'):   # D3FEND's own entries, not its copies
            by_label[e['label']].add(n)
    return ent, KIND, by_id, by_label


# ------------------------------------------------------------------ link ends, links, stage 1
NIST_ID = re.compile(r'([A-Z]{2})-0*(\d+)(?:\(0*(\d+)\))?')


def main():
    attack()
    sparta()
    spaceshield()
    emb3d()
    estm()
    uas()
    capec()
    cwe()
    ent, KIND, d3_by_id, d3_by_label = d3fend()
    copy_kb = {k: kb for _, kb, k in COPY_RULES}
    links = li.load_crosswalk()
    props = {n for n, e in ent.items() if e['prop']}
    src = json.loads((M0 / 'sources.json').read_text(encoding='utf-8'))
    srcs = {s['id']: s for s in src['sources'] + src['browser_sources']}

    def provider(pub):
        how, sid = PROVIDER[pub]
        s = srcs[sid]
        if how == 'repo':
            return 'https://github.com/' + s['repo']
        if how == 'url':
            return s['url']
        u = urlsplit(s['url'])
        return f'{u.scheme}://{u.netloc}/'
    end_kinds = collections.defaultdict(set)
    res_note = collections.Counter()
    id_fix = collections.Counter()

    def resolve(kb, kind, raw, label, v1class, detail=''):
        i = raw.strip()
        if kb == 'D3FEND':
            if i.startswith('d3f:'):
                cands = {i[4:]} & set(ent)
            elif i.startswith('D3-'):
                cands = d3_by_id.get(i, set())
            else:
                cands = d3_by_label.get(label, set()) if label else set()
                res_note['D3FEND end resolved by rdfs:label' if len(cands) == 1 else 'D3FEND end by name: no single label match'] += 1
            if len(cands) == 1:
                n = next(iter(cands))
                k = KIND[n]
                if k in D3_KINDS or k in ('d3f_group', 'd3f_core_other'):
                    eid = f'D3FEND:{n}'
                    if eid not in EL:   # grouping classes and other core concepts are entries only where a link uses them
                        e = ent[n]
                        EL[eid] = dict(element_id=eid, kb='D3FEND', kb_version=KBV['D3FEND'], local_id=n, item_kind=k, name=e['label'],
                                       alt_ids=e['did'] if e['did'].startswith('D3-') else '', level='', status='deprecated' if e['dep'] else 'current',
                                       replaced_by='')
                        ORIGIN[eid] = 'catalog (D3FEND entry used by a link)'
                    end_kinds[eid].add(kind)
                    return eid
                if k in copy_kb:   # a D3FEND copy: the link attaches to the original entry
                    res_note['D3FEND end that is a copy of another catalog'] += 1
                    return resolve(copy_kb[k], kind, n, label, v1class)
            return end_only(kb, kind, i, 'not found')
        if kb == 'CWETAX':     # CWE names a taxonomy entry by Taxonomy_Name + Entry_ID; v1.0 keeps the name in Detail
            i = f"{detail.split(' | ')[0]}:{i}"
            id_fix['CWETAX: taxonomy name put in front of the entry ID'] += 1
        if kb == 'IEC62443':   # EMB3D writes the enhancement in the same line: "CR 2.1 - ...: RE (1) ..."
            m = re.search(r'\bRE \((\d+)\)', label)
            if m:
                i = f'{i} RE ({m.group(1)})'
                id_fix['IEC62443: enhancement "RE (n)" written in the link put in the ID'] += 1
        if kb == 'NIST53':     # same family and numbers; CTID writes AC-02, SPARTA writes AC-2
            m = NIST_ID.fullmatch(i)
            if m:
                n = f'{m.group(1)}-{int(m.group(2))}' + (f'({int(m.group(3))})' if m.group(3) else '')
                if n != i:
                    id_fix['NIST53: leading zeros removed'] += 1
                i = n
        eid = f'{kb}:{i}'
        if eid in EL and ORIGIN[eid] != 'crosswalk end':
            end_kinds[eid].add(kind)
            return eid
        if kind in CATALOG_KINDS:
            return end_only(kb, kind, i, 'not found')
        # no catalog received for this item kind: the v1.0 sheet's own format check is the only status there is
        return end_only(kb, kind, i, 'not found' if v1class == 'not found' else 'catalog not received')

    def end_only(kb, kind, i, status):
        eid = f'{kb}:{i}'
        if eid not in EL:
            EL[eid] = dict(element_id=eid, kb=kb, kb_version=KBV[kb], local_id=i, item_kind=kind, name='', alt_ids='', level='',
                           status=status, replaced_by='')
            ORIGIN[eid] = 'crosswalk end'
            if status == 'not found' and i in RAW_IDS[kb]:
                res_note['not found under the v1.0 node definitions, but the ID is in the KB file'] += 1
        end_kinds[eid].add(kind)
        return eid

    ctid_md = {e: li.read_json(M0 / 'ctid_mappings' / fn)['metadata'] for e, fn in CTID_FILES.items()}
    rows, v1_ends, preds = [], [], collections.Counter()
    excluded = collections.Counter()
    for l in links:
        e = EDGES[l['edge']]
        ks, kt = e['source'], e['target']
        if NODES[ks]['kb'] in EXCLUDED_KB or NODES[kt]['kb'] in EXCLUDED_KB:
            excluded[l['edge']] += 1
            continue
        s_id = resolve(NODES[ks]['kb'], ks, l['src'], l['src_name'], li.status_class(l['src_status']), l['detail'])
        t_id = resolve(NODES[kt]['kb'], kt, l['tgt'], l['tgt_name'], li.status_class(l['tgt_status']), l['detail'])
        v1_ends.append(((s_id, ks, l['src_status']), (t_id, kt, l['tgt_status'])))
        rel = l['rel']
        if e['publisher'] == 'D3FEND':
            head = rel.split(' ')[0]
            r = rel.split(':', 1)[1] if rel.startswith(('d3f:', ':')) else rel
            if head in W3C:
                pid = W3C[head]
            elif r in props:
                pid = 'd3f:' + r
            else:
                raise SystemExit(f'D3FEND relation not declared in the ontology: {rel!r}')
        else:
            pid = 'rdfs:seeAlso'
        sv = ov = ''
        if l['edge'] in ctid_md:
            md = ctid_md[l['edge']]
            sv, ov = md['mapping_framework_version'], md['attack_version']
        rows.append([l['link_id'], s_id, l['src_name'], pid, rel, t_id, l['tgt_name'], 'semapv:UnspecifiedMatching',
                     provider(e['publisher']), sv, ov, e['where_written'], l['detail'], '', '', ''])

    # ---------------------------------------------------------- entries not taken (rule 18): their published rows and the entries
    excl_entry = collections.Counter(r[0].split('#')[0] for r in rows if r[1] in EXCLUDED_ENTRY or r[5] in EXCLUDED_ENTRY)
    keep = [i for i, r in enumerate(rows) if r[1] not in EXCLUDED_ENTRY and r[5] not in EXCLUDED_ENTRY]
    rows, v1_ends = [rows[i] for i in keep], [v1_ends[i] for i in keep]
    for x in EXCLUDED_ENTRY:
        EL.pop(x, None)
        ORIGIN.pop(x, None)

    # ---------------------------------------------------------- links inside one KB (rule 10), as read; filtered after the types
    # D3FEND's statements whose two ends are entries of one KB (D3FEND itself, or D3FEND's copies of one other catalog)
    d3_edge = {}
    for e in G['edges']:
        if e['publisher'] == 'D3FEND' and NODES[e['source']]['kb'] == NODES[e['target']]['kb'] and e['where_written'] in D3_WHERE.values():
            k = (e['where_written'], e['source'], e['target'])
            if k in d3_edge:
                raise SystemExit(f'two v1.0 edges inside one KB for {k}')
            d3_edge[k] = e['id']

    def d3_end(n):
        for pat, kb, k in COPY_RULES:
            if re.fullmatch(pat, n):
                return f'{kb}:{n}', k
        return f'D3FEND:{n}', KIND.get(n)
    for stmt, s, pid, o in D3_STMTS:
        (s_id, ks), (o_id, ko) = d3_end(s), d3_end(o)
        if ks not in NODES or ko not in NODES or NODES[ks]['kb'] != NODES[ko]['kb']:
            continue                                   # between two KBs: crosswalk v1.0 links
        edge = d3_edge.get((D3_WHERE[stmt], ks, ko))
        if edge is None:
            raise SystemExit(f'D3FEND statement inside one KB without a v1.0 edge: {stmt} {s} {pid} {o} ({ks} -> {ko})')
        GRAPH_WAY[edge] += 1
        if pid in HIERARCHY:
            NOT_TAKEN[(edge, f'rule 17 ({pid})')] += 1
            continue
        rel = pid[4:] if pid.startswith('d3f:') else pid
        INSIDE.append((f'{edge}#{s}/{rel}/{o}', edge, s_id, rel, o_id, pid, ''))

    def entry_of(x):
        if isinstance(x, str):
            return x if x in EL else None
        how, v = x
        if how in ('D3ID', 'D3LABEL'):
            c = (d3_by_id if how == 'D3ID' else d3_by_label).get(v, set())
            x = f'D3FEND:{next(iter(c))}' if len(c) == 1 else ''
        else:
            x = f'{how}:{v}'
        return x if x in EL else None
    inside, inside_ids = [], set()
    for lid, edge, s, label, o, pid, detail in INSIDE:
        if lid in inside_ids:
            raise SystemExit(f'two links inside one KB with one link_id: {lid}')
        inside_ids.add(lid)
        s_id, o_id = entry_of(s), entry_of(o)
        if s_id is None or o_id is None:
            NOT_TAKEN[(edge, 'an end is not an entry')] += 1
        else:
            inside.append((lid, edge, s_id, label, o_id, pid, detail))

    # ---------------------------------------------------------- rule 20: entries that only file another KB's entries
    # Joon, 2026-12-01, on D3FEND's "Execution Technique - SPARTA": "저거 그냥 SPARTA에 있는 technique 묶어놓은거잖아. 의미적으로 동일한
    # 거잖아". Not taken, together with every link that has an end in them: (a) D3FEND's classes under ExternalThing, which D3FEND's
    # own tree files as other KBs' things (its classes of ATT&CK, ATLAS, SPARTA and CAPEC entries: item kind d3f_group); (b) any
    # entry whose every published link files an entry of another KB under it (rdfs:subClassOf or rdf:type, the entry as the class).
    # An entry known only as an end of such links goes with them.
    FILING = ('rdfs:subClassOf', 'rdf:type')
    deg, filing = collections.Counter(), collections.Counter()
    for a, other, p in [(r[1], r[5], None) for r in rows] + [(r[5], r[1], r[3]) for r in rows] + \
                       [(x[2], x[4], None) for x in inside] + [(x[4], x[2], x[5]) for x in inside]:
        deg[a] += 1
        filing[a] += p in FILING and EL[other]['kb'] != EL[a]['kb']
    R20 = {x: 'D3FEND class under ExternalThing' for x in EL if EL[x]['item_kind'] == 'd3f_group'}
    R20.update({x: 'every published link files an entry of another KB under it' for x in sorted(deg) if x not in R20 and filing[x] == deg[x]})
    # (c) an item kind whose entries group the entries of another KB exactly as one field of those entries' own records does:
    # every entry of the kind links only to entries of one other KB, and the sets it links to are exactly the value groups of
    # one field that those entries write in their own records (element_value.tsv)
    ends_of = collections.defaultdict(set)
    for a, other in [(r[1], r[5]) for r in rows] + [(r[5], r[1]) for r in rows] + [(x[2], x[4]) for x in inside] + [(x[4], x[2]) for x in inside]:
        ends_of[a].add(other)
    by_kind = collections.defaultdict(list)
    for x in sorted(EL):
        by_kind[EL[x]['item_kind']].append(x)
    value_groups = collections.defaultdict(lambda: collections.defaultdict(set))   # (kb, field) -> value -> entries
    for eid, field, val, src in VALUES:
        value_groups[(EL[eid]['kb'], field)][val].add(eid)
    same_as_field = {}
    for k, xs in sorted(by_kind.items()):
        sets = [ends_of.get(x, set()) for x in xs]
        kbs = {EL[y]['kb'] for s in sets for y in s}
        if not all(sets) or len(kbs) != 1 or kbs == {EL[xs[0]]['kb']}:
            continue
        for (kb2, field), groups in sorted(value_groups.items()):
            if kb2 in kbs and sorted(map(sorted, sets)) == sorted(map(sorted, groups.values())):
                same_as_field[k] = field
                R20.update({x: f'its links group another KB\'s entries exactly as their own field {field} does' for x in xs if x not in R20})
    # (d) a link that D3FEND writes between two entries of another KB, restating what that KB itself states: the same pair as a link
    # of that KB (e.g. ATT&CK's revoked-by), or a technique and a tactic of that KB (tactic membership, which the KB writes in its
    # techniques' kill_chain_phases and the tables keep as values: E008, E031, E146 are not read as links)
    TACTIC_KINDS = ('atk_tactic', 'sparta_tactic', 'ss_tactic', 'estm_tactic', 'atlas_tactic')
    own_pairs = {(x[2], x[4]) for x in inside if EDGES[x[1]]['publisher'] != 'D3FEND' and EL[x[2]]['kb'] == EL[x[4]]['kb']}
    restate = {}
    for x in inside:
        if EDGES[x[1]]['publisher'] == 'D3FEND' and EL[x[2]]['kb'] == EL[x[4]]['kb'] != 'D3FEND':
            if (x[2], x[4]) in own_pairs:
                restate[x[0]] = 'the same pair as a link of that KB'
            elif EL[x[4]]['item_kind'] in TACTIC_KINDS:
                restate[x[0]] = 'a technique and a tactic of that KB (tactic membership)'
    for x in inside:
        if x[0] in restate:
            NOT_TAKEN[(x[1], f'rule 20 (D3FEND restates that KB: {restate[x[0]]})')] += 1
    restated = collections.Counter(f"{x[1]} | {restate[x[0]]}" for x in inside if x[0] in restate)
    inside = [x for x in inside if x[0] not in restate]
    # the ground checked (no decision rests on it): each D3FEND class of one tactic's techniques against the techniques that the KB
    # itself puts under that tactic (kill_chain_phases; ATT&CK in the bundle of the class's domain), top-level techniques only
    members = collections.defaultdict(set)
    for r in rows:
        if r[5] in R20 and r[3] == 'rdfs:subClassOf':
            members[r[5]].add(r[1])
    by_phase = collections.defaultdict(set)
    for eid, field, val, src in VALUES:
        if field == 'kill_chain_phases' and EL[eid]['level'] == 'technique':
            by_phase[(EL[eid]['kb'], src.split('-')[0] if EL[eid]['kb'] == 'ATTACK' else '', val)].add(eid)
    same_tactic = collections.defaultdict(lambda: collections.Counter())
    for c in sorted(R20):
        m = re.fullmatch(r'(.+) Technique(?: - (ATTACK ICS|ATTACK Mobile|ATLAS|SPARTA))?', EL[c]['name'])
        if not m or m.group(2) == 'ATLAS' or EL[c]['item_kind'] != 'd3f_group':
            continue
        if m.group(2) == 'SPARTA':
            kb, own = 'SPARTA', by_phase[('SPARTA', '', m.group(1))]
        else:
            dom = {'ATTACK ICS': 'ics', 'ATTACK Mobile': 'mobile'}.get(m.group(2), 'enterprise')
            kb, own = f'ATTACK {dom}', by_phase[('ATTACK', dom, m.group(1).lower().replace(' ', '-'))]
        d = same_tactic[kb]
        if not members[c]:
            d['classes that hold no technique'] += 1
            continue
        d['classes'] += 1
        d['classes whose members are exactly the techniques of the tactic'] += members[c] == own
        d['members'] += len(members[c])
        d['members that the KB puts under the tactic'] += len(members[c] & own)
        d['members not under the tactic that the KB withdrew (deprecated or revoked)'] += sum(1 for x in members[c] - own if EL[x]['status'] in ('deprecated', 'revoked'))
        d['members not under the tactic, current'] += sum(1 for x in members[c] - own if EL[x]['status'] not in ('deprecated', 'revoked'))
        d['techniques of the tactic that are not members'] += len(own - members[c])
    rule20_v1 = collections.Counter(r[0].split('#')[0] for r in rows if r[1] in R20 or r[5] in R20)
    keep = [i for i, r in enumerate(rows) if r[1] not in R20 and r[5] not in R20]
    rows, v1_ends = [rows[i] for i in keep], [v1_ends[i] for i in keep]
    for x in inside:
        if x[2] in R20 or x[4] in R20:
            NOT_TAKEN[(x[1], 'rule 20 (an end only files another KB entries)')] += 1
    inside = [x for x in inside if x[2] not in R20 and x[4] not in R20]
    used = {x for r in rows for x in (r[1], r[5])} | {x for i in inside for x in (i[2], i[4])}
    gone = collections.Counter()
    for x in sorted(EL):
        if x in R20 or (ORIGIN[x] != 'catalog' and x not in used):
            gone[f"{EL[x]['item_kind']} | {'rule 20' if x in R20 else 'a link end of no link taken'}"] += 1
            del EL[x], ORIGIN[x]
    status_cmp, kind_mismatch = collections.Counter(), collections.Counter()
    for r, ends in zip(rows, v1_ends):
        for eid, kind, v1 in ends:
            same_kind = EL[eid]['item_kind'] == kind
            ours = EL[eid]['status']
            agree = {'revoked': 'retired', 'deprecated': 'retired', 'obsolete': 'retired', 'not stated': 'current'}.get(ours, ours) == li.status_class(v1)
            status_cmp[f'v1.0 {li.status_class(v1)} -> {ours}{"" if same_kind else " (other item kind)"}{"" if agree else " [differs]"}'] += 1
            if not same_kind:
                kind_mismatch[f'{r[0].split("#")[0]}: {kind} end is {EL[eid]["item_kind"]}'] += 1
        preds[r[3]] += 1
    n_v1 = len(rows)                                   # published cross-KB rows taken
    CHECK['rule20'] = {'entries_not_taken_by_ground': dict(sorted(collections.Counter(R20.values()).items())),
                       'entries_whose_every_published_link_files_an_entry_of_another_kb_under_it':
                           sorted(x for x, g in R20.items() if g.startswith('every')),
                       'crosswalk_v1_links_not_taken': dict(sorted(rule20_v1.items())),
                       'inside_links_not_taken': sum(n for (e, why), n in NOT_TAKEN.items() if why.startswith('rule 20')),
                       'entries_left_out (item kind | why)': dict(sorted(gone.items())),
                       'D3FEND named classes under ExternalThing (entries or not)': sum(1 for n, k in KIND.items() if k == 'd3f_group' and ent[n]['cls'] and n != 'ExternalThing'),
                       'item kinds whose links group another KB entries exactly as one of their fields': same_as_field,
                       'D3FEND links restating a statement of that KB, not taken (edge | why)': dict(sorted(restated.items())),
                       'D3FEND tactic classes against the techniques the KB itself puts under the tactic':
                           {k: dict(v) for k, v in sorted(same_tactic.items())}}

    # ---------------------------------------------------------- entry types (scripts/m3_item_types.tsv)
    def d3_up(n):                                      # the entry and every class above it in D3FEND's tree
        out, todo = set(), [n]
        while todo:
            c = todo.pop()
            if c in out:
                continue
            out.add(c)
            e = ent.get(c)
            if e:
                todo.extend(e['parents'])
                if e['indiv'] and not e['cls']:
                    todo.extend(t for t in e['types'] if t not in ('NamedIndividual', 'Class'))
        return out

    def selects(sel, eid):
        key, val = sel.split('=', 1)
        e = EL[eid]
        if key == 'entry':
            return eid == val
        if key == 'd3fend_under':
            return e['kb'] == 'D3FEND' and val in d3_up(e['local_id'])
        if key == 'cwe_taxonomy':
            return e['local_id'].startswith(val + ':')
        raise SystemExit(f'unknown selector in m3_item_types.tsv: {sel}')
    rows_of = collections.defaultdict(list)
    for i, r in enumerate(TYPE_ROWS):
        if r['type'] not in TYPES_ALLOWED or len(r['ground']) < 20:
            raise SystemExit(f'm3_item_types.tsv row {i + 2}: type not allowed or no ground')
        rows_of[r['item_kind']].append(i)
    ETYPE, row_hits = {}, collections.Counter()
    for eid in sorted(EL):
        idx = rows_of.get(EL[eid]['item_kind'], [])
        hit = [i for i in idx if TYPE_ROWS[i]['selector'] and selects(TYPE_ROWS[i]['selector'], eid)]
        if len(hit) > 1:
            raise SystemExit(f'{eid}: more than one row of m3_item_types.tsv selects it')
        hit = hit or [i for i in idx if not TYPE_ROWS[i]['selector']]
        if len(hit) != 1:
            raise SystemExit(f'{eid}: no single row of m3_item_types.tsv applies')
        ETYPE[eid] = TYPE_ROWS[hit[0]]['type']
        row_hits[hit[0]] += 1
    unused = [i + 2 for i in range(len(TYPE_ROWS)) if not row_hits[i]]
    if unused:
        raise SystemExit(f'rows of m3_item_types.tsv that type no entry: {unused}')

    typ = lambda eid: ETYPE[eid]
    # links inside one KB taken (rule 10): one end is a TTP or an asset entry
    within_counts = collections.Counter()
    for lid, edge, s_id, label, o_id, pid, detail in inside:
        if not {typ(s_id), typ(o_id)} & {'TTP', 'asset'}:
            NOT_TAKEN[(edge, 'no TTP or asset end')] += 1
            continue
        e = EDGES[edge]
        rows.append([lid, s_id, EL[s_id]['name'], pid, label, o_id, EL[o_id]['name'], 'semapv:UnspecifiedMatching',
                     provider(e['publisher']), '', '', e['where_written'], detail, '', '', ''])
        within_counts[edge] += 1
        preds[pid] += 1
    inside_edges = sorted(e['id'] for e in G['edges'] if NODES[e['source']]['kb'] == NODES[e['target']]['kb'])
    def why(e):
        if e in GRAPH_WAY:
            return 'read'
        if e in NOT_READ_EDGES:
            return 'not read: ' + NOT_READ_EDGES[e]
        if EDGES[e]['where_written'] in ('rdfs:subClassOf', 'rdf:type of named individuals'):
            return f"not read: rule 17 ({EDGES[e]['where_written']})"
        return None
    accounted = {e: why(e) for e in inside_edges}
    if any(v is None for v in accounted.values()):
        raise SystemExit(f'v1.0 edges inside one KB neither read nor listed as not read: {[e for e, v in accounted.items() if v is None]}')

    # ---------------------------------------------------------- links the UAS reports state (M3_elements/uas_link.tsv)
    # one edge U## per report of the subject and relation as written (sorted), its links numbered in the file's order
    with (OUT / 'uas_link.tsv').open(encoding='utf-8', newline='') as f:
        ulinks = list(csv.DictReader(f, delimiter='\t'))
    uedge = {k: f'U{i:02d}' for i, k in enumerate(sorted({(EL[l['subject_id']]['kb'], l['relation_as_written']) for l in ulinks}), 1)}
    useq = collections.Counter()
    for l in ulinks:
        s_id, o_id = l['subject_id'], l['object_id']
        if s_id not in EL or o_id not in EL:
            raise SystemExit(f'a UAS link with an end that is not an entry: {s_id} -> {o_id}')
        e = uedge[(EL[s_id]['kb'], l['relation_as_written'])]
        useq[e] += 1
        rows.append([f'{e}#{useq[e]}', s_id, EL[s_id]['name'], 'rdfs:seeAlso', l['relation_as_written'], o_id, EL[o_id]['name'],
                     'semapv:UnspecifiedMatching', UAS_PROVIDER[EL[s_id]['kb']], '', '', l['place'], '', '', '', ''])
        preds['rdfs:seeAlso'] += 1
    CHECK['uas']['links'] = {f'{e} {k[0]} "{k[1]}"': useq[e] for k, e in sorted(uedge.items(), key=lambda kv: kv[1])}

    # ---------------------------------------------------------- stage 1: T (TTP) - M (any entry) - X (asset) over two published links
    published = list(rows)
    steps = [r for r in published if r[3] not in HIERARCHY and r[1] != r[5]]
    nbr = collections.defaultdict(list)                # entry -> [(entry at the other end, link)]
    for r in steps:
        nbr[r[1]].append((r[5], r[0]))
        nbr[r[5]].append((r[1], r[0]))
    direct = set()
    for r in published:
        a, b = r[1], r[5]
        for t, x in ((a, b), (b, a)):
            if typ(t) == 'TTP' and typ(x) == 'asset':
                direct.add((t, x))
    not_steps = collections.Counter()
    for r in published:
        if r[3] in HIERARCHY and {typ(r[1]), typ(r[5])} & {'TTP', 'asset'}:
            not_steps[f'{r[0].split("#")[0]} {r[3]}'] += 1
    chains = set()
    for m, ends in nbr.items():
        ts = [(t, l) for t, l in ends if typ(t) == 'TTP']
        xs = [(x, l) for x, l in ends if typ(x) == 'asset']
        for t, lid1 in ts:
            for x, lid2 in xs:
                chains.add((t, x, m, lid1, lid2))
    stage1 = []
    for k, (t, x, m, lid1, lid2) in enumerate(sorted(chains), 1):
        stage1.append([f'S1#{k}', t, EL[t]['name'], 'rdfs:seeAlso', '', x, EL[x]['name'], 'semapv:MappingChaining', '', '', '', '', '', m, lid1, lid2])
    rows += stage1

    # ---------------------------------------------------------- write
    OUT.mkdir(exist_ok=True)
    for k, v in EL.items():
        v['type'] = ETYPE[k]
    el_rows = [[EL[k][c] for c in EL_COLS] for k in sorted(EL)]
    va_rows = sorted(set(VALUES))
    hashes = {'element.tsv': tsv(OUT / 'element.tsv', EL_COLS, el_rows), 'element_value.tsv': tsv(OUT / 'element_value.tsv', VA_COLS, va_rows),
              'link.tsv': tsv(OUT / 'link.tsv', LK_COLS, rows)}

    # ---------------------------------------------------------- checks
    ids = set(EL)
    per_kind = {}
    va_by = collections.defaultdict(lambda: collections.defaultdict(set))
    for r in va_rows:
        va_by[EL[r[0]]['item_kind']][r[1]].add(r[0])
    for k in sorted({v['item_kind'] for v in EL.values()}):
        els = [v for v in EL.values() if v['item_kind'] == k]
        per_kind[k] = {'kb': els[0]['kb'], 'type': dict(sorted(collections.Counter(v['type'] for v in els).items())),
                       'elements': len(els),
                       'status': dict(sorted(collections.Counter(v['status'] for v in els).items())),
                       'from': dict(sorted(collections.Counter(ORIGIN[v['element_id']] for v in els).items())),
                       'with_name': sum(1 for v in els if v['name']), 'with_level': sum(1 for v in els if v['level']),
                       'with_replaced_by': sum(1 for v in els if v['replaced_by']),
                       **{f'with_{f}': len(s) for f, s in sorted(va_by[k].items())},
                       'v1_node_count': NODES[k]['count'] if k in NODES else None}
    by_triple = collections.defaultdict(lambda: {'rows': 0, 'pairs': set()})
    for t, x, m, _, _ in chains:
        d = by_triple[f'{EL[t]["item_kind"]} -> via {EL[m]["item_kind"]} -> {EL[x]["item_kind"]}']
        d['rows'] += 1
        d['pairs'].add((t, x))
    chain_pairs = {(t, x) for t, x, _, _, _ in chains}
    via_sub = collections.defaultdict(set)
    for t, x, m, _, _ in chains:
        if EL[x]['item_kind'] == 'sparta_subsys' and (t, x) not in direct:
            via_sub[EL[m]['item_kind']].add((t, x))
    agree = collections.defaultdict(lambda: {'ttp_entries': 0, 'direct_pairs': 0, 'stage1_pairs': 0, 'both': 0})
    for k_t in sorted({EL[t]['item_kind'] for t, _ in direct | chain_pairs}):
        for k_x in sorted({EL[x]['item_kind'] for _, x in direct | chain_pairs}):
            d_set = {(t, x) for t, x in direct if EL[t]['item_kind'] == k_t and EL[x]['item_kind'] == k_x}
            c_set = {(t, x) for t, x in chain_pairs if EL[t]['item_kind'] == k_t and EL[x]['item_kind'] == k_x}
            both_t = {t for t, _ in d_set} & {t for t, _ in c_set}
            if both_t:
                d_t = {p for p in d_set if p[0] in both_t}
                c_t = {p for p in c_set if p[0] in both_t}
                agree[f'{k_t} -> {k_x}'] = {'ttp_entries': len(both_t), 'direct_pairs': len(d_t), 'stage1_pairs': len(c_t), 'both': len(d_t & c_t)}
    CHECK['links'] = {'rows': len(rows), 'crosswalk_v1_links': len(links), 'published_cross_kb_v1': n_v1,
                      'crosswalk_v1_links_not_taken (KB not taken)': dict(sorted(excluded.items())),
                      'crosswalk_v1_links_not_taken (rule 20)': sum(rule20_v1.values()),
                      'crosswalk_v1_links_not_taken (entry not taken)': dict(sorted(excl_entry.items())),
                      'published_inside_one_kb': dict(sorted(within_counts.items())),
                      'stage1_rows': len(stage1), 'link_ids_unique': len({r[0] for r in rows}) == len(rows),
                      'every_end_is_an_entry': all(r[1] in ids and r[5] in ids for r in rows),
                      'predicate_id_of_published_rows': dict(sorted(preds.items(), key=lambda kv: (-kv[1], kv[0]))),
                      'mapping_provider': dict(sorted(collections.Counter(r[8] for r in rows).items())),
                      'links_with_an_end_not_received': sum(1 for r in rows[:n_v1] if 'catalog not received' in (EL[r[1]]['status'], EL[r[5]]['status']))}
    CHECK['id_fixes'] = dict(sorted(id_fix.items()))
    CHECK['types'] = {'rows': len(TYPE_ROWS), 'item_kinds': len(rows_of),
                      'entries_per_row': [f"{r['item_kind']} | {r['selector'] or '(all others)'} | {r['type']} | {row_hits[i]}" for i, r in enumerate(TYPE_ROWS)]}
    CHECK['inside'] = {'taken_per_edge': dict(sorted(within_counts.items())),
                       'not_taken': {f'{e} | {why}': n for (e, why), n in sorted(NOT_TAKEN.items())},
                       'edges_inside_one_kb': accounted,
                       'rule17_edges': RULE17_EDGES,
                       'count_as_the_v1_graph_counts [read here, v1.0 graph JSON]': {e: [GRAPH_WAY[e], EDGES[e]['count']] for e in sorted(GRAPH_WAY)},
                       'counts_equal_to_the_v1_graph': {e: GRAPH_WAY[e] == EDGES[e]['count'] for e in sorted(GRAPH_WAY)}}
    CHECK['stage1'] = {'published_links_not_used_as_a_step (relation in HIERARCHY, a TTP or asset end)': dict(sorted(not_steps.items())),
                       'published_links_usable_as_a_step': len(steps),
                       'middle_entries_by_type': dict(sorted(collections.Counter(typ(m) for _, _, m, _, _ in chains).items())),
                       'new_pairs_by_asset_kind': dict(sorted(collections.Counter(EL[x]['item_kind'] for t, x in chain_pairs - direct).items())),
                       'new_pairs_to_sparta_subsys_reachable_through (middle kind; a pair can be reachable in several ways)':
                           {k: len(v) for k, v in sorted(via_sub.items())},
                       'rows': len(stage1), 'distinct_ttp_asset_pairs': len(chain_pairs),
                       'pairs_already_joined_by_a_published_link': len(chain_pairs & direct), 'new_pairs': len(chain_pairs - direct),
                       'by_path': {k: {'rows': v['rows'], 'pairs': len(v['pairs']), 'new_pairs': len(v['pairs'] - direct)} for k, v in sorted(by_triple.items())},
                       'agreement_with_published_links': dict(sorted(agree.items()))}
    CHECK['status_against_v1_sheets'] = dict(sorted(status_cmp.items(), key=lambda kv: (-kv[1], kv[0])))
    CHECK['ends_of_another_item_kind'] = dict(sorted(kind_mismatch.items()))
    CHECK['ends_read_in_two_item_kinds'] = sum(1 for k, v in end_kinds.items() if len(v) > 1 and k in EL)
    CHECK['resolution_notes'] = dict(sorted(res_note.items()))
    CHECK['values'] = {'rows': len(va_rows), 'by_field': dict(sorted(collections.Counter(r[1] for r in va_rows).items()))}
    CHECK['elements'] = {'rows': len(el_rows), 'from': dict(sorted(collections.Counter(ORIGIN.values()).items())),
                         'by_type': dict(sorted(collections.Counter(v['type'] for v in EL.values()).items())), 'per_item_kind': per_kind}
    CHECK['sha256'] = hashes
    (OUT / 'element_checks.json').write_bytes((json.dumps(CHECK, indent=1, ensure_ascii=False) + '\n').encode('utf-8'))
    for k, v in hashes.items():
        print(k, v)
    print('element_checks.json', hashlib.sha256((OUT / 'element_checks.json').read_bytes()).hexdigest())


def tsv(path, cols, rows):
    buf = io.StringIO()
    w = csv.writer(buf, delimiter='\t', lineterminator='\n')
    w.writerow(cols)
    w.writerows(rows)
    data = buf.getvalue().encode('utf-8')
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


if __name__ == '__main__':
    main()
