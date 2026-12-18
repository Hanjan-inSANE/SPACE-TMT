"""M3: SPARTA-rooted directed graph of every official mapping (object-type level).

Output: M3_crosswalk/sparta_mapping_graph.json — the single source of truth. The figure is drawn from this file only.

Scope rule
  1. Start from SPARTA.
  2. A knowledge base (KB) is in scope if a KB already in scope publishes a link to it.
  3. Every link published between two in-scope KBs is included, whoever publishes it (e.g., CTID, D3FEND).
  4. Each in-scope KB's own internal structure is included (hierarchy, "mitigates", "uses", ...).
  5. A KB that is only a link target is a boundary node: its own links to further KBs are not followed.

Completeness: the JSON section "coverage_rules" assigns every link-bearing element found by the independent
inventory (scripts/m3_inventory_links.py) to edges or to an exclusion with a reason. scripts/m3_verify_mapping_graph.py
checks that every inventory element is assigned exactly once and that counts add up.
Counts are raw link instances in the source files (no de-duplication) unless a note says otherwise.
"""
import gzip, json, re, zipfile, collections
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]; M0 = ROOT / 'M0_inputs'
OUT = ROOT / 'M3_crosswalk' / 'sparta_mapping_graph.json'
active = lambda o: not o.get('revoked') and not o.get('x_mitre_deprecated')
TECH = re.compile(r'^(REC|RD|IA|EX|PER|DE|LM|EXF|IMP)-\d{4}(\.\d{2})?$')  # SPARTA tactic prefixes

# ======================= knowledge bases (uniform version fields) =======================
KB = [  # id, name, version, how the version was determined
    ('SPARTA', 'SPARTA (The Aerospace Corporation)', 'v4.0.1', 'x_sparta_version in the SPARTA STIX collection object'),
    ('AERO', 'Aerospace space threats (TOR-2021-01333)', 'REV A', 'carried inside SPARTA v4.0.1; SPARTA FAQ names TOR 2021-01333 REV A'),
    ('ATTACK', 'MITRE ATT&CK', 'v20.1', 'STIX bundles enterprise/ics/mobile-attack-20.1'),
    ('D3FEND', 'MITRE D3FEND ontology', 'no version stated · commit 91629ab (2026-08-31)', 'the TTL has no version field; pinned by repository commit'),
    ('SPACESHIELD', 'ESA SPACE-SHIELD', 'v0.3 (2025-06-24)', 'x_mitre_version of the STIX collection object'),
    ('EMB3D', 'MITRE EMB3D', 'v2.0.1', 'STIX file emb3d-stix-2.0.1.json'),
    ('CAPEC', 'MITRE CAPEC', 'v3.9', 'x_capec_version of the attack patterns'),
    ('CWE', 'MITRE CWE', 'v5.0', 'Version attribute of the CWE XML'),
    ('ATLAS', 'MITRE ATLAS', 'no version stated · as carried in D3FEND', 'boundary: only the classes D3FEND carries'),
    ('NIST53', 'NIST SP 800-53', 'Rev. 5', 'as named by SPARTA ("NIST Rev5") and CTID'),
    ('CSF', 'NIST Cybersecurity Framework', '2.0', 'as named by SPARTA ("CSF 2.0")'),
    ('ISO27001', 'ISO/IEC 27001', 'no version stated · as cited by SPARTA', ''),
    ('NASABPG', 'NASA Space Security Best Practices Guide', 'no version stated · as cited by SPARTA', ''),
    ('BSI', 'BSI (German Federal Office for Information Security)', 'no version stated · as cited by SPARTA', ''),
    ('CVE', 'CVE', 'no version stated · as cited by CWE, EMB3D, CTID', ''),
    ('IEC62443', 'ISA/IEC 62443', 'no version stated · as cited by EMB3D, CWE', ''),
    ('NISTMTC', 'NIST Mobile Threat Catalogue', 'no version stated · as cited by ATT&CK', ''),
    ('WASC', 'WASC Threat Classification', 'no version stated · as cited by CAPEC, CWE', ''),
    ('CWETAX', 'Other taxonomies named in CWE', 'no version stated · as named in CWE', ''),
    ('AEROGND', 'Aerospace Ground System Cyber Defenses (VTR-2026-00702)', 'Rev A', 'Attachment 1 combined workbook (release OTR-2026-00876), linked from the SPARTA Ground Segment Cyber Defenses page'),
    ('CAR', 'MITRE Cyber Analytics Repository (CAR)', 'no version stated · as cited by D3FEND', 'boundary: analytic IDs from D3FEND reference links'),
    ('NIST160', 'NIST SP 800-160', 'no revision stated · as cited by SPARTA (Vol 1 principles, Vol 2 resiliency techniques)', 'boundary: names as shown on SPARTA subsystem pages'),
]
PUBLISHERS = [  # publishers of edges, with the version of what they publish
    ('SPARTA', 'SPARTA v4.0.1 (STIX + web pages, read 2026-11-24..28)'),
    ('ATT&CK', 'ATT&CK v20.1'), ('D3FEND', 'D3FEND ontology commit 91629ab'), ('SPACE-SHIELD', 'SPACE-SHIELD v0.3'),
    ('EMB3D', 'EMB3D v2.0.1'), ('CAPEC', 'CAPEC v3.9'), ('CWE', 'CWE v5.0'),
    ('CTID', 'CTID Mappings Explorer: NIST 800-53 Rev.5 ↔ ATT&CK v16.1 (updated 2025-04-16); KEV 2025-07-28 ↔ ATT&CK v16.1'),
    ('NIST', 'NIST (800-53 Rev.5 ↔ ISO/IEC 27001, as shown on SPARTA pages; CSF 2.0 informative references)'),
    ('Aerospace', 'VTR-2026-00702 Rev A Attachment 1 (Ground System Cyber Defenses and Risk-Based Tiering), read 2026-11-28'),
]

# ======================= read sources =======================
sp = json.load(open(M0 / 'sparta' / 'sparta_data_v4.0.1.json'))['objects']; spb = {o['id']: o for o in sp}
def sp_cat(o):
    i = o.get('x_mitre_id') or ''
    if o['type'] == 'attack-pattern':
        return 'sparta_tech' if TECH.match(i) else ('aero_threat' if i.startswith('SV-') else None)
    if o['type'] == 'course-of-action':
        if re.fullmatch(r'CM\d{4}', i): return 'sparta_cm'
        if any(e.get('source_name') == 'D3FEND' for e in o.get('external_references', [])): return 'sparta_d3f_copy'
        return 'cm_other'
    if o['type'] == 'indicator': return 'sparta_iob'
    return o['type']
spc = collections.Counter(sp_cat(o) for o in sp)
sprel = collections.Counter((sp_cat(spb[o['source_ref']]), o['relationship_type'], sp_cat(spb[o['target_ref']])) for o in sp if o['type'] == 'relationship')
def sp_ext(cat, src, pred=lambda e: True):
    return sum(1 for o in sp if sp_cat(o) == cat for e in o.get('external_references', []) if e.get('source_name') == src and pred(e))
url_has = lambda s: (lambda e: s in (e.get('url') or ''))
emb_bad = [e['external_id'] for o in sp if sp_cat(o) == 'sparta_tech' for e in o.get('external_references', [])
           if e.get('source_name') == 'mitre_emb3d' and not re.fullmatch(r'\d{3}', e.get('external_id', ''))]
sp_tactics = {k['phase_name'] for o in sp if sp_cat(o) == 'sparta_tech' for k in o.get('kill_chain_phases', [])}
fieldsum = lambda cat, f: sum(len(o.get(f) or []) if isinstance(o.get(f), list) else (1 if o.get(f) else 0) for o in sp if sp_cat(o) == cat)
deprecated_sp = sum(1 for o in sp if sp_cat(o) == 'sparta_tech' and '[DEPRECATED]' in o['name'])

rawsec = json.load(gzip.open(M0 / 'sparta' / 'sparta_related_raw_v4.0.1.json.gz'))['techniques']
pg = lambda s: sum(len(v.get(s) or []) for v in rawsec.values())
pgk = lambda s: sum(1 for v in rawsec.values() if v.get(s))
cmp_ = json.load(gzip.open(M0 / 'sparta' / 'sparta_countermeasure_sections_v4.0.1.json.gz'))['countermeasures']
cm = lambda s: sum(len(v.get(s) or []) for v in cmp_.values())
site = json.load(gzip.open(M0 / 'sparta' / 'sparta_site_sections_v4.0.1.json.gz'))
PTI = json.load(gzip.open(M0 / 'sparta' / 'sparta_page_tables_v4.0.1.json.gz'))['pages']
st = lambda p, s: sum(len(v.get(s, [])) for v in site['pages'][p].values())
niso = json.load(gzip.open(M0 / 'sparta' / 'sparta_nist_iso_all_v4.0.1.json.gz'))['controls']

z = zipfile.ZipFile(M0 / 'attack' / 'enterprise-attack-20.1.json.zip')
AB = [json.load(z.open(z.namelist()[0])), json.load(open(M0 / 'attack' / 'ics-attack-20.1.json')), json.load(open(M0 / 'attack' / 'mobile-attack-20.1.json'))]
ATT_T = {'attack-pattern': 'atk_tech', 'course-of-action': 'atk_mit', 'intrusion-set': 'atk_group', 'malware': 'atk_soft', 'tool': 'atk_soft',
         'campaign': 'atk_camp', 'x-mitre-detection-strategy': 'atk_ds', 'x-mitre-analytic': 'atk_an', 'x-mitre-data-component': 'atk_dc',
         'x-mitre-asset': 'atk_asset', 'x-mitre-tactic': 'atk_tactic'}
atk_obj, atk_rel, atk_x = collections.Counter(), collections.Counter(), collections.Counter()
atk_ds_n = sum(1 for b in AB for o in b['objects'] if o['type'] == 'x-mitre-data-source')
for b in AB:
    by = {o['id']: o for o in b['objects']}
    for o in b['objects']:
        if o['type'] == 'relationship':
            s, t = by.get(o['source_ref']), by.get(o['target_ref'])
            if o['relationship_type'] == 'revoked-by':
                atk_rel[(ATT_T[s['type']], 'revoked-by', ATT_T[t['type']])] += 1
            elif active(o) and s and t and active(s) and active(t):
                atk_rel[(ATT_T[s['type']], o['relationship_type'], ATT_T[t['type']])] += 1
            continue
        if o['type'] in ATT_T and active(o):
            atk_obj[ATT_T[o['type']]] += 1
            if o['type'] == 'attack-pattern':
                atk_x['tactic'] += len(o.get('kill_chain_phases', []))
                atk_x['mtc'] += sum(1 for e in o.get('external_references', []) if e.get('source_name') == 'NIST Mobile Threat Catalogue' and e.get('external_id'))
            if o['type'] == 'x-mitre-detection-strategy': atk_x['ds_an'] += len(o.get('x_mitre_analytic_refs', []))
            if o['type'] == 'x-mitre-analytic': atk_x['an_dc'] += len(o.get('x_mitre_log_source_references', []))

# ---- D3FEND (parsed with rdflib): classify every entry, aggregate every statement by (source kind, target kind) ----
import rdflib
from rdflib.namespace import RDF, RDFS, OWL
DG = rdflib.Graph(); DG.parse(M0 / 'd3fend' / 'd3fend-protege.ttl', format='turtle')
D3NS = 'http://d3fend.mitre.org/ontologies/d3fend.owl#'
ln = lambda u: str(u)[len(D3NS):] if isinstance(u, rdflib.URIRef) and str(u).startswith(D3NS) else None
CLASSES = {c for c in DG.subjects(RDF.type, OWL.Class) if isinstance(c, rdflib.URIRef)}
INDIV = set(DG.subjects(RDF.type, OWL.NamedIndividual))
PROPS = set(DG.subjects(RDF.type, OWL.ObjectProperty)) | set(DG.subjects(RDF.type, OWL.DatatypeProperty)) | set(DG.subjects(RDF.type, OWL.AnnotationProperty))
SUB = collections.defaultdict(set)
for s_, o_ in DG.subject_objects(RDFS.subClassOf):
    if isinstance(o_, rdflib.URIRef): SUB[o_].add(s_)
def desc(name):
    s, stack = set(), [rdflib.URIRef(D3NS + name)]
    while stack:
        c = stack.pop()
        if c not in s: s.add(c); stack.extend(SUB.get(c, ()))
    return s
DS = {'d3f_art': desc('Artifact'), 'd3f_tech': desc('DefensiveTechnique'), 'd3f_tactic': desc('DefensiveTactic'),
      'd3f_event': desc('DigitalEvent'), 'd3f_agent': desc('Agent'), 'd3f_kb': desc('D3FENDKBThing'), 'd3f_ext': desc('ExternalThing')}
def kind(u, _depth=0):
    x = ln(u)
    if x is None: return 'external IRI'
    if x == '': return 'empty name'
    if re.fullmatch(r'T\d{4}(\.\d{3})?', x): return 'atk_tech'
    if re.fullmatch(r'TA\d{4}', x): return 'atk_tactic'
    if re.fullmatch(r'DS\d{4}', x): return 'atk_datasrc'
    if re.fullmatch(r'M\d{4}', x): return 'atk_mit'
    if re.fullmatch(r'ST\d{4}', x): return 'sparta_tactic'
    if TECH.match(x): return 'sparta_tech'
    if x.startswith('AML.TA'): return 'atlas_tactic'
    if x.startswith('AML.'): return 'atlas_tech'
    if re.fullmatch(r'CWE-\d+', x): return 'cwe'
    if re.fullmatch(r'CAPEC-\d+', x): return 'capec'
    if u in PROPS: return 'property definition'
    for k in ('d3f_art', 'd3f_tactic', 'd3f_event', 'd3f_agent', 'd3f_tech', 'd3f_kb'):
        if u in DS[k]: return k
    if u in DS['d3f_ext']: return 'd3f_group'
    if u in INDIV and u not in CLASSES and _depth < 5:
        ts = [t for t in DG.objects(u, RDF.type) if t not in (OWL.NamedIndividual, OWL.Class)]
        if ts: return kind(ts[0], _depth + 1)
    if u in CLASSES or u in INDIV: return 'd3f_core_other'
    return 'undeclared name'
D3 = collections.defaultdict(lambda: collections.Counter())   # (statement, source kind, target kind) -> Counter(relation)
D3L = collections.defaultdict(list)                            # (statement, source kind, target kind) -> [(source, target, relation)]
def d3add(stmt, s_, o_, sk, tk, rel):
    D3[(stmt, sk, tk)][rel] += 1; D3L[(stmt, sk, tk)].append((s_, o_, rel))
d3_excl = collections.Counter()
owner = {}
for s_, o_ in DG.subject_objects(RDFS.subClassOf):
    if isinstance(o_, rdflib.BNode): owner[o_] = s_
for r_, o_ in DG.subject_objects(OWL.someValuesFrom):
    prop = ln(DG.value(r_, OWL.onProperty)) or str(DG.value(r_, OWL.onProperty))
    s_ = owner.get(r_)
    if s_ is None: d3_excl['restriction: not attached to a named class by rdfs:subClassOf'] += 1; continue
    if not isinstance(o_, rdflib.URIRef): d3_excl['restriction: value is not a named entry'] += 1; continue
    d3add('restriction', s_, o_, kind(s_), kind(o_), prop)
for s_, o_ in DG.subject_objects(RDFS.subClassOf):
    if s_ in CLASSES and isinstance(o_, rdflib.URIRef):
        d3add('sub-class of', s_, o_, kind(s_), kind(o_), 'subClassOf')
for s_ in INDIV:
    for t_ in DG.objects(s_, RDF.type):
        if t_ not in (OWL.NamedIndividual, OWL.Class):
            d3add('instance of', s_, t_, kind(s_), kind(t_), 'rdf:type')
SELF_URL = ('atlas.mitre.org/techniques', 'sparta.aerospace.org/technique')
SA_LIT = []   # rdfs:seeAlso literals that name an ATT&CK mitigation
for pred, stmt in ((RDFS.seeAlso, 'see also'), (RDFS.isDefinedBy, 'defined by')):
    pn = 'rdfs:seeAlso' if stmt == 'see also' else 'rdfs:isDefinedBy'
    for s_, o_ in DG.subject_objects(pred):
        sk = kind(s_)
        if sk in ('property definition', 'external IRI'):
            d3_excl[f'{pn}: statement about a relation definition or an OWL/RDFS term'] += 1; continue
        if isinstance(o_, rdflib.Literal):
            if re.fullmatch(r'T\d{4}(\.\d{3})?', str(o_)): d3add(stmt, s_, o_, sk, 'atk_tech', pn)
            elif re.match(r'^M\d{4}\b', str(o_)) and pn == 'rdfs:seeAlso': SA_LIT.append((s_, str(o_)[:5], sk))   # "M0800 Authorization Enforcement"
            else: d3_excl[f'{pn}: free-text citation'] += 1
            continue
        u = str(o_)
        if ln(o_) is not None:
            k = kind(o_)
            if k == 'empty name': d3_excl[f'{pn}: malformed value ":" (empty name) on T1415, T1419, T1454'] += 1
            elif k == 'property definition': d3_excl[f'{pn}: points to a relation definition'] += 1
            else: d3add(stmt, s_, o_, sk, k, pn)
        elif 'attack.mitre.org/assets/' in u: d3add(stmt, s_, o_, sk, 'atk_asset', pn)
        elif re.search(r'attack\.mitre\.org/techniques/T\d{4}', u) and sk != 'atk_tech': d3add(stmt, s_, o_, sk, 'atk_tech', pn)
        elif 'capec.mitre.org/data/definitions/' in u and sk != 'capec': d3add(stmt, s_, o_, sk, 'capec', pn)
        elif any(h in u for h in SELF_URL) or ('capec.mitre.org' in u and sk == 'capec'):
            d3_excl[f'{pn}: web page of the same entry (identifier, not a link)'] += 1
        elif u.startswith(('http://www.w3.org/', 'http://www.w3.org/2004/02/skos')):
            d3_excl[f'{pn}: OWL/RDFS/SKOS vocabulary term'] += 1
        else: d3_excl[f'{pn}: web citation (articles, WordNet, DBpedia, documents)'] += 1
# direct statements between named entries with a D3FEND relation (not written as an OWL restriction)
for s_, p_, o_ in DG:
    if not (isinstance(s_, rdflib.URIRef) and isinstance(o_, rdflib.URIRef) and ln(p_) is not None): continue
    sk = kind(s_)
    if sk == 'property definition': d3_excl['direct statement: about a relation definition'] += 1; continue
    d3add('direct statement', s_, o_, sk, kind(o_), ln(p_))
d3_excl['owl:allValuesFrom (one property-range axiom)'] = len(list(DG.triples((None, OWL.allValuesFrom, None))))
d3_excl['owl:inverseOf (property definitions)'] = len(list(DG.triples((None, OWL.inverseOf, None))))

ss = json.load(open(M0 / 'spaceshield' / 'space-attack.json'))['objects']; ssb = {o['id']: o for o in ss}
ssrel = collections.Counter((ssb[o['source_ref']]['type'], o['relationship_type'], ssb[o['target_ref']]['type']) for o in ss if o['type'] == 'relationship')
ss_n = collections.Counter(o['type'] for o in ss)
ss_kc = sum(len(o.get('kill_chain_phases', [])) for o in ss if o['type'] == 'attack-pattern')
em = json.load(open(M0 / 'emb3d' / 'emb3d-stix-2.0.1.json'))['objects']; emb = {o['id']: o for o in em}
emrel = collections.Counter((emb[o['source_ref']]['type'], o['relationship_type'], emb[o['target_ref']]['type']) for o in em if o['type'] == 'relationship')
em_n = collections.Counter(o['type'] for o in em)
em_thr = [o for o in em if o['type'] == 'vulnerability']; em_mit = [o for o in em if o['type'] == 'course-of-action']
em_att = sum(len(re.findall(r'attack\.mitre\.org/techniques/T\d{4}(?:/\d{3})?', o.get('x_mitre_emb3d_threat_evidence', ''))) for o in em_thr)
em_cwe = sum(len(re.findall(r'CWE[- ]?\d+', o.get('x_mitre_emb3d_threat_CWEs') or '')) for o in em_thr)   # TID-327 writes "CWE 1218"
nolinkurl = lambda t: re.sub(r'\]\([^)]*\)', ']', t or '')   # a markdown link [label](url) names its CVE once, in the label
iec_item = lambda l: bool(l.strip()) and not re.match(r'^-?\s*none\b', l.strip(), re.I)   # every non-empty line is one item (MID-032 has one without "-"); "- none" = placeholder
em_cve = sum(len(re.findall(r'CVE-\d{4}-\d+', nolinkurl(o.get(f)))) for o in em_thr for f in ('x_mitre_emb3d_threat_CVEs', 'x_mitre_emb3d_threat_evidence'))
em_iec = sum(len([l for l in (o.get('x_mitre_emb3d_mitigation_IEC_62443_mappings') or '').splitlines() if iec_item(l)]) for o in em_mit)

ca = json.load(open(M0 / 'capec' / 'stix-capec.json'))['objects']
ca_ap = [o for o in ca if o['type'] == 'attack-pattern' and not o.get('revoked') and o.get('x_capec_status') != 'Deprecated']
ca_ext = collections.Counter(e.get('source_name') for o in ca_ap for e in o.get('external_references', []) if e.get('external_id'))
ca_int = collections.Counter(k for o in ca_ap for k in ('x_capec_child_of_refs', 'x_capec_can_precede_refs', 'x_capec_peer_of_refs') for _ in o.get(k, []))
ca_mit = sum(1 for o in ca if o['type'] == 'relationship' and o['relationship_type'] == 'mitigates')
ca_coa = sum(1 for o in ca if o['type'] == 'course-of-action')

zc = zipfile.ZipFile(M0 / 'cwe' / 'cwec_latest.xml.zip'); root = ET.fromstring(zc.open(zc.namelist()[0]).read())
ns = root.tag.split('}')[0] + '}'
W = [w for w in root.iter(ns + 'Weakness') if w.get('Status') != 'Deprecated']
cwe_capec = sum(1 for w in W for _ in w.iter(ns + 'Related_Attack_Pattern'))
cwe_cwe = collections.Counter(r.get('Nature') for w in W for r in w.iter(ns + 'Related_Weakness'))
cwe_cve = sum(1 for w in W for _ in w.iter(ns + 'Observed_Example'))
cwe_tax = collections.Counter(t.get('Taxonomy_Name') for w in W for t in w.iter(ns + 'Taxonomy_Mapping'))
cwe_views = [v for v in root.iter(ns + 'View') if v.get('Status') != 'Deprecated']; cwe_view_m = sum(1 for v in cwe_views for _ in v.iter(ns + 'Has_Member'))
CG = [g for g in root.iter(ns + 'Grouping') if g.get('Status') != 'Deprecated']   # CWE 5.0 name for the former "categories"
cwe_grp_m = sum(1 for g in CG for _ in g.iter(ns + 'Has_Member'))
cwe_grp_tax = collections.Counter(t.get('Taxonomy_Name') for g in CG for t in g.iter(ns + 'Taxonomy_Mapping'))
cwe_sugg = sum(1 for w in W for _ in w.iter(ns + 'Suggestion'))

ct_nist = json.load(open(M0 / 'ctid_mappings' / 'nist_800_53-rev5_attack-16.1-enterprise.json'))['mapping_objects']
ct_kev = json.load(open(M0 / 'ctid_mappings' / 'kev-07.28.2025_attack-16.1-enterprise.json'))['mapping_objects']

# ======================= link pairs of every cross-KB edge (one row = one link instance) =======================
# P[edge key] = [(source ID, target ID, detail)]; the edge count of these edges is len(P[key]).
P = {}
sp_id = lambda o: o.get('x_mitre_id') or next((e['external_id'] for e in o.get('external_references', []) if e.get('source_name') == 'D3FEND'), None)
def ext_pairs(cat, src, pred=lambda e: True, fmt=lambda x: x):
    return [(sp_id(o), fmt(e['external_id']), '') for o in sp if sp_cat(o) == cat for e in o.get('external_references', [])
            if e.get('source_name') == src and pred(e)]
pg_pairs = lambda sec, fmt=lambda x: (x, ''): [(t, *fmt(x)) for t, v in rawsec.items() for x in (v.get(sec) or [])]
cm_pairs = lambda sec: [(c, x, '') for c, v in cmp_.items() for x in (v.get(sec) or [])]
P['sp_atk'] = pg_pairs('Related MITRE ATT&CK TTPs')
P['sp_ss'] = pg_pairs('Related ESA SPACE-SHIELD TTPs')
P['sp_emb'] = pg_pairs('Related MITRE EMB3D Threats', lambda x: ('TID-' + x, ''))
P['sp_cwe'] = pg_pairs('Related CWE Classes', lambda x: (x['cwe'], f"priority {x['priority']}"))
P['sp_aero'] = pg_pairs('Related Aerospace Threat ID')
P['aero_sp'] = [(sp_id(spb[o['source_ref']]), sp_id(spb[o['target_ref']]), '') for o in sp if o['type'] == 'relationship'
                and sp_cat(spb[o['source_ref']]) == 'aero_threat' and o['relationship_type'] == 'related-to' and sp_cat(spb[o['target_ref']]) == 'sparta_tech']
P['sp_bsi'] = pg_pairs('Related BSI Threats')
P['cm_aero'] = cm_pairs('Space Threats Addressed by Countermeasure')
P['cm_nist'] = ext_pairs('sparta_cm', 'sparta', url_has('/countermeasures/references/'))
P['cm_iso'] = ext_pairs('sparta_cm', 'sparta', url_has('/countermeasures/iso/'))
P['cm_csf'] = ext_pairs('sparta_cm', 'csf_2.0')
P['cm_emb'] = ext_pairs('sparta_cm', 'mitre_emb3d', fmt=lambda x: x if x.startswith('MID-') else 'MID-' + x)
P['cm_d3t'] = [(sp_id(spb[o['source_ref']]), sp_id(spb[o['target_ref']]), '') for o in sp if o['type'] == 'relationship'
               and sp_cat(spb[o['source_ref']]) == 'sparta_cm' and o['relationship_type'] == 'related-to' and sp_cat(spb[o['target_ref']]) == 'sparta_d3f_copy']
P['cm_d3a'] = cm_pairs('D3FEND Artifacts')
cm_ss_none = sum(1 for v in cmp_.values() for x in (v.get('ESA Space Shield Mitigation') or []) if x == 'None')
P['cm_ss'] = [r_ for r_ in cm_pairs('ESA Space Shield Mitigation') if r_[1] != 'None']   # "None" = placeholder text on the page, not a link
P['cm_nasa'] = cm_pairs('NASA Best Practice Guide')
P['cm_bsi'] = cm_pairs('Related BSI Security Measures')
P['aero_capec'] = ext_pairs('aero_threat', 'capec-mitre', fmt=lambda x: 'CAPEC-' + x)
P['aero_nist'] = ext_pairs('aero_threat', 'sparta', url_has('/countermeasures/references/'))
P['nist_iso'] = [(c, x, '') for c, v in niso.items() for x in (v or [])]
P['csf_nist'] = []
atk_eid = lambda o: next((e['external_id'] for e in o.get('external_references', []) if e.get('source_name') in ('mitre-attack', 'mitre-ics-attack', 'mitre-mobile-attack') and e.get('external_id')), None)
P['a_mtc'] = [(atk_eid(o), e['external_id'], '') for b in AB for o in b['objects'] if o['type'] == 'attack-pattern' and active(o)
              for e in o.get('external_references', []) if e.get('source_name') == 'NIST Mobile Threat Catalogue' and e.get('external_id')]
eid_ = lambda o, f: o.get(f)
P['em_atk'] = [(o['x_mitre_emb3d_threat_id'], 'T' + m.group(1) + ('.' + m.group(2) if m.group(2) else ''), '')
               for o in em_thr for m in re.finditer(r'attack\.mitre\.org/techniques/T(\d{4})(?:/(\d{3}))?', o.get('x_mitre_emb3d_threat_evidence', ''))]
P['em_cwe'] = [(o['x_mitre_emb3d_threat_id'], 'CWE-' + re.sub(r'\D', '', x), '' if '-' in x else 'written without hyphen: ' + x) for o in em_thr for x in re.findall(r'CWE[- ]?\d+', o.get('x_mitre_emb3d_threat_CWEs') or '')]
P['em_cve'] = [(o['x_mitre_emb3d_threat_id'], x, f) for o in em_thr for f in ('x_mitre_emb3d_threat_CVEs', 'x_mitre_emb3d_threat_evidence')
               for x in re.findall(r'CVE-\d{4}-\d+', nolinkurl(o.get(f)))]
P['em_iec'] = [(o['x_mitre_emb3d_mitigation_id'], l.strip().lstrip('-').split(' – ')[0].strip(), (l.split(' – ', 1) + [''])[1].strip())
               for o in em_mit for l in (o.get('x_mitre_emb3d_mitigation_IEC_62443_mappings') or '').splitlines() if iec_item(l)]
ca_id = lambda o: next((e['external_id'] for e in o.get('external_references', []) if e.get('source_name') == 'capec'), None)
ca_ref = lambda src, fmt=lambda x: x: [(ca_id(o), fmt(e['external_id']), e.get('description', '')) for o in ca_ap for e in o.get('external_references', []) if e.get('source_name') == src and e.get('external_id')]
P['ca_cwe'] = ca_ref('cwe')
P['ca_atk'] = ca_ref('ATTACK', lambda x: x if x.startswith('T') else 'T' + x)
P['ca_wasc'] = ca_ref('WASC')
cwe_id = lambda w: 'CWE-' + w.get('ID')
P['cw_capec'] = [(cwe_id(w), 'CAPEC-' + r_.get('CAPEC_ID'), '') for w in W for r_ in w.iter(ns + 'Related_Attack_Pattern')]
P['cw_cve'] = [(cwe_id(w), (o_.findtext(ns + 'Reference') or '').strip(), '') for w in W for o_ in w.iter(ns + 'Observed_Example')]
def tax(ents, keep):   # target ID = Entry_ID; taxonomies that have no IDs are identified by Entry_Name
    out = []
    for w in ents:
        for t_ in w.iter(ns + 'Taxonomy_Mapping'):
            if not keep(t_.get('Taxonomy_Name')): continue
            i_, n_ = (t_.findtext(ns + 'Entry_ID') or '').strip(), (t_.findtext(ns + 'Entry_Name') or '').strip()
            out.append((cwe_id(w), i_ or n_ or '(empty in source)', t_.get('Taxonomy_Name') + ' | ' + (n_ if i_ else 'no Entry_ID; the entry name is used as ID')))
    return out
P['cw_iec'] = tax(W, lambda n: n == 'ISA/IEC 62443')
P['cw_wasc'] = tax(W, lambda n: n == 'WASC')
P['cw_tax'] = tax(W, lambda n: n not in ('ISA/IEC 62443', 'WASC'))
P['cw_gtax'] = tax(CG, lambda n: n != 'WASC')
P['cw_gwasc'] = tax(CG, lambda n: n == 'WASC')
P['ct_nist'] = [(o['capability_id'], o['attack_object_id'], o.get('comments') or '') for o in ct_nist if o.get('mapping_type') == 'mitigates']
P['ct_kev'] = [(o['capability_id'], o['attack_object_id'], o.get('mapping_type') or '') for o in ct_kev]
# SPARTA site data not in STIX (subsystem decomposition, requirements, control tailoring, questionnaire, risk assessment, DiD layers)
import m3_sparta_extra_pairs as XP
for k_, v_ in XP.PAIRS.items(): P[k_] = list(v_)
# --- links in structured reference / label / evidence fields that name one catalog entry (re-verification 2026-11-28) ---
_sp_ext = lambda o, pat: [m for e in o.get('external_references', []) for m in [re.search(pat, (e.get('url') or '') + ' ' + (e.get('source_name') or ''))] if m]
P['cm_atkm'] = [(sp_id(o), m.group(1), 'reference list URL') for o in sp if sp_cat(o) == 'sparta_cm' for m in _sp_ext(o, r'attack\.mitre\.org/mitigations/(M\d{4})')]
P['cm_atkds'] = [(sp_id(o), m.group(1), 'reference list URL') for o in sp if sp_cat(o) == 'sparta_cm' for m in _sp_ext(o, r'attack\.mitre\.org/datasources/(DS\d{4})')]
P['cm_atkt'] = [(sp_id(o), m.group(1) + ('.' + m.group(2) if m.group(2) else ''), 'reference list URL') for o in sp if sp_cat(o) == 'sparta_cm' for m in _sp_ext(o, r'attack\.mitre\.org/techniques/(T\d{4})(?:/(\d{3}))?')]
P['sp_ssder'] = [(sp_id(o), m.group(1), 'external_reference: ' + re.sub(r'\s+', ' ', e.get('source_name'))) for o in sp if sp_cat(o) == 'sparta_tech'
                 for e in o.get('external_references', []) for m in [re.search(r'Derived from ESA SPACE-SHIELD\s+(T\d{4}(?:\.\d{3})?)', e.get('source_name') or '')] if m]
P['a_miec'], P['a_mnist'] = [], []
for o in AB[1]['objects']:   # ICS mitigations carry IEC 62443 and NIST 800-53 labels
    if o['type'] != 'course-of-action' or o.get('revoked') or o.get('x_mitre_deprecated'): continue
    for l in o.get('labels', []):
        m = re.match(r'^(IEC 62443-\S+)\s*-\s*(.+)$', l); n = re.match(r'^(NIST SP 800-53 Rev\. ?\d)\s*-\s*(.+)$', l)
        if m: P['a_miec'].append((atk_eid(o), m.group(2).strip(), m.group(1)))
        elif n: P['a_mnist'] += [(atk_eid(o), c.strip(), n.group(1)) for c in n.group(2).split(';') if c.strip()]
P['em_soft'] = [(o['x_mitre_emb3d_threat_id'], m, 'evidence link') for o in em_thr for m in re.findall(r'attack\.mitre\.org/software/(S\d{4})', o.get('x_mitre_emb3d_threat_evidence', ''))]
P['em_camp'] = [(o['x_mitre_emb3d_threat_id'], m, 'evidence link') for o in em_thr for m in re.findall(r'attack\.mitre\.org/campaigns/(C\d{4})', o.get('x_mitre_emb3d_threat_evidence', ''))]
P['em_mref'] = [(o['x_mitre_emb3d_mitigation_id'], m, 'reference link') for o in em_mit for m in re.findall(r'attack\.mitre\.org/mitigations/(M\d{4})', o.get('x_mitre_emb3d_mitigation_references') or '')]
HL = collections.defaultdict(list)   # D3FEND reference records: :has-link URL that is a catalog entry page
for s_, o_ in DG.subject_objects(rdflib.URIRef(D3NS + 'has-link')):
    u = str(o_)
    for pat, k_ in ((r'car\.mitre\.org/analytics/(CAR-\d{4}-\d{2}-\d{3})', 'car'), (r'attack\.mitre\.org/mitigations/(M\d{4})', 'atk_mit'),
                    (r'cwe\.mitre\.org/data/definitions/(\d+)\.html', 'cwe')):
        m = re.search(pat, u)
        if m: HL[k_].append(('d3f:' + ln(s_), ('CWE-' if k_ == 'cwe' else '') + m.group(1), 'has-link')); break
P['d3_hl_car'], P['d3_hl_mit'], P['d3_hl_cwe'] = HL['car'], HL['atk_mit'], HL['cwe']
P['d3_seealso_lit_atk_mit'] = [('d3f:' + ln(a), b, 'rdfs:seeAlso (literal)') for a, b, sk_ in SA_LIT]
_xr = {r.get('Reference_ID'): (r.findtext(ns + 'URL') or '') for r in root.iter(ns + 'External_Reference')}
CWREF = collections.defaultdict(list)
for w in W:
    for r_ in w.iter(ns + 'Reference'):
        u = _xr.get(r_.get('External_Reference_ID'), '')
        for pat, k_, f in ((r'd3fend\.mitre\.org/technique/d3f:(\w+)', 'd3f_tech', 'd3f:'), (r'd3fend\.mitre\.org/dao/artifact/d3f:(\w+)', 'd3f_art', 'd3f:'),
                           (r'atlas\.mitre\.org/techniques/(AML\.T\d{4}(?:\.\d{3})?)', 'atlas_tech', '')):
            m = re.search(pat, u)
            if m: CWREF[k_].append((cwe_id(w), f + m.group(1), r_.get('External_Reference_ID')))
P['cw_ref_d3t'], P['cw_ref_d3a'], P['cw_ref_atlas'] = CWREF['d3f_tech'], CWREF['d3f_art'], CWREF['atlas_tech']

# ======================= nodes =======================
N = [
    ('sparta_tech', 'SPARTA', 'Technique / Sub-technique', spc['sparta_tech'], f'{deprecated_sp} marked [DEPRECATED] in name'),
    ('sparta_tactic', 'SPARTA', 'Tactic', len(sp_tactics), 'kill-chain phase names'),
    ('sparta_cm', 'SPARTA', 'Countermeasure', spc['sparta_cm'], ''),
    ('sparta_iob', 'SPARTA', 'Indicator of Behavior', spc['sparta_iob'], ''),
    ('aero_threat', 'AERO', 'Space Threat (SV-xx)', spc['aero_threat'], 'objects inside the SPARTA STIX file'),
    ('atk_tech', 'ATTACK', 'Technique', atk_obj['atk_tech'], 'Enterprise + ICS + Mobile, current only'),
    ('atk_tactic', 'ATTACK', 'Tactic', atk_obj['atk_tactic'], 'counted per domain'),
    ('atk_mit', 'ATTACK', 'Mitigation', atk_obj['atk_mit'], ''),
    ('atk_group', 'ATTACK', 'Group', atk_obj['atk_group'], ''),
    ('atk_soft', 'ATTACK', 'Software (malware, tool)', atk_obj['atk_soft'], ''),
    ('atk_camp', 'ATTACK', 'Campaign', atk_obj['atk_camp'], ''),
    ('atk_ds', 'ATTACK', 'Detection Strategy', atk_obj['atk_ds'], ''),
    ('atk_an', 'ATTACK', 'Analytic', atk_obj['atk_an'], ''),
    ('atk_dc', 'ATTACK', 'Data Component', atk_obj['atk_dc'], ''),
    ('atk_asset', 'ATTACK', 'Asset (ICS)', atk_obj['atk_asset'], ''),
    ('atk_datasrc', 'ATTACK', 'Data Source (deprecated)', atk_ds_n, 'all deprecated in ATT&CK v20.1; D3FEND still links them'),
    ('d3f_art', 'D3FEND', 'Artifact', len(DS['d3f_art']), 'classes under d3f:Artifact'),
    ('d3f_tech', 'D3FEND', 'Defensive Technique', len(DS['d3f_tech']), ''),
    ('d3f_tactic', 'D3FEND', 'Defensive Tactic', len(DS['d3f_tactic']), ''),
    ('d3f_event', 'D3FEND', 'Digital Event', len(DS['d3f_event']), ''),
    ('d3f_agent', 'D3FEND', 'Agent', len(DS['d3f_agent']), ''),
    ('d3f_group', 'D3FEND', 'Grouping class for external catalogs', None, 'e.g. "Credential Access Technique", "SPARTA Execution Technique"'),
    ('d3f_core_other', 'D3FEND', 'Other core concept', None, 'D3FEND core classes outside the types above'),
    ('d3f_kb', 'D3FEND', 'Knowledge-base reference', len(DS['d3f_kb']), 'D3FEND classes that describe cited documents'),
    ('ss_tech', 'SPACESHIELD', 'Technique', ss_n['attack-pattern'], ''),
    ('ss_mit', 'SPACESHIELD', 'Mitigation', ss_n['course-of-action'], ''),
    ('ss_tactic', 'SPACESHIELD', 'Tactic', ss_n['x-mitre-tactic'], ''),
    ('emb_thr', 'EMB3D', 'Threat', em_n['vulnerability'], ''),
    ('emb_mit', 'EMB3D', 'Mitigation', em_n['course-of-action'], ''),
    ('emb_prop', 'EMB3D', 'Device Property', em_n['x-mitre-emb3d-property'], ''),
    ('capec', 'CAPEC', 'Attack Pattern', len(ca_ap), 'current only'),
    ('capec_mit', 'CAPEC', 'Mitigation', ca_coa, ''),
    ('cwe', 'CWE', 'Weakness', len(W), 'current only'),
    ('cwe_view', 'CWE', 'View', len(cwe_views), 'current only'),
    ('cwe_group', 'CWE', 'Grouping (formerly Category)', len(CG), 'current only'),
    ('atlas_tech', 'ATLAS', 'Technique', None, 'boundary node'),
    ('atlas_tactic', 'ATLAS', 'Tactic', None, 'boundary node'),
    ('nist53', 'NIST53', 'Control', None, 'boundary node'),
    ('csf2', 'CSF', 'Subcategory', None, 'boundary node'),
    ('iso27001', 'ISO27001', 'Clause / Annex A control', None, 'boundary node'),
    ('nasa_bpg', 'NASABPG', 'Practice', None, 'boundary node'),
    ('bsi_meas', 'BSI', 'Security Measure', None, 'boundary node'),
    ('bsi_thr', 'BSI', 'Threat', None, 'boundary node'),
    ('cve', 'CVE', 'Vulnerability', None, 'boundary node'),
    ('iec62443', 'IEC62443', 'Requirement', None, 'boundary node'),
    ('nist_mtc', 'NISTMTC', 'Threat', None, 'boundary node'),
    ('wasc', 'WASC', 'Threat class', None, 'boundary node'),
    ('sparta_subsys', 'SPARTA', 'Spacecraft subsystem (functional decomposition)', len(XP.CATALOG['sparta_subsys']), 'web pages only (/sc-decomp)'),
    ('sparta_req', 'SPARTA', 'Requirement (SPR)', len(XP.CATALOG['sparta_req']), f"web page only; {sum(1 for v in XP.CATALOG['sparta_req'].values() if v[1] == 'Deprecated')} marked Deprecated"),
    ('sparta_baseline', 'SPARTA', 'Space segment control baseline (MIN, CNSS)', 2, 'web page only (Space Segment Control Tailoring)'),
    ('sparta_question', 'SPARTA', 'Questionnaire question', len(XP.CATALOG['sparta_question']), 'web page only'),
    ('sparta_riskcat', 'SPARTA', 'Risk assessment category', len(XP.CATALOG['sparta_riskcat']), 'web page only'),
    ('sparta_did', 'SPARTA', 'Defense-in-depth layer', len(XP.CATALOG['sparta_did']), 'web page only (Threats by DiD Layer)'),
    ('nist160_v1', 'NIST160', 'Vol 1 secure-by-design principle', None, 'boundary node; names as shown by SPARTA'),
    ('nist160_v2', 'NIST160', 'Vol 2 resiliency technique', None, 'boundary node; names as shown by SPARTA'),
    ('gnd_area', 'AEROGND', 'Ground mission area', len(XP.CATALOG['gnd_area']), ''),
    ('gnd_fg', 'AEROGND', 'Ground function group', len(XP.CATALOG['gnd_fg']), ''),
    ('gnd_func', 'AEROGND', 'Ground function', len(XP.CATALOG['gnd_func']), ''),
    ('gnd_did', 'AEROGND', 'Ground defense-in-depth sub-layer', len(XP.CATALOG['gnd_did']), 'DAT, CSW, END, NET, CND, PER, PHY, PRE layers'),
    ('car', 'CAR', 'Analytic', None, 'boundary node'),
    ('cwe_tax', 'CWETAX', 'Entry', None, 'boundary node; ' + ', '.join(f'{k} {v}' for k, v in sorted(cwe_tax.items()) if k not in ('ISA/IEC 62443', 'WASC'))),
]
node_ids = {n[0] for n in N}

# ======================= edges =======================
E = []  # (key, source, target, relation, publisher, where, count, note, status)
def e(key, s, t, rel, pub, where, cnt, note='', status='acquired'):
    if key in P and status != 'not acquired':
        assert cnt == len(P[key]), (key, cnt, len(P[key]))   # count rule and pair list agree
    E.append((key, s, t, rel, pub, where, cnt, note, status))
r = lambda k: sprel.get(k, 0)
# --- SPARTA ---
e('sp_atk', 'sparta_tech', 'atk_tech', 'related to', 'SPARTA', 'technique page: Related MITRE ATT&CK TTPs', pg('Related MITRE ATT&CK TTPs'), f"{pgk('Related MITRE ATT&CK TTPs')} techniques have at least one")
e('sp_ss', 'sparta_tech', 'ss_tech', 'related to', 'SPARTA', 'technique page: Related ESA SPACE-SHIELD TTPs', pg('Related ESA SPACE-SHIELD TTPs'))
e('sp_emb', 'sparta_tech', 'emb_thr', 'related to', 'SPARTA', 'technique page: Related MITRE EMB3D Threats; STIX external_references (mitre_emb3d)', pg('Related MITRE EMB3D Threats'), f'STIX: {sp_ext("sparta_tech", "mitre_emb3d")}, of which {len(emb_bad)} malformed IDs ({", ".join(emb_bad)})')
e('sp_cwe', 'sparta_tech', 'cwe', 'related to (priority 1-4)', 'SPARTA', 'technique page: Related CWE Classes', pg('Related CWE Classes'))
e('sp_aero', 'sparta_tech', 'aero_threat', 'related to', 'SPARTA', 'technique page: Related Aerospace Threat ID; STIX external_references (aerospace_threats)', pg('Related Aerospace Threat ID'), f'STIX: {sp_ext("sparta_tech", "aerospace_threats")}; second page extraction: {st("technique", "Related Aerospace Threat ID")}')
e('aero_sp', 'aero_threat', 'sparta_tech', 'related to', 'SPARTA', 'STIX relationship related-to; space threat page: Related SPARTA Techniques and Sub-Techniques', r(('aero_threat', 'related-to', 'sparta_tech')), f'page: {st("space_threat", "Related SPARTA Techniques and Sub-Techniques")}; the opposite direction (technique → threat) has {pg("Related Aerospace Threat ID")}')
e('sp_bsi', 'sparta_tech', 'bsi_thr', 'related to', 'SPARTA', 'technique page: Related BSI Threats', pg('Related BSI Threats'), 'section present on every page, no entries', 'empty')
e('sp_tac', 'sparta_tech', 'sparta_tactic', 'belongs to', 'SPARTA', 'STIX kill_chain_phases', fieldsum('sparta_tech', 'kill_chain_phases'))
e('sp_sub', 'sparta_tech', 'sparta_tech', 'sub-technique of', 'SPARTA', 'STIX relationship related-to', r(('sparta_tech', 'related-to', 'sparta_tech')))
e('sp_assoc', 'sparta_tech', 'sparta_tech', 'associated with', 'SPARTA', 'technique page: Associated SPARTA Techniques (8 pages, IMP-0007..0014)', st('technique', 'Associated SPARTA Techniques'), 'web page only; not in STIX')
e('iob', 'sparta_iob', 'sparta_tech', 'indicates', 'SPARTA', 'STIX relationship', r(('sparta_iob', 'indicates', 'sparta_tech')))
e('cm_sp', 'sparta_cm', 'sparta_tech', 'counters', 'SPARTA', 'STIX relationship related-to; technique page: Countermeasures; countermeasure page: Techniques Addressed', r(('sparta_cm', 'related-to', 'sparta_tech')), f'technique pages: {st("technique", "Countermeasures")}; countermeasure pages: {cm("Techniques Addressed by Countermeasure")}')
e('cm_aero', 'sparta_cm', 'aero_threat', 'addresses', 'SPARTA', 'countermeasure page: Space Threats Addressed; space threat page: Related SPARTA Countermeasures', cm('Space Threats Addressed by Countermeasure'), f'space threat pages: {st("space_threat", "Related SPARTA Countermeasures")}; web pages only')
e('cm_nist', 'sparta_cm', 'nist53', 'informative reference', 'SPARTA', 'STIX external_references; countermeasure page: NIST Rev5 Controls; control page: Countermeasures Related to Control', sp_ext('sparta_cm', 'sparta', url_has('/countermeasures/references/')), f'countermeasure pages: {cm("NIST Rev5 Controls")}; control pages: {st("nist_control", "Countermeasures Related to Control")}')
e('cm_iso', 'sparta_cm', 'iso27001', 'maps to', 'SPARTA', 'STIX external_references; countermeasure page: ISO 27001; ISO page: SPARTA Countermeasures Mapping', sp_ext('sparta_cm', 'sparta', url_has('/countermeasures/iso/')), f'countermeasure pages: {cm("ISO 27001")}; ISO pages: {st("iso", "SPARTA Countermeasures Mapping")}; SPARTA derived it from NIST\'s 800-53↔ISO mapping')
e('cm_csf', 'sparta_cm', 'csf2', 'related', 'SPARTA', 'STIX external_references (csf_2.0); countermeasure page: Related CSF 2.0', sp_ext('sparta_cm', 'csf_2.0'))
e('cm_emb', 'sparta_cm', 'emb_mit', 'related', 'SPARTA', 'STIX external_references (mitre_emb3d); countermeasure page: Related MITRE EMB3D Mitigations', sp_ext('sparta_cm', 'mitre_emb3d'))
e('cm_d3t', 'sparta_cm', 'd3f_tech', 'maps to', 'SPARTA', 'STIX relationship related-to; countermeasure page: D3FEND Techniques; D3FEND technique page: SPARTA Countermeasures Mapping', r(('sparta_cm', 'related-to', 'sparta_d3f_copy')), f'countermeasure pages: {cm("D3FEND Techniques")}; D3FEND technique pages: {st("d3fend_technique", "SPARTA Countermeasures Mapping")}')
e('cm_d3a', 'sparta_cm', 'd3f_art', 'maps to', 'SPARTA', 'countermeasure page: D3FEND Artifacts; artifact page: SPARTA Countermeasures', cm('D3FEND Artifacts'), f'artifact pages list {st("d3fend_artifact", "SPARTA Countermeasures")} countermeasure links; artifact names, not D3FEND IDs; web pages only')
e('cp_d3a', 'd3f_tech', 'd3f_art', 'artifact list (SPARTA copy of D3FEND)', 'SPARTA', 'STIX x_d3fend_artifacts on SPARTA\'s copies of D3FEND techniques; artifact page: D3FEND Techniques', fieldsum('sparta_d3f_copy', 'x_d3fend_artifacts'), f'artifact pages: {st("d3fend_artifact", "D3FEND Techniques")}')
e('cp_d3tac', 'd3f_tech', 'd3f_tactic', 'tactic (SPARTA copy of D3FEND)', 'SPARTA', 'STIX x_d3fend_tactics on SPARTA\'s copies of D3FEND techniques', fieldsum('sparta_d3f_copy', 'x_d3fend_tactics'))
e('cm_ss', 'sparta_cm', 'ss_mit', 'maps to', 'SPARTA', 'countermeasure page: ESA Space Shield Mitigation', cm('ESA Space Shield Mitigation') - cm_ss_none,
  f'web page only; {cm_ss_none} more entries are the placeholder text "None"')
e('cm_nasa', 'sparta_cm', 'nasa_bpg', 'maps to', 'SPARTA', 'countermeasure page: NASA Best Practice Guide', cm('NASA Best Practice Guide'), 'web page only')
e('cm_bsi', 'sparta_cm', 'bsi_meas', 'related', 'SPARTA', 'countermeasure page: Related BSI Security Measures', cm('Related BSI Security Measures'), 'web page only')
e('aero_capec', 'aero_threat', 'capec', 'related', 'SPARTA', 'STIX external_references (capec-mitre)', sp_ext('aero_threat', 'capec-mitre'))
e('aero_nist', 'aero_threat', 'nist53', 'informative reference', 'SPARTA', 'STIX external_references; control page: Space Threats Tagged by Control', sp_ext('aero_threat', 'sparta', url_has('/countermeasures/references/')), f'control pages: {st("nist_control", "Space Threats Tagged by Control")} (2 control pages returned server errors)')
e('nist_iso', 'nist53', 'iso27001', 'maps to', 'NIST', 'SPARTA control page: ISO 27001; SPARTA ISO page: NIST SP 800-53 Revision 5 Mapping', sum(len(v or []) for v in niso.values()), f'{sum(1 for v in niso.values() if v)} of {len(niso)} controls have entries; ISO pages (complete crawl, {len({k for k, v in PTI.items() if v['type'] == 'iso'})} pages) list {sum(len(v['sections'].get('NIST SP 800-53 Revision 5 Mapping', {}).get('ids', [])) for v in PTI.values() if v['type'] == 'iso')} links the other way')
e('csf_nist', 'csf2', 'nist53', 'informative reference', 'NIST', 'NIST CSF 2.0 informative references', None, 'published by NIST; not downloaded', 'not acquired')
# --- ATT&CK ---
A = lambda k: atk_rel.get(k, 0)
e('a_sub', 'atk_tech', 'atk_tech', 'sub-technique of', 'ATT&CK', 'STIX relationship', A(('atk_tech', 'subtechnique-of', 'atk_tech')))
e('a_rev', 'atk_tech', 'atk_tech', 'revoked by', 'ATT&CK', 'STIX relationship', A(('atk_tech', 'revoked-by', 'atk_tech')))
e('a_tac', 'atk_tech', 'atk_tactic', 'belongs to', 'ATT&CK', 'STIX kill_chain_phases', atk_x['tactic'])
e('a_mit', 'atk_mit', 'atk_tech', 'mitigates', 'ATT&CK', 'STIX relationship', A(('atk_mit', 'mitigates', 'atk_tech')))
e('a_gt', 'atk_group', 'atk_tech', 'uses', 'ATT&CK', 'STIX relationship', A(('atk_group', 'uses', 'atk_tech')))
e('a_st', 'atk_soft', 'atk_tech', 'uses', 'ATT&CK', 'STIX relationship', A(('atk_soft', 'uses', 'atk_tech')))
e('a_ct', 'atk_camp', 'atk_tech', 'uses', 'ATT&CK', 'STIX relationship', A(('atk_camp', 'uses', 'atk_tech')))
e('a_gs', 'atk_group', 'atk_soft', 'uses', 'ATT&CK', 'STIX relationship', A(('atk_group', 'uses', 'atk_soft')))
e('a_cs', 'atk_camp', 'atk_soft', 'uses', 'ATT&CK', 'STIX relationship', A(('atk_camp', 'uses', 'atk_soft')))
e('a_cg', 'atk_camp', 'atk_group', 'attributed to', 'ATT&CK', 'STIX relationship', A(('atk_camp', 'attributed-to', 'atk_group')))
e('a_grev', 'atk_group', 'atk_group', 'revoked by', 'ATT&CK', 'STIX relationship', A(('atk_group', 'revoked-by', 'atk_group')))
e('a_srev', 'atk_soft', 'atk_soft', 'revoked by', 'ATT&CK', 'STIX relationship', A(('atk_soft', 'revoked-by', 'atk_soft')))
e('a_det', 'atk_ds', 'atk_tech', 'detects', 'ATT&CK', 'STIX relationship', A(('atk_ds', 'detects', 'atk_tech')))
e('a_dsan', 'atk_ds', 'atk_an', 'contains', 'ATT&CK', 'x_mitre_analytic_refs', atk_x['ds_an'])
e('a_andc', 'atk_an', 'atk_dc', 'uses log source', 'ATT&CK', 'x_mitre_log_source_references', atk_x['an_dc'])
e('a_ast', 'atk_tech', 'atk_asset', 'targets', 'ATT&CK', 'STIX relationship (ICS)', A(('atk_tech', 'targets', 'atk_asset')))
e('a_mtc', 'atk_tech', 'nist_mtc', 'external reference', 'ATT&CK', 'external_references (Mobile)', atk_x['mtc'])
# --- D3FEND (aggregated by source type, target type, statement) ---
D3_LABEL = {'restriction': 'D3FEND relation', 'direct statement': 'D3FEND relation (direct)', 'sub-class of': 'sub-class of', 'instance of': 'instance of', 'see also': 'see also', 'defined by': 'defined by'}
def d3id(u, k):
    if isinstance(u, rdflib.Literal): return str(u)
    x = ln(u)
    if x is not None: return ('d3f:' + x) if k.startswith('d3f') else x
    t = re.search(r'/techniques/(T\d{4})(?:/(\d{3}))?', str(u))
    if t: return t.group(1) + ('.' + t.group(2) if t.group(2) else '')
    m = re.search(r'/assets/(A\d{4})', str(u)) or re.search(r'/definitions/(\d+)', str(u))
    return (('CAPEC-' + m.group(1)) if 'capec' in str(u) else m.group(1)) if m else str(u)
for (stmt, s_, t_), props in sorted(D3.items(), key=lambda x: (x[0][0], x[0][1], x[0][2])):
    if s_ not in node_ids or t_ not in node_ids:
        d3_excl[f'{stmt}: involves undeclared name ({s_}→{t_})'] += sum(props.values()); continue
    P[f'd3_{stmt.replace(" ", "")}_{s_}_{t_}'] = [(d3id(a, s_), d3id(b, t_), r_) for a, b, r_ in D3L[(stmt, s_, t_)]]
    top = ', '.join(f'{p} {n}' for p, n in props.most_common(6)) + (' …' if len(props) > 6 else '')
    e(f'd3_{stmt.replace(" ", "")}_{s_}_{t_}', s_, t_, D3_LABEL[stmt] if stmt not in ('restriction', 'direct statement') or len(props) > 1 else props.most_common(1)[0][0],
      'D3FEND', {'restriction': 'OWL someValuesFrom restriction', 'sub-class of': 'rdfs:subClassOf', 'instance of': 'rdf:type of named individuals',
                 'see also': 'rdfs:seeAlso', 'defined by': 'rdfs:isDefinedBy', 'direct statement': 'statement between named entries'}[stmt],
      sum(props.values()), top if stmt in ('restriction', 'direct statement') else '')
# --- SPACE-SHIELD ---
e('ss_mit', 'ss_mit', 'ss_tech', 'mitigates', 'SPACE-SHIELD', 'STIX relationship', ssrel[('course-of-action', 'mitigates', 'attack-pattern')])
e('ss_sub', 'ss_tech', 'ss_tech', 'sub-technique of', 'SPACE-SHIELD', 'STIX relationship', ssrel[('attack-pattern', 'subtechnique-of', 'attack-pattern')])
e('ss_tac', 'ss_tech', 'ss_tactic', 'belongs to', 'SPACE-SHIELD', 'STIX kill_chain_phases', ss_kc)
# --- EMB3D ---
e('em_mit', 'emb_mit', 'emb_thr', 'mitigates', 'EMB3D', 'STIX relationship', emrel[('course-of-action', 'mitigates', 'vulnerability')])
e('em_pt', 'emb_prop', 'emb_thr', 'relates to', 'EMB3D', 'STIX relationship', emrel[('x-mitre-emb3d-property', 'relates-to', 'vulnerability')])
e('em_pp', 'emb_prop', 'emb_prop', 'sub-property of', 'EMB3D', 'STIX relationship', emrel[('x-mitre-emb3d-property', 'subproperty-of', 'x-mitre-emb3d-property')])
e('em_atk', 'emb_thr', 'atk_tech', 'evidence: observed technique', 'EMB3D', 'x_mitre_emb3d_threat_evidence (links)', em_att)
e('em_cwe', 'emb_thr', 'cwe', 'related weakness', 'EMB3D', 'x_mitre_emb3d_threat_CWEs', em_cwe)
e('em_cve', 'emb_thr', 'cve', 'related vulnerability', 'EMB3D', 'x_mitre_emb3d_threat_CVEs + threat evidence', em_cve)
e('em_iec', 'emb_mit', 'iec62443', 'maps to', 'EMB3D', 'x_mitre_emb3d_mitigation_IEC_62443_mappings', em_iec)
# --- CAPEC ---
e('ca_cwe', 'capec', 'cwe', 'related weakness', 'CAPEC', 'external_references (cwe)', ca_ext['cwe'])
e('ca_atk', 'capec', 'atk_tech', 'taxonomy mapping', 'CAPEC', 'external_references (ATTACK)', ca_ext['ATTACK'])
e('ca_wasc', 'capec', 'wasc', 'taxonomy mapping', 'CAPEC', 'external_references (WASC)', ca_ext['WASC'])
e('ca_mit', 'capec_mit', 'capec', 'mitigates', 'CAPEC', 'STIX relationship', ca_mit)
e('ca_int', 'capec', 'capec', 'child of / can precede / peer of', 'CAPEC', 'x_capec_child_of_refs, _can_precede_refs, _peer_of_refs', sum(ca_int.values()),
  ', '.join(f'{k[7:-5]} {v}' for k, v in ca_int.items()) + '; parent_of and can_follow are the same links in reverse')
# --- CWE ---
e('cw_capec', 'cwe', 'capec', 'related attack pattern', 'CWE', 'Related_Attack_Patterns', cwe_capec)
e('cw_cwe', 'cwe', 'cwe', 'child of / can precede / peer of …', 'CWE', 'Related_Weaknesses', sum(cwe_cwe.values()), ', '.join(f'{k} {v}' for k, v in cwe_cwe.items()))
e('cw_cve', 'cwe', 'cve', 'observed example', 'CWE', 'Observed_Examples', cwe_cve)
e('cw_iec', 'cwe', 'iec62443', 'taxonomy mapping', 'CWE', 'Taxonomy_Mappings', cwe_tax['ISA/IEC 62443'])
e('cw_wasc', 'cwe', 'wasc', 'taxonomy mapping', 'CWE', 'Taxonomy_Mappings', cwe_tax['WASC'])
e('cw_tax', 'cwe', 'cwe_tax', 'taxonomy mapping', 'CWE', 'Taxonomy_Mappings', sum(v for k, v in cwe_tax.items() if k not in ('ISA/IEC 62443', 'WASC')))
e('cw_view', 'cwe_view', 'cwe', 'has member', 'CWE', 'View Has_Member', cwe_view_m, 'members can be weaknesses, groupings or views')
e('cw_grp', 'cwe_group', 'cwe', 'has member', 'CWE', 'Grouping Has_Member', cwe_grp_m, 'members can be weaknesses or groupings')
e('cw_gtax', 'cwe_group', 'cwe_tax', 'taxonomy mapping', 'CWE', 'Grouping Taxonomy_Mappings', sum(v for k, v in cwe_grp_tax.items() if k != 'WASC'))
e('cw_gwasc', 'cwe_group', 'wasc', 'taxonomy mapping', 'CWE', 'Grouping Taxonomy_Mappings', cwe_grp_tax['WASC'])
e('cw_sugg', 'cwe', 'cwe', 'mapping note: use instead', 'CWE', 'Mapping_Notes Suggestions', cwe_sugg, 'CWE recommends mapping to these entries instead')
# --- CTID ---
e('ct_nist', 'nist53', 'atk_tech', 'mitigates', 'CTID', 'nist_800_53-rev5_attack-16.1-enterprise.json', sum(1 for o in ct_nist if o.get('mapping_type') == 'mitigates'), 'ATT&CK IDs are v16.1')
e('ct_kev', 'cve', 'atk_tech', 'exploitation / primary / secondary impact', 'CTID', 'kev-07.28.2025_attack-16.1-enterprise.json', len(ct_kev), 'KEV CVEs only; ATT&CK IDs are v16.1')
# appended last so that the IDs of the edges above (E001..E171) stay the same
# --- SPARTA site pages not in STIX (read 2026-11-28; link lists in m3_sparta_extra_pairs.py) ---
LP = lambda k: len(P[k])
e('sd_sub', 'sparta_subsys', 'sparta_subsys', 'part of', 'SPARTA', 'Spacecraft Functional Decomposition: node hierarchy', LP('sd_sub'), 'parent from the node number (0.0_1.0_1.0 → 0.0_1.0)')
e('sd_tech', 'sparta_subsys', 'sparta_tech', 'related techniques', 'SPARTA', 'subsystem page: Related SPARTA Techniques and Sub-Techniques', LP('sd_tech'), 'web pages only')
e('sd_cm', 'sparta_subsys', 'sparta_cm', 'countermeasures for subsystem', 'SPARTA', 'subsystem page: SPARTA Countermeasures For Subsystem', LP('sd_cm'), 'web pages only')
e('sd_v1', 'sparta_subsys', 'nist160_v1', 'secure-by-design principle', 'SPARTA', 'subsystem page: NIST 800-160 Vol1 Secure By Design Principles', LP('sd_v1'), 'names, not IDs; web pages only')
e('sd_v2', 'sparta_subsys', 'nist160_v2', 'resiliency technique', 'SPARTA', 'subsystem page: NIST 800-160 Vol2 Secure By Design Resiliency Techniques', LP('sd_v2'), 'names, not IDs; web pages only')
e('sd_cwe', 'sparta_subsys', 'cwe', 'related CWE classes (priority 1-4)', 'SPARTA', 'subsystem page: Related CWE Classes', LP('sd_cwe'), 'web pages only')
e('req_nist', 'sparta_req', 'nist53', 'mapped to', 'SPARTA', 'SPARTA Requirements page: NIST 800-53 Rev 5 Controls column', LP('req_nist'), 'web page only')
e('tl_cm', 'nist53', 'sparta_cm', 'SPARTA countermeasures', 'SPARTA', 'Space Segment Control Tailoring page: SPARTA Countermeasures column', LP('tl_cm'), 'web page only; each row also carries the MIN and CNSS baseline flags')
e('tl_base', 'nist53', 'sparta_baseline', 'in baseline (YES)', 'SPARTA', 'Space Segment Control Tailoring page: MIN and CNSS columns', LP('tl_base'), 'only YES cells are links; NA = not in that baseline')
e('q_cm', 'sparta_question', 'sparta_cm', 'informative resource', 'SPARTA', 'Questionnaire page: Informative Resources column', LP('q_cm'), 'web page only')
e('q_tech', 'sparta_question', 'sparta_tech', 'informative resource', 'SPARTA', 'Questionnaire page: Informative Resources column', LP('q_tech'), 'web page only')
e('q_aero', 'sparta_question', 'aero_threat', 'informative resource', 'SPARTA', 'Questionnaire page: Informative Resources column', LP('q_aero'), 'web page only')
e('q_nist', 'sparta_question', 'nist53', 'informative resource', 'SPARTA', 'Questionnaire page: Informative Resources column', LP('q_nist'), 'web page only')
e('ra_aero', 'sparta_riskcat', 'aero_threat', 'essential threat to mitigate', 'SPARTA', 'Risk Assessment page', LP('ra_aero'), 'web page only')
e('did_aero', 'sparta_did', 'aero_threat', 'threat at this layer', 'SPARTA', 'Threats by DiD Layer page (matrix cells)', LP('did_aero'), 'web page only; sub-layer names exist only as page text')
# --- added 2026-11-28 (re-verification): requirements download, ground system cyber defenses ---
e('req_aero', 'sparta_req', 'aero_threat', 'relevant space threats', 'SPARTA', 'SPARTA-Requirements.xlsx (Requirements page download): Relevant Space Threats column; space threat page: Low-Level Requirements', LP('req_aero'), 'not shown in the Requirements web table; the space threat pages list the same pairs the other way')
e('gf_fg', 'gnd_func', 'gnd_fg', 'part of', 'Aerospace', 'VTR-2026-00702 Attachment 1, App C Table 3: Functions column', LP('gf_fg'))
e('gfg_area', 'gnd_fg', 'gnd_area', 'part of', 'Aerospace', 'VTR-2026-00702 Attachment 1, App C Table 3: Mission Area column', LP('gfg_area'))
e('gfg_atk', 'gnd_fg', 'atk_tech', 'representative ATT&CK techniques', 'Aerospace', 'VTR-2026-00702 Attachment 1, App C Table 3: Representative MITRE ATT&CK Techniques column', LP('gfg_atk'), 'ID with the name as shown; "(ICS)" marks kept in the detail')
e('gdid_atk', 'gnd_did', 'atk_tech', 'ATT&CK techniques in cell (function group × sub-layer)', 'Aerospace', 'VTR-2026-00702 Attachment 1, App C Table 3: sub-layer columns DAT-1 … PRE-7', LP('gdid_atk'), 'the function group is in the detail')
# --- added 2026-11-28 (re-verification V2): structured reference / label / evidence fields that name one catalog entry ---
e('cm_atkm', 'sparta_cm', 'atk_mit', 'cites (reference list)', 'SPARTA', 'STIX external_references (URL to an ATT&CK mitigation page)', LP('cm_atkm'))
e('cm_atkds', 'sparta_cm', 'atk_datasrc', 'cites (reference list)', 'SPARTA', 'STIX external_references (URL to an ATT&CK data source page)', LP('cm_atkds'))
e('cm_atkt', 'sparta_cm', 'atk_tech', 'cites (reference list)', 'SPARTA', 'STIX external_references (URL to an ATT&CK technique page)', LP('cm_atkt'))
e('sp_ssder', 'sparta_tech', 'ss_tech', 'derived from', 'SPARTA', 'STIX external_references "Derived from ESA SPACE-SHIELD T…"', LP('sp_ssder'), '3 of the 4 pairs are also in E002')
e('a_miec', 'atk_mit', 'iec62443', 'label (IEC 62443)', 'ATT&CK', 'ICS mitigation labels', LP('a_miec'), 'requirement ID with the IEC 62443 part in the detail')
e('a_mnist', 'atk_mit', 'nist53', 'label (NIST 800-53)', 'ATT&CK', 'ICS mitigation labels', LP('a_mnist'), 'revision in the detail (some Rev. 4)')
e('em_soft', 'emb_thr', 'atk_soft', 'evidence: observed software', 'EMB3D', 'x_mitre_emb3d_threat_evidence (links)', LP('em_soft'))
e('em_camp', 'emb_thr', 'atk_camp', 'evidence: observed campaign', 'EMB3D', 'x_mitre_emb3d_threat_evidence (links)', LP('em_camp'))
e('em_mref', 'emb_mit', 'atk_mit', 'reference', 'EMB3D', 'x_mitre_emb3d_mitigation_references (links)', LP('em_mref'))
e('d3_hl_car', 'd3f_kb', 'car', 'has-link', 'D3FEND', 'D3FEND reference records: :has-link URL', LP('d3_hl_car'))
e('d3_hl_mit', 'd3f_kb', 'atk_mit', 'has-link', 'D3FEND', 'D3FEND reference records: :has-link URL', LP('d3_hl_mit'))
e('d3_hl_cwe', 'd3f_kb', 'cwe', 'has-link', 'D3FEND', 'D3FEND reference records: :has-link URL', LP('d3_hl_cwe'))
e('d3_seealso_lit_atk_mit', 'd3f_tech', 'atk_mit', 'see also', 'D3FEND', 'rdfs:seeAlso literal naming an ATT&CK mitigation', LP('d3_seealso_lit_atk_mit'))
e('cw_ref_d3t', 'cwe', 'd3f_tech', 'reference', 'CWE', 'Weakness References → External_Reference URL of a D3FEND technique page', LP('cw_ref_d3t'))
e('cw_ref_d3a', 'cwe', 'd3f_art', 'reference', 'CWE', 'Weakness References → External_Reference URL of a D3FEND artifact page', LP('cw_ref_d3a'))
e('cw_ref_atlas', 'cwe', 'atlas_tech', 'reference', 'CWE', 'Weakness References → External_Reference URL of an ATLAS technique page', LP('cw_ref_atlas'))

edges, key2id = [], {}
for k, (key, s, t, rel, pub, where, cnt, note, status) in enumerate(E, 1):
    assert s in node_ids and t in node_ids, (key, s, t)
    eid = f'E{k:03d}'; key2id[key] = eid
    edges.append({'id': eid, 'source': s, 'target': t, 'relation': rel, 'publisher': pub, 'where_written': where,
                  'count': cnt, 'note': note, 'status': status})
d3_rest = [key2id[k] for k, *_ in E if k.startswith('d3_restriction')]
d3_sub = [key2id[k] for k, *_ in E if k.startswith('d3_sub-classof')]
d3_ins = [key2id[k] for k, *_ in E if k.startswith('d3_instanceof')]
d3_see = [key2id[k] for k, *_ in E if k.startswith('d3_seealso')]
d3_def = [key2id[k] for k, *_ in E if k.startswith('d3_definedby')]
d3_dir = [key2id[k] for k, *_ in E if k.startswith('d3_directstatement')]
X = lambda pfx: sum(v for k, v in d3_excl.items() if k.startswith(pfx))

# ======================= coverage rules =======================
# Each rule: regex over inventory keys -> edges it is covered by (count_check: 'equal' = matched inventory sum must equal the
# edges' summed count plus 'excluded_count'), or 'node' (an object type shown as a node), or 'excluded' with a reason.
C = []
def cov(pattern, edges=None, check=None, excluded_count=0, node=None, excluded=None):
    C.append({'pattern': pattern, 'covered_by': [key2id[x] if x in key2id else x for x in (edges or [])], 'count_check': check,
              'excluded_count': excluded_count, 'node': node, 'excluded': excluded})
CIT, META, ID_, ATTR, TEXT, DERIV, ERR, RETIRED, PRES = (
    'citation of a document or web page, not a link to a catalog entry', 'metadata about the file or its author',
    'the entry\'s own identifier or own web page', 'attribute value of the entry, not a link',
    'free text (guidance, requirements)', 'derived view: computed by SPARTA from other links, not a separate link',
    'error page on the SPARTA site', 'link on a revoked or deprecated entry', 'presentation object (matrix, collection)')
# --- SPARTA STIX ---
for c_, n_ in (('technique', 'sparta_tech'), ('countermeasure', 'sparta_cm'), ('indicator', 'sparta_iob'), ('space-threat', 'aero_threat'), ('d3fend-technique-copy', 'd3f_tech')):
    cov(rf'^SPARTA STIX \| object type \| {c_}$', node=n_)
cov(r'^SPARTA STIX \| object type \| course-of-action-other$', excluded='placeholder countermeasure "CM-NA" (not applicable)')
cov(r'^SPARTA STIX \| object type \| (relationship|x-sparta-collection)$', excluded=META)
cov(r'^SPARTA STIX \| relationship \| countermeasure -related-to-> d3fend-technique-copy$', ['cm_d3t'], 'equal')
cov(r'^SPARTA STIX \| relationship \| countermeasure -related-to-> technique$', ['cm_sp'], 'equal')
cov(r'^SPARTA STIX \| relationship \| indicator -indicates-> technique$', ['iob'], 'equal')
cov(r'^SPARTA STIX \| relationship \| space-threat -related-to-> technique$', ['aero_sp'], 'equal')
cov(r'^SPARTA STIX \| relationship \| technique -related-to-> technique$', ['sp_sub'], 'equal')
cov(r'^SPARTA STIX \| external_references \| \S+ \| citation \(other source_name\)$', excluded=CIT + ' (reference list)')
cov(r'^SPARTA STIX \| external_references \| technique \| ATT&CK URL$', ['sp_atk'])   # all 17 are also in E001
cov(r'^SPARTA STIX \| external_references \| countermeasure \| ATT&CK mitigation page$', ['cm_atkm'], 'equal')
cov(r'^SPARTA STIX \| external_references \| countermeasure \| ATT&CK data source page$', ['cm_atkds'], 'equal')
cov(r'^SPARTA STIX \| external_references \| countermeasure \| ATT&CK technique page$', ['cm_atkt'], 'equal')
cov(r'^SPARTA STIX \| external_references \| technique \| derived-from SPACE-SHIELD note$', ['sp_ssder'], 'equal')
cov(r'^SPARTA STIX \| external_references \| \S+ \| sparta url /(own page|related-work/threats|countermeasures/d)$', excluded=ID_)
cov(r'^SPARTA STIX \| external_references \| d3fend-technique-copy \| D3FEND$', excluded=ID_ + ' (ID of the D3FEND technique SPARTA copies)')
cov(r'^SPARTA STIX \| external_references \| countermeasure \| csf_2\.0$', ['cm_csf'], 'equal')
cov(r'^SPARTA STIX \| external_references \| countermeasure \| mitre_emb3d$', ['cm_emb'], 'equal')
cov(r'^SPARTA STIX \| external_references \| countermeasure \| sparta url /countermeasures/iso$', ['cm_iso'], 'equal')
cov(r'^SPARTA STIX \| external_references \| countermeasure \| sparta url /countermeasures/references$', ['cm_nist'], 'equal')
cov(r'^SPARTA STIX \| external_references \| space-threat \| capec-mitre$', ['aero_capec'], 'equal')
cov(r'^SPARTA STIX \| external_references \| space-threat \| sparta url /countermeasures/references$', ['aero_nist'], 'equal')
cov(r'^SPARTA STIX \| external_references \| technique \| aerospace_threats$', ['sp_aero'], 'equal')
cov(r'^SPARTA STIX \| external_references \| technique \| mitre_emb3d$', ['sp_emb'], 'equal')
cov(r'^SPARTA STIX \| field \| d3fend-technique-copy \| x_d3fend_artifacts$', ['cp_d3a'], 'equal')
cov(r'^SPARTA STIX \| field \| d3fend-technique-copy \| x_d3fend_tactics$', ['cp_d3tac'], 'equal')
cov(r'^SPARTA STIX \| field \| technique \| kill_chain_phases$', ['sp_tac'], 'equal')
cov(r'^SPARTA STIX \| field \| \S+ \| x_mitre_id$', excluded=ID_)
cov(r'^SPARTA STIX \| field \| \S+ \| (x_sparta_category|x_sparta_deployment|x_sparta_is_subtechnique|x_aerospace_\w+)$', excluded=ATTR)
cov(r'^SPARTA STIX \| field \| indicator \| pattern$', excluded='detection pattern text of the indicator')
cov(r'^SPARTA STIX \| field \| x-sparta-collection \| x_sparta_version$', excluded=META)
# --- SPARTA web pages ---
T, CMF, ALL = 'SPARTA site \\[technique sections file\\]', 'SPARTA site \\[countermeasure sections file\\]', 'SPARTA site \\[all page types file\\]'
for sec, key in (('Related MITRE ATT&CK TTPs', 'sp_atk'), ('Related ESA SPACE-SHIELD TTPs', 'sp_ss'), ('Related MITRE EMB3D Threats', 'sp_emb'),
                 ('Related CWE Classes', 'sp_cwe'), ('Related Aerospace Threat ID', 'sp_aero')):
    cov(rf'^{T} \| technique page \| {re.escape(sec)}$', [key], 'equal')
for sec, key, chk in (('NIST Rev5 Controls', 'cm_nist', None), ('ISO 27001', 'cm_iso', None), ('Related CSF 2.0', 'cm_csf', 'equal'),
                      ('Related MITRE EMB3D Mitigations', 'cm_emb', 'equal'), ('D3FEND Techniques', 'cm_d3t', 'equal'), ('D3FEND Artifacts', 'cm_d3a', 'equal'),
                      ('NASA Best Practice Guide', 'cm_nasa', 'equal'),
                      ('Related BSI Security Measures', 'cm_bsi', 'equal'), ('Techniques Addressed by Countermeasure', 'cm_sp', None),
                      ('Space Threats Addressed by Countermeasure', 'cm_aero', 'equal')):
    cov(rf'^{CMF} \| countermeasure page \| {re.escape(sec)}$', [key], chk)
cov(rf'^{CMF} \| countermeasure page \| ESA Space Shield Mitigation$', ['cm_ss'], 'equal', cm_ss_none)
SITE = [  # page type, section, edge (None = excluded with reason)
    ('technique', 'Countermeasures', 'cm_sp'), ('technique', 'Associated SPARTA Techniques', 'sp_assoc'), ('technique', 'Related Aerospace Threat ID', 'sp_aero'),
    ('technique', 'Related CWE Classes', 'sp_cwe'), ('technique', 'Related MITRE ATT&CK TTPs', 'sp_atk'), ('technique', 'Related ESA SPACE-SHIELD TTPs', 'sp_ss'),
    ('technique', 'Related MITRE EMB3D Threats', 'sp_emb'), ('technique', 'Related BSI Threats', 'sp_bsi'), ('technique', 'Indicators of Behavior', 'iob'),
    ('technique', 'References', CIT), ('technique', 'Replay', 'second "Replay" heading inside page text (not a section)'),
    ('countermeasure', 'NIST Rev5 Controls', 'cm_nist'), ('countermeasure', 'ISO 27001', 'cm_iso'), ('countermeasure', 'Related CSF 2.0', 'cm_csf'),
    ('countermeasure', 'Related MITRE EMB3D Mitigations', 'cm_emb'), ('countermeasure', 'D3FEND Techniques', 'cm_d3t'), ('countermeasure', 'D3FEND Artifacts', 'cm_d3a'),
    ('countermeasure', 'ESA Space Shield Mitigation', 'cm_ss'), ('countermeasure', 'NASA Best Practice Guide', 'cm_nasa'),
    ('countermeasure', 'Related BSI Security Measures', 'cm_bsi'), ('countermeasure', 'Techniques Addressed by Countermeasure', 'cm_sp'),
    ('countermeasure', 'Space Threats Addressed by Countermeasure', 'cm_aero'), ('countermeasure', 'Sources', CIT),
    ('countermeasure', 'Pre-Operations Government', TEXT), ('countermeasure', 'Pre-Operations Developer/Supplier', TEXT),
    ('countermeasure', 'Sustainment & Maintenance Government', TEXT), ('countermeasure', 'Sustainment & Maintenance Developer/Supplier', TEXT),
    ('countermeasure', 'Sample Requirements', TEXT),
    ('space_threat', 'Related SPARTA Countermeasures', 'cm_aero'), ('space_threat', 'Related SPARTA Techniques and Sub-Techniques', 'aero_sp'),
    ('space_threat', 'Informational References', CIT), ('space_threat', 'High-Level Requirements', TEXT), ('space_threat', 'Low-Level Requirements', TEXT),
    ('d3fend_technique', 'SPARTA Countermeasures Mapping', 'cm_d3t'), ('d3fend_technique', 'Related SPARTA Techniques and Sub-Techniques', DERIV),
    ('d3fend_technique', 'Space Threats Mapped', DERIV), ('d3fend_technique', 'Informational References', CIT), ('d3fend_technique', 'Sample Requirements', TEXT),
    ('d3fend_artifact', 'D3FEND Techniques', 'cp_d3a'), ('d3fend_artifact', 'SPARTA Countermeasures', 'cm_d3a'), ('d3fend_artifact', 'Informational References', CIT),
    ('iso', 'NIST SP 800-53 Revision 5 Mapping', 'nist_iso'), ('iso', 'SPARTA Countermeasures Mapping', 'cm_iso'),
    ('iso', 'Related SPARTA Techniques and Sub-Techniques', DERIV), ('iso', 'Space Threats Mapped', DERIV), ('iso', 'Sample Requirements', TEXT),
    ('iso', '500', ERR), ('iso', 'Internal Server Error', ERR),
    ('nist_control', 'Countermeasures Related to Control', 'cm_nist'), ('nist_control', 'ISO 27001', 'nist_iso'),
    ('nist_control', 'Space Threats Tagged by Control', 'aero_nist'), ('nist_control', 'Related SPARTA Techniques and Sub-Techniques', DERIV),
    ('nist_control', 'Space Segment Guidance', TEXT), ('nist_control', 'Informational References', CIT), ('nist_control', 'Sample Requirements', TEXT),
    ('nist_control', '404', ERR), ('nist_control', '500', ERR), ('nist_control', "Webpage Doesn't Exist", ERR), ('nist_control', 'Internal Server Error', ERR),
]
for p_, s_, k_ in SITE:
    has_links = any(v.get(s_) for v in site['pages'].get(p_, {}).values())
    if k_ in key2id:
        cov(rf'^{ALL} \| {p_} page heading \| {re.escape(s_)}$', [k_])
        if has_links: cov(rf'^{ALL} \| {p_} page \| {re.escape(s_)}$', [k_])
    else:
        cov(rf'^{ALL} \| {p_} page heading \| {re.escape(s_)}$', excluded=k_)
        if has_links: cov(rf'^{ALL} \| {p_} page \| {re.escape(s_)}$', excluded=k_)
cov(r'^SPARTA site \[NIST-ISO file\] \| nist_control page \| ISO 27001$', ['nist_iso'], 'equal')
# --- SPARTA site data not in STIX (2026-11-28) ---
SDF, RPF = r'SPARTA site \[sc-decomp file\] \| subsystem node', r'SPARTA site \[related pages file\]'
cov(rf'^{SDF}$', node='sparta_subsys')
for f_, k_ in (('ttp', 'sd_tech'), ('cm', 'sd_cm'), ('nist160v1', 'sd_v1'), ('nist160v2', 'sd_v2'), ('cwe', 'sd_cwe')):
    cov(rf'^{SDF} \| list field {f_}$', [k_], 'equal')
cov(rf'^{SDF} \| parent node \(from node number\)$', ['sd_sub'], 'equal')
cov(rf'^{RPF} \| /countermeasures/requirements \| first table \| link to NIST control page$', ['req_nist'], 'equal')
TLP = rf'{RPF} \| /countermeasures/space-segment-control-tailoring'
cov(rf'^{TLP} \| first table \| link to countermeasure page$', ['tl_cm'], 'equal')
cov(rf'^{TLP} \| first table \| link to NIST control page$', excluded=ID_ + ' (the row\'s own control or enhancement)')
cov(rf'^{TLP} \| (MIN|CNSS) column \| YES$', ['tl_base'], 'equal')
cov(rf'^{TLP} \| (MIN|CNSS) column \| NA$', excluded='not in that baseline (attribute value, not a link)')
QP = rf'{RPF} \| /related-work/questionnaire \| first table'
for t_, k_ in (('countermeasure page', 'q_cm'), ('technique page', 'q_tech'), ('space threat page', 'q_aero'), ('NIST control page', 'q_nist')):
    cov(rf'^{QP} \| link to {t_}$', [k_], 'equal')
cov(rf'^{QP} \| link to external web page$', excluded=CIT + '; one is a csf.tools page of a whole NIST control family')
cov(rf'^{QP} \| link to other site page$', excluded='SPARTA overview pages (6) and one broken technique link /PER-0002/01/ (no /technique/ prefix)')
cov(rf'^{RPF} \| /related-work/risk-assessment \| first table \| link to space threat page$', ['ra_aero'], 'equal')
cov(rf'^{RPF} \| /related-work/threats \| first table \| link to space threat page$', ['did_aero'], 'equal',
    XP.EXCLUDED['threats by DiD layer: nested rows inside the matrix table (repeat the matrix links)'])
cov(rf'^{RPF} \| /related-work/threats \| other tables \| link to space threat page$', excluded='nested cell tables of the DiD matrix (repeat the matrix links)')
# --- page tables of all SPARTA page types (crawl of 2026-11-28) ---
PTF = r'SPARTA site \[page tables file\]'
DERIV_REQ = 'derived view: requirements whose NIST controls meet the entry\'s controls (tested: equal for every page)'
for typ, sec_, k_, chk in (
        ('countermeasure', 'Space Threats Addressed by Countermeasure', ['cm_aero'], 'equal'), ('countermeasure', 'Techniques Addressed by Countermeasure', ['cm_sp'], None),
        ('d3fend_technique', 'SPARTA Countermeasures Mapping', ['cm_d3t'], None), ('iob', 'SPARTA TTPs', ['iob'], None),
        ('iso', 'NIST SP 800-53 Revision 5 Mapping', ['nist_iso'], None), ('iso', 'SPARTA Countermeasures Mapping', ['cm_iso'], None),
        ('nasabpg', 'Related Countermeasures', ['cm_nasa'], 'equal'), ('nist_control', 'Countermeasures Related to Control', ['cm_nist'], None),
        ('nist_control', 'Sample Requirements', ['req_nist'], None), ('nist_control', 'Space Threats Tagged by Control', ['aero_nist'], None),
        ('space_threat', 'Low-Level Requirements', ['req_aero'], 'equal'), ('space_threat', 'Related SPARTA Countermeasures', ['cm_aero'], 'equal'),
        ('space_threat', 'Related SPARTA Techniques and Sub-Techniques', ['aero_sp'], 'equal'), ('tactic', 'Techniques', ['sp_tac'], None)):
    cov(rf'^{PTF} \| {typ} page \| {re.escape(sec_)}$', k_, chk)
for typ, sec_, why in (
        ('countermeasure', 'Sample Requirements', 'derived view: requirements that share a NIST control with the countermeasure (89/89 pages equal)'),
        ('d3fend_technique', 'Sample Requirements', 'derived view: union of the requirements of its SPARTA countermeasures (159/159 equal)'),
        ('nasabpg', 'Low-Level Requirements', 'derived view: union of the requirements of its countermeasures (14/14 equal)'),
        ('iso', 'Sample Requirements', 'derived view: requirements that share a NIST control with the clause\'s NIST mapping (105/105 equal)'),
        ('nasabpg', 'Related SPARTA Techniques and Sub-Techniques', 'derived view: techniques of its countermeasures (STIX) plus their parent techniques (14/14 equal)'),
        ('d3fend_technique', 'Related SPARTA Techniques and Sub-Techniques', DERIV), ('d3fend_technique', 'Space Threats Mapped', DERIV),
        ('iso', 'Related SPARTA Techniques and Sub-Techniques', DERIV), ('iso', 'Space Threats Mapped', DERIV),
        ('nist_control', 'Related SPARTA Techniques and Sub-Techniques', DERIV),
        ('d3fend_technique', '(no heading)', 'child techniques of a D3FEND technique (SPARTA\'s copy of the D3FEND hierarchy)'),
        ('d3fend_tactic', 'Techniques', 'SPARTA\'s copies of D3FEND techniques listed by D3FEND tactic (same as x_d3fend_tactics)'),
        ('iso', '(no heading)', PRES + ' (ISO index table)')):
    cov(rf'^{PTF} \| {typ} page \| {re.escape(sec_)}$', excluded=why)
cov(rf'^{PTF} \| \S+ page \| .* \| rows without an entry link$', excluded='header rows and rows without a link to an entry')
RQX = r'SPARTA requirements download \[xlsx\]'
cov(rf'^{RQX} \| requirement row$', node='sparta_req')
cov(rf'^{RQX} \| column Relevant Space Threats$', ['req_aero'], 'equal')
cov(rf'^{RQX} \| column NIST 800-53 Rev5 Controls$', ['req_nist'])
cov(rf'^{RQX} \| column (Top Category|Subcategory|Requirement|Notes)$', excluded=TEXT + ' / attribute of the requirement')
VTF = r'VTR-2026-00702 Attachment 1 \[xlsx\]'
cov(rf'^{VTF} \| App C Table 3 \| mission area rows$', node='gnd_area')
cov(rf'^{VTF} \| App C Table 3 \| function group rows$', ['gfg_area'], 'equal')
cov(rf'^{VTF} \| App C Table 3 \| function rows$', ['gf_fg'], 'equal')
cov(rf'^{VTF} \| App C Table 3 \| Representative MITRE ATT&CK Techniques \| ATT&CK IDs$', ['gfg_atk'], 'equal')
cov(rf'^{VTF} \| App C Table 3 \| sub-layer columns \| ATT&CK IDs$', ['gdid_atk'], 'equal')
cov(rf'^{VTF} \| App A Table 1 \| sub-layer rows$', node='gnd_did')
cov(rf'^{VTF} \| App B Table 2 \| sub-layer rows$', excluded=TEXT + ' (baseline and enhanced defenses per sub-layer)')
cov(rf'^{VTF} \| App D Viasat \| rows$', excluded='case study: service columns empty, text only')
cov(rf'^{VTF} \| COVER$', excluded=META)
# --- ATT&CK ---
for typ, n_ in (('attack-pattern', 'atk_tech'), ('x-mitre-tactic', 'atk_tactic'), ('course-of-action', 'atk_mit'), ('intrusion-set', 'atk_group'),
                ('(malware|tool)', 'atk_soft'), ('campaign', 'atk_camp'), ('x-mitre-detection-strategy', 'atk_ds'), ('x-mitre-analytic', 'atk_an'),
                ('x-mitre-data-component', 'atk_dc'), ('x-mitre-asset', 'atk_asset')):
    cov(rf'^ATT&CK STIX \| object type \| {typ} \| active$', node=n_)
cov(r'^ATT&CK STIX \| object type \| x-mitre-data-source \| revoked/deprecated$', node='atk_datasrc')
cov(r'^ATT&CK STIX \| object type \| (?!x-mitre-data-source )\S+ \| revoked/deprecated$', excluded='revoked or deprecated entry')
cov(r'^ATT&CK STIX \| object type \| (identity|marking-definition) \| active$', excluded=META)
cov(r'^ATT&CK STIX \| object type \| (x-mitre-collection|x-mitre-matrix) \| active$', excluded=PRES)
for k_, pat in (('a_sub', 'attack-pattern -subtechnique-of-> attack-pattern'), ('a_tac', None), ('a_mit', 'course-of-action -mitigates-> attack-pattern'),
                ('a_gt', 'intrusion-set -uses-> attack-pattern'), ('a_st', '(malware|tool) -uses-> attack-pattern'), ('a_ct', 'campaign -uses-> attack-pattern'),
                ('a_gs', 'intrusion-set -uses-> (malware|tool)'), ('a_cs', 'campaign -uses-> (malware|tool)'), ('a_cg', 'campaign -attributed-to-> intrusion-set'),
                ('a_det', 'x-mitre-detection-strategy -detects-> attack-pattern'), ('a_ast', 'attack-pattern -targets-> x-mitre-asset')):
    if pat: cov(rf'^ATT&CK STIX \| relationship \| {pat} \| active$', [k_], 'equal')
cov(r'^ATT&CK STIX \| relationship \| attack-pattern -revoked-by-> attack-pattern \| revoked-by$', ['a_rev'], 'equal')
cov(r'^ATT&CK STIX \| relationship \| intrusion-set -revoked-by-> intrusion-set \| revoked-by$', ['a_grev'], 'equal')
cov(r'^ATT&CK STIX \| relationship \| malware -revoked-by-> (malware|tool) \| revoked-by$', ['a_srev'], 'equal')
cov(r'^ATT&CK STIX \| relationship \| .* \| involves revoked/deprecated$', excluded=RETIRED)
cov(r'^ATT&CK STIX \| external_references with ID \| \S+ \| own ID \| \S+$', excluded=ID_)
cov(r'^ATT&CK STIX \| external_references with ID \| attack-pattern \| NIST Mobile Threat Catalogue \| active$', ['a_mtc'], 'equal')
cov(r'^ATT&CK STIX \| external_references with ID \| attack-pattern \| (NIST Mobile Threat Catalogue|capec) \| revoked/deprecated$', excluded=RETIRED + ' (all of ATT&CK\'s CAPEC references are in this group)')
cov(r'^ATT&CK STIX \| field \| attack-pattern \| kill_chain_phases \| active$', ['a_tac'], 'equal')
cov(r'^ATT&CK STIX \| field \| x-mitre-detection-strategy \| x_mitre_analytic_refs \| active$', ['a_dsan'], 'equal')
cov(r'^ATT&CK STIX \| field \| x-mitre-analytic \| x_mitre_log_source_references \| active$', ['a_andc'], 'equal')
cov(r'^ATT&CK STIX \| field \| \S+ \| \S+ \| revoked/deprecated$', excluded=RETIRED)
cov(r'^ATT&CK STIX \| field \| \S+ \| (created_by_ref|object_marking_refs|x_mitre_modified_by_ref) \| active$', excluded=META)
cov(r'^ATT&CK STIX \| field \| (x-mitre-collection \| x_mitre_contents|x-mitre-matrix \| tactic_refs) \| active$', excluded=PRES)
# --- D3FEND ---
cov(r'^D3FEND TTL \| entry \| class$', node='several D3FEND nodes and the D3FEND copies of ATT&CK, SPARTA, ATLAS, CWE entries')
cov(r'^D3FEND TTL \| entry \| individual/other$', node='named individuals; counted through the "instance of" edges')
cov(r'^D3FEND TTL \| entry \| property$', excluded='relation (property) definitions, not links between entries')
cov(r'^D3FEND TTL \| someValuesFrom restriction$', d3_rest, 'equal', X('restriction'))
cov(r'^D3FEND TTL \| rdfs:subClassOf named parent$', d3_sub, 'equal', X('sub-class of'))
cov(r'^D3FEND TTL \| individual typed by class$', d3_ins, 'equal', X('instance of'))
cov(r'^D3FEND TTL \| rdfs:seeAlso$', d3_see, 'equal', X('rdfs:seeAlso') + X('see also'))
cov(r'^D3FEND TTL \| rdfs:isDefinedBy$', d3_def, 'equal', X('rdfs:isDefinedBy') + X('defined by'))
cov(r'^D3FEND TTL \| owl:allValuesFrom$', excluded='one property-range axiom, not a link between entries')
cov(r'^D3FEND TTL \| statement \| :\S+ \| name$', d3_dir, 'equal', X('direct statement'))
cov(r'^D3FEND TTL \| statement \| :(attack-id|cwe-id|capec-id|d3fend-id) \| literal$', excluded=ID_ + ' (ID of the entry or of the catalog entry D3FEND copies)')
cov(r'^D3FEND TTL \| statement \| :(?!(attack-id|cwe-id|capec-id|d3fend-id|has-link) )\S+ \| literal$', excluded=ATTR + ' (text, labels, dates, display order)')
cov(r'^D3FEND TTL \| statement \| :has-link \| literal \| CAR analytic page$', ['d3_hl_car'], 'equal')
cov(r'^D3FEND TTL \| statement \| :has-link \| literal \| ATT&CK mitigation page$', ['d3_hl_mit'], 'equal')
cov(r'^D3FEND TTL \| statement \| :has-link \| literal \| CWE entry page$', ['d3_hl_cwe'], 'equal')
cov(r'^D3FEND TTL \| statement \| :has-link \| literal \| other web page$', excluded=CIT + ' (URL of the cited document)')
cov(r'^D3FEND TTL \| statement \| (rdfs:label|rdfs:comment|skos:\w+|dcterms:\w+|owl:deprecated) \| \S+$', excluded=ATTR)
cov(r'^D3FEND TTL \| statement \| rdf:type \| name$', d3_ins)
cov(r'^D3FEND TTL \| statement \| rdfs:subClassOf \| name$', d3_sub)
cov(r'^D3FEND TTL \| statement \| rdfs:subClassOf \| blank node$', d3_rest)
cov(r'^D3FEND TTL \| statement \| rdfs:seeAlso \| \S+$', d3_see)
cov(r'^D3FEND TTL \| statement \| rdfs:isDefinedBy \| \S+$', d3_def)
cov(r'^D3FEND TTL \| statement \| (rdfs:subPropertyOf|rdfs:domain|rdfs:range|owl:inverseOf|owl:propertyChainAxiom) \| \S+( node)?$', excluded='relation (property) definitions, not links between entries')
cov(r'^D3FEND TTL \| statement \| (owl:disjointWith|owl:members) \| \S+$', excluded='logical axiom about classes (disjointness), not a published link')
cov(r'^D3FEND TTL \| owl:inverseOf$', excluded='relation (property) definitions, not links between entries')
# --- SPACE-SHIELD ---
for typ, n_ in (('attack-pattern', 'ss_tech'), ('course-of-action', 'ss_mit'), ('x-mitre-tactic', 'ss_tactic')):
    cov(rf'^SPACE-SHIELD STIX \| object type \| {typ}$', node=n_)
cov(r'^SPACE-SHIELD STIX \| object type \| identity$', excluded=META)
cov(r'^SPACE-SHIELD STIX \| object type \| (x-mitre-collection|x-mitre-matrix)$', excluded=PRES)
cov(r'^SPACE-SHIELD STIX \| relationship \| course-of-action -mitigates-> attack-pattern$', ['ss_mit'], 'equal')
cov(r'^SPACE-SHIELD STIX \| relationship \| attack-pattern -subtechnique-of-> attack-pattern$', ['ss_sub'], 'equal')
cov(r'^SPACE-SHIELD STIX \| field \| attack-pattern \| kill_chain_phases$', ['ss_tac'], 'equal')
cov(r'^SPACE-SHIELD STIX \| external_references with ID \| \S+ \| mitre-attack$', excluded=ID_ + ' (SPACE-SHIELD uses the source name "mitre-attack" for its own IDs)')
cov(r'^SPACE-SHIELD STIX \| field \| \S+ \| (created_by_ref|x_mitre_modified_by_ref)$', excluded=META)
cov(r'^SPACE-SHIELD STIX \| field \| (x-mitre-collection \| x_mitre_contents|x-mitre-matrix \| tactic_refs)$', excluded=PRES)
cov(r'^SPACE-SHIELD STIX \| text citation of ATT&CK \| \S+$', excluded='"(Citation: MITRE ATT&CK)" credits ATT&CK as a source of the text; it names no ATT&CK entry')
# --- EMB3D ---
for typ, n_ in (('vulnerability', 'emb_thr'), ('course-of-action', 'emb_mit'), ('x-mitre-emb3d-property', 'emb_prop')):
    cov(rf'^EMB3D STIX \| object type \| {typ}$', node=n_)
cov(r'^EMB3D STIX \| object type \| identity$', excluded=META)
cov(r'^EMB3D STIX \| relationship \| course-of-action -mitigates-> vulnerability$', ['em_mit'], 'equal')
cov(r'^EMB3D STIX \| relationship \| x-mitre-emb3d-property -relates-to-> vulnerability$', ['em_pt'], 'equal')
cov(r'^EMB3D STIX \| relationship \| x-mitre-emb3d-property -subproperty-of-> x-mitre-emb3d-property$', ['em_pp'], 'equal')
cov(r'^EMB3D STIX \| text field \| vulnerability \| x_mitre_emb3d_threat_evidence \| ATT&CK technique link$', ['em_atk'], 'equal')
cov(r'^EMB3D STIX \| text field \| vulnerability \| x_mitre_emb3d_threat_CWEs \| CWE ID$', ['em_cwe'], 'equal')
cov(r'^EMB3D STIX \| text field \| vulnerability \| (x_mitre_emb3d_threat_CVEs|x_mitre_emb3d_threat_evidence) \| CVE ID$', ['em_cve'], 'equal')
cov(r'^EMB3D STIX \| text field \| course-of-action \| x_mitre_emb3d_mitigation_IEC_62443_mappings \| IEC 62443 item$', ['em_iec'], 'equal')
cov(r'^EMB3D STIX \| text field \| course-of-action \| x_mitre_emb3d_mitigation_references \| CVE ID$', excluded=CIT + ' (mitigation reference list)')
cov(r'^EMB3D STIX \| text field \| course-of-action \| x_mitre_emb3d_mitigation_references \| ATT&CK mitigation link$', ['em_mref'], 'equal')
cov(r'^EMB3D STIX \| text field \| vulnerability \| x_mitre_emb3d_threat_evidence \| ATT&CK software link$', ['em_soft'], 'equal')
cov(r'^EMB3D STIX \| text field \| vulnerability \| x_mitre_emb3d_threat_evidence \| ATT&CK campaign link$', ['em_camp'], 'equal')
# --- CAPEC ---
cov(r'^CAPEC STIX \| object type \| attack-pattern \| active$', node='capec')
cov(r'^CAPEC STIX \| object type \| course-of-action \| active$', node='capec_mit')
cov(r'^CAPEC STIX \| object type \| \S+ \| deprecated$', excluded='deprecated entry')
cov(r'^CAPEC STIX \| object type \| (identity|marking-definition) \| active$', excluded=META)
cov(r'^CAPEC STIX \| relationship \| mitigates$', ['ca_mit'], 'equal')
cov(r'^CAPEC STIX \| external_references with ID \| attack-pattern \| cwe \| active$', ['ca_cwe'], 'equal')
cov(r'^CAPEC STIX \| external_references with ID \| attack-pattern \| ATTACK \| active$', ['ca_atk'], 'equal')
cov(r'^CAPEC STIX \| external_references with ID \| attack-pattern \| WASC \| active$', ['ca_wasc'], 'equal')
cov(r'^CAPEC STIX \| external_references with ID \| attack-pattern \| capec \| \S+$', excluded=ID_)
cov(r'^CAPEC STIX \| external_references with ID \| attack-pattern \| reference_from_CAPEC \| \S+$', excluded=CIT)
cov(r'^CAPEC STIX \| field \| attack-pattern \| x_capec_(child_of|can_precede|peer_of)_refs \| active$', ['ca_int'], 'equal')
cov(r'^CAPEC STIX \| field \| attack-pattern \| x_capec_(parent_of|can_follow)_refs \| active$', ['ca_int'])
cov(r'^CAPEC STIX \| field \| \S+ \| object_marking_refs \| \S+$', excluded=META)
# --- CWE ---
cov(r'^CWE XML \| Weakness \| Related_Weakness \| \S+ \| active$', ['cw_cwe'], 'equal')
cov(r'^CWE XML \| Weakness \| Related_Attack_Pattern \| active$', ['cw_capec'], 'equal')
cov(r'^CWE XML \| Weakness \| Observed_Example \| active$', ['cw_cve'], 'equal')
cov(r'^CWE XML \| Weakness \| Taxonomy_Mapping \| ISA/IEC 62443 \| active$', ['cw_iec'], 'equal')
cov(r'^CWE XML \| Weakness \| Taxonomy_Mapping \| WASC \| active$', ['cw_wasc'], 'equal')
cov(r'^CWE XML \| Weakness \| Taxonomy_Mapping \| (?!ISA/IEC 62443 \||WASC \|).+ \| active$', ['cw_tax'], 'equal')
cov(r'^CWE XML \| Weakness \| Suggestion \| active$', ['cw_sugg'], 'equal')
cov(r'^CWE XML \| View \| Has_Member \| active$', ['cw_view'], 'equal')
cov(r'^CWE XML \| Grouping \| Has_Member \| active$', ['cw_grp'], 'equal')
cov(r'^CWE XML \| Grouping \| Taxonomy_Mapping \| WASC \| active$', ['cw_gwasc'], 'equal')
cov(r'^CWE XML \| Grouping \| Taxonomy_Mapping \| (?!WASC \|).+ \| active$', ['cw_gtax'], 'equal')
cov(r'^CWE XML \| \S+ \| .+ \| deprecated$', excluded='link on a deprecated entry')
cov(r'^CWE XML \| \S+ \| Reference \(citation\) \| active$', excluded=CIT)
cov(r'^CWE XML \| \S+ \| ID inside text \| active$', excluded=TEXT + '; an ID written inside a description or note')
cov(r'^CWE XML \| Weakness \| Reference to a D3FEND technique page \| active$', ['cw_ref_d3t'], 'equal')
cov(r'^CWE XML \| Weakness \| Reference to a D3FEND artifact page \| active$', ['cw_ref_d3a'], 'equal')
cov(r'^CWE XML \| Weakness \| Reference to an ATLAS technique page \| active$', ['cw_ref_atlas'], 'equal')
cov(r'^ATT&CK STIX \| labels \| course-of-action \| IEC 62443 requirement \| active$', ['a_miec'], 'equal')
cov(r'^ATT&CK STIX \| labels \| course-of-action \| NIST 800-53 control \| active$', ['a_mnist'], 'equal')
cov(r'^CWE XML \| Weakness \| other ID attribute Weakness\.ID \| active$', node='cwe')
cov(r'^CWE XML \| Grouping \| other ID attribute Grouping\.ID \| active$', node='cwe_group')
cov(r'^CWE XML \| View \| other ID attribute View\.ID \| active$', node='cwe_view')
cov(r'^CWE XML \| (Weakness \| other ID attribute (Demonstrative_Example|Detection_Method|Mitigation)\.\w+|External_Reference \| other ID attribute External_Reference\.Reference_ID) \| active$',
    excluded='numbering of an entry\'s own examples, detection methods, mitigations or of the reference list')
# --- IDs or KB links written inside free-text fields, and references without an ID (all STIX sources) ---
MENTION = 'an ID or KB web link written inside a free-text field (description, example, guidance); not a structured link'
cov(r'^(ATT&CK|CAPEC|EMB3D|SPACE-SHIELD) STIX \| ID or KB link inside field \| \S+ \| (description|x_capec_\w+|x_mitre_mutable_elements) \| \S+$', excluded=MENTION)
cov(r'^SPARTA STIX \| ID or KB link inside field \| \S+ \| \S+$', excluded=MENTION)
cov(r'^ATT&CK STIX \| ID or KB link inside field \| \S+ \| (aliases|x_mitre_aliases) \| \S+$', excluded='alias name that only looks like an ID')
cov(r'^(ATT&CK|CAPEC|SPACE-SHIELD) STIX \| external_references without ID \| \S+ \| \S+$', excluded=CIT)
# --- CTID ---
cov(r'^CTID \| nist_800_53.* \| mitigates$', ['ct_nist'], 'equal')
cov(r'^CTID \| nist_800_53.* \| None$', excluded='marked "non_mappable" by CTID')
cov(r'^CTID \| kev.* \| \S+$', ['ct_kev'], 'equal')

# ======================= write =======================
if __name__ == '__main__':
    kbs = [{'id': i, 'name': n, 'version': v, 'version_basis': b} for i, n, v, b in KB]
    nodes = [{'id': i, 'kb': k, 'label': l, 'count': c, 'note': nt} for i, k, l, c, nt in N]
    used_kb = {n['kb'] for n in nodes}
    assert used_kb <= {k['id'] for k in kbs}
    excluded = [
        {'item': 'MITRE FiGHT', 'reason': 'no in-scope knowledge base links to it; it only links out to ATT&CK'},
        {'item': 'D3FEND defensive technique ↔ ATT&CK technique', 'reason': 'D3FEND infers it through shared artifacts; no direct published link'},
        {'item': 'Links from boundary nodes to further knowledge bases', 'reason': 'scope rule 5'},
        {'item': 'D3FEND statements excluded from edges, with counts', 'reason': '; '.join(f'{k}: {v}' for k, v in sorted(d3_excl.items()) if v)},
    ]
    g = {'meta': {'title': 'Official mappings starting from SPARTA', 'built_utc': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                  'scope_rule': __doc__.split('Scope rule')[1].split('Completeness:')[0].strip(),
                  'granularity': 'node = kind of entry in a knowledge base; edge = published link between two kinds; count = link instances in the source files',
                  'inputs': 'M0_inputs/ (see M0_inputs/manifest.json)'},
         'knowledge_bases': kbs, 'publishers': [{'name': p, 'what_and_version': w} for p, w in PUBLISHERS],
         'nodes': nodes, 'edges': edges, 'excluded': excluded, 'coverage_rules': C}
    OUT.write_text(json.dumps(g, ensure_ascii=False, indent=2))
    print(json.dumps({'kbs': len(used_kb), 'nodes': len(nodes), 'edges': len(edges), 'coverage_rules': len(C)}))
