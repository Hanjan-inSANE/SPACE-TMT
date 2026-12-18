"""Independent inventory of every link-bearing element in every source file used by the mapping graph.

Used by scripts/m3_verify_mapping_graph.py to prove the graph has no gaps:
each inventory key must be declared in sparta_mapping_graph.json, either as covered by an edge or as excluded with a reason.
This file does NOT import or reuse the graph builder; it parses the sources on its own.

Key format: "<source> | <kind> | <detail>"; value: number of link instances found (no de-duplication).
"""
import gzip, json, re, zipfile, collections
import xml.etree.ElementTree as ET
from pathlib import Path

M0 = Path(__file__).resolve().parents[1] / 'M0_inputs'
TECH = re.compile(r'^(REC|RD|IA|EX|PER|DE|LM|EXF|IMP)-\d{4}(\.\d{2})?$')

IDMENTION = re.compile(r'\b(?:T\d{4}(?:\.\d{3})?|TA\d{4}|CAPEC-\d+|CWE-\d+|CVE-\d{4}-\d+|D3-[A-Z]+|AML\.TA?\d{4}|TID-\d+|MID-\d+|PID-\d+|CM\d{4}|SV-[A-Z]+-\d+|'
                       r'(?:REC|RD|IA|EX|PER|DE|LM|EXF|IMP)-\d{4})\b|(?:attack|capec|cwe|d3fend|emb3d|atlas)\.mitre\.org/|sparta\.aerospace\.org/')

def mentions(inv, src, objs, status, skip=()):
    """Every field not inventoried elsewhere that names another entry or links to a KB web page (free text included)."""
    for o in objs:
        if o['type'] == 'relationship': continue
        for k, v in o.items():
            if k in skip or k in ('id', 'type', 'name', 'external_references') or k.endswith(('_ref', '_refs')): continue
            n = len(IDMENTION.findall(json.dumps(v, ensure_ascii=False)))
            if n: inv[f'{src} | ID or KB link inside field | {o["type"]} | {k} | {status(o)}'] += n
        for e in o.get('external_references', []):
            if not e.get('external_id'):
                inv[f'{src} | external_references without ID | {o["type"]} | {status(o)}'] += 1

def inventory():
    inv = collections.Counter()

    # ---- SPARTA STIX ----
    sp = json.load(open(M0 / 'sparta' / 'sparta_data_v4.0.1.json'))['objects']; by = {o['id']: o for o in sp}
    def cat(o):
        i = o.get('x_mitre_id') or ''
        if o['type'] == 'attack-pattern':
            return 'technique' if TECH.match(i) else ('space-threat' if i.startswith('SV-') else 'attack-pattern-other')
        if o['type'] == 'course-of-action':
            if re.fullmatch(r'CM\d{4}', i): return 'countermeasure'
            if any(e.get('source_name') == 'D3FEND' for e in o.get('external_references', [])): return 'd3fend-technique-copy'
            return 'course-of-action-other'
        return o['type']
    for o in sp:
        inv[f'SPARTA STIX | object type | {cat(o)}'] += 1
        if o['type'] == 'relationship':
            inv[f'SPARTA STIX | relationship | {cat(by[o["source_ref"]])} -{o["relationship_type"]}-> {cat(by[o["target_ref"]])}'] += 1
            continue
        for e in o.get('external_references', []):
            sn, u = e.get('source_name', ''), e.get('url') or ''
            if sn == 'sparta':
                m = re.match(r'https://sparta\.aerospace\.org/([a-z\-]+(?:/[a-z\-]+)?)', u)
                path = m.group(1) if m else 'no-url'
                if path in ('technique', 'countermeasures') and (e.get('external_id') == o.get('x_mitre_id') or re.search(r'/technique/', u)):
                    path = 'own page'
                kind = f'sparta url /{path}'
            elif sn in ('aerospace_threats', 'mitre_emb3d', 'capec-mitre', 'csf_2.0', 'D3FEND'):
                kind = sn
            elif ('attack.mitre.org' in u or 'attack.mitre.org' in sn) and cat(o) == 'countermeasure':
                kind = {'mitigations': 'ATT&CK mitigation page', 'datasources': 'ATT&CK data source page', 'techniques': 'ATT&CK technique page'}.get(
                    (re.search(r'attack\.mitre\.org/(\w+)/', u + sn + '/') or [None, 'other'])[1], 'ATT&CK URL')
            elif 'attack.mitre.org' in u or 'attack.mitre.org' in sn:
                kind = 'ATT&CK URL'
            elif sn.startswith('Derived from ESA SPACE-SHIELD'):
                kind = 'derived-from SPACE-SHIELD note'
            else:
                kind = 'citation (other source_name)'
            inv[f'SPARTA STIX | external_references | {cat(o)} | {kind}'] += 1
        for k, v in o.items():
            if k.startswith('x_') or k in ('kill_chain_phases', 'pattern'):
                n = len(v) if isinstance(v, list) else 1
                inv[f'SPARTA STIX | field | {cat(o)} | {k}'] += n
        for k, v in o.items():   # every other field that names an entry (free text)
            if k.startswith('x_') or k in ('kill_chain_phases', 'pattern', 'id', 'type', 'name', 'external_references') or k.endswith(('_ref', '_refs')): continue
            n = len(IDMENTION.findall(json.dumps(v, ensure_ascii=False)))
            if n: inv[f'SPARTA STIX | ID or KB link inside field | {cat(o)} | {k}'] += n

    # ---- SPARTA site pages (sections with links) ----
    for fname, sect in (('sparta_related_raw_v4.0.1.json.gz', 'techniques'),):
        d = json.load(gzip.open(M0 / 'sparta' / fname))[sect]
        for t, secs in d.items():
            for s, l in secs.items():
                inv[f'SPARTA site [technique sections file] | technique page | {s}'] += len(l or [])
    cmd = json.load(gzip.open(M0 / 'sparta' / 'sparta_countermeasure_sections_v4.0.1.json.gz'))['countermeasures']
    for c, secs in cmd.items():
        for s, l in secs.items():
            inv[f'SPARTA site [countermeasure sections file] | countermeasure page | {s}'] += len(l or [])
    site = json.load(gzip.open(M0 / 'sparta' / 'sparta_site_sections_v4.0.1.json.gz'))
    for ptype, pages in site['pages'].items():
        for pid, secs in pages.items():
            for s, l in secs.items():
                inv[f'SPARTA site [all page types file] | {ptype} page | {s}'] += len(l)
    for ptype, info in site['headings'].items():
        for h in info['headings']:
            inv[f'SPARTA site [all page types file] | {ptype} page heading | {h}'] += 1
    # ---- SPARTA site data not in STIX (2026-11-28): every list field of every subsystem node; every hyperlink on the extra pages ----
    scd = json.load(gzip.open(M0 / 'sparta' / 'sparta_sc_decomp_v4.0.1.json.gz'))
    for n in scd['nodes']:
        inv['SPARTA site [sc-decomp file] | subsystem node'] += 1
        if '_' in n['num']: inv['SPARTA site [sc-decomp file] | subsystem node | parent node (from node number)'] += 1
        for k, v in n.items():
            if isinstance(v, list): inv[f'SPARTA site [sc-decomp file] | subsystem node | list field {k}'] += len(v)
    rpg = json.load(gzip.open(M0 / 'sparta' / 'sparta_related_pages_v4.0.1.json.gz'))['pages']
    def hkind(h):
        for pat, name in ((r'^/countermeasures/CM\d{4}/?$', 'countermeasure page'), (r'^/technique/', 'technique page'),
                          (r'^/related-work/threats/SV-', 'space threat page'), (r'^/countermeasures/references/', 'NIST control page'),
                          (r'^https?://', 'external web page')):
            if re.search(pat, h): return name
        return 'other site page'
    for page, d in rpg.items():
        for ti, t in enumerate(d['tables']):
            where = 'first table' if ti == 0 else 'other tables'
            for ri, r in enumerate(t['rows']):
                for c in r:
                    for h in c['hrefs']: inv[f'SPARTA site [related pages file] | {page} | {where} | link to {hkind(h)}'] += 1
                if page.endswith('control-tailoring') and ri > 0:
                    for b, c in (('MIN', r[-2]), ('CNSS', r[-1])): inv[f'SPARTA site [related pages file] | {page} | {b} column | {c["text"].strip()}'] += 1
    # ---- every table of every SPARTA entry page (crawl of 2026-11-28) ----
    pt = json.load(gzip.open(M0 / 'sparta' / 'sparta_page_tables_v4.0.1.json.gz'))['pages']
    for page, d in pt.items():
        for sec, x in d['sections'].items():
            inv[f'SPARTA site [page tables file] | {d["type"]} page | {sec}'] += len(x['ids'])
            if x['no_link_rows']: inv[f'SPARTA site [page tables file] | {d["type"]} page | {sec} | rows without an entry link'] += len(x['no_link_rows'])
    # ---- SPARTA Requirements download and VTR-2026-00702 Attachment 1 (xlsx files) ----
    import openpyxl
    rows = list(openpyxl.load_workbook(M0 / 'sparta' / 'SPARTA-Requirements_v4.0.1.xlsx', read_only=True).worksheets[0].iter_rows(values_only=True))
    for r in rows[1:]:
        if not r[0]: continue
        inv['SPARTA requirements download [xlsx] | requirement row'] += 1
        for h, c in zip(rows[0][1:], r[1:]):
            if not c: continue
            n = len([x for x in str(c).split(',') if x.strip()]) if h in ('Relevant Space Threats', 'NIST 800-53 Rev5 Controls') else 1
            inv[f'SPARTA requirements download [xlsx] | column {h}'] += n
    wb = openpyxl.load_workbook(M0 / 'sparta' / 'VTR-2026-00702_RevA_Attachment1_Combined.xlsx', read_only=True)
    V = 'VTR-2026-00702 Attachment 1 [xlsx]'
    for ws in wb.worksheets:
        rs = list(ws.iter_rows(values_only=True))
        if ws.title == 'COVER': inv[f'{V} | COVER'] += 1; continue
        if ws.title == 'Attachment1_App_C_Tbl_3':
            for r in rs[2:]:
                if r[0]: inv[f'{V} | App C Table 3 | mission area rows'] += 1
                if r[1]: inv[f'{V} | App C Table 3 | function group rows'] += 1
                if r[3]: inv[f'{V} | App C Table 3 | function rows'] += 1
                inv[f'{V} | App C Table 3 | Representative MITRE ATT&CK Techniques | ATT&CK IDs'] += len(re.findall(r'\bT\d{4}(?:\.\d{3})?\b', str(r[4] or '')))
                inv[f'{V} | App C Table 3 | sub-layer columns | ATT&CK IDs'] += sum(len(re.findall(r'\bT\d{4}(?:\.\d{3})?\b', str(c or ''))) for c in r[5:])
            continue
        name = {'App_A_Tbl_1': 'App A Table 1 | sub-layer rows', 'App_B_Tbl_2': 'App B Table 2 | sub-layer rows', 'App_D_viasat': 'App D Viasat | rows'}[ws.title]
        inv[f'{V} | {name}'] += sum(1 for r in rs[1:] if r and r[0])
    niso = json.load(gzip.open(M0 / 'sparta' / 'sparta_nist_iso_all_v4.0.1.json.gz'))['controls']
    inv['SPARTA site [NIST-ISO file] | nist_control page | ISO 27001'] += sum(len(v or []) for v in niso.values())

    # ---- ATT&CK ----
    z = zipfile.ZipFile(M0 / 'attack' / 'enterprise-attack-20.1.json.zip')
    for dom, b in (('Enterprise', json.load(z.open(z.namelist()[0]))), ('ICS', json.load(open(M0 / 'attack' / 'ics-attack-20.1.json'))),
                   ('Mobile', json.load(open(M0 / 'attack' / 'mobile-attack-20.1.json')))):
        by = {o['id']: o for o in b['objects']}
        act = lambda o: not o.get('revoked') and not o.get('x_mitre_deprecated')
        for o in b['objects']:
            if o['type'] == 'relationship':
                s, t = by.get(o['source_ref']), by.get(o['target_ref'])
                st = 'active' if (act(o) and s and t and act(s) and act(t)) else 'involves revoked/deprecated'
                if o['relationship_type'] == 'revoked-by': st = 'revoked-by'
                inv[f'ATT&CK STIX | relationship | {s["type"] if s else "?"} -{o["relationship_type"]}-> {t["type"] if t else "?"} | {st}'] += 1
                continue
            inv[f'ATT&CK STIX | object type | {o["type"]} | {"active" if act(o) else "revoked/deprecated"}'] += 1
            for e in o.get('external_references', []):
                if e.get('external_id'):
                    own = e.get('source_name') in ('mitre-attack', 'mitre-ics-attack', 'mitre-mobile-attack')
                    inv[f'ATT&CK STIX | external_references with ID | {o["type"]} | {"own ID" if own else e.get("source_name")} | {"active" if act(o) else "revoked/deprecated"}'] += 1
            for l in o.get('labels', []):   # labels: ICS mitigations name IEC 62443 requirements and NIST 800-53 controls
                if re.match(r'^IEC 62443', l): inv[f'ATT&CK STIX | labels | {o["type"]} | IEC 62443 requirement | {"active" if act(o) else "revoked/deprecated"}'] += 1
                elif re.match(r'^NIST SP 800-53', l): inv[f'ATT&CK STIX | labels | {o["type"]} | NIST 800-53 control | {"active" if act(o) else "revoked/deprecated"}'] += len([c for c in l.split(' - ', 1)[1].split(';') if c.strip()])
                else: inv[f'ATT&CK STIX | labels | {o["type"]} | other label | {"active" if act(o) else "revoked/deprecated"}'] += 1
            for k, v in o.items():
                if k.endswith('_ref') or k.endswith('_refs') or k in ('kill_chain_phases', 'x_mitre_log_source_references', 'tactic_refs', 'x_mitre_contents'):
                    inv[f'ATT&CK STIX | field | {o["type"]} | {k} | {"active" if act(o) else "revoked/deprecated"}'] += len(v) if isinstance(v, list) else 1
        mentions(inv, 'ATT&CK STIX', b['objects'], lambda o: 'active' if act(o) else 'revoked/deprecated',
                 skip=('kill_chain_phases', 'x_mitre_log_source_references', 'x_mitre_contents'))

    # ---- D3FEND ontology (own Turtle scanner; the graph builder uses rdflib) ----
    ttl = (M0 / 'd3fend' / 'd3fend-protege.ttl').read_text()
    def split_top(text, seps):
        """split at any char in seps when it is outside [], quotes, <IRI> and followed by whitespace"""
        out, cur, depth, q, triple, iri, i = [], [], 0, False, False, False, 0
        while i < len(text):
            c = text[i]
            if q:
                cur.append(c)
                if c == '\\': cur.append(text[i + 1]); i += 1
                elif triple and text.startswith('"""', i): cur.append('""'); i += 2; q = False
                elif not triple and c == '"': q = False
            elif iri:
                cur.append(c); iri = c != '>'
            elif text.startswith('"""', i): q, triple = True, True; cur.append('"""'); i += 2
            elif c == '"': q, triple = True, False; cur.append(c)
            elif c == '<': iri = True; cur.append(c)
            elif c == '#' and (not cur or cur[-1] in ' \n'):
                j = text.find('\n', i); i = len(text) if j < 0 else j; continue
            elif c in '[(': depth += 1; cur.append(c)
            elif c in '])': depth -= 1; cur.append(c)
            elif c in seps and depth == 0 and (i + 1 == len(text) or text[i + 1] in ' \n\t'):
                out.append(''.join(cur).strip()); cur = []
            else: cur.append(c)
            i += 1
        if ''.join(cur).strip(): out.append(''.join(cur).strip())
        return [x for x in out if x]
    segments = lambda stmt: split_top(stmt, ';')
    values = lambda seg: split_top(seg.replace(',', ', '), ',')
    blocks = split_top(ttl, '.')
    for b in blocks:
        if b.startswith(('@', '#')) or not b.strip(): continue
        segs = segments(b)
        if not segs: continue
        first = segs[0].split(None, 2)
        if len(first) < 3 or first[1] != 'a':
            continue
        head = first[2]; segs = ['rdf:type ' + head] + segs[1:]
        ent = 'class' if 'owl:Class' in head else ('property' if 'Property' in head else 'individual/other')
        inv[f'D3FEND TTL | entry | {ent}'] += 1
        inv['D3FEND TTL | someValuesFrom restriction'] += b.count('owl:someValuesFrom')
        for r in ('owl:allValuesFrom', 'owl:hasValue', 'owl:onClass', 'owl:equivalentClass', 'owl:inverseOf'):
            inv[f'D3FEND TTL | {r}'] += b.count(r)
        for seg in segs:
            pred, _, rest = seg.partition(' ')
            vs = values(rest)
            for v in vs:   # every statement, by predicate and value type
                vt = ('blank node' if v.startswith('[') else 'list' if v.startswith('(') else
                      'literal' if v.startswith('"') or re.match(r'^-?\d', v) or v in ('true', 'false') else 'name')
                if pred == ':has-link' and vt == 'literal':   # a reference record's URL: catalog entry page or other document
                    hk = ('CAR analytic page' if re.search(r'car\.mitre\.org/analytics/CAR-', v) else 'ATT&CK mitigation page' if re.search(r'attack\.mitre\.org/mitigations/M\d', v)
                          else 'CWE entry page' if re.search(r'cwe\.mitre\.org/data/definitions/\d', v) else 'other web page')
                    inv[f'D3FEND TTL | statement | {pred} | {vt} | {hk}'] += 1; continue
                inv[f'D3FEND TTL | statement | {pred} | {vt}'] += 1
            if pred in ('rdfs:seeAlso', 'rdfs:isDefinedBy'): inv[f'D3FEND TTL | {pred}'] += len(vs)
            if pred == 'rdfs:subClassOf' and ent == 'class':
                inv['D3FEND TTL | rdfs:subClassOf named parent'] += len([v for v in vs if not v.startswith('[')])
            if pred == 'rdf:type' and 'owl:NamedIndividual' in head:
                inv['D3FEND TTL | individual typed by class'] += len([v for v in vs if v not in ('owl:NamedIndividual', 'owl:Class')])

    # ---- SPACE-SHIELD ----
    ss = json.load(open(M0 / 'spaceshield' / 'space-attack.json'))['objects']; by = {o['id']: o for o in ss}
    for o in ss:
        if o['type'] == 'relationship':
            inv[f'SPACE-SHIELD STIX | relationship | {by[o["source_ref"]]["type"]} -{o["relationship_type"]}-> {by[o["target_ref"]]["type"]}'] += 1; continue
        inv[f'SPACE-SHIELD STIX | object type | {o["type"]}'] += 1
        for e in o.get('external_references', []):
            if e.get('external_id'):
                inv[f'SPACE-SHIELD STIX | external_references with ID | {o["type"]} | {e.get("source_name")}'] += 1
        if '(Citation: MITRE ATT&CK)' in (o.get('description') or ''):
            inv[f'SPACE-SHIELD STIX | text citation of ATT&CK | {o["type"]}'] += 1
        for k, v in o.items():
            if k.endswith('_ref') or k.endswith('_refs') or k in ('kill_chain_phases', 'tactic_refs', 'x_mitre_contents'):
                inv[f'SPACE-SHIELD STIX | field | {o["type"]} | {k}'] += len(v) if isinstance(v, list) else 1
    mentions(inv, 'SPACE-SHIELD STIX', ss, lambda o: 'active', skip=('kill_chain_phases', 'x_mitre_contents'))

    # ---- EMB3D ----
    em = json.load(open(M0 / 'emb3d' / 'emb3d-stix-2.0.1.json'))['objects']; by = {o['id']: o for o in em}
    for o in em:
        if o['type'] == 'relationship':
            inv[f'EMB3D STIX | relationship | {by[o["source_ref"]]["type"]} -{o["relationship_type"]}-> {by[o["target_ref"]]["type"]}'] += 1; continue
        inv[f'EMB3D STIX | object type | {o["type"]}'] += 1
        for k, v in o.items():
            if not isinstance(v, str): continue
            for name, pat in (('ATT&CK technique link', r'attack\.mitre\.org/techniques/T\d{4}(?:/\d{3})?'), ('CWE ID', r'CWE[- ]?\d+'),
                              ('ATT&CK software link', r'attack\.mitre\.org/software/S\d{4}'), ('ATT&CK campaign link', r'attack\.mitre\.org/campaigns/C\d{4}'),
                              ('ATT&CK mitigation link', r'attack\.mitre\.org/mitigations/M\d{4}'),
                              ('CVE ID', r'CVE-\d{4}-\d+')):
                n = len(re.findall(pat, re.sub(r'\]\([^)]*\)', ']', v) if name == 'CVE ID' else v))   # markdown link: CVE counted in its label only
                if n: inv[f'EMB3D STIX | text field | {o["type"]} | {k} | {name}'] += n
            if k == 'x_mitre_emb3d_mitigation_IEC_62443_mappings':
                inv[f'EMB3D STIX | text field | {o["type"]} | {k} | IEC 62443 item'] += len([l for l in v.splitlines() if l.strip() and not re.match(r'^-?\s*none\b', l.strip(), re.I)])
    mentions(inv, 'EMB3D STIX', em, lambda o: 'active',
             skip=('x_mitre_emb3d_threat_evidence', 'x_mitre_emb3d_threat_CWEs', 'x_mitre_emb3d_threat_CVEs', 'x_mitre_emb3d_mitigation_IEC_62443_mappings',
                   'x_mitre_emb3d_mitigation_references', 'x_mitre_emb3d_threat_id', 'x_mitre_emb3d_mitigation_id', 'x_mitre_emb3d_property_id'))

    # ---- CAPEC ----
    ca = json.load(open(M0 / 'capec' / 'stix-capec.json'))['objects']
    for o in ca:
        if o['type'] == 'relationship':
            inv[f'CAPEC STIX | relationship | {o["relationship_type"]}'] += 1; continue
        st = 'active' if (not o.get('revoked') and o.get('x_capec_status') != 'Deprecated') else 'deprecated'
        inv[f'CAPEC STIX | object type | {o["type"]} | {st}'] += 1
        for e in o.get('external_references', []):
            if e.get('external_id'):
                inv[f'CAPEC STIX | external_references with ID | {o["type"]} | {e.get("source_name")} | {st}'] += 1
        for k, v in o.items():
            if k.endswith('_refs'):
                inv[f'CAPEC STIX | field | {o["type"]} | {k} | {st}'] += len(v)
    mentions(inv, 'CAPEC STIX', ca, lambda o: 'active' if (not o.get('revoked') and o.get('x_capec_status') != 'Deprecated') else 'deprecated')

    # ---- CWE ----
    zc = zipfile.ZipFile(M0 / 'cwe' / 'cwec_latest.xml.zip'); root = ET.fromstring(zc.open(zc.namelist()[0]).read())
    ns = root.tag.split('}')[0] + '}'
    # every element of every entry that can carry a link, by entry type (CWE 5.0: Weaknesses, Groupings, Views, External_References)
    T = lambda e: e.tag.replace(ns, '')
    TEXTID = re.compile(r'\b(?:CWE|CAPEC|CVE)-\d+|\bD3-[A-Z]+\b')
    XREF = {r.get('Reference_ID'): (r.findtext(ns + 'URL') or '') for r in root.iter(ns + 'External_Reference')}
    for sec in root:
        for ent in sec:
            et = T(ent); st = 'deprecated' if ent.get('Status') == 'Deprecated' else 'active'
            inner = {id(x) for oe in ent.iter(ns + 'Observed_Example') for x in oe.iter()}   # CVE reference/link inside an observed example
            for el in ent.iter():
                tg = T(el)
                if tg == 'Related_Weakness': inv[f'CWE XML | {et} | Related_Weakness | {el.get("Nature")} | {st}'] += 1
                elif tg == 'Taxonomy_Mapping': inv[f'CWE XML | {et} | Taxonomy_Mapping | {el.get("Taxonomy_Name")} | {st}'] += 1
                elif tg in ('Related_Attack_Pattern', 'Observed_Example', 'Has_Member', 'Suggestion'): inv[f'CWE XML | {et} | {tg} | {st}'] += 1
                elif tg == 'Reference' and el.get('External_Reference_ID'):
                    u = XREF.get(el.get('External_Reference_ID'), '')
                    rk = ('Reference to a D3FEND technique page' if 'd3fend.mitre.org/technique/' in u else 'Reference to a D3FEND artifact page' if 'd3fend.mitre.org/dao/artifact/' in u
                          else 'Reference to an ATLAS technique page' if 'atlas.mitre.org/techniques/' in u else 'Reference (citation)')
                    inv[f'CWE XML | {et} | {rk} | {st}'] += 1
                elif id(el) in inner: continue
                else:
                    for a_ in el.attrib:
                        if a_.endswith('_ID') or a_ == 'ID': inv[f'CWE XML | {et} | other ID attribute {tg}.{a_} | {st}'] += 1
                    n = len(TEXTID.findall(el.text or ''))
                    if n: inv[f'CWE XML | {et} | ID inside text | {st}'] += n

    # ---- CTID ----
    for f in ('nist_800_53-rev5_attack-16.1-enterprise.json', 'kev-07.28.2025_attack-16.1-enterprise.json'):
        for o in json.load(open(M0 / 'ctid_mappings' / f))['mapping_objects']:
            inv[f'CTID | {f} | {o.get("mapping_type")}'] += 1
    return {k: v for k, v in inv.items() if v}

if __name__ == '__main__':
    inv = inventory()
    for k in sorted(inv): print(f'{inv[k]:>7}  {k}')
    print(len(inv), 'keys')
