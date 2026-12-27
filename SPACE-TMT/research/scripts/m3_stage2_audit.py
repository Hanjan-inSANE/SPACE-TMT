"""Audit of stage 2 (M3_elements/field.tsv, link_stage2.tsv) against the received files. Shares no code with
m3_stage2_build.py nor with m3_asset_candidates.py: reads CWE, CAPEC and D3FEND again, rebuilds every field row and every
stage-2 link, and compares.
The same-name links (S2C) are rebuilt from element.tsv (names, types, statuses; element.tsv itself is checked against the
sources by m3_elements_audit.py); the definition links (S2E) from scripts/m3_asset_match.tsv, with every quoted fragment
looked up in the definitions read again here (D3FEND with a scanner of our own, ATT&CK, SPARTA, the AEROGND table read
from the workbook's XML without openpyxl, A38 from uas_item.tsv); the carried links (S2D) from the published links in
link.tsv, the same-name links, the exactMatch definition links and CWE's Mapping_Fit (read from the CWE file with a parser
of our own).
Writes M3_elements/stage2_audit.json (LF). Run: python -I -X utf8 scripts/m3_stage2_audit.py
"""
import collections
import csv
import gzip
import html
import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET
import zipfile

sys.dont_write_bytecode = True
ROOT = pathlib.Path(__file__).resolve().parents[1]
M0, TB = ROOT / 'M0_inputs', ROOT / 'M3_elements'
csv.field_size_limit(10 ** 9)
rows_of = lambda p: list(csv.DictReader(p.open(encoding='utf-8', newline=''), delimiter='\t'))
EL = {r['element_id']: r for r in rows_of(TB / 'element.tsv')}
NOT_A_STEP = {'rdfs:subClassOf', 'rdf:type', 'd3f:broader', 'd3f:narrower', 'd3f:contains', 'd3f:may-contain', 'd3f:contained-by',
              'd3f:may-be-contained-by', 'd3f:has-member', 'd3f:member-of'}   # rule 17 of stage 1

# D3FEND: names of artifacts and labels of object properties, read with a parser of our own
ttl = (M0 / 'd3fend' / 'd3fend-protege.ttl').read_text(encoding='utf-8')
ttl = re.sub(r'"""[\s\S]*?"""', '""', ttl)
starts = [m.start() for m in re.finditer(r'(?m)^:\S', ttl)] + [len(ttl)]
block = {}
for i in range(len(starts) - 1):
    b = ttl[starts[i]:starts[i + 1]]
    block.setdefault(b.split()[0][1:], '')
    block[b.split()[0][1:]] += b
by_name = collections.defaultdict(set)
for e in EL.values():
    if e['item_kind'] == 'd3f_art':
        n = e['local_id']
        by_name[e['name'].lower()].add((n, 'rdfs:label'))
        for prop, tag in (('skos:altLabel', 'skos:altLabel'), (':synonym', 'd3f:synonym')):
            for grp in re.findall(re.escape(prop) + r'\s+((?:"[^"]*"(?:@\w+)?\s*,?\s*)+)', block.get(n, '')):
                for s in re.findall(r'"([^"]+)"', grp):
                    by_name[s.lower()].add((n, tag))
prop_label = {}
for n, b in block.items():
    if ' a owl:ObjectProperty' in b.split(';')[0]:
        m = re.search(r'rdfs:label\s+"([^"]+)"', b)
        if m:
            prop_label[m.group(1)] = n


def art(term):
    t = term.strip().lower()
    tries = [(t, '')]
    if t.endswith('ies'):
        tries.append((t[:-3] + 'y', ' (plural read as singular)'))
    if t.endswith('s') and not t.endswith('ss'):
        tries.append((t[:-1], ' (plural read as singular)'))
    for c, note in tries:
        if c in by_name:
            ids = {a for a, _ in by_name[c]}
            return (next(iter(ids)), min(w for _, w in by_name[c]) + note) if len(ids) == 1 else (None, '')
    return None, ''


def split_impact(s):
    if s.startswith('DoS: Resource Consumption ('):
        inner = s[len('DoS: Resource Consumption ('):-1]
        return '', ([] if inner == 'Other' else [inner])
    s = re.sub(r'\s*\(.*\)\s*$', '', s.strip())
    first, _, rest = s.partition(' ')
    if first not in ('Read', 'Modify', 'Execute') or not rest:
        return '', []
    if rest.startswith('Unauthorized '):
        rest = rest[len('Unauthorized '):]
    return first, [p.strip() for p in rest.split(' or ') if p.strip()]


want_fields, cwe_objs, capec_objs = set(), collections.defaultdict(set), collections.defaultdict(set)


def put(eid, verb, terms, src, text, into):
    if verb:
        third = verb.lower()[:-1] + 'ies' if verb.lower().endswith('y') else verb.lower() + 's'
        if third in prop_label:
            want_fields.add((eid, 'action', 'd3f:' + prop_label[third], src, text, verb, 'D3FEND relation label = verb in the third person'))
    for term in terms:
        a, how = art(term)
        if a:
            want_fields.add((eid, 'object', 'D3FEND:' + a, src, text, term, how))
            into[eid].add((verb, a, text, src))


with zipfile.ZipFile(M0 / 'cwe' / 'cwec_latest.xml.zip') as z:
    xml = z.read(z.namelist()[0]).decode('utf-8')
for m in re.finditer(r'<Weakness ID="(\d+)"[\s\S]*?</Weakness>', xml):
    wid, body = m.group(1), m.group(0)
    eid = 'CWE:CWE-' + wid
    if eid not in EL:
        continue
    for imp in re.findall(r'<Impact>([^<]+)</Impact>', body):
        verb, terms = split_impact(imp)
        put(eid, verb, terms, f'cwec_latest.xml.zip#CWE-{wid}/Common_Consequences/Consequence/Impact', imp, cwe_objs)
    for res in re.findall(r'<Affected_Resource>([^<]+)</Affected_Resource>', body):
        put(eid, '', [p.strip() for p in res.split(' or ')], f'cwec_latest.xml.zip#CWE-{wid}/Affected_Resources/Affected_Resource', res, cwe_objs)
for o in json.loads((M0 / 'capec' / 'stix-capec.json').read_text(encoding='utf-8'))['objects']:
    if o['type'] == 'attack-pattern':
        ids = [r['external_id'] for r in o.get('external_references', []) if r.get('source_name') == 'capec']
        if ids and f'CAPEC:{ids[0]}' in EL:
            for scope in sorted(o.get('x_capec_consequences') or {}):
                for imp in o['x_capec_consequences'][scope]:
                    verb, terms = split_impact(imp)
                    put(f'CAPEC:{ids[0]}', verb, terms, f'stix-capec.json#{o["id"]}/x_capec_consequences/{scope}', imp, capec_objs)

checks = {}
have_fields = {tuple(r[c] for c in ('element_id', 'field', 'value', 'source', 'source_text', 'term', 'rule')) for r in rows_of(TB / 'field.tsv')}
checks['field.tsv rebuilt from the sources'] = (len(want_fields), len(want_fields & have_fields), len(have_fields))


def pred(verb):
    return 'd3f:may-' + verb.lower() if verb and 'may-' + verb.lower() in prop_label else 'rdfs:seeAlso'


want_links = set()                                 # (subject, predicate, predicate label, object, justification, where, detail, via, link 1, link 2)
for eid, objs in list(cwe_objs.items()) + list(capec_objs.items()):
    for verb, a, text, src in objs:
        want_links.add((eid, 'rdfs:seeAlso' if eid.startswith('CWE:') else pred(verb), '', 'D3FEND:' + a, 'semapv:LexicalMatching', src, text, '', '', ''))
pubrows = []                                       # every published link: (link ID, subject, predicate, label, object, detail)
for r in csv.DictReader((TB / 'link.tsv').open(encoding='utf-8', newline=''), delimiter='\t'):   # row by row
    if r['link_id'].startswith('S1#'):
        continue
    pubrows.append((r['link_id'], r['subject_id'], r['predicate_id'], r['predicate_label'], r['object_id'], r['ext_detail']))
    if r['predicate_id'] in NOT_A_STEP:
        continue
    for t, c in ((r['subject_id'], r['object_id']), (r['object_id'], r['subject_id'])):
        if EL[t]['type'] == 'TTP' and EL[c]['item_kind'] == 'cwe':
            for verb, a, text, src in cwe_objs.get(c, ()):
                want_links.add((t, pred(verb), '', 'D3FEND:' + a, 'semapv:CompositeMatching', src, text, c, r['link_id'], ''))
# same-name links: two entries, different KBs, same type, same name ignoring case and outer spaces, neither withdrawn nor missing
gone = {'deprecated', 'revoked', 'obsolete', 'not found'}
key_of = {e: x['name'].lower().strip() for e, x in EL.items() if x['status'] not in gone and x['name'].lower().strip()}
same = collections.defaultdict(set)
for e, k in key_of.items():
    same[k].add(e)
name_pairs = set()
for k, es in same.items():
    for a in es:
        for b in es:
            if a < b and EL[a]['kb'] != EL[b]['kb'] and EL[a]['type'] == EL[b]['type'] != 'asset':   # two asset entries: S2E
                name_pairs.add((a, b))
for a, b in name_pairs:
    want_links.add((a, 'skos:closeMatch', '', b, 'semapv:LexicalMatching', 'name', f"{EL[a]['name']} = {EL[b]['name']}", '', '', ''))
have = rows_of(TB / 'link_stage2.tsv')
id_of_pair = {(r['subject_id'], r['object_id']): r['link_id'] for r in have if r['ext_where_written'] == 'name'}


# definitions, read again: D3FEND :definition with a scanner of our own (both """...""" and "..." literals)
def tidy(s):
    s = re.sub(r'\(Citation:[^)]*\)', '', s or '')
    s = re.sub(r'\[([^\]]+)\]\([^)]*\)', r'\1', s)
    return ' '.join(s.split())


raw = (M0 / 'd3fend' / 'd3fend-protege.ttl').read_text(encoding='utf-8')
ECHAR = {'t': '\t', 'b': '\b', 'n': '\n', 'r': '\r', 'f': '\f'}      # Turtle escapes; \" \' \\ stand for the character itself
DEF, ALTN = {}, collections.defaultdict(list)
pos, subject, want_lit, n_raw = 0, None, False, len(raw)
while pos < n_raw:
    if raw.startswith('"""', pos) or raw[pos] == '"':
        long_ = raw.startswith('"""', pos)
        end, buf = pos + (3 if long_ else 1), []
        while not (raw.startswith('"""', end) if long_ else raw[end] == '"'):   # the first quote(s) not escaped close it
            if raw[end] == '\\':
                buf.append(ECHAR.get(raw[end + 1], raw[end + 1]))
                end += 2
            else:
                buf.append(raw[end])
                end += 1
        if want_lit and subject and subject not in DEF:
            DEF[subject] = ''.join(buf)
        want_lit, pos = False, end + (3 if long_ else 1)
    elif raw[pos] == '#' and (pos == 0 or raw[pos - 1] in ' \t\n'):
        nl = raw.find('\n', pos)
        pos = n_raw if nl < 0 else nl
    elif raw[pos] == '\n' and raw.startswith(':', pos + 1) and not raw[pos + 2:pos + 3].isspace():
        subject, want_lit, pos = 'D3FEND:' + re.match(r':(\S+)', raw[pos + 1:pos + 400]).group(1), False, pos + 1
    elif raw.startswith(':definition', pos) and raw[pos - 1] in ' \t\n;' and raw[pos + 11:pos + 12] in ' \t\n':
        want_lit, pos = True, pos + 11
    else:
        pos += 1
for n, b in block.items():                         # other names of D3FEND entries (string literals were emptied in `block`
    for grp in re.findall(r'(?:skos:altLabel|:synonym)\s+((?:"[^"]*"(?:@\w+)?\s*,?\s*)+)', b):   # only when triple-quoted)
        ALTN['D3FEND:' + n] += re.findall(r'"([^"]+)"', grp)
attack = [json.loads(zipfile.ZipFile(M0 / 'attack' / 'enterprise-attack-20.1.json.zip').read('enterprise-attack-20.1.json'))]
attack += [json.loads((M0 / 'attack' / f'{d}-attack-20.1.json').read_text(encoding='utf-8')) for d in ('ics', 'mobile')]
for bundle in attack:
    for o in bundle['objects']:
        ext = [r['external_id'] for r in o.get('external_references', []) if r.get('source_name') == 'mitre-attack' and r.get('external_id')]
        if ext and 'ATTACK:' + ext[0] in EL and o.get('description') and 'ATTACK:' + ext[0] not in DEF:
            DEF['ATTACK:' + ext[0]] = o['description']
for node in json.loads(gzip.decompress((M0 / 'sparta' / 'sparta_sc_decomp_v4.0.1.json.gz').read_bytes()))['nodes']:
    DEF['SPARTA:SD-' + node['num']] = node['description']
X = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
with zipfile.ZipFile(M0 / 'sparta' / 'VTR-2026-00702_RevA_Attachment1_Combined.xlsx') as wbz:   # the workbook's own XML
    rid = next(s.get('{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id')
               for s in ET.fromstring(wbz.read('xl/workbook.xml')).iter(X + 'sheet') if s.get('name') == 'Attachment1_App_C_Tbl_3')
    target = next(r.get('Target') for r in ET.fromstring(wbz.read('xl/_rels/workbook.xml.rels')) if r.get('Id') == rid)
    sst = [''.join(t.text or '' for t in si.findall(X + 't') + si.findall(f'{X}r/{X}t'))
           for si in ET.fromstring(wbz.read('xl/sharedStrings.xml')).iter(X + 'si')] if 'xl/sharedStrings.xml' in wbz.namelist() else []
    sheet = ET.fromstring(wbz.read(target.lstrip('/') if target.startswith('/xl/') else 'xl/' + target))
group = None
for row in sheet.iter(X + 'row'):
    if int(row.get('r')) < 3:
        continue
    cell = {}
    for c in row.iter(X + 'c'):
        v, t = c.find(X + 'v'), c.get('t')
        val = (sst[int(v.text)] if t == 's' and v is not None else ''.join(x.text or '' for x in c.iter(X + 't')) if t == 'inlineStr'
               else v.text if v is not None else None)
        cell[re.match(r'[A-Z]+', c.get('r')).group(0)] = val
    if cell.get('B'):
        group = cell['B'].strip()
        if cell.get('C'):
            DEF['AEROGND:GFG:' + group] = cell['C']
    if cell.get('D') and ':' in cell['D']:
        DEF[f"AEROGND:GF:{group}/{cell['D'].split(':')[0].strip()}"] = cell['D'].split(':', 1)[1]
for r in rows_of(TB / 'uas_item.tsv'):
    if r['item_id'] in EL:
        DEF[r['item_id']] = r['characteristics']
DEF = {k: tidy(v) for k, v in DEF.items()}


def names_of(e):
    x = EL[e]
    out = {x['name'].strip(), *ALTN.get(e, [])}
    if x['item_kind'] == 'gnd_func':
        out.add(x['name'].split(':')[0].strip())
    out |= {re.sub(r'\s*\([^()]*\)\s*$', '', n).strip() for n in out}
    return out


cand_pairs = {frozenset((r['entry_id'], r['candidate_id'])) for r in rows_of(TB / 'asset_candidate.tsv')}
want_e, frag_n, frag_found, rows_bad = set(), 0, 0, []
for k, m in enumerate(rows_of(ROOT / 'scripts' / 'm3_asset_match.tsv'), 2):
    s, p, o = m['subject_id'], m['predicate_id'], m['object_id']
    ok = (s in EL and o in EL and EL[s]['type'] == EL[o]['type'] == 'asset' and EL[s]['kb'] != EL[o]['kb']
          and EL[s]['status'] not in gone and EL[o]['status'] not in gone and frozenset((s, o)) in cand_pairs
          and p in ('skos:exactMatch', 'skos:closeMatch') and m['same'].strip() != ''
          and (m['different'].strip() == 'none') == (p == 'skos:exactMatch') and m['different'].strip() != '')
    for e, q in ((s, m['subject_quote']), (o, m['object_quote'])):
        parts_q = [f.strip() for f in q.split(' … ')]
        frag_n += len(parts_q)
        hits = [f for f in parts_q if f and (f in DEF.get(e, '') or f in names_of(e))] if e in EL else []
        frag_found += len(hits)
        ok = ok and len(hits) == len(parts_q) and any(f in DEF.get(e, '') for f in hits)
    if not ok:
        rows_bad.append(k)
        continue
    detail = ' || '.join([f"subject: {m['subject_quote'].strip()}", f"object: {m['object_quote'].strip()}",
                          f"same: {m['same'].strip()}", f"different: {m['different'].strip()}"])
    want_e.add((s, p, '', o, 'semapv:UnspecifiedMatching', 'definition', detail, '', '', ''))
want_links |= want_e
id_of_def = {(r['subject_id'], r['object_id']): r['link_id'] for r in have if r['ext_where_written'] == 'definition'}
# carried links: a published link moves to an entry that a same-entry link of the same type joins to one of its ends
fit_of = collections.defaultdict(set)              # CWE's own Taxonomy_Mapping fits, read with regular expressions
for m in re.finditer(r'<(Weakness|Category) ID="(\d+)"[\s\S]*?</\1>', xml):
    for tm in re.finditer(r'<Taxonomy_Mapping Taxonomy_Name="([^"]*)">([\s\S]*?)</Taxonomy_Mapping>', m.group(0)):
        val = {tag: html.unescape(v).strip() for tag, v in re.findall(r'<(Entry_ID|Entry_Name|Mapping_Fit)>([^<]*)</\1>', tm.group(2))}
        if val.get('Mapping_Fit'):
            fit_of[('CWE:CWE-' + m.group(2), html.unescape(tm.group(1)), val.get('Entry_ID') or val.get('Entry_Name', ''))].add(val['Mapping_Fit'])
bridge = [(p, q, 'same name', id_of_pair[(a, b)]) for a, b in sorted(name_pairs) if (a, b) in id_of_pair for p, q in ((a, b), (b, a))]
bridge += [(p, q, 'same definition', id_of_def[(s, o)]) for s, pr, _, o, *_ in sorted(want_e)
           if pr == 'skos:exactMatch' and (s, o) in id_of_def for p, q in ((s, o), (o, s))]
for lid, s, p, lab, o, det in pubrows:
    if s == o or EL[s]['type'] != EL[o]['type']:
        continue
    if lab == 'revoked-by':
        bridge.append((o, s, 'revoked-by', lid))
    elif p == 'd3f:exactly':
        bridge += [(s, o, 'exactly', lid), (o, s, 'exactly', lid)]
    elif lab == 'taxonomy mapping' and EL[s]['kb'] == 'CWE':
        tax, loc = det.split(' | ')[0], EL[o]['local_id']
        if fit_of.get((s, tax, loc[len(tax) + 1:] if loc.startswith(tax + ':') else loc)) == {'Exact'}:
            bridge += [(s, o, 'Mapping_Fit Exact', lid), (o, s, 'Mapping_Fit Exact', lid)]
bridge_links = {lid for _, _, k, lid in bridge if k not in ('same name', 'same definition')}
joined = {frozenset((s, o)) for _, s, _, _, o, _ in pubrows}
links_at = collections.defaultdict(list)
for lid, s, p, lab, o, det in pubrows:
    if s != o and p not in NOT_A_STEP and lid not in bridge_links:
        links_at[s].append((lid, s, p, lab, o))
        links_at[o].append((lid, s, p, lab, o))
want_d = set()
for a, c, kind, blid in bridge:
    if EL[a]['status'] in gone:
        continue
    for lid, s, p, lab, o in links_at[c]:
        b = o if s == c else s
        if b == a or EL[b]['kb'] == EL[a]['kb'] or EL[b]['status'] in gone or frozenset((a, b)) in joined:
            continue
        subj, obj = (a, b) if s == c else (b, a)
        want_d.add((subj, p, lab, obj, 'semapv:CompositeMatching' if kind in ('same name', 'same definition') else 'semapv:MappingChaining',
                    '', kind, c, blid, lid))
want_links |= want_d
have_links = {(r['subject_id'], r['predicate_id'], r['predicate_label'], r['object_id'], r['mapping_justification'], r['ext_where_written'],
               r['ext_detail'], r['ext_via'], r['ext_link_1'], r['ext_link_2']) for r in have}
have_d = {x for x in have_links if x[9]}
checks['link_stage2.tsv rebuilt from the published links, the fields, the names and CWE mapping fits'] = (len(want_links), len(want_links & have_links), len(have_links))
checks['same-name links (S2C) rebuilt from element.tsv'] = (len(name_pairs), len(name_pairs & set(id_of_pair)), len(id_of_pair))
have_e = {x for x in have_links if x[5] == 'definition'}
checks['definition links (S2E) rebuilt from scripts/m3_asset_match.tsv and the definitions read again'] = (len(want_e), len(want_e & have_e), len(have_e))
checks['quoted fragments of scripts/m3_asset_match.tsv found in the definitions read again or in the names'] = (frag_n, frag_found, frag_n)
checks['carried links (S2D) rebuilt from the published links, the same-name links, the exactMatch definition links and CWE mapping fits'] = (
    len(want_d), len(want_d & have_d), len(have_d))
checks['link_stage2.tsv: IDs S2#1..n in order, names as in element.tsv, empty columns empty'] = (
    len(have), sum(1 for k, r in enumerate(have, 1) if r['link_id'] == f'S2#{k}' and r['subject_label'] == EL[r['subject_id']]['name']
                   and r['object_label'] == EL[r['object_id']]['name'] and r['mapping_provider'] == ''
                   and (r['predicate_label'] == '' or r['ext_link_2'] != '')), len(have))
out = {'checks': {k: {'rebuilt': v[0], 'equal': v[1], 'in_file': v[2]} for k, v in checks.items()}}
out['all_equal'] = all(v[0] == v[1] == v[2] for v in checks.values())
(TB / 'stage2_audit.json').write_bytes((json.dumps(out, indent=1, ensure_ascii=False) + '\n').encode('utf-8'))
for k, v in out['checks'].items():
    print(v, k)
print('all_equal', out['all_equal'])
