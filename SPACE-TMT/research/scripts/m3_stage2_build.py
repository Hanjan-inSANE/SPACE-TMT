"""Stage 2: fields taken from the entries' own content, and the links made through them (docs/STAGE2_v0.1.md).

Fields (one row per entry, field and value in M3_elements/field.tsv):
  object  the D3FEND artifact that an entry's own structured field names as what is acted on;
  action  the D3FEND relation that an entry's own structured field names as what is done to it.
Sources: CWE Common_Consequences/Consequence/Impact and Affected_Resources/Affected_Resource (cwec_latest.xml.zip);
CAPEC x_capec_consequences (stix-capec.json). A term becomes a D3FEND artifact only when it equals (ignoring case) the
artifact's rdfs:label, skos:altLabel or d3f:synonym; a verb becomes a D3FEND relation only when the relation's rdfs:label
is that verb in the third person (Read -> reads).
Links (M3_elements/link_stage2.tsv, columns of link.tsv):
  S2A  entry -> artifact from the entry's own field (CWE, CAPEC);                  semapv:LexicalMatching
  S2B  TTP -> artifact through a CWE: a published TTP-CWE link (not a hierarchy) and the CWE's object field;
       predicate d3f:may-<verb> where D3FEND defines it for the CWE's action, else rdfs:seeAlso;  semapv:CompositeMatching
  S2C  two entries of different KBs with the same name (equal ignoring case and outer spaces) and the same type other than
       asset, neither withdrawn by its publisher nor missing from its KB;  skos:closeMatch;               semapv:LexicalMatching
       (two asset entries are joined only by S2E, from their definitions: a name alone is not a ground)
  S2E  two asset entries of two KBs judged in the hand-written table scripts/m3_asset_match.tsv by comparing the
       characteristics that the two definitions state (ISO 860:2007): skos:exactMatch when they state the same kind of
       thing with the same characteristics; skos:closeMatch when they state the same kind of thing with the same function
       and differ only in the vehicle, system or environment it belongs to or serves (the researcher's stencil rule: what
       satellites and UxVs share is one stencil, their differences are property values). Each row quotes both
       definitions; every quoted fragment is checked here to be a verbatim part of the entry's definition (as
       m3_asset_candidates.py reads and cleans it) or one of its names, with at least one fragment from the definition on
       each side, and every pair is checked to be a candidate of M3_elements/asset_candidate.tsv. ext_where_written
       'definition', ext_detail the two quotes, what both state and what differs;  semapv:LLMBasedMatching ("a large
       language model determines matches between entities"), the reviewer column of the table stays empty until a person
       fills it
  S2D  a published link carried over a link that says two entries of the same type are the same entry (one hop): the
       entry receives the link in place of its partner, with the link's predicate, label and direction. Same-entry links:
       S2C (same name; both ways); S2E skos:exactMatch (both ways); ATT&CK revoked-by (to the replacing object; it
       receives the links of the revoked one); D3FEND d3f:exactly ("identical to or fully corresponds to"; both ways); a
       CWE Taxonomy_Mapping whose Mapping_Fit is Exact (both ways). A link is carried when it is not a hierarchy (rule 17
       of stage 1) nor a same-entry link, its other end is in another KB than the receiving entry, neither the receiving
       entry nor the other end is withdrawn, and no published link joins the two yet. ext_detail the kind of same-entry
       link, ext_via the partner, ext_link_1 the same-entry link, ext_link_2 the carried link;  semapv:CompositeMatching
       over S2C or S2E (a published link and a match of another process, as S2B), semapv:MappingChaining over a published
       same-entry link (two published links, as stage 1)
  Rows are numbered part by part (S2A, S2B, S2C, S2E, S2D), so that a carried row (S2D) names the S2C or S2E row that
  it was carried over (ext_link_1).
Read only: M0_inputs/, M3_elements/element.tsv, link.tsv, asset_candidate.tsv and scripts/m3_asset_match.tsv (with the
definitions read by m3_asset_candidates.py). Writes field.tsv, link_stage2.tsv, stage2_checks.json (LF).
Run twice and compare sha256:  python -I -X utf8 scripts/m3_stage2_build.py
"""
import collections
import csv
import hashlib
import io
import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET
import zipfile

sys.dont_write_bytecode = True
ROOT = pathlib.Path(__file__).resolve().parents[1]
M0, TB = ROOT / 'M0_inputs', ROOT / 'M3_elements'
HIERARCHY = ('rdfs:subClassOf', 'rdf:type', 'd3f:broader', 'd3f:narrower', 'd3f:contains', 'd3f:may-contain',
             'd3f:contained-by', 'd3f:may-be-contained-by', 'd3f:has-member', 'd3f:member-of')   # rule 17 of stage 1
FIELD_COLS = ['element_id', 'field', 'value', 'source', 'source_text', 'term', 'rule']
LK_COLS = ['link_id', 'subject_id', 'subject_label', 'predicate_id', 'predicate_label', 'object_id', 'object_label',
           'mapping_justification', 'mapping_provider', 'subject_source_version', 'object_source_version',
           'ext_where_written', 'ext_detail', 'ext_via', 'ext_link_1', 'ext_link_2']
VERBS = ('Read', 'Modify', 'Execute')       # the verbs CWE and CAPEC impacts begin with
WITHDRAWN = ('deprecated', 'revoked', 'obsolete', 'not found')   # element.tsv status: withdrawn by the publisher, or not in its KB
SAME = ('same name', 'revoked-by', 'exactly', 'Mapping_Fit Exact', 'same definition')   # kinds of same-entry link (S2D), in ext_detail
MATCH_PREDICATES = ('skos:exactMatch', 'skos:closeMatch')              # S2E
csv.field_size_limit(10 ** 9)
sys.path.insert(0, str(ROOT / 'scripts'))
import m3_asset_candidates as AC  # noqa: E402  (the definitions as the candidate step reads and cleans them)


def read_tsv(p):
    with p.open(encoding='utf-8', newline='') as f:
        return list(csv.DictReader(f, delimiter='\t'))


def iter_tsv(p):                                   # row by row (link.tsv is large)
    with p.open(encoding='utf-8', newline='') as f:
        yield from csv.DictReader(f, delimiter='\t')


def tsv(path, cols, rows):
    buf = io.StringIO()
    w = csv.writer(buf, delimiter='\t', lineterminator='\n')
    w.writerow(cols)
    w.writerows(rows)
    data = buf.getvalue().encode('utf-8')
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------------ D3FEND names and relations
def d3fend(EL):
    t = (M0 / 'd3fend' / 'd3fend-protege.ttl').read_text(encoding='utf-8')
    t = re.sub(r'"""(?:.|\n)*?"""', '""', t)
    blocks = {}
    for p in re.split(r'\n(?=:[^\s])', t):
        m = re.match(r':(\S+)\s', p)
        if m:
            blocks[m.group(1)] = blocks.get(m.group(1), '') + p
    names = collections.defaultdict(set)          # lower-case name -> {(artifact, which name)}
    for e in EL.values():
        if e['item_kind'] != 'd3f_art':
            continue
        a, b = e['local_id'], blocks.get(e['local_id'], '')
        names[e['name'].lower()].add((a, 'rdfs:label'))
        for key, tag in (('skos:altLabel', 'skos:altLabel'), (':synonym', 'd3f:synonym')):
            for m in re.finditer(re.escape(key) + r'\s+((?:"[^"]*"(?:@\w+)?\s*,?\s*)+)', b):
                for s in re.findall(r'"([^"]+)"', m.group(1)):
                    names[s.lower()].add((a, tag))
    rels = {}
    for n, b in blocks.items():
        if re.match(r':\S+ a owl:ObjectProperty', b):
            lab = re.search(r'rdfs:label\s+"([^"]+)"', b)
            if lab:
                rels[lab.group(1)] = n
    return names, rels


def artifact_for(term, names):
    """The artifact whose label, altLabel or synonym equals the term; CWE writes some terms in the plural."""
    t = term.strip().lower()
    for cand, how in ((t, ''), (t[:-3] + 'y' if t.endswith('ies') else None, ' (plural read as singular)'),
                      (t[:-1] if t.endswith('s') and not t.endswith('ss') else None, ' (plural read as singular)')):
        if cand and cand in names:
            hits = names[cand]
            arts = sorted({a for a, _ in hits})
            if len(arts) == 1:
                return arts[0], sorted({w for _, w in hits})[0] + how
            return None, f'name of {len(arts)} artifacts'
    return None, 'no D3FEND name'


def cwe_fits(xml_bytes):
    """Every CWE Taxonomy_Mapping that states a Mapping_Fit: ((CWE element, Taxonomy_Name, Entry_ID, Entry_Name), fit)."""
    root = ET.fromstring(xml_bytes)
    ns = root.tag[:root.tag.index('}') + 1] if root.tag.startswith('{') else ''
    out = []
    for e in root.iter():
        if e.tag in (ns + 'Weakness', ns + 'Category') and e.get('ID'):
            for tm in e.iter(ns + 'Taxonomy_Mapping'):
                f = (tm.findtext(ns + 'Mapping_Fit') or '').strip()
                if f:
                    out.append(((f"CWE:CWE-{e.get('ID')}", tm.get('Taxonomy_Name') or '', (tm.findtext(ns + 'Entry_ID') or '').strip(),
                                 (tm.findtext(ns + 'Entry_Name') or '').strip()), f))
    return out


def parse_impact(text):
    """CWE/CAPEC impact -> (verb or '', [object terms]). Notes in brackets after CAPEC impacts are dropped."""
    s = re.sub(r'\s*\(.*\)\s*$', '', text.strip()) if not text.startswith('DoS: Resource Consumption') else text.strip()
    m = re.match(r'^(%s)\s+(?:Unauthorized\s+)?(.+)$' % '|'.join(VERBS), s)
    if m:
        return m.group(1), [x.strip() for x in re.split(r'\s+or\s+', m.group(2)) if x.strip()]
    m = re.match(r'^DoS: Resource Consumption \((.+)\)$', s)
    if m and m.group(1) != 'Other':
        return '', [m.group(1)]
    return '', []


def main():
    EL = {r['element_id']: r for r in read_tsv(TB / 'element.tsv')}
    names, rels = d3fend(EL)
    fields, terms, check = [], {}, collections.OrderedDict()

    def add(eid, verb, objs, source, text):
        out = []
        if verb:
            v = verb.lower()
            label = v[:-1] + 'ies' if v.endswith('y') else v + 's'          # Read -> reads, Modify -> modifies
            if label in rels:
                fields.append((eid, 'action', 'd3f:' + rels[label], source, text, verb, 'D3FEND relation label = verb in the third person'))
                out.append(('action', rels[label], verb))
            terms.setdefault(('verb', verb), 'd3f:' + rels[label] if label in rels else '')
        for o in objs:
            a, how = artifact_for(o, names)
            terms.setdefault(('object', o), (('D3FEND:' + a) if a else '') + ' | ' + how)
            if a:
                fields.append((eid, 'object', 'D3FEND:' + a, source, text, o, how))
                out.append(('object', a, o))
        return out

    # CWE: impacts and affected resources of every weakness in the tables
    with zipfile.ZipFile(M0 / 'cwe' / 'cwec_latest.xml.zip') as z:
        x = z.read(z.namelist()[0]).decode('utf-8')
    per_cwe = collections.defaultdict(list)      # CWE element -> [(verb, artifact, source text, source)]
    for wid, body in re.findall(r'<Weakness ID="(\d+)"[^>]*>(.*?)</Weakness>', x, re.S):
        eid = f'CWE:CWE-{wid}'
        if eid not in EL:
            continue
        for imp in re.findall(r'<Impact>([^<]+)</Impact>', body):
            verb, objs = parse_impact(imp)
            src = f'cwec_latest.xml.zip#CWE-{wid}/Common_Consequences/Consequence/Impact'
            for f, a, _ in add(eid, verb, objs, src, imp):
                if f == 'object':
                    per_cwe[eid].append((verb, a, imp, src))
        for res in re.findall(r'<Affected_Resource>([^<]+)</Affected_Resource>', body):
            src = f'cwec_latest.xml.zip#CWE-{wid}/Affected_Resources/Affected_Resource'
            for f, a, _ in add(eid, '', [p.strip() for p in re.split(r'\s+or\s+', res)], src, res):
                if f == 'object':
                    per_cwe[eid].append(('', a, res, src))
    # CAPEC: consequences of every attack pattern in the tables
    capec_obj = collections.defaultdict(list)
    for o in json.loads((M0 / 'capec' / 'stix-capec.json').read_text(encoding='utf-8'))['objects']:
        if o['type'] != 'attack-pattern':
            continue
        cid = next((r['external_id'] for r in o.get('external_references', []) if r.get('source_name') == 'capec'), None)
        eid = f'CAPEC:{cid}'
        if not cid or eid not in EL:
            continue
        for scope, imps in sorted((o.get('x_capec_consequences') or {}).items()):
            for imp in imps:
                verb, objs = parse_impact(imp)
                src = f'stix-capec.json#{o["id"]}/x_capec_consequences/{scope}'
                for f, a, term in add(eid, verb, objs, src, imp):
                    if f == 'object':
                        capec_obj[eid].append((verb, a, imp, src))
    fields = sorted(set(fields))

    def predicate(verb):
        p = 'may-' + verb.lower() if verb else ''
        return ('d3f:' + p) if p and p in rels else 'rdfs:seeAlso'
    # S2A: the entry's own field -> artifact
    rows_a = []
    for eid, lst in sorted(list(per_cwe.items()) + list(capec_obj.items())):
        for verb, a, text, src in sorted(set(lst)):
            kind = 'cwe' if eid.startswith('CWE:') else 'capec'
            rows_a.append(['', eid, EL[eid]['name'], predicate(verb) if kind == 'capec' else 'rdfs:seeAlso', '', 'D3FEND:' + a,
                           EL['D3FEND:' + a]['name'], 'semapv:LexicalMatching', '', '', '', src, text, '', '', ''])
    # S2B: TTP -> artifact through a CWE
    published = [r for r in iter_tsv(TB / 'link.tsv') if not r['link_id'].startswith('S1#')]
    used = collections.Counter()
    rows_b = []
    for r in published:
        if r['predicate_id'] in HIERARCHY:
            continue
        for t, c in ((r['subject_id'], r['object_id']), (r['object_id'], r['subject_id'])):
            if EL[t]['type'] == 'TTP' and EL[c]['item_kind'] == 'cwe' and c in per_cwe:
                used[r['link_id'].split('#')[0]] += 1
                for verb, a, text, src in sorted(set(per_cwe[c])):
                    rows_b.append(['', t, EL[t]['name'], predicate(verb), '', 'D3FEND:' + a, EL['D3FEND:' + a]['name'],
                                   'semapv:CompositeMatching', '', '', '', src, text, c, r['link_id'], ''])
    # S2C: entries of two KBs with the same name and the same type
    by_name = collections.defaultdict(list)
    for e in sorted(EL):
        if EL[e]['name'].strip() and EL[e]['status'] not in WITHDRAWN:
            by_name[EL[e]['name'].strip().lower()].append(e)
    rows_c, other_type, same_kb, asset_named = [], [], 0, []
    for n in sorted(by_name):
        es = by_name[n]
        for i, a in enumerate(es):
            for b in es[i + 1:]:
                if EL[a]['kb'] == EL[b]['kb']:
                    same_kb += 1
                elif EL[a]['type'] != EL[b]['type']:
                    other_type.append((a, b))
                elif EL[a]['type'] == 'asset':
                    asset_named.append((a, b))          # two asset entries: S2E decides from the definitions
                else:
                    rows_c.append(['', a, EL[a]['name'], 'skos:closeMatch', '', b, EL[b]['name'], 'semapv:LexicalMatching', '', '', '',
                                   'name', f"{EL[a]['name']} = {EL[b]['name']}", '', '', ''])
    # S2E: two asset entries joined in scripts/m3_asset_match.tsv from what their definitions state
    D, ALT = AC.definitions(EL)
    cand = {frozenset((r['entry_id'], r['candidate_id'])) for r in read_tsv(TB / 'asset_candidate.tsv')}
    table = read_tsv(ROOT / 'scripts' / 'm3_asset_match.tsv')
    rows_e, errors, seen, reviewed = [], [], set(), 0
    for k, m in enumerate(table, 2):
        s, p, o = m['subject_id'], m['predicate_id'], m['object_id']
        where = f'line {k}: {s} {p} {o}'
        if s not in EL or o not in EL:
            errors.append('unknown ID, ' + where)
            continue
        if EL[s]['type'] != 'asset' or EL[o]['type'] != 'asset' or EL[s]['kb'] == EL[o]['kb']:
            errors.append('not two asset entries of two KBs, ' + where)
        if EL[s]['status'] in WITHDRAWN or EL[o]['status'] in WITHDRAWN:
            errors.append('a withdrawn entry, ' + where)
        if frozenset((s, o)) not in cand:
            errors.append('not a candidate pair, ' + where)
        if frozenset((s, o)) in seen:
            errors.append('the pair twice, ' + where)
        seen.add(frozenset((s, o)))
        if p not in MATCH_PREDICATES:
            errors.append('predicate, ' + where)
        for side, i in (('subject', s), ('object', o)):
            frags = [f.strip() for f in m[side + '_quote'].split(' … ')]
            names_i = set(AC.designations(EL[i], ALT.get(i, [])))
            for f in frags:
                if not f or (f not in D.get(i, '') and f not in names_i):
                    errors.append(f'{side} quote is not a part of the definition nor a name, {where}: {f[:80]}')
            if not any(f and f in D.get(i, '') for f in frags):
                errors.append(f'no {side} quote from the definition, {where}')
        if not m['same'].strip() or not m['different'].strip() or (p == 'skos:exactMatch') != (m['different'].strip() == 'none'):
            errors.append('same / different, ' + where)
        cols = [m['subject_quote'].strip(), m['object_quote'].strip(), m['same'].strip(), m['different'].strip()]
        if any(' || ' in c for c in cols):
            errors.append("' || ' inside a column, " + where)
        reviewed += bool((m.get('reviewer') or '').strip())
        rows_e.append(['', s, EL[s]['name'], p, '', o, EL[o]['name'], 'semapv:LLMBasedMatching', '', '', '', 'definition',
                       f'subject: {cols[0]} || object: {cols[1]} || same: {cols[2]} || different: {cols[3]}', '', '', ''])
    if errors:
        raise SystemExit('scripts/m3_asset_match.tsv:\n' + '\n'.join(errors))

    def number(part, start):
        part = sorted({tuple(r) for r in part}, key=lambda r: (r[1], r[5], r[13], r[14], r[15], r[11], r[12], r[3]))
        return [[f'S2#{k}'] + list(r[1:]) for k, r in enumerate(part, start)]
    all_rows = []
    for part in (rows_a, rows_b, rows_c, rows_e):
        all_rows += number(part, len(all_rows) + 1)

    def part_of(r):                                  # the part of a stage-2 row, from what it records
        return ('S2D' if r[15] else 'S2E' if r[11] == 'definition' else 'S2C' if r[11] == 'name' else
                'S2B' if r[13] else 'S2A')
    rows = [r for r in all_rows if part_of(r) in ('S2A', 'S2B')]        # the parts made through the fields
    name_id = {(r[1], r[5]): r[0] for r in all_rows if part_of(r) == 'S2C'}
    def_id = {(r[1], r[5]): r[0] for r in all_rows if part_of(r) == 'S2E' and r[3] == 'skos:exactMatch'}
    # S2D: a published link carried over a link that says two entries of the same type are the same entry
    fit = collections.defaultdict(set)              # (CWE element, taxonomy name, entry as the tables write it) -> Mapping_Fit
    fits_in_xml = collections.Counter()
    for (c, t, i, n), f in cwe_fits(x.encode('utf-8')):
        fit[(c, t, i or n)].add(f)                  # without an Entry_ID the tables use the entry name as the ID
        fits_in_xml[f] += 1
    same, two_types, fits_met = [], collections.Counter(), collections.Counter()   # same: (receiving entry, partner, kind, link ID)
    for (a, b), nid in sorted(name_id.items()):
        same += [(a, b, SAME[0], nid), (b, a, SAME[0], nid)]
    for (a, b), did in sorted(def_id.items()):
        same += [(a, b, SAME[4], did), (b, a, SAME[4], did)]
    for r in published:
        s, o, lid = r['subject_id'], r['object_id'], r['link_id']
        if s == o:
            continue
        if r['predicate_label'] == 'revoked-by':
            kind, ways = SAME[1], [(o, s)]               # the replacing entry receives the links of the revoked one
        elif r['predicate_id'] == 'd3f:exactly':
            kind, ways = SAME[2], [(s, o), (o, s)]
        elif r['predicate_label'] == 'taxonomy mapping' and EL[s]['kb'] == 'CWE':
            t, loc = r['ext_detail'].split(' | ')[0], EL[o]['local_id']
            f = fit.get((s, t, loc[len(t) + 1:] if loc.startswith(t + ':') else loc), set())
            fits_met[' / '.join(sorted(f)) or 'no fit stated'] += 1
            if f != {'Exact'}:
                continue
            kind, ways = SAME[3], [(s, o), (o, s)]
        else:
            continue
        if EL[s]['type'] != EL[o]['type']:
            two_types[f"{kind}: {EL[s]['type']} ~ {EL[o]['type']}"] += 1
            continue
        same += [(p, q, kind, lid) for p, q in ways]
    same_ids = {lid for _, _, k, lid in same if k not in (SAME[0], SAME[4])}   # the published same-entry links
    linked = {frozenset((r['subject_id'], r['object_id'])) for r in published}
    at = collections.defaultdict(list)                  # entry -> the published links at it
    for r in published:
        if r['subject_id'] != r['object_id']:
            at[r['subject_id']].append(r)
            at[r['object_id']].append(r)
    gone = lambda e: EL[e]['status'] in WITHDRAWN
    rows_d, recv, not_carried = [], {}, collections.Counter()
    for a, c, kind, sid in sorted(same):
        for r in at.get(c, ()):
            s, o = r['subject_id'], r['object_id']
            b = o if s == c else s
            why = ('hierarchy (rule 17 of stage 1)' if r['predicate_id'] in HIERARCHY else
                   'a same-entry link' if r['link_id'] in same_ids else
                   'the other end is the receiving entry' if b == a else
                   "the other end is in the receiving entry's KB" if EL[b]['kb'] == EL[a]['kb'] else
                   'the receiving entry is withdrawn' if gone(a) else
                   'the other end is withdrawn' if gone(b) else
                   'a published link already joins the two' if frozenset((a, b)) in linked else '')
            if why:
                not_carried[why] += 1
                continue
            subj, obj = (a, b) if s == c else (b, a)
            rows_d.append(['', subj, EL[subj]['name'], r['predicate_id'], r['predicate_label'], obj, EL[obj]['name'],
                           'semapv:CompositeMatching' if kind in (SAME[0], SAME[4]) else 'semapv:MappingChaining', '', '', '', '', kind, c, sid,
                           r['link_id']])
            recv[(subj, obj, c, sid, r['link_id'])] = (a, b)
    all_rows += number(rows_d, len(all_rows) + 1)

    # ---------------------------------------------------------- comparison with published and stage-1 links
    s1, direct = collections.defaultdict(set), collections.defaultdict(set)
    known = set()                                    # TTP-asset pairs joined by a published link or a stage-1 row
    for r in iter_tsv(TB / 'link.tsv'):
        s, o = r['subject_id'], r['object_id']
        for t, x in ((s, o), (o, s)):
            if EL[t]['type'] == 'TTP' and EL[x]['type'] == 'asset':
                known.add((t, x))
        if EL[o]['item_kind'] != 'd3f_art' or EL[s]['type'] != 'TTP':
            continue
        (s1 if r['link_id'].startswith('S1#') else direct)[s].add(o)
    s2 = collections.defaultdict(set)
    for r in rows:
        if EL[r[1]]['type'] == 'TTP':
            s2[r[1]].add(r[5])
    def compare(ref):
        both = sorted(set(s2) & set(ref))
        p2 = sum(len(s2[t]) for t in both)
        pr = sum(len(ref[t]) for t in both)
        common = sum(len(s2[t] & ref[t]) for t in both)
        return {'ttp_entries_in_both': len(both), 'stage2_pairs': p2, 'reference_pairs': pr, 'pairs_in_both': common}
    cwe_direct = collections.defaultdict(set)
    for r in published:
        if r['link_id'].startswith('E075#'):
            cwe_direct[r['subject_id']].add(r['object_id'])
    cwe_s2 = {c: {'D3FEND:' + a for _, a, _, _ in v} for c, v in per_cwe.items()}
    both = sorted(set(cwe_s2) & set(cwe_direct))
    check['fields'] = {'rows': len(fields),
                       'by_kb_and_field': dict(sorted(collections.Counter(f'{e.split(":")[0]} {f}' for e, f, *_ in fields).items())),
                       'entries_with_an_object': dict(sorted(collections.Counter(e.split(':')[0] for e in {f[0] for f in fields if f[1] == 'object'}).items())),
                       'values': dict(sorted(collections.Counter(f'{f} {v}' for _, f, v, *_ in fields).items()))}
    check['terms'] = {f'{k[0]} {k[1]}': v for k, v in sorted(terms.items())}
    check['links_all_parts'] = {'rows': len(all_rows), 'by_part': dict(sorted(collections.Counter(part_of(r) for r in all_rows).items()))}
    check['links'] = {'rows': len(rows),
                      'by_justification': dict(sorted(collections.Counter(r[7] for r in rows).items())),
                      'by_subject_kind': dict(sorted(collections.Counter(EL[r[1]]['item_kind'] for r in rows).items())),
                      'by_predicate': dict(sorted(collections.Counter(r[3] for r in rows).items())),
                      'by_object': dict(sorted(collections.Counter(r[6] for r in rows).items())),
                      'published_ttp_cwe_links_used': dict(sorted(used.items())),
                      'ttp_artifact_pairs': sum(len(v) for v in s2.values()), 'ttp_entries': len(s2)}
    check['compare'] = {'with published TTP-artifact links': compare(direct), 'with stage-1 TTP-artifact links': compare(s1),
                        'CWE-artifact: with D3FEND weakness-of links (E075)': {
                            'cwe_entries_in_both': len(both), 'stage2_pairs': sum(len(cwe_s2[c]) for c in both),
                            'reference_pairs': sum(len(cwe_direct[c]) for c in both),
                            'pairs_in_both': sum(len(cwe_s2[c] & cwe_direct[c]) for c in both)}}

    # ---------------------------------------------------------- S2C and S2D
    rc = [r for r in all_rows if part_of(r) == 'S2C']
    rd = [r for r in all_rows if part_of(r) == 'S2D']
    rel = collections.defaultdict(list)                  # published links between two entries, either direction
    kind_pairs = set()                                   # item kinds of two KBs that a published link joins
    for r in published:
        s, o = r['subject_id'], r['object_id']
        lab = r['link_id'].split('#')[0] + ' ' + (r['predicate_label'] or r['predicate_id'])
        rel[(s, o)].append(lab)
        rel[(o, s)].append(lab)
        if EL[s]['kb'] != EL[o]['kb']:
            kind_pairs.add(tuple(sorted((EL[s]['item_kind'], EL[o]['item_kind']))))
    kp = lambda a, b: tuple(sorted((EL[a]['item_kind'], EL[b]['item_kind'])))
    agree = [r for r in rc if kp(r[1], r[5]) in kind_pairs]

    def parent(e):                                   # a sub-technique's parent name: its ID before the last dot, as the KB writes it
        return EL.get(EL[e]['kb'] + ':' + EL[e]['local_id'].rsplit('.', 1)[0], {}).get('name', '')
    subs = [r for r in rc if EL[r[1]]['level'] == 'sub-technique' and EL[r[5]]['level'] == 'sub-technique']
    subs_diff = [r for r in subs if parent(r[1]).strip().lower() != parent(r[5]).strip().lower()]
    estm = [e for e, x in EL.items() if x['item_kind'] == 'estm_tech' and x['status'] not in WITHDRAWN]
    estm_hit = {e for r in rc for e in (r[1], r[5]) if EL[e]['item_kind'] == 'estm_tech'}
    check['name_links'] = {
        'rows': len(rc),
        'by_type': dict(sorted(collections.Counter(EL[r[1]]['type'] for r in rc).items())),
        'by_kind_pair': {' ~ '.join(k): n for k, n in sorted(collections.Counter(kp(r[1], r[5]) for r in rc).items(), key=lambda kv: (-kv[1], kv[0]))},
        'same_name_pairs_not_taken': {'same KB': same_kb, 'different type': len(other_type),
                                      'two asset entries (S2E judges them from their definitions)': len(asset_named)},
        'different_type_by_type_pair': {' ~ '.join(k): n for k, n in sorted(collections.Counter(tuple(sorted((EL[a]['type'], EL[b]['type']))) for a, b in other_type).items())},
        'different_type_joined_by_a_published_link': {f'{a} ~ {b}': rel[(a, b)] for a, b in other_type if (a, b) in rel},
        'links_between_item_kinds_that_publish_links_to_each_other': len(agree),
        'of_them_joined_by_a_published_link': sum(1 for r in agree if (r[1], r[5]) in rel),
        'relations_of_those_published_links': dict(sorted(collections.Counter(x for r in agree for x in sorted(set(rel.get((r[1], r[5]), [])))).items())),
        'links_with_a_sub_technique_at_both_ends': len(subs),
        'of_them_parents_with_different_names': [f"{r[1]} ({parent(r[1])}) ~ {r[5]} ({parent(r[5])}): {r[2]}" for r in subs_diff],
        'estm_techniques': len(estm), 'estm_techniques_with_a_link': len(estm_hit),
        'estm_links_by_kb_of_other_end': dict(sorted(collections.Counter(EL[o]['kb'] for r in rc for e, o in ((r[1], r[5]), (r[5], r[1])) if EL[e]['item_kind'] == 'estm_tech').items())),
    }
    kb_of = lambda e: EL[e]['kb']
    kbp = lambda a, b: ' ~ '.join(sorted((kb_of(a), kb_of(b))))
    kb_pub = {kbp(r['subject_id'], r['object_id']) for r in published if kb_of(r['subject_id']) != kb_of(r['object_id'])}
    by_pair = collections.defaultdict(lambda: [0, set(), collections.Counter()])
    for r in rd:
        v = by_pair[kbp(r[1], r[5])]
        v[0] += 1
        v[1].add(frozenset((r[1], r[5])))
        v[2][r[4] or r[3]] += 1
    rcv = [recv[(r[1], r[5], r[13], r[14], r[15])] for r in rd]          # (receiving entry, other end) of each row
    tx = {(t, y) for r in rd for t, y in ((r[1], r[5]), (r[5], r[1])) if EL[t]['type'] == 'TTP' and EL[y]['type'] == 'asset'}
    check['carried_links'] = {
        'rows': len(rd),
        'same_entry_links': {k: len({sid for _, _, kk, sid in same if kk == k}) for k in SAME},
        'same_entry_links_between_two_types_not_used': dict(sorted(two_types.items())),
        'cwe_mapping_fits_in_the_xml': dict(sorted(fits_in_xml.items())),
        'cwe_taxonomy_mapping_links_by_mapping_fit': dict(sorted(fits_met.items())),
        'rows_by_same_entry_link': {k: sum(1 for r in rd if r[12] == k) for k in SAME},
        'rows_by_justification': dict(sorted(collections.Counter(r[7] for r in rd).items())),
        'not_carried': dict(sorted(not_carried.items())),
        'carried_link_inside_the_partner_kb': sum(1 for r, (a, b) in zip(rd, rcv) if kb_of(b) == kb_of(r[13])),
        'carried_link_between_two_kbs': sum(1 for r, (a, b) in zip(rd, rcv) if kb_of(b) != kb_of(r[13])),
        'receiving_entries': len({a for a, _ in rcv}),
        'receiving_entries_by_kb_and_type': dict(sorted(collections.Counter(f"{kb_of(a)} {EL[a]['type']}" for a in {a for a, _ in rcv}).items())),
        'entry_pairs': len({frozenset((r[1], r[5])) for r in rd}),
        'kb_pairs_joined_by_a_published_link': len(kb_pub),
        'kb_pairs_joined_by_a_published_or_carried_link': len(kb_pub | set(by_pair)),
        'by_kb_pair': {k: {'rows': v[0], 'entry_pairs': len(v[1]), 'published_links_between_the_two_kbs': k in kb_pub,
                           'relations': dict(v[2].most_common(3))} for k, v in sorted(by_pair.items(), key=lambda kv: (-kv[1][0], kv[0]))},
        'ttp_asset_pairs': len(tx),
        'ttp_asset_pairs_not_joined_by_a_published_link_or_a_stage1_row': len(tx - known),
    }
    re_ = [r for r in all_rows if part_of(r) == 'S2E']
    def_pred = {frozenset((r[1], r[5])): r[3] for r in re_}
    ends = {e for r in re_ for e in (r[1], r[5])}
    no_def = lambda pair: [e for e in sorted(pair) if not D.get(e)]
    check['definition_links'] = {
        'table_rows': len(table), 'table_rows_with_a_reviewer': reviewed, 'rows': len(re_),
        'by_predicate': dict(sorted(collections.Counter(r[3] for r in re_).items())),
        'by_kb_pair': dict(sorted(collections.Counter(f'{kb_of(r[1])} ~ {kb_of(r[5])} {r[3]}' for r in re_).items())),
        'by_item_kind_pair': dict(sorted(collections.Counter(f"{EL[r[1]]['item_kind']} ~ {EL[r[5]]['item_kind']} {r[3]}" for r in re_).items())),
        'entries': len(ends), 'entries_by_kb_and_item_kind': dict(sorted(collections.Counter(f"{kb_of(e)} {EL[e]['item_kind']}" for e in ends).items())),
        'candidate_pairs': len(cand), 'candidate_pairs_with_a_row': len(set(def_pred) & cand),
        'candidate_pairs_with_an_end_without_a_definition': sum(1 for p in cand if no_def(p)),
        'rows_whose_two_ends_a_published_link_also_joins': {f'{r[1]} ~ {r[5]} {r[3]}': sorted(set(rel[(r[1], r[5])])) for r in re_ if (r[1], r[5]) in rel},
        'same_name_asset_pairs': len(asset_named),
        'same_name_asset_pairs_by_row': dict(sorted(collections.Counter(def_pred.get(frozenset(p), 'no row') for p in asset_named).items())),
        'same_name_asset_pairs_without_a_row': [f'{a} ~ {b}' + (f" (no definition: {', '.join(no_def((a, b)))})" if no_def((a, b)) else '')
                                                for a, b in asset_named if frozenset((a, b)) not in def_pred],
    }
    hashes = {'field.tsv': tsv(TB / 'field.tsv', FIELD_COLS, [list(f) for f in fields]),
              'link_stage2.tsv': tsv(TB / 'link_stage2.tsv', LK_COLS, all_rows)}
    check['sha256'] = hashes
    (TB / 'stage2_checks.json').write_bytes((json.dumps(check, indent=1, ensure_ascii=False) + '\n').encode('utf-8'))
    for k, v in hashes.items():
        print(k, v)
    print('stage2_checks.json', hashlib.sha256((TB / 'stage2_checks.json').read_bytes()).hexdigest())


if __name__ == '__main__':
    main()
