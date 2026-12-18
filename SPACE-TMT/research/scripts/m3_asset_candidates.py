"""Candidate pairs for the asset correspondence table (scripts/m3_asset_match.tsv, part S2E of M3_elements/link_stage2.tsv).

A candidate is only a pair to compare: whether two asset entries of two KBs denote the same thing is decided in the table by
comparing the characteristics that each KB writes in its definition of the entry (ISO 860:2007), never here.
Entries: asset entries (M3_elements/element.tsv) that their publisher has not withdrawn, except EMB3D emb_prop (each states
a feature of a device, e.g. "Device includes a bootloader": a property value, not a thing).
Definitions, as each KB writes them: D3FEND :definition (d3fend-protege.ttl, both "..." and \"\"\"...\"\"\"); ATT&CK
description (STIX 20.1, enterprise, ics, mobile); SPARTA description (sparta_sc_decomp_v4.0.1.json.gz); AEROGND function
group definition and function definition (the text after the first ':') (VTR-2026-00702 Attachment 1, App C Table 3);
A38 characteristics (M3_elements/uas_item.tsv). Cleaned the same way everywhere: "(Citation: ...)" removed, a markdown
link [text](url) read as its text, white space collapsed.
Designations: the name (AEROGND gnd_func: the part before the first ':'), D3FEND skos:altLabel and d3f:synonym, and each
of them without a closing bracket that abbreviates it (Schwartz-Hearst test), e.g. 'Operating System (OS)'.
For every entry of a KB other than D3FEND and every other KB, the candidates are
  (a) the entries of that KB with an equal designation (case, '&' = 'and', punctuation as space, last word singular),
  (b) when that KB has at least as many entries as the entry's own KB: the K entries of that KB nearest to it by a
      sentence model used as a tool (sentence-transformers/all-mpnet-base-v2, local copy, CPU; cosine of
      "designation. definition"; ties by element ID); K is measured in this direction only (below), and taken the
      other way it would make about half of a small KB a candidate of every entry (A38 has 9 entries), and
  (c) the entries of that KB whose designation ends in the same word (normalized as in (a)).
K is the smallest number that places, for every link by which MITRE says that an asset entry of ATT&CK and one of D3FEND
are the same (d3f:exactly "identical to or fully corresponds to", rdfs:isDefinedBy; link.tsv), the D3FEND end among the K
nearest D3FEND entries of the ATT&CK end (withdrawn ATT&CK ends included for this measurement only). The ranks of MITRE's
other links between the two (d3f:broader, d3f:narrower, rdfs:seeAlso) and of the pairs with an equal designation are
recorded too (asset_candidate_checks.json).
(c) is there for a counterpart whose designation adds or drops a qualifier, such as the vehicle or environment ('OT
Actuator', 'Vehicle Software'), and which (b) can rank low: MITRE's d3f:broader links between the two KBs rank 1, 8
and 98. Its ground is measured on the generic relations that D3FEND itself states between its live asset entries
(rdfs:subClassOf between two named classes): the share whose two designations end in the same word, against the share
whose narrower entry's definition writes a designation of the broader one (the other way considered); both are in
asset_candidate_checks.json. A candidate is never a link by itself: generic relations are not links of the table.
Pairs of two D3FEND entries are not candidates (one KB). A pair of two other KBs is found from both of its ends.
Read only: M0_inputs/, M3_elements/element.tsv, link.tsv, uas_item.tsv. Writes M3_elements/asset_candidate.tsv and
asset_candidate_checks.json (LF).  Run twice and compare sha256:  python -I -X utf8 scripts/m3_asset_candidates.py
"""
import collections
import csv
import gzip
import hashlib
import io
import json
import os
import pathlib
import re
import sys
import zipfile

sys.dont_write_bytecode = True
os.environ.setdefault('HF_HUB_OFFLINE', '1')
os.environ.setdefault('TRANSFORMERS_OFFLINE', '1')
ROOT = pathlib.Path(__file__).resolve().parents[1]
M0, TB = ROOT / 'M0_inputs', ROOT / 'M3_elements'
WITHDRAWN = ('deprecated', 'revoked', 'obsolete', 'not found')
KBS = ('A38', 'AEROGND', 'ATTACK', 'D3FEND', 'SPARTA')
REF_PREDICATES = ('d3f:exactly', 'd3f:broader', 'd3f:narrower', 'rdfs:isDefinedBy', 'rdfs:seeAlso')
SAME_PREDICATES = ('d3f:exactly', 'rdfs:isDefinedBy')     # the links that say the two are the same (they set K)
MODEL = 'sentence-transformers/all-mpnet-base-v2'
COLS = ['entry_id', 'entry_name', 'candidate_kb', 'candidate_id', 'candidate_name', 'rank', 'cosine', 'routes',
        'same_designation', 'same_last_word']
ROUTES = ('a', 'b', 'c')     # (a) equal designation, (b) among the K nearest, (c) same last word
csv.field_size_limit(10 ** 9)


def read_tsv(p):
    with p.open(encoding='utf-8', newline='') as f:
        return list(csv.DictReader(f, delimiter='\t'))


def clean(s):
    s = re.sub(r'\(Citation:[^)]*\)', '', s or '')
    s = re.sub(r'\[([^\]]+)\]\([^)]*\)', r'\1', s)
    return re.sub(r'\s+', ' ', s).strip()


def d3fend_texts():
    """D3FEND class -> (definition, [alternative names])."""
    t = (M0 / 'd3fend' / 'd3fend-protege.ttl').read_text(encoding='utf-8')
    long_ = []

    def keep(m):
        long_.append(m.group(1))
        return f'"""#{len(long_) - 1}#"""'
    t = re.sub(r'"""(.*?)"""', keep, t, flags=re.S)
    out = {}
    for b in re.split(r'\n(?=:[^\s])', t):
        m = re.match(r':(\S+)\s', b)
        if not m:
            continue
        d = re.search(r':definition\s+"""#(\d+)#"""', b)
        if d:
            text = long_[int(d.group(1))]
        else:
            d = re.search(r':definition\s+"((?:[^"\\]|\\.)*)"', b)
            text = d.group(1).replace('\\"', '"').replace('\\\\', '\\') if d else ''
        alts = []
        for key in ('skos:altLabel', ':synonym'):
            for a in re.finditer(re.escape(key) + r'\s+((?:"[^"]*"(?:@\w+)?\s*,?\s*)+)', b):
                alts += re.findall(r'"([^"]+)"', a.group(1))
        prev = out.get(m.group(1), ('', []))
        out[m.group(1)] = (prev[0] or text, prev[1] + alts)
    return out


def definitions(EL):
    D, ALT = {}, collections.defaultdict(list)
    for c, (d, alts) in d3fend_texts().items():
        if 'D3FEND:' + c in EL:
            D['D3FEND:' + c] = d
            ALT['D3FEND:' + c] = alts
    objs = json.load(zipfile.ZipFile(M0 / 'attack' / 'enterprise-attack-20.1.json.zip').open('enterprise-attack-20.1.json'))['objects']
    for dm in ('ics', 'mobile'):
        objs += json.loads((M0 / 'attack' / f'{dm}-attack-20.1.json').read_text(encoding='utf-8'))['objects']
    for o in objs:
        eid = next((f"ATTACK:{r['external_id']}" for r in o.get('external_references', []) if r.get('source_name') == 'mitre-attack'), None)
        if eid in EL and o.get('description') and eid not in D:
            D[eid] = o['description']
    for r in json.load(gzip.open(M0 / 'sparta' / 'sparta_sc_decomp_v4.0.1.json.gz', 'rt', encoding='utf-8'))['nodes']:
        D['SPARTA:SD-' + r['num']] = r['description']
    import openpyxl
    ws = openpyxl.load_workbook(M0 / 'sparta' / 'VTR-2026-00702_RevA_Attachment1_Combined.xlsx', read_only=True)['Attachment1_App_C_Tbl_3']
    fg = None
    for r in list(ws.iter_rows(values_only=True))[2:]:
        if r[1]:
            fg = r[1].strip()
            if r[2]:
                D['AEROGND:GFG:' + fg] = r[2]
        if r[3] and ':' in r[3]:
            D[f"AEROGND:GF:{fg}/{r[3].split(':')[0].strip()}"] = r[3].split(':', 1)[1]
    for r in read_tsv(TB / 'uas_item.tsv'):
        if r['item_id'] in EL:
            D[r['item_id']] = r['characteristics']
    return {k: clean(v) for k, v in D.items()}, ALT


def sing(w):
    if w.endswith('ies') and len(w) > 4:
        return w[:-3] + 'y'
    if w.endswith(('sses', 'xes', 'ches', 'shes')):
        return w[:-2]
    if w.endswith('s') and not w.endswith(('ss', 'us', 'is')) and len(w) > 3:
        return w[:-1]
    return w


def norm(s):
    s = re.sub(r'[^a-z0-9]+', ' ', s.lower().replace('&', ' and ')).strip()
    if not s:
        return ''
    w = s.split()
    w[-1] = sing(w[-1])
    return ' '.join(w)


def designation(e):
    n = e['name'].strip()
    return n.split(':')[0].strip() if e['item_kind'] == 'gnd_func' else n


def sh_long_form(short, long):
    """Schwartz & Hearst (2003) findBestLongForm: the long form inside `long` that `short` abbreviates, or None."""
    s, l = len(short) - 1, len(long) - 1
    while s >= 0:
        c = short[s].lower()
        if not c.isalnum():
            s -= 1
            continue
        while (l >= 0 and long[l].lower() != c) or (s == 0 and l > 0 and long[l - 1].isalnum()):
            l -= 1
        if l < 0:
            return None
        l -= 1
        s -= 1
    return long[long.rfind(' ', 0, l + 1) + 1:]


def designations(e, alts):
    """The name, the alternative names, and each of them without a closing bracket that abbreviates it, e.g.
    'Operating System (OS)' -> 'Operating System' (the bracket is an abbreviation when the Schwartz-Hearst test finds it)."""
    out = [designation(e)] + list(alts)
    for n in list(out):
        m = re.match(r'^(.*\S)\s*\(([^()]+)\)\s*$', n)
        if m and re.fullmatch(r"[A-Za-z0-9&/\-.']{2,12}", m.group(2).strip()) and any(c.isupper() for c in m.group(2)):
            lf = sh_long_form(m.group(2).strip(), m.group(1).strip())
            if lf and len(lf) > len(m.group(2).strip()):
                out.append(m.group(1).strip())
    return out


def last_words(e, alts):
    return {norm(n).split()[-1] for n in designations(e, alts) if norm(n)}


def d3fend_generic_relations(live):
    """(narrower, broader) for every rdfs:subClassOf that D3FEND states between two named classes that are live entries."""
    t = re.sub(r'"""(.*?)"""', '""', (M0 / 'd3fend' / 'd3fend-protege.ttl').read_text(encoding='utf-8'), flags=re.S)
    out = set()
    for b in re.split(r'\n(?=:[^\s])', t):
        m = re.match(r':(\S+)\s', b)
        if not m:
            continue
        for p in re.finditer(r'rdfs:subClassOf\s+((?::[\w\-]+\s*,?\s*)+)', b):
            for q in re.findall(r':([\w\-]+)', p.group(1)):
                if 'D3FEND:' + m.group(1) in live and 'D3FEND:' + q in live:
                    out.add(('D3FEND:' + m.group(1), 'D3FEND:' + q))
    return sorted(out)


def tsv(path, cols, rows):
    buf = io.StringIO()
    w = csv.writer(buf, delimiter='\t', lineterminator='\n')
    w.writerow(cols)
    w.writerows(rows)
    data = buf.getvalue().encode('utf-8')
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def main():
    import numpy as np
    from sentence_transformers import SentenceTransformer
    EL = {r['element_id']: r for r in read_tsv(TB / 'element.tsv')}
    D, ALT = definitions(EL)
    live = sorted(i for i, e in EL.items() if e['type'] == 'asset' and e['status'] not in WITHDRAWN and e['name'].strip()
                  and e['item_kind'] != 'emb_prop')
    assert {EL[i]['kb'] for i in live} == set(KBS), {EL[i]['kb'] for i in live}
    # reference: MITRE's links between ATT&CK and D3FEND asset entries (link.tsv)
    ref = []
    with (TB / 'link.tsv').open(encoding='utf-8', newline='') as f:
        for r in csv.DictReader(f, delimiter='\t'):
            s, o = EL.get(r['subject_id']), EL.get(r['object_id'])
            if r['predicate_id'] in REF_PREDICATES and s and o and s['type'] == o['type'] == 'asset' \
                    and {s['kb'], o['kb']} == {'ATTACK', 'D3FEND'}:
                a, d = (r['subject_id'], r['object_id']) if s['kb'] == 'ATTACK' else (r['object_id'], r['subject_id'])
                ref.append((a, d, r['predicate_id'], r['link_id']))
    ids = sorted(set(live) | {a for a, *_ in ref})
    text = {i: designation(EL[i]) + '. ' + D.get(i, '') for i in ids}
    model = SentenceTransformer(MODEL, device='cpu')
    E = model.encode([text[i] for i in ids], batch_size=32, normalize_embeddings=True, show_progress_bar=False)
    pos = {i: k for k, i in enumerate(ids)}
    by_kb = {kb: [i for i in live if EL[i]['kb'] == kb] for kb in KBS}
    M = {kb: E[[pos[i] for i in by_kb[kb]]] for kb in KBS}

    def ranked(x, kb):
        s = M[kb] @ E[pos[x]]
        order = sorted(range(len(by_kb[kb])), key=lambda j: (-round(float(s[j]), 6), by_kb[kb][j]))
        return [(by_kb[kb][j], float(s[j])) for j in order]
    ranks = []
    for a, d, p, lid in sorted(ref):
        r = [i for i, _ in ranked(a, 'D3FEND')]
        ranks.append({'link': lid, 'attack': a, 'attack_status': EL[a]['status'], 'predicate': p, 'd3fend': d,
                      'rank_of_d3fend_end': r.index(d) + 1 if d in r else None,
                      'same_last_word': bool(last_words(EL[a], ALT.get(a, [])) & last_words(EL[d], ALT.get(d, [])))})
    K = max(x['rank_of_d3fend_end'] for x in ranks if x['predicate'] in SAME_PREDICATES)
    # designations and their last words
    des, last, LW = collections.defaultdict(set), collections.defaultdict(set), {}
    for i in live:
        for n in designations(EL[i], ALT.get(i, [])):
            if norm(n):
                des[norm(n)].add(i)
        LW[i] = last_words(EL[i], ALT.get(i, []))
        for w in LW[i]:
            last[w].add(i)
    # ground of (c): D3FEND's own generic relations
    gen = d3fend_generic_relations(set(live))

    def writes(i, j):
        """the definition of i writes a designation of j (the other way considered for (c))"""
        d = ' ' + norm(D.get(i, '')) + ' '
        return any(f' {norm(n)} ' in d or f' {norm(n)}s ' in d for n in designations(EL[j], ALT.get(j, [])) if norm(n))
    ground_c = {'d3fend_generic_relations': len(gen),
                'designations_end_in_the_same_word': sum(1 for c, p in gen if LW[c] & LW[p]),
                'narrower_definition_writes_a_designation_of_the_broader': sum(1 for c, p in gen if writes(c, p)),
                'either': sum(1 for c, p in gen if LW[c] & LW[p] or writes(c, p))}
    eq_ranks = []
    for x in live:
        if EL[x]['kb'] == 'D3FEND':
            continue
        for n in designations(EL[x], ALT.get(x, [])):
            for y in sorted(des.get(norm(n), ())):
                if EL[y]['kb'] != EL[x]['kb']:
                    r = [i for i, _ in ranked(x, EL[y]['kb'])]
                    eq_ranks.append({'entry': x, 'candidate': y, 'designation': norm(n), 'rank': r.index(y) + 1})
    rows = []
    for x in live:
        if EL[x]['kb'] == 'D3FEND':
            continue
        same = collections.defaultdict(set)
        for n in designations(EL[x], ALT.get(x, [])):
            for y in des.get(norm(n), ()):
                if EL[y]['kb'] != EL[x]['kb']:
                    same[y].add(norm(n))
        for kb in KBS:
            if kb == EL[x]['kb']:
                continue
            r = ranked(x, kb)
            rank = {y: k for k, (y, _) in enumerate(r, 1)}
            cos = dict(r)
            found = collections.defaultdict(set)
            for y in same:
                if EL[y]['kb'] == kb:
                    found[y].add('a')
            if len(by_kb[kb]) >= len(by_kb[EL[x]['kb']]):
                for y, _ in r[:K]:
                    found[y].add('b')
            for w in LW[x]:
                for y in last[w]:
                    if EL[y]['kb'] == kb:
                        found[y].add('c')
            for y, ro in found.items():
                rows.append([x, EL[x]['name'], kb, y, EL[y]['name'], rank[y], f'{cos[y]:.3f}', ' '.join(sorted(ro)),
                             ' | '.join(sorted(same.get(y, ()))), ' | '.join(sorted(LW[x] & LW[y]))])
    rows.sort(key=lambda r: (r[0], r[2], r[5], r[3]))
    pairs = {frozenset((r[0], r[3])) for r in rows}
    pair_routes = collections.defaultdict(set)
    for r in rows:
        pair_routes[frozenset((r[0], r[3]))] |= set(r[7].split())
    check = {'model': MODEL, 'K': K, 'reference_links': ranks, 'ground_of_route_c': ground_c,
             'entries': {kb: len(v) for kb, v in by_kb.items()},
             'entries_without_a_definition': dict(sorted(collections.Counter(EL[i]['kb'] + ' ' + EL[i]['item_kind'] for i in live if not D.get(i)).items())),
             'candidate_rows': len(rows), 'candidate_pairs': len(pairs),
             'rows_by_kb_pair': dict(sorted(collections.Counter(EL[r[0]]['kb'] + ' -> ' + r[2] for r in rows).items())),
             'rows_by_routes': dict(sorted(collections.Counter(r[7] for r in rows).items())),
             'pairs_by_routes': dict(sorted(collections.Counter(' '.join(sorted(v)) for v in pair_routes.values()).items())),
             'ranks_of_pairs_with_an_equal_designation': eq_ranks}
    check['sha256'] = {'asset_candidate.tsv': tsv(TB / 'asset_candidate.tsv', COLS, rows)}
    (TB / 'asset_candidate_checks.json').write_bytes((json.dumps(check, indent=1, ensure_ascii=False) + '\n').encode('utf-8'))
    print('K', K, '| rows', len(rows), '| pairs', len(pairs), '| ground of (c)', ground_c)
    print('pairs by routes', check['pairs_by_routes'])
    print('asset_candidate.tsv', check['sha256']['asset_candidate.tsv'])
    print('asset_candidate_checks.json', hashlib.sha256((TB / 'asset_candidate_checks.json').read_bytes()).hexdigest())


if __name__ == '__main__':
    main()
