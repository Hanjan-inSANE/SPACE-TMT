"""Check M3_elements/kb_explorer.html against the tables it shows. Shares no code with m3_explorer_build.py.

1. Decodes the data stored in the page (gzip + base64) and compares every entry and all four link sources,
   field row and value row with the corresponding M3 tables.
2. Opens the page in headless Chromium (Playwright) and, for every entry, compares the links the page finds
   (other entry, number of published / stage-1 / stage-2 / stage-3 rows) with the links counted from the tables.
Writes M3_elements/kb_explorer_check.json (LF). Run: python -I -X utf8 scripts/m3_explorer_check.py
"""
import base64
import collections
import csv
import gzip
import json
import pathlib
import re
import sys

sys.dont_write_bytecode = True
ROOT = pathlib.Path(__file__).resolve().parents[1]
TB = ROOT / 'M3_elements'
PAGE = TB / 'kb_explorer.html'
csv.field_size_limit(10 ** 9)
tsv = lambda n: list(csv.DictReader((TB / n).open(encoding='utf-8', newline=''), delimiter='\t'))
results = {}


def tally(name, want, have):
    """want and have are multisets (Counters) of tuples; record sizes and the equal part."""
    results[name] = {'in_tables': sum(want.values()), 'in_page': sum(have.values()), 'equal': sum((want & have).values())}


html = PAGE.read_text(encoding='utf-8')
blob = re.search(r'<script id="data" type="application/octet-stream">([^<]+)</script>', html).group(1)
D = json.loads(gzip.decompress(base64.b64decode(blob)).decode('utf-8'))
S, KB = D['s'], D['kb']
eid = lambda i: f"{KB[D['e'][i][0]][0]}:{D['e'][i][1]}"
# entries
want = collections.Counter((r['element_id'], r['name'], r['type'], r['item_kind'], r['status'], r['level']) for r in tsv('element.tsv'))
have = collections.Counter((eid(i), e[2], D['ty'][e[3]], D['kd'][e[4]][0], D['st'][e[5]], e[6]) for i, e in enumerate(D['e']))
tally('entries (id, name, type, kind, status, level)', want, have)
# published links
LK = tsv('link.tsv')
want = collections.Counter((r['link_id'], r['subject_id'], r['object_id'], r['predicate_label'], r['predicate_id']) for r in LK if not r['link_id'].startswith('S1#'))
have = collections.Counter((p[0], eid(p[1]), eid(p[2]), S[p[3]], S[p[4]]) for p in D['p'])
tally('published links (id, subject, object, relation as written, predicate)', want, have)
# stage 1
want = collections.Counter((r['link_id'], r['subject_id'], r['object_id'], r['ext_via'], r['ext_link_1'], r['ext_link_2']) for r in LK if r['link_id'].startswith('S1#'))
s1 = D['s1']
have = collections.Counter((f'S1#{k + 1}', eid(s1[5 * k]), eid(s1[5 * k + 1]), eid(s1[5 * k + 2]), D['p'][s1[5 * k + 3]][0], D['p'][s1[5 * k + 4]][0])
                           for k in range(len(s1) // 5))
tally('stage-1 links (id, subject, object, via, both published links)', want, have)
# stage 2
want = collections.Counter((r['link_id'], r['subject_id'], r['object_id'], r['predicate_id'], r['mapping_justification'], r['ext_via'], r['ext_link_1'],
                            r['ext_link_2'], r['ext_detail'], r['ext_where_written'], r['predicate_label']) for r in tsv('link_stage2.tsv'))
lk = lambda p, n: D['p'][p][0] if p >= 0 else (f'S2#{n}' if n >= 0 else '')
have = collections.Counter((f'S2#{x[0]}', eid(x[1]), eid(x[2]), S[x[3]], S[x[4]], eid(x[5]) if x[5] >= 0 else '', lk(x[6], x[10]), lk(x[9], x[11]),
                            S[x[7]], S[x[8]], S[x[12]]) for x in D['s2'])
tally('stage-2 links (all columns shown)', want, have)
# stage 3: preserve the full quoted evidence JSON in the page
want = collections.Counter((r['link_id'], r['subject_id'], r['object_id'], r['predicate_label'], r['predicate_id'], r['ext_detail'])
                           for r in tsv('link_stage3.tsv'))
have = collections.Counter((x[0], eid(x[1]), eid(x[2]), S[x[3]], S[x[4]], S[x[5]]) for x in D['s3'])
tally('stage-3 links (id, endpoints, predicate, full evidence)', want, have)
# fields and values
want = collections.Counter((r['element_id'], r['field'], r['value'], r['source_text'], r['term'], r['rule'], r['source']) for r in tsv('field.tsv'))
have = collections.Counter((eid(x[0]), S[x[1]], S[x[3]], S[x[4]], S[x[5]], S[x[6]], S[x[7]]) for x in D['f'])
tally('stage-2 fields', want, have)
want = collections.Counter((r['element_id'], r['field'], r['value']) for r in tsv('element_value.tsv'))
have = collections.Counter((eid(x[0]), S[x[1]], S[x[2]]) for x in D['v'])
tally('values written inside entries', want, have)
# links each entry has, counted from the tables
cnt = collections.defaultdict(lambda: [0, 0, 0, 0])
for r in LK:
    a, b = r['subject_id'], r['object_id']
    if a != b:
        k = 1 if r['link_id'].startswith('S1#') else 0
        cnt[(a, b)][k] += 1
        cnt[(b, a)][k] += 1
for r in tsv('link_stage2.tsv'):
    a, b = r['subject_id'], r['object_id']
    if a != b:
        cnt[(a, b)][2] += 1
        cnt[(b, a)][2] += 1
for r in tsv('link_stage3.tsv'):
    a, b = r['subject_id'], r['object_id']
    if a != b:
        cnt[(a, b)][3] += 1
        cnt[(b, a)][3] += 1
want = collections.Counter((a, b, *v) for (a, b), v in cnt.items())
# the same, as the page finds them
from playwright.sync_api import sync_playwright  # noqa: E402
have = collections.Counter()
with sync_playwright() as pw:
    br = pw.chromium.launch()
    pg = br.new_page()
    errors = []
    pg.on('pageerror', lambda e: errors.append(str(e)))
    pg.goto(PAGE.resolve().as_uri())
    pg.wait_for_function('window.__explorer !== undefined', timeout=120000)
    n = len(D['e'])
    for start in range(0, n, 1500):
        part = pg.evaluate('([a, b]) => { const X = window.__explorer, out = []; for (let i = a; i < b; i++) out.push([X.eid(i), X.linksOf(i)]); return out; }',
                           [start, min(n, start + 1500)])
        for e, lst in part:
            for o, np_, n1, n2, n3 in lst:
                have[(e, o, np_, n1, n2, n3)] += 1
    br.close()
tally('links of every entry as the page finds them (entry, other entry, published, stage 1, stage 2, stage 3)', want, have)
results['page errors'] = {'in_tables': 0, 'in_page': len(errors), 'equal': 0}
out = {'checks': results, 'all_equal': all(v['in_tables'] == v['in_page'] == v['equal'] for v in results.values())}
(TB / 'kb_explorer_check.json').write_bytes((json.dumps(out, indent=1, ensure_ascii=False) + '\n').encode('utf-8'))
for k, v in results.items():
    print(v, k)
print('all_equal', out['all_equal'])
