"""Audit of the UAS items (M3_elements/uas_item.tsv, uas_link.tsv) against the reports, with another PDF reader (pypdf; the
build uses pdfplumber) and no code shared with m3_uas_items_build.py. Text is compared with all white space removed and
in lower case, so a different line breaking does not matter.
  1 every item's designation (and the report's own ID, if any) is in its report's text;
  2 every "relevant CWE" link: the CWE number is written between the attack's reference and the next reference of
    Tables 10-14, read in pypdf's order;
  3 every Table 10-14 attack reference written in the tables is an item, and no other;
  4 every Table 22 strategy (its first sentence) is written after the reference it is linked to.
Writes M3_elements/uas_audit.json (LF). Run: python -I -X utf8 scripts/m3_uas_items_audit.py
"""
import csv
import json
import pathlib
import re
import sys

import pypdf

sys.dont_write_bytecode = True
ROOT = pathlib.Path(__file__).resolve().parents[1]
RP, TB = ROOT / 'M0_inputs' / 'uas_reports', ROOT / 'M3_elements'
FILES = {'A38': 'faa_assure_a38_literature_review.pdf', 'MITRE-OG0067': 'mitre_og0067_uas_security_overview.pdf',
         'NASA-UAM': 'nasa_ntrs_20205011059.pdf'}
squash = lambda s: re.sub(r'\s+', '', s).lower().replace('’', "'")
read = lambda p: list(csv.DictReader(p.open(encoding='utf-8', newline=''), delimiter='\t'))
items, links = read(TB / 'uas_item.tsv'), read(TB / 'uas_link.tsv')
pages = {k: [p.extract_text() or '' for p in pypdf.PdfReader(RP / f).pages] for k, f in FILES.items()}
text = {k: squash(' '.join(v)) for k, v in pages.items()}
checks = {}
# 1 designations
ok = []
for it in items:
    name = it['name']
    if it['level'] == 'defense strategy':
        name = re.sub(r'\s*\([^()]*(\([^()]*\))?[^()]*\)$', '', name)      # the component the build adds in brackets
    ref_ok = True
    if it['report'] == 'A38' and it['level'] in ('attack', 'attack on a component') and not it['item_id'].endswith(('HW-S', 'HW-J')):
        ref_ok = squash(it['report_ref']) in text['A38']
    ok.append(squash(name) in text[it['report']] and ref_ok)
checks['1 designations and own IDs written in the report'] = (len(items), sum(ok), len(items))
# 2 and 3: Tables 10-14 read in pypdf's order, cut at each attack reference
a38 = ' '.join(pages['A38'][37:48])
row_refs = [r for r in {it['report_ref'] for it in items if it['report'] == 'A38' and it['level'] in ('attack', 'attack on a component')} if '-' in r]
alt = '|'.join(re.escape(r).replace(r'\-', r'\s*-\s*').replace('/', r'\s*/\s*') for r in sorted(row_refs, key=len, reverse=True))
ref_re = re.compile(r'(?<![A-Za-z])(' + alt + r')(?![A-Za-z/])')       # the references written in the tables, any line breaking
tables = a38[a38.find('Table 10. Threats to UAV Hardware'):]
starts = [(m.start(), re.sub(r'\s+', '', m.group(1))) for m in ref_re.finditer(tables)]
seg = {}
for k, (pos, r) in enumerate(starts):
    end = starts[k + 1][0] if k + 1 < len(starts) else len(tables)
    if r in row_refs:
        seg.setdefault(r, '')
        seg[r] += tables[pos:end]
want = {(it['report_ref'], l['object_id']) for l in links if l['relation_as_written'] == 'relevant CWE'
        for it in items if it['item_id'] == l['subject_id']}
have = {(r, f'CWE:CWE-{n}') for r, s in seg.items() for n in re.findall(r'CWE-\s*(\d+)', s)}
checks['2 relevant-CWE links, rebuilt from the text after each reference'] = (len(have), len(have & want), len(want))
in_tables = {r for r in seg}
items_refs = {it['report_ref'] for it in items if it['report'] == 'A38' and it['place'].startswith('Table 1') and it['place'] != 'Table 10 labels'}
checks['3 attack references of Tables 10-14 that are items'] = (len(in_tables), len(in_tables & items_refs), len(items_refs))
# 4 Table 22 strategies after their reference
t22 = squash(' '.join(pages['A38'][78:83]))
ok4 = []
for it in items:
    if it['place'] == 'Table 22':
        ref, first = squash(it['report_ref'][4:]), squash(it['name'])
        i = t22.find(ref[:6])
        ok4.append(i >= 0 and first in t22[i:])
checks['4 Table 22 strategies written after their reference'] = (len(ok4), sum(ok4), len(ok4))
out = {'checks': {k: {'rebuilt': v[0], 'equal': v[1], 'in_file': v[2]} for k, v in checks.items()}}
out['all_equal'] = all(v[0] == v[1] == v[2] for v in checks.values())
(TB / 'uas_audit.json').write_bytes((json.dumps(out, indent=1, ensure_ascii=False) + '\n').encode('utf-8'))
for k, v in out['checks'].items():
    print(v, k)
print('all_equal', out['all_equal'])
