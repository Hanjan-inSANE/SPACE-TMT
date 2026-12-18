"""Itemize the UAS reports in M0_inputs/uas_reports/ under one set of criteria (Joon, 2026-12-02: "연구자 답게 철저한 기준에
따라서, 독립적이고 개별적으로 의미를 가지는 단위로 구성하라고").

Unit: a concept, ISO 1087:2019 3.2.7 "unit of knowledge created by a unique combination of characteristics". A place where a
report enumerates things is read only if scripts/m3_uas_places.tsv says so, with its ground quoted from the report. There a
candidate becomes an item when
  C1 designation      the report names it or gives it its own ID;
  C2 type             the report's own label for the place names a risk-factor role (NIST SP 800-30 Rev. 1): threat or
                      attack -> TTP, mitigation, countermeasure, safeguard or defense -> mitigation, component -> asset;
  C3 characteristics  the report states what it is (a description cell, a definition paragraph, the list text);
  C4 independence     the report does not declare the place a restatement of another of its places, nor mark it as another
                      source's (a citation in its caption or title);
  C5 one concept      candidates with the same designation in one place are one item only if their characteristics are the
                      same; a designation is not split unless the report describes the parts separately.
Level: the report's own structure (its ID codes, units it refers to as a whole, its subsections); recorded, not inherited.
Links: only those a report states: a column (Relevant CWEs), a reference to another unit (Attack Reference), the section a
unit is listed under, or the threat a safeguard paragraph names.
Text: cells are read by the lines the PDF draws (a row boundary is a height where drawn edges span the table); a line break
inside a word is joined only when the joined word occurs elsewhere in the same report and the first part does not.
Reads M0_inputs/uas_reports/*.pdf, scripts/m3_uas_places.tsv, M3_elements/element.tsv. Writes M3_elements/uas_item.tsv,
uas_link.tsv, uas_candidate.tsv, uas_checks.json (LF). Needs pdfplumber. Run twice and compare sha256.
"""
import collections
import csv
import hashlib
import io
import json
import pathlib
import re
import sys

import pdfplumber

sys.dont_write_bytecode = True
ROOT = pathlib.Path(__file__).resolve().parents[1]
RP, TB = ROOT / 'M0_inputs' / 'uas_reports', ROOT / 'M3_elements'
A38, OG, UAM = 'faa_assure_a38_literature_review.pdf', 'mitre_og0067_uas_security_overview.pdf', 'nasa_ntrs_20205011059.pdf'
csv.field_size_limit(10 ** 9)
CHECK = collections.OrderedDict()


def tsv(path, cols, rows):
    buf = io.StringIO()
    w = csv.writer(buf, delimiter='\t', lineterminator='\n')
    w.writerow(cols)
    w.writerows(rows)
    data = buf.getvalue().encode('utf-8')
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


class Doc:
    """A report: its pages, the words it uses (to decide line-break joins), and its page texts. A report printed in two
    text columns is read column by column (left half, then right half of each page)."""
    def __init__(self, name, columns=1):
        self.name = name
        self.pdf = pdfplumber.open(RP / name)
        if columns == 1:
            self.text = [p.extract_text() or '' for p in self.pdf.pages]
        else:
            self.text = [(p.crop((0, 0, p.width / 2, p.height)).extract_text() or '') + '\n' +
                         (p.crop((p.width / 2, 0, p.width, p.height)).extract_text() or '') for p in self.pdf.pages]
        self.known, self.at_break = collections.Counter(), collections.Counter()
        for t in self.text:
            lines = t.split('\n')
            for k, line in enumerate(lines):
                toks = line.split()
                for j, w in enumerate(toks):
                    w2 = re.sub(r'^\W+|\W+$', '', w).lower()
                    if w2:
                        self.known[w2] += 1
                        if j == len(toks) - 1 and k < len(lines) - 1:
                            self.at_break[w2] += 1
        self.joins = []

    def clean(self, lines):
        """Join the lines of one cell or paragraph into text: '-' at a line end joins without a space; a word broken without
        a hyphen joins when the joined word occurs elsewhere in the report and the first part occurs only at line ends."""
        out = ''
        for line in [l.strip() for l in lines if l.strip()]:
            if not out:
                out = line
                continue
            last, first = out.split()[-1], line.split()[0]
            a, b = re.sub(r'\W+$', '', last).lower(), re.sub(r'^\W+', '', first).lower()
            if len(last) > 1 and last[-1] in '-/' and (last[-2].isalnum() or last[-2] == ')') and \
                    (first[:1].islower() or first[:1].isdigit() or last[-1] == '/' or self.known.get(norm_tok(last + first), 0) > 0):
                out += line                            # a word broken after its hyphen or slash
                self.joins.append(f'{last}|{first}')
            elif a and b and re.fullmatch(r'[a-z]+', a) and re.fullmatch(r'[a-z]+\W*', b) and \
                    self.known.get(a + re.sub(r'\W+$', '', b), 0) > 0 and (self.known[a] <= 1 or self.known[a] <= self.at_break[a]):
                out += line
                self.joins.append(f'{last}|{first}')
            else:
                out += ' ' + line
        return re.sub(r'\s+', ' ', out).strip()

    def tables(self, pages):
        """Tables of the given pages by the lines the PDF draws: {caption number: [rows of cells (lists of lines)]}.
        A row boundary is a height where drawn horizontal edges span the table; the columns are those of the table's header
        row that hold text (each header cell's left edge), used for every page the table runs over; a table piece without a
        caption above it continues the table before it."""
        frags, table = [], None
        for pno in pages:
            page = self.pdf.pages[pno - 1]
            caps = [(m['top'], int(m['groups'][0])) for m in page.search(r'Table (\d+)\.', regex=True)]
            words = page.extract_words()
            for tb in page.find_tables():
                x0, top, x1, bottom = tb.bbox
                cov = collections.Counter()
                for e in page.edges:
                    if e['orientation'] == 'h' and top - 2 <= e['top'] <= bottom + 2:
                        cov[round(e['top'])] += min(e['x1'], x1) - max(e['x0'], x0)
                seps = []
                for y in sorted(y for y, l in cov.items() if l >= 0.95 * (x1 - x0)):
                    if not seps or y - seps[-1] > 3:
                        seps.append(y)
                cap = next((n for t, n in caps if 0 <= top - t <= 60), None)
                if cap is not None:
                    table = cap
                inside = [w for w in words if x0 <= (w['x0'] + w['x1']) / 2 <= x1 and seps and seps[0] <= (w['top'] + w['bottom']) / 2 < seps[-1]]
                vx = sorted({round(e['x0']) for e in page.edges if e['orientation'] == 'v' and e['top'] <= bottom and e['bottom'] >= top})
                frags.append(dict(table=table, has_caption=cap is not None, x1=x1, seps=seps, words=inside, vx=vx))
        out = collections.OrderedDict()
        canon = {}
        for f in frags:
            if f['table'] is None or len(f['seps']) < 2:
                continue
            body = f['seps']
            if f['has_caption'] and f['table'] not in canon:        # the header band gives the columns
                hb = (f['seps'][0], f['seps'][1])
                edges = []
                for x in f['vx']:
                    if not edges or x - edges[-1] > 3:
                        edges.append(x)
                left = []
                for j in range(len(edges) - 1):
                    if any(edges[j] <= (w['x0'] + w['x1']) / 2 < edges[j + 1] and hb[0] <= (w['top'] + w['bottom']) / 2 < hb[1] for w in f['words']):
                        left.append(edges[j])
                canon[f['table']] = left + [f['x1']]
                body = f['seps'][1:]
            cols = canon.get(f['table'])
            if not cols:
                continue
            for i in range(len(body) - 1):
                cells = [[] for _ in range(len(cols) - 1)]
                for w in f['words']:
                    cx, cy = (w['x0'] + w['x1']) / 2, (w['top'] + w['bottom']) / 2
                    if body[i] <= cy < body[i + 1]:
                        j = max([k for k in range(len(cols) - 1) if cols[k] <= cx + 1] or [0])
                        cells[j].append((round(w['top']), w['x0'], w['text']))
                row = []
                for cell in cells:
                    lines = collections.OrderedDict()
                    for t, x, s in sorted(cell):
                        key = next((k for k in lines if abs(k - t) <= 2), t)
                        lines.setdefault(key, []).append(s)
                    row.append([' '.join(v) for v in lines.values()])
                out.setdefault(f['table'], []).append(row)
        return out

    def paragraphs(self, start, end):
        """The report's text from the line equal to `start` up to the line equal to `end` (headings found in the body,
        not in the table of contents: the last occurrence of `start` before `end` is used), page by page, as lines."""
        lines = [l for t in self.text for l in t.split('\n')]
        idx = [i for i, l in enumerate(lines) if l.strip() == start]
        jdx = [j for j, l in enumerate(lines) if l.strip() == end]
        i = idx[-1]
        j = min(j for j in jdx if j > i)
        return lines[i + 1:j]


def run_ins(doc, lines):
    """Paragraphs that begin with a run-in head 'Name: text' (a capitalised name of at most 45 characters)."""
    out, cur = [], None
    for l in lines:
        m = re.match(r'^\s*([A-Z][A-Za-z0-9/()&,\- ]{1,45}):\s+(.*)$', l)
        if m:
            if cur:
                out.append(cur)
            cur = [m.group(1).strip(), [m.group(2)]]
        elif cur:
            cur[1].append(l)
    if cur:
        out.append(cur)
    return [(h, doc.clean(t)) for h, t in out]


def norm(s):
    return re.sub(r'[^a-z0-9]+', ' ', s.lower()).strip()


def norm_tok(s):
    return re.sub(r'^\W+|\W+$', '', s).lower()


def main():
    places = list(csv.DictReader((ROOT / 'scripts' / 'm3_uas_places.tsv').open(encoding='utf-8', newline=''), delimiter='\t'))
    EL = {r['element_id']: r for r in csv.DictReader((TB / 'element.tsv').open(encoding='utf-8', newline=''), delimiter='\t')}
    items, links, cands = [], [], []     # item: [id, report, ref, name, type, level, characteristics, place]
    ids = collections.Counter()

    def item(report, ref, name, typ, level, chars, place):
        base = f'{report}:{ref}'
        ids[base] += 1
        iid = base if ids[base] == 1 else f'{base}#{ids[base]}'
        items.append([iid, report, ref, name, typ, level, chars, place])
        cands.append([report, place, name, 'item', iid])
        return iid

    # ---------------------------------------------------------------- FAA ASSURE A38
    d = Doc(A38)
    comp = {}
    for k, heading in enumerate(('4.2.1 UAV Hardware', '4.2.2 UAV Software', '4.2.3 Ground Control Station (GCS)',
                                 '4.2.4 Network/Communication Link', '4.2.5 Server/Cloud'), 1):
        nxt = ('4.2.2 UAV Software', '4.2.3 Ground Control Station (GCS)', '4.2.4 Network/Communication Link',
               '4.2.5 Server/Cloud', '4.3 Threat Landscape Organized by UAS Components')[k - 1]
        name = heading.split(' ', 1)[1]
        comp[name] = item('A38', heading.split(' ')[0], name, 'asset', 'component category',
                          d.clean(d.paragraphs(heading, nxt)), f'§{heading.split(" ")[0]}')
    cap_comp = {10: 'UAV Hardware', 11: 'UAV Software', 12: 'Ground Control Station (GCS)', 13: 'Network/Communication Link',
                14: 'Server/Cloud'}
    CHECK['A38 captions of Tables 10-14 against the §4.2 component names'] = {
        n: [c for c in comp if norm(c).rstrip('s') in norm(cap).rstrip('s') or norm(cap.split('(')[-1].rstrip(')')) in norm(c)]
        for n, cap in ((10, 'UAV Hardware'), (11, 'UAV Software'), (12, 'GCS'), (13, 'Network/Communication Links'), (14, 'Server/Cloud'))}
    raw = d.tables(range(38, 49))
    rows = []                                          # logical rows of Tables 10-14: [table, cells]
    for table in (10, 11, 12, 13, 14):
        for r in raw.get(table, []):
            if not d.clean(r[0]) and rows and rows[-1][0] == table:    # a row continued from the page before
                for j in range(len(r)):
                    rows[-1][1][j] += r[j]
                continue
            rows.append([table, [list(c) for c in r]])
    CHECK['A38 rows of Tables 10-14'] = dict(collections.Counter(t for t, _ in rows))
    attack, refs = {}, collections.defaultdict(list)
    for table, cells in rows:
        ref = re.sub(r'\s+', '', d.clean(cells[0]))
        name, desc, cwe = d.clean(cells[1]), d.clean(cells[2]), d.clean(cells[3]) if len(cells) > 3 else ''
        level = 'attack on a component' if table == 10 and '/' in ref and ' - ' in name else 'attack'   # §4.3.1 labels, Table 10 only
        iid = item('A38', ref, name, 'TTP', level, desc, f'Table {table}')
        attack[iid] = (table, ref, name)
        refs[ref].append(iid)
        links.append([iid, 'threat to', comp[cap_comp[table]], f'Table {table} caption'])
        for n in re.findall(r'CWE-(\d+)', cwe):
            links.append([iid, 'relevant CWE', f'CWE:CWE-{n}', f'Table {table} Relevant CWEs'])
    CHECK['A38 attack references written more than once'] = {r: v for r, v in refs.items() if len(v) > 1}
    # hardware components named by the labels of Table 10 ("Spoofing - GPS", "HW-S/GPS"), and the units HW-S/* and HW-J/*
    hw = {}
    for iid, (table, ref, name) in attack.items():
        if table == 10 and '/' in ref and ' - ' in name:
            c = name.split(' - ', 1)[1]
            if c not in hw:
                hw[c] = item('A38', 'HW/' + c, c, 'asset', 'hardware component',
                             'a hardware component of the UAV that Table 10 labels its attacks with (§4.3.1: "they are labeled with '
                             'the different kinds of hardware components")', 'Table 10 labels')
            links.append([iid, 'labeled with the hardware component', hw[c], 'Table 10 Method of Attack'])
    lines431 = d.paragraphs('4.3.1 UAV Hardware', '4.3.2 UAV Software')
    ri431 = dict(run_ins(d, lines431))
    unit = {}
    for code in ('HW-S', 'HW-J'):
        names = [attack[i][2] for i in refs.get(code + '/GPS', [])] + [attack[i][2] for r, v in refs.items() if r.startswith(code + '/') for i in v]
        stem = names[0].split(' - ')[0] if names else code
        unit[code + '/*'] = item('A38', code, stem, 'TTP', 'attack', ri431.get(stem, ''), '§4.3.1 run-in paragraph; Table 22 unit ' + code + '/*')
    # run-in paragraphs of §4.3.x: characteristics of the row with the same name, else not a unit (places table, C4)
    sec = [('4.3.1 UAV Hardware', '4.3.2 UAV Software'), ('4.3.2 UAV Software', '4.3.3 Ground Control Station (GCS)'),
           ('4.3.3 Ground Control Station (GCS)', '4.3.4 Network/Communication Link'), ('4.3.4 Network/Communication Link', '4.3.5 Server'),
           ('4.3.5 Server', '4.4 UAS Operation Phases')]
    by_name = collections.defaultdict(list)            # rows by name, within the table of the run-in's own section
    for iid, (t, _, name) in attack.items():
        by_name[(t, norm(name))].append(iid)
    table_of = {'4.3.1': 10, '4.3.2': 11, '4.3.3': 12, '4.3.4': 13, '4.3.5': 14}
    kept = {i: it for i, it in enumerate(items)}
    sing = lambda s: re.sub(r's\b', '', norm(s))
    for a, b in sec:
        kind = None                                    # in §4.3.1 a component paragraph under "Jamming:" or "Spoofing:"
        for h, txt in run_ins(d, d.paragraphs(a, b)):  # describes the row "<that attack> - <component>"
            hit = by_name.get((table_of[a.split(' ')[0]], norm(h)), [])
            if norm(h) in (norm('Jamming'), norm('Spoofing')) and a.startswith('4.3.1'):
                kind = h
                continue
            comp_row = [i for i, (t, r, n) in attack.items() if t == 10 and kind and ' - ' in n and
                        norm(n.split(' - ')[0]) == norm(kind) and sing(n.split(' - ', 1)[1]) == sing(h)]
            if a.startswith('4.3.1') and comp_row:
                hit = comp_row
            else:
                kind = None if a.startswith('4.3.1') and not comp_row and (10, norm(h)) not in by_name else kind
            if len(hit) == 1:
                for it in items:
                    if it[0] == hit[0]:
                        it[6] = (it[6] + ' | ' if it[6] else '') + txt
                cands.append(['A38', f'§{a.split(" ")[0]} run-in', h, 'characteristics of the row with the same name', hit[0]])
            else:
                cands.append(['A38', f'§{a.split(" ")[0]} run-in', h, 'not a unit (C4, places table)' + (f'; {len(hit)} rows share the name' if hit else ''), ''])
    # Table 22: one mitigation strategy per row, for the attack unit its Attack Reference names
    raw22 = d.tables(range(79, 84))
    rows22 = []
    for r in raw22.get(22, []):
        if len(r) < 3:
            continue
        if True:
            ref, fw, st = re.sub(r'\s+', '', d.clean(r[0])), d.clean(r[1]), d.clean(r[-1])
            if not ref and not fw and re.fullmatch(r'[A-Za-z/() ]+ [Aa]ttack', st):
                cands.append(['A38', 'Table 22', st, 'not a unit (C1: a group heading of the table)', ''])
                continue
            if ref and not fw and not st and any(x[0].endswith(ref) and x[0] != ref for x in rows22):
                cands.append(['A38', 'Table 22', ref, 'not a unit (the end of a reference cell repeated after a page break)', ''])
                continue
            if not ref and rows22:
                rows22[-1][1] = (rows22[-1][1] + ' ' + fw).strip()
                rows22[-1][2] = (rows22[-1][2] + ' ' + st).strip()
                continue
            rows22.append([ref, fw, st])
    resolved, similar = {}, []
    for ref, fw, st in rows22:                         # a reference cut short by the cell's width: the one attack it begins
        if ref not in refs and ref not in unit:
            pre = [r for r in refs if r.startswith(ref)]
            if len(pre) == 1:
                resolved[ref] = pre[0]
    CHECK['A38 Table 22 references cut short, read as the one attack reference they begin'] = resolved
    strategy_of = {}
    for ref, fw, st in rows22:
        ref = resolved.get(ref, ref)
        m = re.fullmatch(r'Similar to (\S+)', st)
        if m:                                          # no strategy of its own: the report points to another row's
            similar.append((ref, m.group(1), fw))
            cands.append(['A38', 'Table 22', f'{ref}: {st}', 'not a unit (C3: no characteristics of its own; kept as a link)', ''])
            continue
        first = re.split(r'(?<=\.)\s', st, maxsplit=1)[0]
        iid = item('A38', 'T22/' + ref, first, 'mitigation', 'mitigation strategy', f'{st} [Framework: {fw}]', 'Table 22')
        strategy_of[ref] = iid
        target = unit.get(ref) or (refs.get(ref) or [None])[0]
        if target:
            links.append([iid, 'mitigation strategy for', target, 'Table 22 Attack Reference'])
        else:
            CHECK.setdefault('A38 Table 22 references that name no unit', []).append(ref)
    for ref, other, fw in similar:
        target = unit.get(ref) or (refs.get(ref) or [None])[0]
        if other in strategy_of and target:
            links.append([strategy_of[other], 'similar mitigation strategy for', target, f'Table 22 row {ref}: "Similar to {other}"'])
        else:
            CHECK.setdefault('A38 Table 22 "Similar to" references that name no strategy row', []).append(f'{ref} -> {other}')
    # §6.1.x: defense strategies, each under the component it protects
    sec61 = [('6.1.1 UAV Hardware', '6.1.2 UAV Software', 'UAV Hardware'), ('6.1.2 UAV Software', '6.1.3 Ground Control Station (GCS)', 'UAV Software'),
             ('6.1.3 Ground Control Station (GCS)', '6.1.4 Network Link', 'Ground Control Station (GCS)'),
             ('6.1.4 Network Link', '6.1.5 Cloud/Server', 'Network/Communication Link'),
             ('6.1.5 Cloud/Server', '6.2 Mitigation Strategies Found in Standards', 'Server/Cloud')]
    for a, b, c in sec61:
        for k, (h, txt) in enumerate(run_ins(d, d.paragraphs(a, b)), 1):
            iid = item('A38', f'{a.split(" ")[0]}/{k}', f'{h} ({c})', 'mitigation', 'defense strategy', txt, f'§{a.split(" ")[0]} run-in')
            links.append([iid, 'protects', comp[c], f'§{a.split(" ")[0]} heading'])
    CHECK['A38 line-break joins'] = sorted(set(d.joins))
    # ---------------------------------------------------------------- MITRE Engenuity OG0067
    o = Doc(OG, columns=2)
    alltext = '\n'.join(o.text)
    i = alltext.find('A list of mitigations proposed in the literature can')
    seg = alltext[i:alltext.find('This paper gives an overview', i)].split('\n')[2:]
    bullets, cur = [], None                          # each item of the list ends with a full stop
    for l in seg:
        if l.strip().startswith('\x83'):
            cur = [l.strip()[1:]]
            if cur[0].rstrip().endswith('.'):
                bullets.append(cur)
                cur = None
        elif cur is not None and l.strip():
            cur.append(l)
            if l.rstrip().endswith('.'):
                bullets.append(cur)
                cur = None
    for k, b in enumerate(bullets, 1):
        t = o.clean(b).rstrip('.')
        item('MITRE-OG0067', f'M{k}', t, 'mitigation', 'mitigation', t, 'page 18 list of mitigations')
    CHECK['MITRE-OG0067 list items'] = len(bullets)
    # ---------------------------------------------------------------- NASA Ames, UAM threats and controls
    u = Doc(UAM)
    lines = [l for t in u.text for l in t.split('\n')]
    def block(start_re, end_re, a):
        i = next(k for k in range(a, len(lines)) if re.match(start_re, lines[k].strip()))
        j = next(k for k in range(i + 1, len(lines)) if re.match(end_re, lines[k].strip()))
        return i, j
    i3, j3 = block(r'^III\. Identified Threats', r'^IV\. ', 0)
    i5, j5 = block(r'^V\. Safeguards and Countermeasures', r'^VI\. ', 0)
    threats = {}
    heads = [k for k in range(i3 + 1, j3) if re.match(r'^[A-D]\. \S', lines[k].strip())]
    for n, k in enumerate(heads):
        end = heads[n + 1] if n + 1 < len(heads) else j3
        lab, name = lines[k].strip().split(' ', 1)
        threats[lab.rstrip('.')] = (item('NASA-UAM', 'III.' + lab.rstrip('.'), name.strip(), 'TTP', 'threat',
                                         u.clean(lines[k + 1:end]), '§III.' + lab.rstrip('.')), name.strip())
    paras = [k for k in range(i5 + 1, j5) if re.match(r'^[A-D]\. \S', lines[k].strip())]
    for n, k in enumerate(paras):
        end = paras[n + 1] if n + 1 < len(paras) else j5
        lab = lines[k].strip().split(' ', 1)[0].rstrip('.')
        txt = u.clean([lines[k].strip()[3:]] + lines[k + 1:end])
        txt = re.split(r'=== page|\n', txt)[0]
        first = re.split(r'(?<=\.)\s', txt, maxsplit=1)[0]
        iid = item('NASA-UAM', 'V.' + lab, first, 'mitigation', 'safeguard', txt, '§V.' + lab)
        low = txt.lower()
        for tl, (tid, tname) in threats.items():
            keys = {re.sub(r'(ing|s)$', '', w) for w in norm(re.sub(r'\(.*?\)', '', tname)).split() if w not in ('attack', 'attacks', 'of', 'the', 'in')}
            keys |= {x.lower() for x in re.findall(r'\(([A-Za-z]+)\)', tname)}
            if any(re.search(r'\b' + re.escape(k), low) for k in keys if len(k) > 3):
                links.append([iid, 'safeguard for', tid, f'§V.{lab} names the threat'])
    # ---------------------------------------------------------------- not read (places table)
    for p in places:
        if p['read'] == 'no':
            cands.append([p['report'], p['place'], '', 'place not read: ' + p['ground'][:160], ''])
    # ---------------------------------------------------------------- checks and output
    cwe_missing = sorted({l[2] for l in links if l[2].startswith('CWE:') and l[2] not in EL})
    CHECK['items'] = {'rows': len(items), 'by_report_and_type': dict(sorted(collections.Counter(f'{i[1]} {i[4]}' for i in items).items())),
                      'by_level': dict(sorted(collections.Counter(f'{i[1]} {i[5]}' for i in items).items())),
                      'empty characteristics': [i[0] for i in items if not i[6]]}
    CHECK['links'] = {'rows': len(links), 'by_relation': dict(sorted(collections.Counter(l[1] for l in links).items())),
                      'CWE entries named that element.tsv does not have': cwe_missing}
    CHECK['candidates'] = dict(sorted(collections.Counter(c[3].split(':')[0].split(' (')[0] for c in cands).items()))
    hashes = {'uas_item.tsv': tsv(TB / 'uas_item.tsv', ['item_id', 'report', 'report_ref', 'name', 'type', 'level', 'characteristics', 'place'], items),
              'uas_link.tsv': tsv(TB / 'uas_link.tsv', ['subject_id', 'relation_as_written', 'object_id', 'place'], links),
              'uas_candidate.tsv': tsv(TB / 'uas_candidate.tsv', ['report', 'place', 'designation', 'decision', 'item_id'], cands)}
    CHECK['sha256'] = hashes
    (TB / 'uas_checks.json').write_bytes((json.dumps(CHECK, indent=1, ensure_ascii=False) + '\n').encode('utf-8'))
    for k, v in hashes.items():
        print(k, v)


if __name__ == '__main__':
    main()
