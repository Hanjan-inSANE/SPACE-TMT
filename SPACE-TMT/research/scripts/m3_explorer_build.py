"""Build M3_elements/kb_explorer.html: one self-contained page to look at the entries and links by eye.

Choose KBs; each KB is a column that lists its entries once each. Click an entry: the entries linked to it in the other
chosen KBs come to the top and are joined by lines. Hover an entry: its fields, and every link that joins it to the
clicked entry with that link's ground (published crosswalk row, stage-1 chain, stage-2 field, same name, two asset entries
matched from their definitions with both quotes, what both state and what differs, or a link carried over the same entry,
shown with the relation as its publisher wrote it).
Reads only M3_elements/ (element.tsv, element_value.tsv, link.tsv, link_stage2.tsv, link_stage3.tsv, field.tsv), scripts/m3_item_types.tsv,
M3_crosswalk/sparta_mapping_graph.json, and D3FEND's class tree (M0_inputs/d3fend) to find, for each entry, the one row of
m3_item_types.tsv that gives its type (the build stops if that row's type differs from element.tsv). The page shows the type,
not its ground (Joon, 2026-12-01: "why 부분은 없애라. 이건 너무 당연한 이야기다. Kind -> Source 로 변경").
The data is stored gzip + base64 inside the page; the page needs no server.
Run twice and compare sha256:  python -I -X utf8 scripts/m3_explorer_build.py ; check: scripts/m3_explorer_check.py
"""
import base64
import collections
import csv
import gzip
import hashlib
import json
import pathlib
import re
import sys

sys.dont_write_bytecode = True
ROOT = pathlib.Path(__file__).resolve().parents[1]
TB = ROOT / 'M3_elements'
OUT = TB / 'kb_explorer.html'
csv.field_size_limit(10 ** 9)
TYPES = ['threat actor', 'TTP', 'asset', 'mitigation', 'vulnerability']
EXTRA_KB = {'ESTM': ('MITRE ESTM (Embedded Systems Threat Matrix)', 'STIX export 2025-09-30'),
            'A38': ('FAA ASSURE A38, UAS Cyber Security and Safety Literature Review', 'v1.1, 2022-03-23'),
            'MITRE-OG0067': ('MITRE Engenuity OG0067, Overview of Security of Uncrewed Aircraft Systems (UAS)', 'January 2023'),
            'NASA-UAM': ('NASA Ames, Cyber Threats and Security Controls Analysis for Urban Air Mobility Environments', 'final 2020-12-03')}
EXTRA_KIND = {'estm_tactic': 'Tactic', 'estm_tech': 'Technique', 'a38_component': 'UAS component category',
              'a38_hw_component': 'UAV hardware component', 'a38_attack': 'Attack (Tables 10-14)', 'a38_strategy': 'Mitigation strategy (Table 22)',
              'a38_defense': 'Defense strategy (§6.1)', 'og0067_mitigation': 'Mitigation', 'uam_threat': 'Identified threat (§III)',
              'uam_safeguard': 'Safeguard (§V)'}


def rows(name):
    with (TB / name).open(encoding='utf-8', newline='') as f:
        return list(csv.DictReader(f, delimiter='\t'))


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def d3fend_above():
    """name -> every class above it in D3FEND's tree (rdfs:subClassOf; for an individual also its rdf:type)."""
    t = (ROOT / 'M0_inputs' / 'd3fend' / 'd3fend-protege.ttl').read_text(encoding='utf-8')
    t = re.sub(r'"""(?:.|\n)*?"""', '""', t)
    up = collections.defaultdict(set)
    for p in re.split(r'\n(?=:[^\s])', t):
        m = re.match(r':(\S+)\s', p)
        if not m:
            continue
        head = p.split(';', 1)[0]
        named = re.sub(r'\[[^\]]*\]', ' ', p)        # drop restrictions written in brackets
        for s in re.findall(r'rdfs:subClassOf\s+([^;]+?)\s*[;.]\s*(?:\n|$)', named):
            up[m.group(1)].update(re.findall(r'(?<![\w])\:([A-Za-z][\w.-]*)', s))
        if ' a ' in head and 'owl:Class' not in head:
            up[m.group(1)].update(x for x in re.findall(r'(?<![\w])\:([A-Za-z][\w.-]*)', head.split(' a ', 1)[1]))

    def above(n):
        seen, todo = set(), [n]
        while todo:
            c = todo.pop()
            if c not in seen:
                seen.add(c)
                todo.extend(up.get(c, ()))
        return seen
    return above


def type_rows(EL):
    """For each entry, the index of the m3_item_types.tsv row that gives its type, chosen as m3_elements_build.py does."""
    with (ROOT / 'scripts' / 'm3_item_types.tsv').open(encoding='utf-8', newline='') as f:
        tr = list(csv.DictReader(f, delimiter='\t'))
    above = d3fend_above()
    by_kind = collections.defaultdict(list)
    for i, r in enumerate(tr):
        by_kind[r['item_kind']].append(i)

    def selects(sel, e):
        key, val = sel.split('=', 1)
        if key == 'entry':
            return e['element_id'] == val
        if key == 'cwe_taxonomy':
            return e['local_id'].startswith(val + ':')
        if key == 'd3fend_under':
            return e['kb'] == 'D3FEND' and val in above(e['local_id'])
        raise SystemExit(f'unknown selector {sel}')
    out = []
    for e in EL:
        idx = by_kind[e['item_kind']]
        hit = [i for i in idx if tr[i]['selector'] and selects(tr[i]['selector'], e)] or [i for i in idx if not tr[i]['selector']]
        if len(hit) != 1 or tr[hit[0]]['type'] != e['type']:
            raise SystemExit(f"{e['element_id']}: type row not found or type differs from element.tsv")
        out.append(hit[0])
    return tr, out


def main():
    g = json.loads((ROOT / 'M3_crosswalk' / 'sparta_mapping_graph.json').read_text(encoding='utf-8'))
    EL = rows('element.tsv')
    kb_present = collections.Counter(e['kb'] for e in EL)
    kb_order = [k['id'] for k in g['knowledge_bases'] if k['id'] in kb_present] + sorted(set(kb_present) - {k['id'] for k in g['knowledge_bases']})
    kb_info = {k['id']: (k['name'], k['version']) for k in g['knowledge_bases']}
    kb_info.update(EXTRA_KB)
    kb_ix = {k: i for i, k in enumerate(kb_order)}
    kinds = sorted({e['item_kind'] for e in EL})
    kind_label = {n['id']: n['label'] for n in g['nodes']}
    kind_label.update(EXTRA_KIND)
    kd_ix = {k: i for i, k in enumerate(kinds)}
    statuses = sorted({e['status'] for e in EL})
    st_ix = {s: i for i, s in enumerate(statuses)}
    EL.sort(key=lambda e: (kb_ix[e['kb']], e['local_id']))
    e_ix = {e['element_id']: i for i, e in enumerate(EL)}

    strings, s_ix = [], {}

    def S(x):
        x = x or ''
        if x not in s_ix:
            s_ix[x] = len(strings)
            strings.append(x)
        return s_ix[x]
    edges = sorted(g['edges'], key=lambda e: e['id'])
    ed_ix = {e['id']: i for i, e in enumerate(edges)}
    LK = rows('link.tsv')
    pub = [r for r in LK if not r['link_id'].startswith('S1#')]
    p_ix = {r['link_id']: i for i, r in enumerate(pub)}
    P = [[r['link_id'], e_ix[r['subject_id']], e_ix[r['object_id']], S(r['predicate_label']), S(r['predicate_id']),
          ed_ix.get(r['link_id'].split('#')[0], -1)] for r in pub]
    S1 = []
    for r in LK:
        if r['link_id'].startswith('S1#'):
            S1 += [e_ix[r['subject_id']], e_ix[r['object_id']], e_ix[r['ext_via']], p_ix[r['ext_link_1']], p_ix[r['ext_link_2']]]
    s2num = lambda x: int(x[3:]) if x.startswith('S2#') else -1          # a stage-2 link that a stage-2 row joins (S2D)
    S2 = [[int(r['link_id'][3:]), e_ix[r['subject_id']], e_ix[r['object_id']], S(r['predicate_id']), S(r['mapping_justification']),
           e_ix.get(r['ext_via'], -1), p_ix.get(r['ext_link_1'], -1), S(r['ext_detail']), S(r['ext_where_written']),
           p_ix.get(r['ext_link_2'], -1), s2num(r['ext_link_1']), s2num(r['ext_link_2']), S(r['predicate_label'])] for r in rows('link_stage2.tsv')]
    S3 = [[r['link_id'], e_ix[r['subject_id']], e_ix[r['object_id']], S(r['predicate_label']),
           S(r['predicate_id']), S(r['ext_detail'])] for r in rows('link_stage3.tsv')]
    F = [[e_ix[r['element_id']], S(r['field']), e_ix.get(r['value'], -1), S(r['value']), S(r['source_text']), S(r['term']), S(r['rule']),
          S(r['source'])] for r in rows('field.tsv')]
    V = [[e_ix[r['element_id']], S(r['field']), S(r['value'])] for r in rows('element_value.tsv')]
    type_rows(EL)                     # a check only: one type row per entry, with the type element.tsv gives
    data = {
        'kb': [[k, kb_info.get(k, (k, ''))[0], kb_info.get(k, (k, ''))[1]] for k in kb_order],
        'ty': TYPES, 'kd': [[k, kind_label.get(k, k)] for k in kinds], 'st': statuses,
        'e': [[kb_ix[e['kb']], e['local_id'], e['name'], TYPES.index(e['type']), kd_ix[e['item_kind']], st_ix[e['status']], e['level']] for e in EL],
        'ed': [[e['id'], e.get('publisher', ''), e.get('where_written', ''), e.get('relation', '')] for e in edges],
        's': strings, 'p': P, 's1': S1, 's2': S2, 's3': S3, 'f': F, 'v': V,
        'src': {n: sha(TB / n)[:8].upper() for n in ('element.tsv', 'element_value.tsv', 'link.tsv', 'link_stage2.tsv', 'link_stage3.tsv', 'field.tsv')},
    }
    raw = json.dumps(data, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    b64 = base64.b64encode(gzip.compress(raw, compresslevel=9, mtime=0)).decode('ascii')
    html = TEMPLATE.replace('__DATA__', b64)
    OUT.write_bytes(html.encode('utf-8'))
    print(OUT.relative_to(ROOT), f'{len(html.encode("utf-8")):,} bytes', '| data', f'{len(raw):,} bytes raw', '| sha256', sha(OUT))


TEMPLATE = r'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>KB Link Explorer</title>
<style>
:root{
  --bg:#f6f7f9; --panel:#ffffff; --panel2:#f1f3f6; --line:#e2e5ea; --text:#1b1f24; --muted:#667085; --faint:#98a2b3;
  --accent:#4f46e5; --accent-soft:#eef0ff; --focus:#4f46e5;
  --t0:#d9730d; --t1:#e5484d; --t2:#2f9e6e; --t3:#3e63dd; --t4:#a855c9;
  --s-pub:#475467; --s-1:#0ea5e9; --s-2:#f97316; --s-3:#8b5cf6;
  --shadow:0 1px 2px rgba(16,24,40,.06),0 4px 16px rgba(16,24,40,.06);
}
@media (prefers-color-scheme: dark){
  :root:not([data-theme="light"]){
    --bg:#0f1115; --panel:#171a21; --panel2:#1d212a; --line:#2a2f3a; --text:#e6e8ec; --muted:#9aa4b2; --faint:#6b7280;
    --accent:#8b8cff; --accent-soft:#23264a; --focus:#8b8cff; --s-pub:#cbd2dc; --shadow:0 1px 2px rgba(0,0,0,.4),0 6px 20px rgba(0,0,0,.35);
  }
}
:root[data-theme="dark"]{
  --bg:#0f1115; --panel:#171a21; --panel2:#1d212a; --line:#2a2f3a; --text:#e6e8ec; --muted:#9aa4b2; --faint:#6b7280;
  --accent:#8b8cff; --accent-soft:#23264a; --focus:#8b8cff; --s-pub:#cbd2dc; --shadow:0 1px 2px rgba(0,0,0,.4),0 6px 20px rgba(0,0,0,.35);
}
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{background:var(--bg);color:var(--text);font:13px/1.4 "Segoe UI",system-ui,-apple-system,"Malgun Gothic",sans-serif;display:flex;flex-direction:column;overflow:hidden}
.mono{font-family:"Cascadia Mono",Consolas,"JetBrains Mono",ui-monospace,monospace;font-size:12px}
header{padding:12px 16px 8px;background:var(--panel);border-bottom:1px solid var(--line);display:flex;flex-direction:column;gap:8px}
.top{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
h1{font-size:16px;margin:0;font-weight:650;letter-spacing:.2px}
.sub{color:var(--muted);font-size:12px}
.spacer{flex:1}
.search{position:relative}
.search input{width:320px;max-width:60vw;padding:6px 10px;border:1px solid var(--line);border-radius:8px;background:var(--panel2);color:var(--text);outline:none}
.search input:focus{border-color:var(--accent)}
.results{position:absolute;top:34px;right:0;width:460px;max-height:360px;overflow:auto;background:var(--panel);border:1px solid var(--line);border-radius:10px;box-shadow:var(--shadow);z-index:30;display:none}
.results div{padding:6px 10px;cursor:pointer;display:flex;gap:8px;align-items:center;border-bottom:1px solid var(--line)}
.results div:hover{background:var(--accent-soft)}
.row-controls{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.lbl{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.6px;margin-right:2px}
.chip{border:1px solid var(--line);background:var(--panel2);color:var(--text);border-radius:999px;padding:3px 9px 4px;cursor:pointer;user-select:none;display:inline-flex;align-items:center;gap:6px;font-size:12px;position:relative}
.chip .n{color:var(--muted);font-size:11px}
.chip.on{background:var(--accent);border-color:var(--accent);color:#fff}
.chip.on .n{color:rgba(255,255,255,.8)}
.chip .bar{position:absolute;left:9px;right:9px;bottom:1px;height:2px;display:flex;border-radius:2px;overflow:hidden;opacity:.9}
.dot{width:8px;height:8px;border-radius:50%;display:inline-block;flex:none}
.sep{width:1px;height:20px;background:var(--line);margin:0 6px}
.toggle.on.src-p{background:var(--s-pub);border-color:var(--s-pub);color:var(--panel)}
.toggle.on.src-1{background:var(--s-1);border-color:var(--s-1);color:#fff}
.toggle.on.src-2{background:var(--s-2);border-color:var(--s-2);color:#fff}
.toggle.on.src-3{background:var(--s-3);border-color:var(--s-3);color:#fff}
.toggle .swatch{width:16px;height:0;border-top:2px solid currentColor}
.toggle.src-1 .swatch{border-top-style:dashed}.toggle.src-2 .swatch{border-top-style:dotted;border-top-width:3px}.toggle.src-3 .swatch{border-top-width:3px}
main{flex:1;display:flex;min-height:0}
#cols{flex:1;display:flex;gap:12px;padding:12px;overflow-x:auto;overflow-y:hidden;position:relative}
.col{flex:0 0 320px;display:flex;flex-direction:column;min-height:0;position:relative}
.col::before{content:"";position:absolute;inset:0;background:var(--panel);border:1px solid var(--line);border-radius:12px;box-shadow:var(--shadow);z-index:0}
.colh,.list{position:relative;z-index:3}
.colh{padding:10px 12px 8px;border-bottom:1px solid var(--line);background:var(--panel);border-radius:12px 12px 0 0;margin:1px 1px 0}
.colh .t{display:flex;align-items:baseline;gap:8px}
.colh .t b{font-size:14px}
.colh .t .x{margin-left:auto;cursor:pointer;color:var(--faint)}
.colh .full{color:var(--muted);font-size:11px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.mix{display:flex;height:4px;border-radius:2px;overflow:hidden;margin:7px 0 6px;background:var(--panel2)}
.colh input{width:100%;padding:5px 8px;border:1px solid var(--line);border-radius:7px;background:var(--panel2);color:var(--text);outline:none;font-size:12px}
.colh .cnt{display:flex;justify-content:space-between;color:var(--muted);font-size:11px;margin-top:6px}
.colh .cnt .hit{color:var(--accent);font-weight:600}
.list{flex:1;overflow-y:auto;position:relative}
.row{position:absolute;left:0;right:0;height:30px;display:flex;align-items:center;gap:7px;padding:0 10px;cursor:pointer;border-left:3px solid transparent;white-space:nowrap}
.row:hover{background:var(--panel2)}
.row .id{flex:none;color:var(--muted)}
.row .nm{overflow:hidden;text-overflow:ellipsis;flex:1}
.row.dim{opacity:.38}
.row.conn{background:var(--accent-soft)}
.row.focus{background:var(--accent);color:#fff;border-left-color:var(--focus)}
.row.focus .id{color:rgba(255,255,255,.85)}
.pill{font-size:10px;padding:0 5px;border-radius:6px;border:1px solid var(--line);color:var(--muted)}
.row.focus .pill{border-color:rgba(255,255,255,.5);color:#fff}
.bd{display:inline-flex;gap:4px;flex:none}
.lk{display:inline-flex;align-items:center;gap:4px;font-size:10.5px;padding:0 6px;border-radius:6px;line-height:17px;border:1px solid currentColor;background:var(--panel);white-space:nowrap}
.lk i{width:14px;height:0;border-top:2px solid currentColor;flex:none}
.lk.p{color:var(--s-pub)}.lk.s1{color:var(--s-1)}.lk.s2{color:var(--s-2)}.lk.s3{color:var(--s-3)}
.lk.s1 i{border-top-style:dashed}.lk.s2 i{border-top-style:dotted;border-top-width:3px}
#focusbar{display:none;padding:6px 16px;font-size:12px;background:var(--accent-soft);border-top:1px solid var(--line);align-items:center;gap:8px;flex-wrap:wrap}
#focusbar.on{display:flex}
#focusbar .what{color:var(--muted)}
table.ct{width:100%;border-collapse:collapse;font-size:12px;table-layout:fixed}
table.ct th{color:var(--muted);font-weight:500;font-size:11px;text-align:right;padding:3px 4px;border-bottom:1px solid var(--line);vertical-align:bottom;line-height:1.25}
table.ct th:first-child{width:34%}
table.ct .mk{display:block;width:18px;height:0;margin:0 0 3px auto;border-top:2px solid var(--s-pub)}
table.ct .mk.s1{border-top:2px dashed var(--s-1)}table.ct .mk.s2{border-top:3px dotted var(--s-2)}
table.ct td{text-align:right;padding:4px;border-bottom:1px dashed var(--line)}
table.ct th:first-child,table.ct td:first-child{text-align:left}
table.ct tr:last-child td{border-bottom:0}
table.ct .add{cursor:pointer;color:var(--accent);font-weight:600;white-space:nowrap}
#lines{position:absolute;left:0;top:0;pointer-events:none;z-index:4;overflow:visible}
#lines path{stroke-opacity:.38;transition:stroke-opacity .12s}
#lines circle{opacity:.55}
#lines .hot{stroke-opacity:1;stroke-width:2.8px;opacity:1}
aside{width:360px;flex:none;background:var(--panel);border-left:1px solid var(--line);overflow-y:auto;padding:14px 16px;display:flex;flex-direction:column;gap:12px}
aside h2{font-size:13px;margin:0;color:var(--muted);text-transform:uppercase;letter-spacing:.6px}
.card{border:1px solid var(--line);border-radius:10px;padding:10px 12px;background:var(--panel2)}
.kv{display:grid;grid-template-columns:86px 1fr;gap:4px 8px;font-size:12px}
.kv .k{color:var(--muted)}
.tag{display:inline-flex;align-items:center;gap:5px;padding:1px 8px;border-radius:999px;font-size:11px;color:#fff}
.empty{color:var(--muted);font-size:12px;line-height:1.6}
#tip{position:fixed;z-index:50;max-width:520px;background:var(--panel);border:1px solid var(--line);border-radius:12px;box-shadow:var(--shadow);padding:10px 12px;font-size:12px;display:none;pointer-events:none}
#tip h3{margin:0 0 4px;font-size:13px}
#tip .sec{margin-top:8px;padding-top:7px;border-top:1px solid var(--line)}
#tip .st{font-size:10px;text-transform:uppercase;letter-spacing:.6px;color:var(--muted);margin-bottom:3px;display:flex;gap:6px;align-items:center}
#tip .g{margin:2px 0;color:var(--text)}
#tip .g .mono{color:var(--muted)}
#tip .more{color:var(--faint)}
#loading{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;background:var(--bg);z-index:100;font-size:14px;color:var(--muted)}
footer{padding:4px 16px;color:var(--faint);font-size:11px;border-top:1px solid var(--line);background:var(--panel)}
.legend{display:flex;gap:10px;align-items:center;color:var(--muted);font-size:11px}
.legend span{display:inline-flex;align-items:center;gap:4px}
@media (max-width:900px){aside{display:none}.search input{width:200px}}
</style>
</head>
<body>
<div id="loading">Loading data…</div>
<header>
  <div class="top">
    <h1>KB Link Explorer</h1>
    <span class="sub" id="stats"></span>
    <span class="spacer"></span>
    <div class="legend" id="legend"></div>
    <span class="chip" id="theme" title="Switch between light and dark"></span>
    <div class="search"><input id="q" placeholder="Find an entry by ID or name (e.g. EX-0010.03, Rootkit)" autocomplete="off"><div class="results" id="res"></div></div>
  </div>
  <div class="row-controls" id="kbs"><span class="lbl">KBs</span></div>
  <div class="row-controls">
    <span class="lbl">Links</span>
    <span class="chip toggle src-p on" data-src="p"><span class="swatch"></span>Published</span>
    <span class="chip toggle src-1 on" data-src="s1"><span class="swatch"></span>Stage 1</span>
    <span class="chip toggle src-2 on" data-src="s2"><span class="swatch"></span>Stage 2</span>
    <span class="chip toggle src-3 on" data-src="s3"><span class="swatch"></span>Stage 3</span>
    <span class="sep"></span>
    <span class="lbl">Types</span><span id="types"></span>
    <span class="sep"></span>
    <span class="chip toggle" id="only">Linked entries only</span>
    <span class="chip" id="clear">Clear selection</span>
  </div>
  <div id="focusbar"></div>
</header>
<main>
  <div id="cols"><svg id="lines"></svg></div>
  <aside id="side"></aside>
</main>
<footer id="foot"></footer>
<div id="tip"></div>
<script id="data" type="application/octet-stream">__DATA__</script>
<script>
(async function(){
const b64 = document.getElementById('data').textContent.trim();
const bytes = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
const text = await new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'))).text();
const D = JSON.parse(text);
const S = D.s, E = D.e, KB = D.kb, TY = D.ty, KD = D.kd, ST = D.st, P = D.p, S1 = D.s1, S2 = D.s2, S3 = D.s3, ED = D.ed;
const TCOL = ['var(--t0)','var(--t1)','var(--t2)','var(--t3)','var(--t4)'];
const SRC = {p:{name:'Published',col:'var(--s-pub)',dash:''}, s1:{name:'Stage 1',col:'var(--s-1)',dash:'6 4'}, s2:{name:'Stage 2',col:'var(--s-2)',dash:'1.5 4'}, s3:{name:'Stage 3',col:'var(--s-3)',dash:''}};
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const eid = i => KB[E[i][0]][0] + ':' + E[i][1];
const N1 = S1.length / 5;
// ---------------------------------------------------------------- indexes
const byKB = KB.map(() => []);
E.forEach((e, i) => byKB[e[0]].push(i));
const adj = {p: E.map(() => []), s1: E.map(() => []), s2: E.map(() => []), s3: E.map(() => [])};
P.forEach((r, i) => { adj.p[r[1]].push(i); if (r[2] !== r[1]) adj.p[r[2]].push(i); });
for (let k = 0; k < N1; k++) { const a = S1[5*k], b = S1[5*k+1]; adj.s1[a].push(k); adj.s1[b].push(k); }
S2.forEach((r, i) => { adj.s2[r[1]].push(i); adj.s2[r[2]].push(i); });
S3.forEach((r, i) => { adj.s3[r[1]].push(i); adj.s3[r[2]].push(i); });
const fieldsOf = E.map(() => []); D.f.forEach(r => fieldsOf[r[0]].push(r));
const valuesOf = E.map(() => []); D.v.forEach(r => valuesOf[r[0]].push(r));
const other = (a, b, x) => a === x ? b : a;
// ---------------------------------------------------------------- state
const state = {sel: [], src: {p:true, s1:true, s2:true, s3:true}, types: new Set([0,1,2,3]), only: false, focus: -1, colq: {}};
['SPARTA','ATTACK','D3FEND'].forEach(k => { const i = KB.findIndex(x => x[0] === k); if (i >= 0) state.sel.push(i); });
let conn = null;   // other entry -> link indexes by source
function computeConn(){
  conn = new Map();
  if (state.focus < 0) return;
  const f = state.focus;
  const add = (o, src, r) => { if (!conn.has(o)) conn.set(o, {p:[], s1:[], s2:[], s3:[]}); conn.get(o)[src].push(r); };
  if (state.src.p) for (const r of adj.p[f]) add(other(P[r][1], P[r][2], f), 'p', r);
  if (state.src.s1) for (const k of adj.s1[f]) add(other(S1[5*k], S1[5*k+1], f), 's1', k);
  if (state.src.s2) for (const r of adj.s2[f]) add(other(S2[r][1], S2[r][2], f), 's2', r);
  if (state.src.s3) for (const r of adj.s3[f]) add(other(S3[r][1], S3[r][2], f), 's3', r);
  conn.delete(f);
}
const weight = c => c.p.length * 1e9 + c.s3.length * 1e6 + c.s2.length * 1e3 + c.s1.length;
// ---------------------------------------------------------------- header
const kbBox = document.getElementById('kbs');
KB.forEach((k, i) => {
  const mix = TY.map(() => 0); byKB[i].forEach(j => mix[E[j][3]]++);
  const el = document.createElement('span');
  el.className = 'chip'; el.dataset.kb = i;
  el.title = k[1] + (k[2] ? ' — ' + k[2] : '') + '\n' + TY.map((t, x) => mix[x] ? `${t}: ${mix[x].toLocaleString()}` : '').filter(Boolean).join(', ');
  el.innerHTML = `${esc(k[0])}<span class="n">${byKB[i].length.toLocaleString()}</span><span class="bar">${mix.map((m, x) => m ? `<i style="flex:${m};background:${TCOL[x]}"></i>` : '').join('')}</span>`;
  el.onclick = () => { const p = state.sel.indexOf(i); if (p >= 0) state.sel.splice(p, 1); else state.sel.push(i); buildCols(); };
  kbBox.appendChild(el);
});
const tyBox = document.getElementById('types');
TY.forEach((t, x) => {
  const el = document.createElement('span');
  el.className = 'chip toggle on'; el.innerHTML = `<span class="dot" style="background:${TCOL[x]}"></span>${esc(t)}`;
  el.onclick = () => { state.types.has(x) ? state.types.delete(x) : state.types.add(x); el.classList.toggle('on'); refresh(); };
  tyBox.appendChild(el); tyBox.appendChild(document.createTextNode(' '));
});
document.querySelectorAll('[data-src]').forEach(el => el.onclick = () => { const s = el.dataset.src; state.src[s] = !state.src[s]; el.classList.toggle('on'); computeConn(); refresh(); });
document.getElementById('only').onclick = e => { state.only = !state.only; e.currentTarget.classList.toggle('on'); refresh(); };
document.getElementById('clear').onclick = () => setFocus(-1);
document.getElementById('legend').innerHTML = TY.map((t, x) => `<span><i class="dot" style="background:${TCOL[x]}"></i>${esc(t)}</span>`).join('');
document.getElementById('stats').textContent = `${E.length.toLocaleString()} entries · ${P.length.toLocaleString()} published · ${N1.toLocaleString()} stage-1 · ${S2.length.toLocaleString()} stage-2 · ${S3.length.toLocaleString()} stage-3 links`;
document.getElementById('foot').textContent = 'Built from M3_elements: ' + Object.entries(D.src).map(([k, v]) => `${k} ${v}…`).join(' · ') + ' · stage-1 rows count every pair of published links that joins two entries';
// ---------------------------------------------------------------- columns
const colsBox = document.getElementById('cols'), svg = document.getElementById('lines');
const ROW = 30;
let cols = [];
function buildCols(){
  document.querySelectorAll('#kbs .chip').forEach(c => c.classList.toggle('on', state.sel.includes(+c.dataset.kb)));
  cols.forEach(c => c.el.remove()); cols = [];
  for (const k of state.sel) {
    const el = document.createElement('div'); el.className = 'col';
    const mix = TY.map(() => 0); byKB[k].forEach(j => mix[E[j][3]]++);
    el.innerHTML = `<div class="colh"><div class="t"><b>${esc(KB[k][0])}</b><span class="sub">${esc(KB[k][2] || '')}</span><span class="x" title="Remove column">✕</span></div>
      <div class="full" title="${esc(KB[k][1])}">${esc(KB[k][1])}</div>
      <div class="mix">${mix.map((m, x) => m ? `<i style="flex:${m};background:${TCOL[x]}" title="${TY[x]}: ${m}"></i>` : '').join('')}</div>
      <input placeholder="Filter this KB" value="${esc(state.colq[k] || '')}"><div class="cnt"><span class="shown"></span><span class="hit"></span></div></div>
      <div class="list"><div class="pad"></div></div>`;
    colsBox.appendChild(el);
    const c = {k, el, list: el.querySelector('.list'), pad: el.querySelector('.pad'), items: [], rows: new Map()};
    el.querySelector('.x').onclick = () => { state.sel.splice(state.sel.indexOf(k), 1); buildCols(); };
    el.querySelector('input').oninput = ev => { state.colq[k] = ev.target.value; layout(c); renderCol(c); drawLines(); };
    c.list.addEventListener('scroll', () => { renderCol(c); drawLines(); }, {passive: true});
    c.list.addEventListener('click', ev => { const r = ev.target.closest('.row'); if (r) setFocus(+r.dataset.i === state.focus ? -1 : +r.dataset.i); });
    c.list.addEventListener('mouseover', ev => { const r = ev.target.closest('.row'); if (r) showTip(+r.dataset.i, ev); });
    c.list.addEventListener('mousemove', ev => moveTip(ev));
    c.list.addEventListener('mouseleave', hideTip);
    cols.push(c);
  }
  refresh();
}
function layout(c){
  const q = (state.colq[c.k] || '').toLowerCase();
  let items = byKB[c.k].filter(i => state.types.has(E[i][3]) && (!q || E[i][1].toLowerCase().includes(q) || E[i][2].toLowerCase().includes(q)));
  let hits = 0;
  if (state.focus >= 0) {
    const f = state.focus, mine = E[f][0] === c.k;
    const linked = items.filter(i => conn.has(i) && i !== f); hits = linked.length;
    linked.sort((a, b) => weight(conn.get(b)) - weight(conn.get(a)) || (E[a][1] < E[b][1] ? -1 : 1));
    const rest = state.only ? [] : items.filter(i => !conn.has(i) && i !== f);
    items = (mine ? [f] : []).concat(linked, rest);   // the clicked entry stays at the top of its own column
  }
  c.items = items;
  c.pad.style.height = items.length * ROW + 'px';
  c.el.querySelector('.shown').textContent = `${items.length.toLocaleString()} of ${byKB[c.k].length.toLocaleString()} entries`;
  c.el.querySelector('.hit').textContent = state.focus >= 0 ? `${hits.toLocaleString()} linked` : '';
}
function renderCol(c){
  const top = c.list.scrollTop, h = c.list.clientHeight;
  const a = Math.max(0, Math.floor(top / ROW) - 8), b = Math.min(c.items.length, Math.ceil((top + h) / ROW) + 8);
  for (const [i, el] of c.rows) if (i < a || i >= b) { el.remove(); c.rows.delete(i); }
  for (let n = a; n < b; n++) {
    const i = c.items[n];
    let el = c.rows.get(n);
    if (!el || +el.dataset.i !== i) { if (el) el.remove(); el = document.createElement('div'); c.list.appendChild(el); c.rows.set(n, el); }
    const e = E[i], cc = conn && conn.get(i);
    el.className = 'row' + (i === state.focus ? ' focus' : cc ? ' conn' : state.focus >= 0 ? ' dim' : '');
    el.dataset.i = i; el.style.top = n * ROW + 'px';
    const st = !['current', 'not stated'].includes(ST[e[5]]) ? `<span class="pill">${esc(ST[e[5]])}</span>` : '';
    const bd = cc ? `<span class="bd">${['p', 's1', 's2', 's3'].filter(s => cc[s].length).map(s => `<span class="lk ${s}" title="${cc[s].length} ${SRC[s].name.toLowerCase()} link${cc[s].length > 1 ? 's' : ''} between this entry and ${esc(eid(state.focus))}"><i></i>${cc[s].length}</span>`).join('')}</span>` : '';
    el.innerHTML = `<span class="dot" style="background:${TCOL[e[3]]}"></span><span class="id mono">${esc(e[1])}</span><span class="nm">${esc(e[2] || '—')}</span>${st}${bd}`;
  }
}
function refresh(){ cols.forEach(c => { layout(c); c.list.scrollTop = Math.min(c.list.scrollTop, c.items.length * ROW); renderCol(c); }); drawLines(); side(); }
function setFocus(i){
  state.focus = i; computeConn();
  cols.forEach(c => { layout(c); c.list.scrollTop = 0; renderCol(c); });
  drawLines(); side(); hideTip();
}
// ---------------------------------------------------------------- lines
function drawLines(){
  cancelAnimationFrame(drawLines.raf);
  drawLines.raf = requestAnimationFrame(() => {
    const box = colsBox.getBoundingClientRect();
    svg.setAttribute('width', colsBox.scrollWidth); svg.setAttribute('height', colsBox.clientHeight);
    svg.style.width = colsBox.scrollWidth + 'px'; svg.style.height = colsBox.clientHeight + 'px';
    if (state.focus < 0) { svg.innerHTML = ''; return; }
    let src = null;
    for (const c of cols) for (const el of c.rows.values()) if (+el.dataset.i === state.focus) src = {el, c};
    if (!src) { svg.innerHTML = ''; return; }
    const r0 = src.el.getBoundingClientRect(), lb0 = src.c.list.getBoundingClientRect();
    if (r0.bottom < lb0.top || r0.top > lb0.bottom) { svg.innerHTML = ''; return; }
    const out = [];
    for (const c of cols) {
      if (c === src.c) continue;
      const lb = c.list.getBoundingClientRect();
      for (const el of c.rows.values()) {
        const i = +el.dataset.i, cc = conn.get(i); if (!cc) continue;
        const r = el.getBoundingClientRect(); if (r.bottom < lb.top || r.top > lb.bottom) continue;
        const right = r.left > r0.left;
        const x1 = (right ? r0.right : r0.left) - box.left + colsBox.scrollLeft, y1 = r0.top + r0.height / 2 - box.top;
        const x2 = (right ? r.left : r.right) - box.left + colsBox.scrollLeft, y2 = r.top + r.height / 2 - box.top;
        const s = cc.p.length ? 'p' : cc.s3.length ? 's3' : cc.s2.length ? 's2' : 's1', dx = Math.max(40, Math.abs(x2 - x1) / 2) * (right ? 1 : -1);
        out.push(`<path data-i="${i}" d="M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}" fill="none" stroke="${SRC[s].col}" stroke-width="1.6" ${SRC[s].dash ? `stroke-dasharray="${SRC[s].dash}"` : ''} stroke-linecap="round"/>`);
        out.push(`<circle data-i="${i}" cx="${x2}" cy="${y2}" r="2.8" fill="${SRC[s].col}"/>`);
      }
    }
    svg.innerHTML = out.join('');
    markHot();
  });
}
let hoverIdx = -1;
function markHot(){ svg.querySelectorAll('[data-i]').forEach(p => p.classList.toggle('hot', +p.dataset.i === hoverIdx)); }
colsBox.addEventListener('scroll', drawLines, {passive: true});
window.addEventListener('resize', () => { cols.forEach(renderCol); drawLines(); });
// ---------------------------------------------------------------- side panel
function entryCard(i){
  const e = E[i];
  const vals = valuesOf[i].map(r => `<div><span class="k">${esc(S[r[1]])}</span> ${esc(S[r[2]])}</div>`).join('');
  const flds = fieldsOf[i].map(r => `<div>${esc(S[r[1]])}: <b>${esc(r[2] >= 0 ? eid(r[2]) : S[r[3]])}</b> ← “${esc(S[r[4]])}” <span class="k">(${esc(S[r[6]])})</span></div>`).join('');
  return `<div class="kv">
    <span class="k">Entry</span><span class="mono">${esc(eid(i))}</span>
    <span class="k">Name</span><span>${esc(e[2] || '—')}</span>
    <span class="k">Source</span><span>${esc(KB[e[0]][0])} ${esc(KD[e[4]][1])}</span>
    <span class="k">Type</span><span><span class="tag" style="background:${TCOL[e[3]]}">${esc(TY[e[3]])}</span></span>
    <span class="k">Status</span><span>${esc(ST[e[5]])}${e[6] ? ' · ' + esc(e[6]) : ''}</span>
  </div>
  ${vals ? `<div style="margin-top:6px">${vals}</div>` : ''}${flds ? `<div style="margin-top:6px"><div class="k">Stage-2 fields</div>${flds}</div>` : ''}`;
}
const LKS = {p: 'published (a crosswalk or KB link)', s1: 'stage 1 (two published links through a shared entry)', s2: 'stage 2 (a field, name, asset-definition match or carried link)', s3: 'stage 3 (source-quoted action and D3FEND target definition)'};
const lkTag = (s, text) => `<span class="lk ${s}"><i></i>${text}</span>`;
function focusBar(){
  const fb = document.getElementById('focusbar');
  if (state.focus < 0) { fb.className = ''; fb.innerHTML = ''; return; }
  fb.className = 'on';
  fb.innerHTML = `<span>Clicked: <b class="mono">${esc(eid(state.focus))}</b> ${esc(E[state.focus][2] || '')}</span><span class="what">· the number on a row = how many links join that entry to the clicked one, by kind:</span>${['p', 's1', 's2', 's3'].map(s => lkTag(s, LKS[s])).join('')}`;
}
function side(){
  focusBar();
  const box = document.getElementById('side');
  if (state.focus < 0) { box.innerHTML = `<h2>How to use</h2><div class="empty">Pick KBs above. Each column lists every entry of one KB once.<br>Click an entry: the entries linked to it in the other columns move to the top, are shaded and joined by lines.<br>Each linked row then shows how many links join it to the clicked entry, by kind: ${['p', 's1', 's2', 's3'].map(s => lkTag(s, LKS[s])).join(' ')}<br>Hover an entry to see its fields and the grounds of its links to the clicked entry. Esc clears.</div>`; return; }
  const i = state.focus, perKB = new Map();
  for (const [o, c] of conn) { const k = E[o][0]; const t = perKB.get(k) || {n:0, p:0, s1:0, s2:0, s3:0}; t.n++; t.p += c.p.length; t.s1 += c.s1.length; t.s2 += c.s2.length; t.s3 += c.s3.length; perKB.set(k, t); }
  const num = x => x ? x.toLocaleString() : '–';
  const rows = [...perKB.entries()].sort((a, b) => b[1].n - a[1].n).map(([k, t]) => `<tr><td><b>${esc(KB[k][0])}</b>${state.sel.includes(k) ? '' : ` <span class="add" data-k="${k}" title="Add this KB as a column">+</span>`}</td><td>${num(t.n)}</td><td>${num(t.p)}</td><td>${num(t.s1)}</td><td>${num(t.s2)}</td><td>${num(t.s3)}</td></tr>`).join('');
  const table = `<table class="ct"><thead><tr><th>KB <span title="+ adds the KB as a column">(+ adds a column)</span></th><th>Linked entries</th><th>Published</th><th>Stage 1</th><th>Stage 2</th><th>Stage 3</th></tr></thead><tbody>${rows}</tbody></table>
    <div class="empty" style="margin-top:6px">Counts are link rows by source; one entry pair can have several links.</div>`;
  box.innerHTML = `<h2>Selected entry</h2><div class="card">${entryCard(i)}</div><h2>Linked entries, by KB</h2><div class="card">${rows ? table : '<div class="empty">No links of the chosen kinds.</div>'}</div>`;
  box.querySelectorAll('.add').forEach(a => a.onclick = () => { state.sel.push(+a.dataset.k); buildCols(); });
}
// ---------------------------------------------------------------- tooltip
const tip = document.getElementById('tip');
const relOf = r => S[P[r][3]] || S[P[r][4]];
function pubLine(r){ const x = P[r], ed = x[5] >= 0 ? ED[x[5]] : null; return `<div class="g"><span class="mono">${esc(x[0])}</span> ${esc(eid(x[1]))} —<b>${esc(relOf(r))}</b>→ ${esc(eid(x[2]))}${ed ? ` <span class="more">· ${esc(ed[1])}, ${esc(ed[2])}</span>` : ''}</div>`; }
function s2Line(n){ const x = S2[n - 1]; return `<div class="g"><span class="mono">S2#${x[0]}</span> ${esc(eid(x[1]))} —<b>${esc(S[x[12]] || S[x[3]])}</b>→ ${esc(eid(x[2]))}${S[x[8]] === 'definition' ? '' : ` <span class="more">· “${esc(S[x[7]])}” — ${esc(S[x[8]])}</span>`}</div>${S[x[8]] === 'definition' ? detailHTML(x) : ''}`; }
function s3Line(x){ const d = JSON.parse(S[x[5]]); return `<div class="g"><span class="mono">${esc(x[0])}</span> ${esc(eid(x[1]))} —<b>${esc(S[x[3]])}</b>→ ${esc(eid(x[2]))}</div><div class="more" style="margin-left:14px">Source: “${esc(d.source_quote)}”<br>Action: ${esc(d.relation_definition)}<br>Target: ${esc(d.target_definition)}${d.bridge_quote ? `<br>Bridge (${esc(d.bridge_id)}): “${esc(d.bridge_quote)}”` : ''}<br>Ground: ${esc(d.ground)}</div>`; }
// what a stage-2 row records: for a match judged from the two definitions (S2E), each entry's quoted definition, what both
// state and what differs; otherwise the text and the place it was read from
function detailHTML(x){
  const d = S[x[7]], w = S[x[8]], line = h => `<div style="margin-left:14px" class="more">${h}</div>`;
  if (w === 'definition') {
    const [sq, oq, same, diff] = d.split(' || ').map(t => t.replace(/^(subject|object|same|different): /, ''));
    return line(`<b>${esc(eid(x[1]))}</b> definition: “${esc(sq)}”`) + line(`<b>${esc(eid(x[2]))}</b> definition: “${esc(oq)}”`) +
      line(`Both state: ${esc(same)}`) + line(`Differs: ${esc(diff)}`);
  }
  return d || w ? line(`“${esc(d)}” — ${esc(w)}`) : '';
}
function groundHTML(c){
  const out = [], cap = 6;
  if (c.p.length) out.push(`<div class="sec"><div class="st"><span class="swatch" style="border-top:2px solid var(--s-pub);width:14px"></span>Published (${c.p.length})</div>${c.p.slice(0, cap).map(pubLine).join('')}${c.p.length > cap ? `<div class="more">+ ${c.p.length - cap} more</div>` : ''}</div>`);
  if (c.s1.length) out.push(`<div class="sec"><div class="st"><span style="border-top:2px dashed var(--s-1);width:14px;display:inline-block"></span>Stage 1 (${c.s1.length}): two published links that share an entry</div>${c.s1.slice(0, cap).map(k => `<div class="g"><span class="mono">S1#${k + 1}</span> via <b>${esc(eid(S1[5*k+2]))}</b> ${esc(E[S1[5*k+2]][2])}</div><div style="margin-left:14px">${pubLine(S1[5*k+3])}${pubLine(S1[5*k+4])}</div>`).join('')}${c.s1.length > cap ? `<div class="more">+ ${c.s1.length - cap} more</div>` : ''}</div>`);
  if (c.s2.length) out.push(`<div class="sec"><div class="st"><span style="border-top:3px dotted var(--s-2);width:14px;display:inline-block"></span>Stage 2 (${c.s2.length}): an entry's own field, the same name, two asset entries matched from their definitions, or a published link carried over the same entry</div>${c.s2.slice(0, cap).map(r => { const x = S2[r]; return `<div class="g"><span class="mono">S2#${x[0]}</span> <b>${esc(S[x[12]] || S[x[3]])}</b> · ${esc(S[x[4]])}${x[5] >= 0 ? ` · via <b>${esc(eid(x[5]))}</b>` : ''}</div>${detailHTML(x)}<div style="margin-left:14px">${x[6] >= 0 ? pubLine(x[6]) : ''}${x[10] >= 0 ? s2Line(x[10]) : ''}${x[9] >= 0 ? pubLine(x[9]) : ''}${x[11] >= 0 ? s2Line(x[11]) : ''}</div>`; }).join('')}${c.s2.length > cap ? `<div class="more">+ ${c.s2.length - cap} more</div>` : ''}</div>`);
  if (c.s3.length) out.push(`<div class="sec"><div class="st"><span style="border-top:3px solid var(--s-3);width:14px;display:inline-block"></span>Stage 3 (${c.s3.length}): quoted action and target</div>${c.s3.slice(0, cap).map(r => s3Line(S3[r])).join('')}${c.s3.length > cap ? `<div class="more">+ ${c.s3.length - cap} more</div>` : ''}</div>`);
  return out.join('');
}
function showTip(i, ev){
  const c = state.focus >= 0 && i !== state.focus ? conn.get(i) : null;
  tip.innerHTML = `<h3><span class="dot" style="background:${TCOL[E[i][3]]}"></span> ${esc(eid(i))} <span style="font-weight:400">${esc(E[i][2] || '')}</span></h3>${entryCard(i)}${c ? `<div class="sec"><div class="st">Links to ${esc(eid(state.focus))}</div></div>` + groundHTML(c) : ''}`;
  tip.style.display = 'block'; moveTip(ev);
  hoverIdx = i; markHot();
}
function moveTip(ev){
  if (tip.style.display !== 'block') return;
  const w = tip.offsetWidth, h = tip.offsetHeight, pad = 14;
  let x = ev.clientX + pad, y = ev.clientY + pad;
  if (x + w > innerWidth - 8) x = ev.clientX - w - pad;
  if (y + h > innerHeight - 8) y = Math.max(8, innerHeight - h - 8);
  tip.style.left = x + 'px'; tip.style.top = y + 'px';
}
function hideTip(){ tip.style.display = 'none'; hoverIdx = -1; markHot(); }
// ---------------------------------------------------------------- global search
const q = document.getElementById('q'), res = document.getElementById('res');
q.oninput = () => {
  const s = q.value.trim().toLowerCase();
  if (s.length < 2) { res.style.display = 'none'; return; }
  const hits = [];
  for (let i = 0; i < E.length && hits.length < 60; i++) if (eid(i).toLowerCase().includes(s) || (E[i][2] || '').toLowerCase().includes(s)) hits.push(i);
  res.innerHTML = hits.map(i => `<div data-i="${i}"><span class="dot" style="background:${TCOL[E[i][3]]}"></span><span class="mono">${esc(eid(i))}</span><span>${esc(E[i][2] || '')}</span></div>`).join('') || '<div>No entry</div>';
  res.style.display = 'block';
};
res.onclick = ev => { const d = ev.target.closest('[data-i]'); if (!d) return; const i = +d.dataset.i; if (!state.sel.includes(E[i][0])) { state.sel.unshift(E[i][0]); buildCols(); } res.style.display = 'none'; q.value = ''; setFocus(i); };
document.addEventListener('click', ev => { if (!ev.target.closest('.search')) res.style.display = 'none'; });
document.addEventListener('keydown', ev => { if (ev.key === 'Escape') { setFocus(-1); res.style.display = 'none'; } });
// ---------------------------------------------------------------- theme
const themeBtn = document.getElementById('theme');
function applyTheme(t){
  document.documentElement.dataset.theme = t;
  themeBtn.textContent = t === 'dark' ? '☀ Light' : '☾ Dark';
  try { localStorage.setItem('kb-explorer-theme', t); } catch (err) {}
  drawLines();
}
let saved = null;
try { saved = localStorage.getItem('kb-explorer-theme'); } catch (err) {}
applyTheme(saved === 'dark' || saved === 'light' ? saved : (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'));
themeBtn.onclick = () => applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
// ---------------------------------------------------------------- start
computeConn(); buildCols();
document.getElementById('loading').remove();
// every link of an entry, whatever the toggles (used by scripts/m3_explorer_check.py)
function linksOf(f){
  const m = new Map(), add = (o, s) => { if (o === f) return; let x = m.get(o); if (!x) { x = [0, 0, 0, 0]; m.set(o, x); } x[s]++; };
  for (const r of adj.p[f]) add(other(P[r][1], P[r][2], f), 0);
  for (const k of adj.s1[f]) add(other(S1[5*k], S1[5*k+1], f), 1);
  for (const r of adj.s2[f]) add(other(S2[r][1], S2[r][2], f), 2);
  for (const r of adj.s3[f]) add(other(S3[r][1], S3[r][2], f), 3);
  return [...m.entries()].map(([o, x]) => [eid(o), x[0], x[1], x[2], x[3]]);
}
window.__explorer = {state, setFocus, E, KB, eid, conn: () => conn, linksOf, applyTheme};
})();
</script>
</body>
</html>
'''

if __name__ == '__main__':
    main()
