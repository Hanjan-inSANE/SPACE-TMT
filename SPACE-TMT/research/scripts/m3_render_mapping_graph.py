"""Draw M3_crosswalk/sparta_mapping_graph.json as a figure. Reads only that JSON, so the figure and the JSON match.
Output: M3_crosswalk/sparta_mapping_graph.svg and .pdf (Graphviz). Check: scripts/m3_verify_mapping_graph.py
"""
import json, subprocess, html
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]; D = ROOT / 'M3_crosswalk'
g = json.load(open(D / 'sparta_mapping_graph.json'))
PUB = {'SPARTA': '#1f4e9c', 'D3FEND': '#1b7f3b', 'ATT&CK': '#b22222', 'SPACE-SHIELD': '#7b3fa0', 'EMB3D': '#c26a00',
       'CAPEC': '#5c5c5c', 'CWE': '#8a6d00', 'CTID': '#0e8a8a', 'NIST': '#444488'}
KBV = {k['id']: k for k in g['knowledge_bases']}
PUBV = {p['name']: p['what_and_version'] for p in g['publishers']}
STYLE = {'acquired': 'solid', 'citation only': 'dotted', 'empty': 'dashed', 'not acquired': 'dashed'}
esc = lambda s: html.escape(str(s), quote=True)
fmt = lambda c: '—' if c is None else f'{c:,}'

def node_label(n):
    cnt = 'catalog not downloaded' if n['count'] is None else f'{fmt(n["count"])} items'
    return f'<<B>{esc(n["label"])}</B><BR/><FONT POINT-SIZE="10">{esc(cnt)}</FONT>>'

def edge_label(e):
    if e['status'] == 'not acquired': cnt = 'not downloaded'
    elif e['status'] == 'empty': cnt = '0 links (section empty)'
    elif e['status'] == 'citation only': cnt = f'{fmt(e["count"])} text citations'
    else: cnt = f'{fmt(e["count"])} links'
    return f'<<FONT POINT-SIZE="9">"{esc(e["relation"])}"<BR/>{esc(cnt)}</FONT>>'

L = ['digraph G {', 'graph [rankdir=LR, fontname="Arial", fontsize=12, nodesep=0.35, ranksep=1.1, splines=true, newrank=true,'
     ' label=<<B>Official mappings starting from SPARTA</B><BR/><FONT POINT-SIZE="10">Drawn from sparta_mapping_graph.json. '
     'See the "How to read" box.</FONT>>, labelloc=t];',
     'node [shape=box, style="rounded,filled", fillcolor="#ffffff", fontname="Arial", fontsize=11, margin="0.12,0.06"];',
     'edge [fontname="Arial", arrowsize=0.7];']
kbs = []
for n in g['nodes']:
    if n['kb'] not in kbs: kbs.append(n['kb'])
for i, kb in enumerate(kbs):
    fill = '#e8eefb' if kb == 'SPARTA' else '#f4f4f4'
    k = KBV[kb]
    L.append(f'subgraph cluster_{i} {{ id="kb_{kb}"; label=<<B>{esc(k["name"])}</B><BR/><FONT POINT-SIZE="10">{esc(k["version"])}</FONT>>; style="rounded,filled"; fillcolor="{fill}"; color="#999999"; fontname="Arial";')
    for n in g['nodes']:
        if n['kb'] == kb:
            pen = ', penwidth=2.5, color="#1f4e9c"' if n['id'] == 'sparta_tech' else ''
            L.append(f'  "{n["id"]}" [id="{n["id"]}", label={node_label(n)}{pen}];')
    L.append('}')
for e in g['edges']:
    col = PUB.get(e['publisher'], '#000000')
    L.append(f'"{e["source"]}" -> "{e["target"]}" [id="{e["id"]}", label={edge_label(e)}, color="{col}", fontcolor="{col}", '
             f'style={STYLE[e["status"]]}, tooltip="{esc(e["publisher"])}: {esc(e["where_written"])}"];')
pubs = [p for p in PUB if any(e['publisher'] == p for e in g['edges'])]
rows = ''.join(f'<TR><TD ALIGN="LEFT"><FONT COLOR="{PUB[p]}">━━━━</FONT></TD><TD ALIGN="LEFT">{esc(PUBV[p])}</TD></TR>' for p in pubs)
legend = ('<<TABLE BORDER="0" CELLBORDER="0" CELLSPACING="2">'
          '<TR><TD COLSPAN="2" ALIGN="LEFT"><B>How to read</B></TD></TR>'
          '<TR><TD COLSPAN="2" ALIGN="LEFT">Grey frame = one knowledge base, with its version. Box = one kind of item in it, with how many items the source file has.</TD></TR>'
          '<TR><TD COLSPAN="2" ALIGN="LEFT">Arrow A → B = the publisher states that items of A link to items of B.</TD></TR>'
          '<TR><TD COLSPAN="2" ALIGN="LEFT">Arrow text = the publisher\'s own word for the link, and how many links the source contains.</TD></TR>'
          '<TR><TD COLSPAN="2" ALIGN="LEFT">Example: SPARTA Technique → ATT&amp;CK Technique, "related to", 246 links =</TD></TR>'
          '<TR><TD COLSPAN="2" ALIGN="LEFT">   SPARTA says its techniques are related to ATT&amp;CK techniques, in 246 technique pairs.</TD></TR>'
          '<TR><TD COLSPAN="2" ALIGN="LEFT">Line: solid = data downloaded · dashed = section empty or data not downloaded · dotted = text citation only</TD></TR>'
          '<TR><TD COLSPAN="2" ALIGN="LEFT"><B>Arrow colour = who publishes the link</B></TD></TR>' + rows + '</TABLE>>')
L.append(f'"legend" [id="legend", shape=box, style="rounded", color="#999999", label={legend}];')
L.append('}')
dot = '\n'.join(L)
for fmt_ in ('svg', 'pdf'):
    subprocess.run(['dot', f'-T{fmt_}', '-o', str(D / f'sparta_mapping_graph.{fmt_}')], input=dot.encode(), check=True)
print('written', len(g['nodes']), 'nodes', len(g['edges']), 'edges')
