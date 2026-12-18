"""Normalize the KB only. No editor, template or historical mapping imports."""
import csv, json, sys, hashlib, collections, pathlib
ROOT=pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'scripts'))
import m3_asset_candidates as raw
OUT=ROOT/'outputs'/'kb_rebuild'
OUT.mkdir(parents=True,exist_ok=True)
def rows(name):
    with (ROOT/'M3_elements'/f'{name}.tsv').open(encoding='utf-8-sig',newline='') as f:
        yield from csv.DictReader(f,delimiter='\t')
E={r['element_id']:r for r in rows('element')}
D,alt=raw.definitions(E)
import openpyxl
book=openpyxl.load_workbook(ROOT/'M0_inputs/sparta/VTR-2026-00702_RevA_Attachment1_Combined.xlsx',read_only=True)
for row in list(book['Attachment1_App_C_Tbl_3'].iter_rows(values_only=True))[2:]:
    if row[0]:area='AEROGND:GA:'+row[0].strip()
    if row[1]:group='AEROGND:GFG:'+row[1].strip()
    if row[3] and ':' in row[3]:
        item='AEROGND:GF:'+group.split(':',2)[2]+'/'+row[3].split(':')[0].strip()
        E[item].setdefault('groups',[]).append(group)
        E[group].setdefault('areas',[]).append(area)
book.close()
for e in E.values():
    for key in ('groups','areas'):
        if key in e:e[key]=sorted(set(e[key]))
for obj in json.loads((ROOT/'M0_inputs/sparta/sparta_data_v4.0.1.json').read_text(encoding='utf8'))['objects']:
    if obj['type']=='attack-pattern':
        D['SPARTA:'+obj['x_mitre_id']]=obj.get('description','')
for i,e in E.items():
    e['definition']=D.get(i,'')
    e['aliases']=alt.get(i,[])
edges=[]
stats=collections.Counter()
for table in ('link','link_stage2','link_stage3'):
    for r in rows(table):
        a,b,p=r['subject_id'],r['object_id'],r['predicate_id']
        t,u=[E.get(v,{}).get('type','outside') for v in (a,b)]
        via=bool(r['ext_via'] or r['ext_link_1'])
        stats['|'.join((table,t,u,'indirect' if via else 'direct'))]+=1
        if via or 'outside' in (t,u):continue
        if 'TTP' not in (t,u) and (t,u)!=('asset','asset'):continue
        if (t,u)==('asset','asset') and p not in ('skos:exactMatch','d3f:exactly','skos:closeMatch'):continue
        edges.append([table,r['link_id'],a,p,b,r['ext_where_written'],r['ext_detail'][:140] if table=='link' else ''])
data={'objects':E,'edges':edges,'stats':stats,'parents':raw.d3fend_generic_relations({i for i,e in E.items() if e['type']=='asset'})}
b=json.dumps(data,sort_keys=True,ensure_ascii=False).encode()
(OUT/'input.json').write_bytes(b)
print(len(E),len(edges),sum(stats.values()),hashlib.sha256(b).hexdigest())
