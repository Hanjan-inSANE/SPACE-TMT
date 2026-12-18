"""Rejoin publisher descriptions by STIX object type and external ID, and retain RDF instance types."""
from pathlib import Path
import ast, collections, json, re, sys, zipfile, hashlib, xml.etree.ElementTree as ET
root=Path(__file__).resolve().parents[2]
out=root/'outputs/kb_rebuild'
src=root/'M0_inputs'
run=out/sys.argv[1]
run.mkdir(exist_ok=True)
data=json.loads((out/'input.json').read_bytes())
E=data['objects']
stats=collections.Counter()
# A relationship's external reference can name a technique. Its description
# belongs to the relationship, so never use such a reference as a definition.
records=collections.defaultdict(list)
for kb,file in [('CAPEC','capec/stix-capec.json'),('SPACESHIELD','spaceshield/space-attack.json'),
                ('ATTACK','attack/enterprise-attack-20.1.json.zip'),('ATTACK','attack/ics-attack-20.1.json'),('ATTACK','attack/mobile-attack-20.1.json')]:
    if file.endswith('.zip'):
        with zipfile.ZipFile(src/file) as z:bundle=json.loads(z.read(z.namelist()[0]))
    else:bundle=json.loads((src/file).read_bytes())
    for x in bundle['objects']:
        if x['type'] not in ('attack-pattern','malware','tool','campaign','x-mitre-tactic','course-of-action','intrusion-set'):continue
        for ref in x.get('external_references',[]):
            if ref.get('source_name') not in ('capec','mitre-attack','mitre-ics-attack','mitre-mobile-attack'):continue
            i=kb+':'+ref.get('external_id','')
            if i not in E:continue
            expected={'course-of-action':'mitigation','intrusion-set':'threat actor'}.get(x['type'],'TTP')
            if E[i]['type']!=expected:continue
            definition=(x.get('description') or '').strip()
            if definition.lower() in ('tbd','missing','none','n/a'):definition=''
            rank=(not x.get('revoked') and not x.get('x_mitre_deprecated'),x.get('name')==E[i]['name'],bool(definition),x.get('modified',''))
            records[i].append((rank,file,x['id'],definition))
for i,options in records.items():
    _,file,ref,v=max(options)
    e=E[i]
    if e['definition']!=v:stats[e['kb']+('_replaced' if e['definition'] else '_added')]+=1
    e.update(definition=v,definition_record=ref,definition_source=file)
for kb,file in [('ESTM','estm/ESTM-Stix-2.1attack-patterns_full.zip'),('SPARTA','sparta/sparta_data_v4.0.1.json')]:
    if file.endswith('.zip'):
        with zipfile.ZipFile(src/file) as z:bundle=json.loads(z.read(z.namelist()[0]))
    else:bundle=json.loads((src/file).read_bytes())
    for x in bundle['objects']:
        if x['type'] not in ('attack-pattern','course-of-action','x-mitre-tactic'):continue
        code=x.get('x_mitre_id','')
        i=('AERO' if code.startswith('SV-') else kb)+':'+code
        if i not in E:continue
        v=x.get('description') or ''
        if isinstance(v,str) and v.startswith('[') and v.endswith(']'):
            try:v=ast.literal_eval(v)
            except (ValueError,SyntaxError):pass
        if isinstance(v,list):v=' '.join(str(b) for b in v)
        if not v or v.lower() in ('tbd','missing','deprecated'):continue
        E[i].update(definition=v,definition_record=x['id'],definition_source=file)
        stats[i.split(':')[0]+'_joined']+=1
file='cwe/cwec_latest.xml.zip'
with zipfile.ZipFile(src/file) as z:
    for _,item in ET.iterparse(z.open(z.namelist()[0])):
        if item.tag.split('}')[-1] not in ('Weakness','Category','View'):continue
        i='CWE:CWE-'+str(item.get('ID'))
        if i in E:
            desc=next((n for n in item if n.tag.split('}')[-1] in ('Description','Summary','Objective')),None)
            if desc is not None:
                E[i].update(definition=' '.join(''.join(desc.itertext()).split()),definition_record=i,definition_source=file)
                stats['CWE_joined']+=1
        item.clear()
ttl=(src/'d3fend/d3fend-protege.ttl').read_text(encoding='utf8')
for local,body in re.findall(r'^:([\w.-]+) a (.*?)(?= \.\r?$)',ttl,re.M|re.S):
    i='D3FEND:'+local
    if i not in E or E[i]['type']!='asset':continue
    head=body.split(';',1)[0]
    if 'owl:NamedIndividual' in head:
        types=sorted('D3FEND:'+k for k in re.findall(r'(?:^|,\s*):([\w.-]+)',head))
        if types:
            E[i]['instance_types']=types
            stats['typed_individuals']+=1
    if 'owl:Class' in head and 'rdfs:subClassOf :Artifact,' in body and 'owl:someValuesFrom :PhysicalLocation' in body:
        E[i]['class_constraint']='Artifact with a physical location'
        stats['physical_class']+=1
raw=json.dumps(data,sort_keys=True,ensure_ascii=False).encode()
(run/'input.json').write_bytes(raw)
(run/'source_join.json').write_text(json.dumps(dict(counts=stats,stix_records=len(records),sha256=hashlib.sha256(raw).hexdigest()),indent=2),encoding='utf8')
print(stats,len(records))
