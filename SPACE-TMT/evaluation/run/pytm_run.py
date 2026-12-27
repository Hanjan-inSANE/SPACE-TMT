"""Findings of a pytm model as (element, technique) pairs. Usage: MODEL.py CAPEC OUT CASE"""
import json,re,runpy,sys
model,capec,out,case=sys.argv[1:5]; sys.argv=sys.argv[:1]
cap={}
for o in json.load(open(capec,encoding='utf8'))['objects']:
    if o['type']!='attack-pattern': continue
    r=o.get('external_references',[]); me=next((x['external_id'] for x in r if x['source_name']=='capec'),None)
    cap[me]=[x['external_id'] for x in r if x['source_name']=='ATTACK' or re.fullmatch(r'T\d{4}(\.\d{3})?',x.get('external_id',''))]
from pytm import TM
ns=runpy.run_path(model); tm=ns['tm']; tm.resolve(); pairs={}
for f in tm.findings:
    c=set(re.findall(r'CAPEC-\d+',f.references or ''))|{'CAPEC-'+n for n in re.findall(r'capec\.mitre\.org/data/definitions/(\d+)',f.references or '')}
    pairs.setdefault(f.target if isinstance(f.target,str) else f.target.name,set()).update('ATTACK:'+t for x in c for t in cap.get(x,[]))
json.dump({'case':case,'findings':len(tm.findings),'threats':len({f.threat_id for f in tm.findings}),'pairs':{k:sorted(v) for k,v in pairs.items()}},open(out,'w',encoding='utf8'))
print(case,len(tm.findings))
