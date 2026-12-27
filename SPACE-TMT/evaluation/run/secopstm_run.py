"""Threats and attack paths of a SecOpsTM model as (element, technique) pairs. Run in the SecOpsTM directory: MODEL.md OUT CASE"""
import json,re,sys
from pathlib import Path
md,out,case=Path(sys.argv[1]).resolve(),sys.argv[2],sys.argv[3]; sys.argv=sys.argv[:1]
from tooling.eval import spacesec_benchmark as b
from threat_analysis.core.cve_service import CVEService
from threat_analysis.core.model_factory import create_threat_model, pytm_build_lock as L
from threat_analysis.utils import run_gdaf_engine
S=re.compile(r'\b(?:REC|RD|IA|EX|EXF|PER|DE|LM|IMP)-\d{4}(?:\.\d{2})?\b')
th=b.stride_threats(md,False); pairs={}
def add(at,ids):
    for i in ids: pairs.setdefault(at,set()).add(('ATTACK:' if i[0]=='T' and i[1:5].isdigit() else 'SPARTA:')+i)
for t in th: add(t['target'],b.ATTACK_ID.findall(json.dumps(t))+S.findall(json.dumps(t)))
cve=CVEService(b.REPO_ROOT,b.REPO_ROOT/'cve_definitions.yml')
with L():
    tm=create_threat_model(md.read_text(encoding='utf-8'),md.parent.name,'eval',cve,validate=False,model_file_path=str(md)); tm.process_threats()
sc=run_gdaf_engine(tm) or []
for s in sc:
    for h in s.hops:
        ids=[t.id for t in h.techniques]; add(h.asset_name,ids)
        if h.dataflow_name: add(h.dataflow_name,ids)
json.dump({'case':case,'findings':len(th),'paths':len(sc),'pairs':{k:sorted(v) for k,v in pairs.items()}},open(out,'w',encoding='utf8'))
print(case,len(th),len(sc),sum(map(len,pairs.values())))
