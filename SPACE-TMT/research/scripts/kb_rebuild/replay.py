"""Run from a disposable directory without the reference, prior outputs, or editor."""
from pathlib import Path
import tempfile,subprocess,json,sys,hashlib,random,shutil
root=Path(__file__).resolve().parents[2]
out=root/'outputs/kb_rebuild'
baseline=out/sys.argv[1]
engine=Path(__file__).with_name('generate.py')
def sha(b):return hashlib.sha256(b).hexdigest()
files=('assets','catalog','threat_catalog','ttp_audit','references','conversions')
def digest(folder):return {n:sha((folder/(n+'.json')).read_bytes()) for n in files}
def read(p):return json.loads(p.read_bytes())
records={}
with tempfile.TemporaryDirectory() as scratch:
    base=Path(scratch);src=base/'scripts/kb_rebuild/generate.py';src.parent.mkdir(parents=True)
    shutil.copyfile(engine,src)
    shutil.copyfile(engine.with_name('taxonomy.py'),src.with_name('taxonomy.py'))
    for item in ('semantics.py','roles.ko.txt','attributes.ko.txt'):
        shutil.copyfile(engine.with_name(item),src.with_name(item))
    work=base/'outputs/kb_rebuild';work.mkdir(parents=True)
    def execute(data,label):
        b=json.dumps(data,ensure_ascii=False).encode()
        (work/'input.json').write_bytes(b)
        result=subprocess.run([sys.executable,'-I','-B',str(src),'r1'],cwd=base,capture_output=True)
        if result.returncode:raise RuntimeError(result.stderr.decode(errors='replace'))
        result_dir=work/'r1'
        records[label]=dict(input=sha(b),outputs=digest(result_dir))
        return {k:read(result_dir/(k+'.json')) for k in files}
    data=read((baseline if (baseline/'input.json').exists() else out)/'input.json')
    rng=random.Random(935)
    ids=list(data['objects']);rng.shuffle(ids);data['objects']={i:data['objects'][i] for i in ids}
    for n in ('parents','edges'):rng.shuffle(data[n])
    first=execute(data,'permuted')
    assert records['permuted']['outputs']==digest(baseline)
    # Withhold the actual relation, not just its display label.
    original=data['edges'];data['edges']=[r for r in original if not (r[2]=='SPARTA:EX-0014.04' and r[3]=='d3f:spoofs')]
    target='SPARTA:EX-0014.04'
    def active(record):return {i for t in record['threat_catalog']['threats'] if t['conditions'] for i in t['source_ttp_ids']}
    assert target in active(first)
    assert target not in active(execute(data,'withdrawn_relation'))
    data['edges']=original
    removed={k:data['objects'].pop(k) for k in ['D3FEND:GNSSSignal','D3FEND:GNSSSatellite']}
    data['edges']=[r for r in original if not ({r[2],r[4]}&removed.keys())]
    originalparents=data['parents'];data['parents']=[e for e in originalparents if not (set(e)&removed.keys())]
    loss=execute(data,'withheld_objects')
    assert 'F.exchange.navigation_reference' not in {s['stencil_id'] for s in loss['catalog']['stencils']}
    assert target not in active(loss)
    data['objects'].update(removed);data['parents']=originalparents;data['edges']=original
    restored=execute(data,'restored')
    assert records['restored']['outputs']==digest(baseline)
    # A publisher adds a role, an implementation variant, a synonym and a new action.
    # Synthetic rows test the procedure and never enter the shipped catalog.
    ex=data['objects'];g='AEROGND:GFG:Mission Management'
    for k,kind,title,definition in [
        ('new','gnd_func','Contact conflict resolution','Resolves overlapping station bookings into a conflict-free contact plan.'),
        ('attribute','d3f_art','Portable Firmware','Firmware for a portable device.'),
        ('same','d3f_art','Flight Software','Software executing flight control on an avionics processor.'),
        ('ttp','technique','Firmware integrity loss','Changes the portable firmware image.')]:
        i='TEST:'+k
        ex[i]=dict(kb='TEST',name=title,type='asset' if k!='ttp' else 'TTP',status='current',item_kind=kind,definition=definition,groups=[g],element_id=i)
    data['edges'].append(['link','TEST#1','TEST:ttp','d3f:modifies','TEST:attribute','',''])
    extra=execute(data,'synthetic_additions')
    assert extra['assets']['TEST:same']['stencil']==restored['assets']['D3FEND:FlightSoftware']['stencil']
    assert extra['assets']['TEST:attribute']['attributes']=={'firmware_target':'portable'}
    assert extra['assets']['TEST:new']['stencil'] not in {s['stencil_id'] for s in restored['catalog']['stencils']}
    roles={s['stencil_id']:s for s in extra['catalog']['stencils']}
    new_role=roles[extra['assets']['TEST:new']['stencil']]
    assert new_role['parents']==['P.mission_operations_center']
    for row in (new_role,roles[new_role['parents'][0]]):
        assert row['attributes']['deployment']=='ground' and 'deployment' in row['fixed']
    assert 'TEST:ttp' in active(extra)
    for i in list(ex):
        if i.startswith('TEST:'):del ex[i]
    data['edges'].pop()
    execute(data,'removed_additions')
    assert records['removed_additions']['outputs']==digest(baseline)
report={'generator':sha(engine.read_bytes()),'baseline':digest(baseline),'cases':records}
(baseline/'replay.json').write_text(json.dumps(report,indent=2),encoding='utf8')
print('Verified',list(records))
