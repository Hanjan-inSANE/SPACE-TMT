"""Recompile a normalized KB change in isolation. Preview by default, install only after validation."""
import argparse, hashlib, json, re, shutil, subprocess, sys
from pathlib import Path
from tempfile import TemporaryDirectory
sys.path.insert(0,str(Path(__file__).resolve().parent))
from update_input import APP, BASE, ROOT, HERE, apply, classify, digest, encode, normalize, read, require, run, validate, write
from update_native import project
import object_map

STORE=BASE.parent/'updates'
RAW=('generate.py','taxonomy.py','semantics.py','roles.en.txt','attributes.en.txt','software_functions.tsv')
THREATS=('threats.py','trace_kb.py','object_map.py','relations.py','labels.py',
         'readings.tsv','subsystems.tsv','group_targets.tsv','target_exclusions.tsv','onboard_techniques.tsv','system_parts.tsv','input_weaknesses.tsv')
DISPLAY=('publish.py','audit_fixtures.json','compile_release.py','interactions.py','english.json')
FILES=('web/tmt_map.json','web/object_name_index.json','resources/model_skeleton.xml',
       'web/SPACE_CURRENT.tb7','web/kb/threat_catalog.json','web/kb/catalog.json','web/kb/object_map.json','build.json')
def fingerprint(d):return hashlib.sha256(encode(d)).hexdigest()
def hashes(app):return {f:digest(app/f) for f in FILES}
def counts(app):
    threats=read(app/'web/kb/threat_catalog.json')['threats']
    return dict(stencils=len(read(app/'web/kb/catalog.json')['stencils']),threats=len(threats),branches=sum(len(t['conditions']) for t in threats))
def difference(app,target):
    report={}
    for name,group,key in [('catalog','stencils','stencil_id'),('threat_catalog','threats','threat_id')]:
        old,new=({r[key]:r for r in read(folder/'web/kb'/(name+'.json'))[group]} for folder in (app,target))
        report[group]=dict(added=sorted(new.keys()-old.keys()),removed=sorted(old.keys()-new.keys()),
                           changed=sorted(i for i in new.keys() & old.keys() if old[i]!=new[i]))
        if group=='stencils':
            report['domains']={i:{p:{'before':old[i]['attributes'].get(p),'after':new[i]['attributes'].get(p)}
                for p in sorted(old[i]['attributes'].keys() | new[i]['attributes'].keys())
                if old[i]['attributes'].get(p)!=new[i]['attributes'].get(p)}
                for i in report[group]['changed'] if old[i]['attributes']!=new[i]['attributes']}
    return report
def copyset(src,dst):
    for f in FILES:
        (dst/f).parent.mkdir(exist_ok=True,parents=True)
        shutil.copyfile(src/f,dst/f)

def dictionary(runpath,script,objects):
    lang=read(script/'english.json')
    for s in read(runpath/'preview/catalog.json')['stencils']:
        sid=s['stencil_id']
        if sid not in lang['interfaces']:
            role=objects[s['role_sources'][0]]
            definition=' '.join(role['definition'].split())
            left,right=role.get('input'),role.get('output')
            if not (left and right):
                # Only split explicit transformations. Otherwise require an interface declaration.
                m=re.fullmatch(r'(?:Resolves|Reconciles|Transforms|Converts|Combines|Processes|Maps)\s+(.+?)\s+into\s+(.+?)[.]?',definition,re.I)
                require(m,sid+': supply input and output for this new role')
                left,right=m.groups()
            require(definition and all(isinstance(v,str) and v.strip() for v in (left,right)),sid+': missing interface evidence')
            lang['interfaces'][sid]=[left[0].upper()+left[1:],right[0].upper()+right[1:],definition]
        for k,v in s['property_info'].items():
            if k in lang['meanings']:continue
            refs=s['attribute_evidence'][k]['refs']
            meanings={objects[i].get('property_meaning','') for i in refs}
            meanings.discard('')
            if k.startswith('feature_'):meanings={'Whether the device provides '+k[8:].replace('_',' ')+'.'}
            require(len(meanings)==1,k+': missing or ambiguous property meaning')
            lang['meanings'][k]=meanings.pop()
    write(script/'english.json',lang)

def compile_once(root,data,projected):
    script=root/'scripts/kb_rebuild'
    runpath=root/'outputs/kb_rebuild/r1'
    script.mkdir(parents=True)
    runpath.mkdir(parents=True)
    for n in RAW:shutil.copyfile(HERE/n,script/n)
    write(runpath/'input.json',projected)
    run(root,'generate.py','r1')
    write(runpath/'input.json',data)
    for n in DISPLAY:shutil.copyfile(HERE/n,script/n)
    run(root,'publish.py','r1','--preview')
    dictionary(runpath,script,data['objects'])
    run(root,'compile_release.py','r1')
    return runpath

def prepare(tmp,data,source_hashes=None):
    baseline=read(BASE/'input.json')
    frozen=read(BASE/'clean_build.json')
    require(digest(BASE/'input.json')==frozen['outputs']['input.json'],'Baseline changed')
    changed=validate(data,baseline)
    projected,aliases=classify(data,changed)
    one=compile_once(tmp/'one',data,projected)
    two=compile_once(tmp/'two',data,projected)
    for name in ('catalog.json','threat_catalog.json','assets.json','ttp_audit.json','release/catalog.json','release/threat_catalog.json'):
        require(digest(one/name)==digest(two/name),'Builds disagree: '+name)
    decisions=read(one/'assets.json')
    for i,j in aliases.items():
        require(decisions[i]['stencil'] and all(decisions[i][k]==decisions[j][k] for k in ('stencil','attributes')),i+': inconsistent alias mapping')
    methods={n:digest(HERE/n) for n in (*RAW,*DISPLAY,*THREATS,'update.py','update_input.py','update_native.py')}
    provenance={'snapshot':digest(one/'input.json'),'methods':methods,'source_files':source_hashes or {},
                'aliases':aliases,'changed':sorted(changed),'removed':sorted(baseline['objects'].keys()-data['objects'].keys())}
    return one,provenance

def stage(app,work,runpath,provenance,base_files):
    target=work/'SPACE-TMT'
    shutil.copytree(app,target,ignore=shutil.ignore_patterns('research','examples','.git','__pycache__','.venv','node_modules'))
    copyset(base_files,target)
    data=read(runpath/'input.json')
    known=read(target/'build.json')
    shutil.copyfile(runpath/'release/catalog.json',target/'web/kb/catalog.json')
    threat_hash,map_hash=object_map.write(runpath,target/'web/kb')
    cat=read(target/'web/kb/catalog.json')
    threats=read(target/'web/kb/threat_catalog.json')['threats']
    catalogs={'catalog.json':digest(target/'web/kb/catalog.json'),'threat_catalog.json':threat_hash}
    if provenance['snapshot']==digest(BASE/'input.json'):
        require(known['catalogs']==catalogs and known['maps']=={'object_map.json':map_hash},'Base release was not reproduced')
        return target
    project(target,cat,data,runpath/'release')
    retired=sorted(i for i in provenance['changed'] if data['objects'][i]['status'] in {'revoked','deprecated','obsolete'})
    active=set(i for t in threats for c in t['conditions'] for e in c['evidence'] for i in e[:2])
    require(not active.intersection(retired),'Retired evidence is still active')
    retired.extend(provenance['removed'])
    stamp=dict(inputs=provenance['snapshot'],method=fingerprint(provenance['methods']),catalogs=catalogs,counts=counts(target),
               maps={'object_map.json':map_hash},
               retired=sorted(set(retired)),resources={n:digest(target/n) for n in FILES[:4]})
    stamp['revision']=fingerprint(stamp)
    write(target/'build.json',stamp)
    return target

def check(target):
    fixture=target/'examples/2-502-ice'
    fixture.mkdir(exist_ok=True,parents=True)
    for name in ('verify.mjs','system.space.json','function.space.json'):shutil.copyfile(APP/'examples/2-502-ice'/name,fixture/name)
    for cmd in ([sys.executable,'-I','-B','-X','utf8',str(target/'tests/check.py')],['node',str(fixture/'verify.mjs')]):
        subprocess.run(cmd,cwd=target,check=True)

def archive(store,key,app,src,meta):
    folder=store/key
    if folder.exists():
        verify(folder)
        require(hashes(app)==hashes(folder/'files'),'Stored revision conflicts')
        return
    store.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(dir=store) as tmp:
        path=Path(tmp)/'pending'
        copyset(app,path/'files')
        for n in ('input.json','assets.json','ttp_audit.json'):
            shutil.copyfile(src/n,path/n)
        write(path/'manifest.json',dict(provenance=meta,files=hashes(app),audit={n:digest(path/n) for n in ('input.json','assets.json','ttp_audit.json')}))
        # On Windows an indexer may briefly hold a just-closed archive file.
        import time
        for attempt in range(6):
            try:
                path.rename(folder)
                break
            except PermissionError:
                if attempt==5 or folder.exists():raise
                time.sleep(0.1 * 2**attempt)

def verify(folder):
    record=read(folder/'manifest.json')
    require(record['files']==hashes(folder/'files'),'Archived resources changed')
    for n in ('input.json','assets.json','ttp_audit.json'):
        require(digest(folder/n)==record['audit'][n],'Archive changed: '+n)
    require(digest(folder/'input.json')==record['provenance']['snapshot'],'Input provenance mismatch')

def deploy(app,target,before):
    require(hashes(app)==before,'Concurrent update, retry with the current revision')
    backup={n:(app/n).read_bytes() for n in FILES}
    def replace(n,raw):
        p=app/n
        temp=p.with_name(p.name+'.updating')
        temp.write_bytes(raw)
        temp.replace(p)
    done=[]
    try:
        for n in FILES:
            replace(n,(target/n).read_bytes())
            done.append(n)
        require(hashes(app)==hashes(target),'Verification after copy failed')
    except BaseException:
        for n in reversed(done):replace(n,backup[n])
        raise

def update(*,app=APP,store=STORE,delta=None,m3=None,restore=None,install=False,inspect=None):
    require(__debug__,'Checks must be enabled')
    before=hashes(app)
    build=read(app/'build.json')
    current=build.get('revision','base')
    if current=='base':
        approved=read(BASE/'release/manifest.json')['outputs']['catalog.json']
        require(build['catalogs']['catalog.json']==approved and all(digest(app/'web/kb'/n)==h for n,h in (build['catalogs']|build['maps']).items()),'Unrecognized baseline')
        source=BASE
        base_files=app
    else:
        require(re.fullmatch('[0-9a-f]{64}',current),'Bad revision')
        source=store/current
        verify(source)
        verify(store/'base')
        require(hashes(source/'files')==before,'Installed files differ from the active revision')
        base_files=store/'base/files'
    with TemporaryDirectory() as folder:
        tmp=Path(folder)
        if restore:
            require(restore=='base' or re.fullmatch('[0-9a-f]{64}',restore),'Bad restore key')
            verify(store/restore)
            target=tmp/'SPACE-TMT'
            shutil.copytree(app,target,ignore=shutil.ignore_patterns('research','examples','__pycache__','.venv'))
            copyset(store/restore/'files',target)
            runpath=store/restore
            meta=read(runpath/'manifest.json')['provenance']
        else:
            data,inputs=normalize(m3) if m3 else (read(source/'input.json'),{})
            if delta is not None:apply(data,delta)
            runpath,meta=prepare(tmp,data,inputs)
            target=stage(app,tmp,runpath,meta,base_files)
        check(target)
        new=read(target/'build.json').get('revision','base')
        if inspect:inspect(target,runpath)
        changes=difference(app,target)
        if install and before!=hashes(target):
            if current=='base':archive(store,'base',app,BASE,{'snapshot':digest(BASE/'input.json')})
            if not restore and new!='base':archive(store,new,target,runpath,meta)
            deploy(app,target,before)
        return dict(previous=current,revision=new,installed=install,difference=changes,changed_files=[n for n in FILES if digest(target/n)!=before[n]],
                    changes=meta.get('changed',[]),removed=meta.get('removed',[]),aliases=meta.get('aliases',{}),
                    counts=counts(target))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    mode=p.add_mutually_exclusive_group()
    mode.add_argument('--from-sources',action='store_true',help='Replace the snapshot from M0/M3 before applying an optional delta')
    mode.add_argument('--restore',metavar='REVISION')
    p.add_argument('--delta',type=Path)
    p.add_argument('--install',action='store_true')
    args=p.parse_args()
    if args.restore and args.delta:p.error('Cannot apply changes while restoring')
    print(json.dumps(update(delta=read(args.delta) if args.delta else None,m3=ROOT/'M3_elements' if args.from_sources else None,
                           restore=args.restore,install=args.install),indent=2,ensure_ascii=False))
