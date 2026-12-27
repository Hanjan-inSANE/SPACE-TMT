"""Build and verify the exported editor. Use --install to publish after tests.
No existing library or example is available to the isolated compiler.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import datetime, timezone
import argparse, hashlib, json, shutil, subprocess, sys
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here))
import object_map
root=here.parents[1]
base=root/'outputs/kb_rebuild/current'
app=root.parent
case=app/'examples/2-502-ice'
out=base/'release'
def read(p):return json.loads(p.read_bytes())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def require(ok,msg):
    if not ok:raise SystemExit(msg)
checks=[]
def run(*cmd):
    result=subprocess.run(list(map(str,cmd)),cwd=root,stdout=subprocess.PIPE,encoding="utf8",errors="replace")
    print(result.stdout,end='',flush=True)
    result.check_returncode()
    checks.append(dict(program=next(Path(x).name for x in cmd if str(x).endswith(('.py','.mjs'))),
                       output=result.stdout.splitlines()))
python=[sys.executable,'-I','-B','-X','utf8']
parser=argparse.ArgumentParser()
parser.add_argument('--install',action='store_true',help='update the release only after staged testing')
parser.add_argument('--cached',action='store_true',help='verify all source and output hashes instead of rebuilding')
args=parser.parse_args()
if read(app/'build.json').get('revision'):
    raise SystemExit('A KB update is installed. Use update.py to verify it or restore the base before running release.py.')
if not __debug__:raise SystemExit('Checks must be enabled.')
if not args.cached:
    run(*python,here/'clean_build.py','current','--verify-only','--release')
    run(*python,here/'replay.py','current')
manifest=read(out/'manifest.json')
require(sha(base/'clean_build.json')==manifest['base'],'Stale base manifest')
for folder,record in [(base,read(base/'clean_build.json')),(out,manifest)]:
    require(record['repetitions']==2,'Two independent builds required')
    for key,value in record['inputs'].items():
        require(sha(root/key)==value,'Source changed: '+key)
    for key,value in record['outputs'].items():
        require(sha(folder/key)==value,'Generated file changed: '+key)
run(*python,here/'release_checks.py')
# Only now introduce the editor runtime and independent fixtures.
with TemporaryDirectory() as tmp:
    work=Path(tmp)
    staged=work/'SPACE-TMT'
    shutil.copytree(app,staged,ignore=shutil.ignore_patterns('research','examples','.git','__pycache__','kb','build.json','.venv','node_modules'))
    kb=staged/'web/kb'
    kb.mkdir()
    shutil.copyfile(out/'catalog.json',kb/'catalog.json')
    fixture=staged/'examples/2-502-ice'
    fixture.mkdir(parents=True)
    for file in ['system.space.json','function.space.json','verify.mjs']:shutil.copyfile(case/file,fixture/file)
    # The threats follow every technique of the KBs. The isolated build supplies their stencils and first conditions.
    threats,objects=object_map.write(base,kb)
    stamp={'inputs':manifest['base'],'method':sha(out/'manifest.json'),
           'catalogs':{'catalog.json':sha(kb/'catalog.json'),'threat_catalog.json':threats},'maps':{'object_map.json':objects}}
    (staged/'build.json').write_text(json.dumps(stamp,indent=2)+'\n',encoding='utf8',newline='\n')
    run(*python,staged/'tests/check.py')
    run('node',fixture/'verify.mjs')
    names=['web/kb/'+k for k in ('catalog.json','threat_catalog.json','object_map.json')]+['build.json']
    if args.install:
        before={k:(app/k).read_bytes() if (app/k).exists() else None for k in names}
        try:
            for k in names:
                target=app/k
                temp=target.with_suffix('.json.new')
                temp.write_bytes((staged/k).read_bytes())
                temp.replace(target)
            run(*python,app/'tests/check.py')
            run('node',case/'verify.mjs')
        except BaseException:
            for k,old in before.items():
                if old is None:(app/k).unlink(missing_ok=True)
                else:(app/k).write_bytes(old)
            raise
    for k in names:require((app/k).exists() and sha(app/k)==sha(staged/k),'Release mismatch: '+k)
print('Verified deployed editor against the isolated KB build.')
report=dict(verified_utc=datetime.now(timezone.utc).isoformat(),mode='hash verification' if args.cached else 'isolated rebuild and replay',
            build=read(app/'build.json'),tests=checks,
            runtime={p.relative_to(app).as_posix():sha(p) for p in sorted(p for part in ('web','tests','resources','server.py','nvd.py') for p in ((app/part).rglob('*') if (app/part).is_dir() else [app/part])) if p.is_file()
                     and p.suffix in ('.py','.js','.mjs','.html','.css','.tb7','.xml')},
            example={p.name:sha(p) for p in [case/'system.space.json',case/'function.space.json',case/'verify.mjs']})
(out/('verification.json' if args.cached else 'rebuild.json')).write_text(json.dumps(report,indent=2)+'\n',encoding='utf8')
