"""Rebuild twice in an empty tree containing only KB sources and derivation code.
No editor, historical outputs or template files are present in that tree.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib,json,re,shutil,subprocess,sys
root=Path(__file__).resolve().parents[2]
if not __debug__:raise SystemExit('Checks must be enabled.')
run=sys.argv[1]
assert re.fullmatch('(?:current|r[0-9]+)',run)
dest=root/'outputs/kb_rebuild'/run
files=['scripts/m3_asset_candidates.py']+['scripts/kb_rebuild/'+n+'.py' for n in ('prepare','enrich','generate','taxonomy','semantics')]
files+=['scripts/kb_rebuild/'+n+'.ko.txt' for n in ('roles','attributes')]
files+=['M3_elements/'+n+'.tsv' for n in ('element','link','link_stage2','link_stage3','uas_item')]
files+=['M0_inputs/'+f for f in (
 'd3fend/d3fend-protege.ttl','attack/enterprise-attack-20.1.json.zip','attack/ics-attack-20.1.json',
 'attack/mobile-attack-20.1.json','sparta/sparta_sc_decomp_v4.0.1.json.gz','sparta/sparta_data_v4.0.1.json',
 'sparta/VTR-2026-00702_RevA_Attachment1_Combined.xlsx','capec/stix-capec.json','spaceshield/space-attack.json',
 'estm/ESTM-Stix-2.1attack-patterns_full.zip','cwe/cwec_latest.xml.zip')]
def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
baseline=None
release='--release' in sys.argv
extra=['scripts/kb_rebuild/'+n for n in ('publish.py','audit_fixtures.json','english.json','compile_release.py','interactions.py')]
projected=None
for iteration in range(2):
    with TemporaryDirectory() as tmp:
        work=Path(tmp)
        for name in files:
            p=work/name;p.parent.mkdir(exist_ok=True,parents=True)
            shutil.copyfile(root/name,p)
        inputs={name:sha(work/name) for name in files}
        assert not (work/'outputs').exists()
        for stage in ('prepare','enrich','generate'):
            subprocess.run([sys.executable,'-I','-B','-X','utf8',str(work/'scripts/kb_rebuild'/(stage+'.py')),
                            *([] if stage=='prepare' else [run])],cwd=work,check=True)
        compiled=work/'outputs/kb_rebuild'/run
        manifest=dict(inputs=inputs,outputs={p.name:sha(p) for p in sorted(compiled.glob('*.json'))})
        if release:
            # No historical decisions, translations, templates or models during classification.
            for name in extra:shutil.copyfile(root/name,work/name)
            for stage,args in [('publish',['--preview']),('compile_release',[])]:
                subprocess.run([sys.executable,'-I','-B','-X','utf8',str(work/'scripts/kb_rebuild'/(stage+'.py')),
                                run,*args],cwd=work,check=True)
            result=dict(inputs={name:sha(work/name) for name in extra},
                        outputs={p.name:sha(p) for p in sorted((compiled/'release').glob('*.json'))})
            if projected is None:projected=result
            assert projected==result,'English release builds differ'
        if baseline is None:
            baseline=manifest
            continue
        assert manifest==baseline,'independent builds differ'
        if '--verify-only' in sys.argv or release:
            saved=json.loads((dest/'clean_build.json').read_bytes())
            assert saved==dict(repetitions=2,**manifest),'frozen provenance differs'
            for name,expected in manifest['outputs'].items():
                assert sha(dest/name)==expected, name
            print('Verified two isolated rebuilds against the frozen manifest:',list(manifest['outputs']))
            if release:
                target=dest/'release'
                target.mkdir(exist_ok=True)
                for name in projected['outputs']:shutil.copyfile(compiled/'release'/name,target/name)
                (target/'manifest.json').write_text(json.dumps(dict(repetitions=2,base=sha(dest/'clean_build.json'),
                    **projected),indent=2)+'\n',encoding='utf8')
            continue
        dest.mkdir(parents=True,exist_ok=True)
        for name in manifest['outputs']:shutil.copyfile(compiled/name,dest/name)
        (dest/'clean_build.json').write_text(json.dumps(dict(repetitions=2,**manifest),indent=2),encoding='utf8')
        print('Two independent builds matched:',list(manifest['outputs']))
