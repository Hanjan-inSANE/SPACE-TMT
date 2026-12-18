"""Execute the real source adapters, edit only a disposable M3 table, then restore."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json, shutil
from update import APP, BASE, ROOT, read, update, hashes
from review_updates import add_element

def main():
    original=hashes(APP)
    result={}
    with TemporaryDirectory() as f:
        root=Path(f)
        app=root/'SPACE-TMT'
        shutil.copytree(APP,app,ignore=shutil.ignore_patterns('research','examples','.venv','__pycache__'))
        store=root/'store'
        result['base']=update(app=app,store=store,m3=ROOT/'M3_elements')
        assert not result['base']['changed_files']
        m=root/'M3_elements'
        m.mkdir()
        for n in read(BASE/'clean_build.json')['inputs']:
            if n.startswith('M3_elements/'):shutil.copyfile(ROOT/n,m/Path(n).name)
        add_element(m)
        result['one_more_row']=update(app=app,store=store,m3=m,install=True)
        assert 'portable' in next(s['attributes']['firmware_target'] for s in read(app/'web/kb/catalog.json')['stencils'] if s['stencil_id']=='S.data_storage.firmware').split('|')
        result['restore']=update(app=app,store=store,restore='base',install=True)
        assert hashes(app)==hashes(APP)==original
        result['byte_identical_restore']=True
    (BASE.parent/'update_sources_verified.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf8')

if __name__=='__main__':
    if not __debug__:raise SystemExit('Assertions required')
    main()
