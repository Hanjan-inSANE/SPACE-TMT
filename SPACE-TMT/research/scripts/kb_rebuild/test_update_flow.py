"""Exercise the complete release path, including rollback. Never install test data into SPACE-TMT."""
import sys, json, shutil, uuid, threading
from tempfile import TemporaryDirectory
from pathlib import Path
from unittest.mock import patch
from update import counts, APP, BASE, FILES, deploy, read, update, hashes
from review_updates import additions, change

def editor(app,role):
    from playwright.sync_api import sync_playwright, expect
    sys.path.insert(0,str(app))
    import server
    class Quiet(server.Handler):
        def log_message(self,*args):pass
    def element(sid,name,**fields):
        return dict(id=str(uuid.uuid4()),name=name,attrs={},stencilId=sid,**fields)
    with server.ThreadingHTTPServer(('127.0.0.1',0),Quiet) as http, sync_playwright() as pw:
        browser=pw.chromium.launch(headless=True)
        threading.Thread(target=http.serve_forever,daemon=True).start()
        try:
            p=browser.new_page(viewport={'width':1910,'height':1100})
            errors=[]
            p.on('pageerror',lambda err:errors.append(str(err)))
            p.set_default_timeout(6000)
            p.goto(f'http://127.0.0.1:{http.server_address[1]}/')
            def save(button):
                with p.expect_download() as dl:p.locator(button).click()
                return Path(dl.value.path()).read_bytes()
            def load(name,raw):
                p.set_input_files('#file-input',dict(name=name,mimeType='application/xml' if name.endswith('.tm7') else 'application/json',buffer=raw))
            p.locator('.group-head').first.wait_for()
            p.locator('#search').fill('conflict')
            p.locator(f'.palette-item[data-id="{role}"]').first.drag_to(p.locator('#canvas'),target_position={'x':315,'y':180})
            assert json.loads(save('#save-json'))['nodes'][0]['stencilId']==role
            p.locator('#search').fill('')
            client=element('P.computing','Processor',x=60,y=150,w=190,h=92)
            store=element('S.data_storage.firmware','Firmware',x=550,y=150,w=190,h=92)
            io=element('F.exchange.store_access','Update',source=client['id'],target=store['id'])
            io['attrs']={'operation':'write','authorization':'not_enforced'}
            model=dict(name='Storage',schema='sane-dfd-model/2',templateVersion=server.CATALOG['version'],nodes=[client,store],edges=[io])
            load('update.space.json',json.dumps(model).encode())
            expect(p.locator('#nodes .node')).to_have_count(2)
            p.locator(f'.node[data-id="{store["id"]}"]').click()
            def choose(key,value):
                sel=p.locator('#attr-'+key)
                sel.evaluate("e=>{for(let d=e.parentElement;d;d=d.parentElement)if(d.tagName==='DETAILS')d.open=true}")
                sel.select_option(value)
            choose('firmware_target','portable')
            count=p.locator('#findings-count')
            expect(count).to_have_text('1')
            p.locator('#inspector-findings').click()
            expect(p.locator('.finding-item')).to_have_count(1)
            expect(p.locator('.finding-item')).to_contain_text('portable firmware')
            saved=json.loads(save('#save-json'))
            native=save('#save-tm7')
            assert b'portable' in native
            p.locator('#canvas').focus()
            origin=p.locator('#canvas').bounding_box()
            p.mouse.click(origin['x']+400,origin['y']+196)
            choose('authorization','enforced')
            expect(count).to_have_text('0')
            load('update.tm7',native)
            expect(count).to_have_text('1')
            restored=json.loads(save('#save-json'))
            assert saved['edges']==restored['edges'] and saved['nodes']==restored['nodes']
            assert not errors,errors
            return {'new_role_drag':True,'selected_value':'portable','identified':1,'authorization_enforced':0,'tm7_reopened':1}
        finally:
            browser.close()
            http.shutdown()

def sources(threats):
    return {e[0] for t in threats for c in t['conditions'] for e in c['evidence']}

def main():
    original=hashes(APP)
    report={}
    with TemporaryDirectory() as work:
        root=Path(work)
        app=root/'SPACE-TMT'
        store=root/'archive'
        shutil.copytree(APP,app,ignore=shutil.ignore_patterns('research','examples','.venv','__pycache__'))
        def install(**args):
            return update(app=app,store=store,install=True,**args)
        data=read(BASE/'input.json')
        case=['exact','synonym','variant','role','second_role','action','linked','weakness','context']
        change(data,case)
        delta=dict(objects=list(additions(case)),edges=data['edges'][-2:])
        def inspect(target,runpath):
            a=read(runpath/'assets.json')
            assert a['AUDIT:synonym']['stencil']==a['AUDIT:exact']['stencil']==a['D3FEND:FlightSoftware']['stencil']
            assert a['AUDIT:variant']['attributes']['firmware_target']=='portable'
            assert a['AUDIT:role']['stencil']!=a['AUDIT:second_role']['stencil']
            roles=read(target/'web/kb/catalog.json')['stencils']
            ground={'P.mission_operations_center',a['AUDIT:role']['stencil'],a['AUDIT:second_role']['stencil']}
            assert {s['stencil_id'] for s in roles if s['attributes'].get('deployment')=='ground' and
                    'deployment' in s['fixed'] and s['stencil_id'] in ground}==ground
            assert all(s['level']=='function' and len(s['parents'])==1 for s in roles if s['stencil_id'] in [a['AUDIT:role']['stencil'],a['AUDIT:second_role']['stencil']])
            assert read(target/'web/object_name_index.json')['AUDIT:weakness']['name']=='Missing change approval'
            actions=read(target/'web/kb/threat_catalog.json')['threats']
            assert [t['threat_id'] for t in actions if 'AUDIT:action' in sources([t])]==['unauthorized-modification-of-firmware']
            report['role']=a['AUDIT:role']['stencil']
        report['combined']=install(delta=delta,inspect=inspect)
        assert counts(APP)=={'stencils':210,'threats':327,'branches':1010}
        assert report['combined']['counts']=={'stencils':212,'threats':327,'branches':1011},report['combined']['counts']
        # The two new ground functions take the threats of their system.
        difference=report['combined']['difference']['threats']
        assert difference['added']==difference['removed']==[] and {'unauthorized-modification-of-firmware',
            'unauthorized-use-of-mission-operations-center','unauthorized-modification-of-mission-operations-center'}<=set(difference['changed']),difference
        assert set(report['combined']['difference']['domains'])=={'S.data_storage.firmware'}
        combined=hashes(app)
        replace=Path.replace
        def interrupt(path,dest):
            if dest==app/FILES[4]:raise OSError('Simulated interruption')
            return replace(path,dest)
        with patch.object(Path,'replace',interrupt):
            try:deploy(app,store/'base/files',combined)
            except OSError as exc:assert str(exc)=='Simulated interruption'
            else:raise AssertionError('Expected an interrupted copy')
        assert hashes(app)==combined
        report['interrupted_install_rolled_back']=True
        if '--editor' in sys.argv:report['editor']=editor(app,report['role'])
        report['blocked']=[]
        for value in ('','The operation reads a public description without changing any stored data.'):
            try:install(delta={'objects':[{'element_id':'AUDIT:action','definition':value}]})
            except ValueError as exc:report['blocked'].append(str(exc))
            else:raise AssertionError('Invalid evidence accepted')
            assert hashes(app)==combined
        report['withdraw_action']=install(delta={'remove_edges':[['link','AUDIT#1']]})
        assert report['withdraw_action']['counts']=={'stencils':212,'threats':327,'branches':1010},report['withdraw_action']['counts']
        assert report['withdraw_action']['difference']['threats']=={'added':[],'removed':[],'changed':['unauthorized-modification-of-firmware']}
        assert 'AUDIT:action' not in sources(read(app/'web/kb/threat_catalog.json')['threats'])
        report['restore_revision']=install(restore=report['combined']['revision'])
        assert combined==hashes(app)
        withdraw=[e[:2] for e in data['edges'] if e[2]=='SPARTA:EX-0014.04' and e[3]=='d3f:spoofs']
        report['retire_and_unlink']=install(delta=dict(remove_edges=withdraw,remove_objects=[r['element_id'] for r in delta['objects']],
                     objects=[dict(element_id='CAPEC:CAPEC-601',status='revoked')]))
        assert report['retire_and_unlink']['counts']=={'stencils':210,'threats':327,'branches':1009},report['retire_and_unlink']['counts']
        difference=report['retire_and_unlink']['difference']['threats']
        assert {'forged-navigation-reference','interruption-of-data-exchange'}<=set(difference['changed']) and not difference['removed'],difference
        results=read(app/'web/kb/threat_catalog.json')['threats']
        assert 'CAPEC:CAPEC-601' not in sources(results)
        # Without its published target, the technique takes the targets of its broader technique.
        origins={e[2] for t in results for c in t['conditions'] for e in c['evidence'] if e[0]=='SPARTA:EX-0014.04'}
        assert origins=={'common object'},origins
        report['restore_base']=install(restore='base')
        assert hashes(app)==original==hashes(APP)
        report['byte_identical_restore']=True
        report['installed_files_unchanged']=original
    out=BASE.parent/'update_flow_verified.json'
    out.write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n',encoding='utf8')
    print('Update verification passed:',out)

if __name__=='__main__':
    if not __debug__:raise SystemExit('Assertions required')
    main()
