"""Optional headless editor integration tests. Requires Playwright and Chromium."""
from pathlib import Path
import json,sys,threading,uuid
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(root.parent))
import server
case=root.parent/'examples/2-502-ice'
class Quiet(server.Handler):
    def log_message(self,*args):pass
def main(p):
    errors=[]
    p.on('pageerror',lambda exc:errors.append(str(exc)))
    p.set_default_timeout(6500)
    p.goto(f'http://127.0.0.1:{http.server_address[1]}/')
    canvas=p.locator('#canvas')
    p.locator('.group-head').first.wait_for()
    def download(button):
        with p.expect_download() as dl:p.locator(button).click()
        return Path(dl.value.path()).read_bytes()
    def load(file):
        p.set_input_files('#file-input',file)
        p.wait_for_timeout(400)
    # Real palette drag, marquee, group move and Delete in an isolated browser profile.
    p.locator('#search').fill('Computing')
    item=p.locator('.group-head[data-id="P.computing"]')
    for x in [195,530]:
        item.drag_to(canvas,target_position={'x':x,'y':250})
    assert p.locator('#nodes .node').count()==2
    view=canvas.bounding_box()
    def drag(a,b):
        p.mouse.move(view['x']+a[0],view['y']+a[1])
        p.mouse.down()
        p.mouse.move(view['x']+b[0],view['y']+b[1],steps=12)
        p.mouse.up()
    drag((16,50),(760,405))
    assert p.locator('#nodes .node.selected').count()==2
    old=json.loads(download('#save-json'))['nodes']
    drag((195,250),(230,290))
    moved=json.loads(download('#save-json'))['nodes']
    assert all(n['x']>v['x'] and n['y']>v['y'] for n,v in zip(moved,old,strict=True))
    p.locator('#canvas').focus()
    p.keyboard.press('Delete')
    assert not p.locator('#nodes .node').count()
    p.locator('#search').fill('')
    # This fixed, benign file transfer does not read the threat catalog.
    def element(stencil,name,**extra):
        return dict(id=str(uuid.uuid4()),name=name,stencilId=stencil,attrs={},**extra)
    store=element('S.data_storage.repository','Publications',x=60,y=150,w=190,h=92)
    store['attrs']={'representation':'file'}
    client=element('P.computing','Reader',x=550,y=150,w=190,h=92)
    flow=element('F.exchange.store_access','Document',source=store['id'],target=client['id'])
    flow['attrs']={'operation':'read'}
    fixture=dict(schema='sane-dfd-model/2',templateVersion=server.CATALOG['version'],name='Library',nodes=[store,client],edges=[flow])
    load(dict(name='sample.space.json',mimeType='application/json',buffer=json.dumps(fixture).encode()))
    origin=canvas.bounding_box()
    p.mouse.click(origin['x']+400,origin['y']+196)
    control=p.locator('#attr-authorization')
    for value,expected in [('not_enforced','1'),('enforced','0'),('','0'),('not_enforced','1')]:
        control.evaluate("e=>{for(let d=e.parentElement;d;d=d.parentElement)if(d.tagName==='DETAILS')d.open=true}")
        control.select_option(value)
        assert p.locator('#findings-count').inner_text()==expected
    p.locator('#attr-product').fill('Example reader')
    p.locator('#attr-product').blur()
    saved=json.loads(download('#save-json'))
    assert saved['edges'][0]['attrs']['product']=='Example reader'
    native=download('#save-tm7')
    load(dict(name='sample.tm7',mimeType='application/xml',buffer=native))
    restored=json.loads(download('#save-json'))
    assert restored['edges']==saved['edges'] and restored['nodes']==saved['nodes']
    assert p.locator('#findings-count').inner_text()=='1'
    for level in ('system','function'):
        src=case/(level+'.space.json')
        data=json.loads(src.read_bytes())
        for file in [src,case/'ms-tmt'/(level+'.tm7')]:
            load(str(file))
            assert p.locator('#nodes .node').count()==len(data['nodes'])
            assert p.locator('.edge-hit').count()==len(data['edges'])
            p.locator('#dfd-checks').click()
            assert not p.locator('[data-issue]').count()
            p.locator('#inspector-findings').click()
            p.locator('[data-scope="all"]').click()
            ids=p.locator('.finding-item').evaluate_all("es=>es.map(e=>[e.dataset.threat,e.dataset.instance])")
            assert len(ids)==12 and len(set(x[0] for x in ids))==2
            if file==src:original=ids
            else:assert ids==original
    assert not errors,errors
    print('Headless editor passed: drag, marquee, move, delete, controls, product, JSON/TM7 and both linked diagrams.')
with server.ThreadingHTTPServer(('127.0.0.1',0),Quiet) as http:
    threading.Thread(target=http.serve_forever,daemon=True).start()
    try:
        with sync_playwright() as pw:
            browser=pw.chromium.launch(headless=True)
            try:main(browser.new_page(viewport={'width':1910,'height':1100}))
            finally:browser.close()
    finally:http.shutdown()
