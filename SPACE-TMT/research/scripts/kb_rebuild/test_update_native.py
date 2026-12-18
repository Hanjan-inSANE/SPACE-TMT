"""Exercise native projection and export on a disposable copy of the DFD editor."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4
from xml.etree import ElementTree as ET
import os
import shutil
import subprocess
import sys

from update_input import APP, BASE, ROOT, digest, read, write
from update_native import child, project, uid


def verify(app, microsoft=False):
    web = app / 'web'
    cat = read(web / 'kb/catalog.json')
    data = read(BASE / 'input.json')
    files = ['web/tmt_map.json', 'web/SPACE_CURRENT.tb7',
             'resources/model_skeleton.xml', 'web/object_name_index.json']
    def fingerprints():
        return {f: digest(app / f) for f in files}

    initial = fingerprints()
    project(app, cat, data)
    assert initial == fingerprints(), 'Unexpected change on a no-op projection'
    candidate = deepcopy(cat)
    role = deepcopy(next(r for r in candidate['stencils'] if r['dfd_type']=='PROCESS'))
    sid = 'P.example.allocation'
    role.update(stencil_id=sid, name='Allocation & review', description='Requests → Allocation',
                attributes={'platform':'UAV|satellite', 'review_scope':'local|global'},
                fixed=[], source_objects=['EXAMPLE:allocation'])
    candidate['stencils'].append(role)
    store = next(s for s in candidate['stencils'] if s['stencil_id']=='S.data_storage.firmware')
    store['attributes']['firmware_target'] += '|portable'
    project(app, candidate, data)
    updated = fingerprints()
    project(app, candidate, data)
    assert updated == fingerprints()
    mapping = read(web / 'tmt_map.json')
    assert mapping['tmt_ids'][sid] == uid('stencil', sid)
    assert all(item['name'].strip() for item in read(web / 'object_name_index.json').values())

    write(web / 'kb/catalog.json', candidate)
    manifest = read(app / 'build.json')
    manifest['catalogs']['catalog.json'] = digest(web / 'kb/catalog.json')
    write(app / 'build.json', manifest)
    sys.path.insert(0, str(app))
    try:
        import server
        assert server.ROOT == app
        nodes = [dict(id=str(uuid4()), name=row['name'], stencilId=row['stencil_id'],
                      attrs=attrs, x=i*400+50, y=100, w=190, h=92)
                 for i,(row,attrs) in enumerate([
                     (role, {'platform':'UAV', 'review_scope':'global'}),
                     (store, {'firmware_target':'portable'})])]
        model = app / 'example.tm7'
        model.write_bytes(server.build_tm7(dict(nodes=nodes, edges=[])))
    finally:
        sys.path.pop(0)

    template = web / 'SPACE_CURRENT.tb7'
    elements = {e.findtext('ID'):e for e in ET.parse(template).find('StandardElements')}
    tree = ET.parse(model)
    embedded = {child(e,'Id').text:e for e in tree.find('.//{*}StandardElements')}
    assert elements.keys() == embedded.keys()
    for pair, node in zip(tree.find('.//{*}Borders'), nodes, strict=True):
        instance = pair[1]
        native = child(instance, 'TypeId').text
        assert native == mapping['tmt_ids'][node['stencilId']]
        fields = {a.findtext('DisplayName'):a for a in elements[native].find('Attributes')}
        for a in child(instance,'Properties'):
            key = a.findtext('{*}DisplayName')
            if key not in fields:
                continue
            field = fields.pop(key)
            assert field.findtext('Name') == child(a,'Name').text
            assert field.findtext('Id') == uid('attribute-instance',key)
            choices = [v.text for v in field.find('AttributeValues')]
            assert choices == [v.text for v in child(a,'Value')]
            if key in node['attrs']:
                assert choices[int(child(a,'SelectedIndex').text)] == node['attrs'][key]
        assert not fields
    if microsoft:
        exe = Path(os.environ['WINDIR']) / 'SysWOW64/WindowsPowerShell/v1.0/powershell.exe'
        result = subprocess.check_output([str(exe), '-NoProfile', '-File',
            str(Path(__file__).with_name('verify_ms_tmt.ps1')), '-Template', str(template),
            '-Model', str(model)], text=True)
        assert 'TM7_DESERIALIZE_OK' in result and 'TB7_DESERIALIZE_OK' in result
        print(result.strip())
    project(app, cat, data)
    assert fingerprints() == initial, 'Withdrawal did not restore all native files'
    print('Native projection passed: no-op, new role, new property, new value, export, withdrawal.')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run checks without Python optimization.')
    with TemporaryDirectory() as folder:
        verify(shutil.copytree(APP, Path(folder)/'editor',ignore=shutil.ignore_patterns('research','examples','.venv','__pycache__')), '--microsoft' in sys.argv)
