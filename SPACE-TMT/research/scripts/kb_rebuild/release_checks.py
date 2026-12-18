"""Compare typed semantics independently of display text and exercise withdrawal."""
from collections import Counter
from copy import deepcopy
from pathlib import Path
import json,runpy
here=Path(__file__).resolve().parent
base=here.parents[1]/'outputs/kb_rebuild/current'
read=lambda f:json.loads((base/f).read_bytes())
extension=runpy.run_path(str(here/'interactions.py'))['extend']
validate=runpy.run_path(str(here/'compile_release.py'))['check_sources']
data=read('input.json')
raw=read('catalog.json')['stencils']
cat=read('release/catalog.json')
rows={s['stencil_id']:s for s in cat['stencils']}
assert set(rows)=={s['stencil_id'] for s in raw}
for s in raw:
    r=rows[s['stencil_id']]
    for k in ('dfd_type','level','parents','attributes','fixed','source_objects','role_sources','direction'):
        assert s.get(k)==r.get(k),(s['name'],k)
    assert {k:a['values'] for k,a in r['attribute_evidence'].items()}==s['attribute_evidence']
    assert s['basis']['id']==r['basis']['id']
records=read('release/threat_catalog.json')['threats']
validate(data,cat,records)
def signature(t):
    return json.dumps([t['conditions'],t['evidence'],t['source_ttp_ids']],sort_keys=True)
core=[t for t in records if not t.get('fallback')]
assert Counter(map(signature,core))==Counter(map(signature,read('threat_catalog.json')['threats']))
def project(d,roles):
    items=deepcopy(core)
    extension(d,deepcopy(roles),items)
    return {r['fallback']:r for r in items if r.get('fallback')}
expected={t['fallback']:t for t in records if t.get('fallback')}
assert set(expected)=={'radio','authorization'}
assert project({**data,'edges':list(reversed(data['edges']))},cat)==expected
no_radio={**data,'edges':[e for e in data['edges'] if tuple(e[2:5])!=('CAPEC:CAPEC-601','d3f:jams','D3FEND:WirelessLink')]}
assert set(project(no_radio,cat))=={'authorization'}
for oid in ('CWE:CWE-862','CAPEC:CAPEC-180'):
    revoked={**data,'objects':{**data['objects'],oid:{**data['objects'][oid],'status':'revoked'}}}
    assert set(project(revoked,cat))=={'radio'}
for oid in ('CAPEC:CAPEC-601','D3FEND:WirelessLink'):
    revoked={**data,'objects':{**data['objects'],oid:{**data['objects'][oid],'status':'revoked'}}}
    assert set(project(revoked,cat))=={'authorization'}
edited=deepcopy(cat)
for row in edited['stencils']:
    if row['stencil_id']=='F.exchange.management_request':
        row['attribute_evidence']['authorization']['values']['not_enforced'].remove('CWE:CWE-862')
changed=project(data,edited)
assert 'F.exchange.management_request' not in changed['authorization']['target_stencil_ids']
assert changed['radio']==expected['radio']
assert project(data,cat)==expected
for mutation in ['pair','origin','domain']:
    cloned=deepcopy(records)
    if mutation=='pair':cloned[0]['basis']['asset']='MISSING'
    if mutation=='origin':next(e for t in cloned for e in t['evidence'] if e['link'])['link']='MISSING'
    if mutation=='domain':cloned[0]['conditions'][0]['attributes']['deployment']='MISSING'
    try:validate(data,cat,cloned)
    except (KeyError,ValueError):pass
    else:raise AssertionError(mutation)
print('Release lineage, order independence, source withdrawal, reinstatement and corruption tests passed.')
