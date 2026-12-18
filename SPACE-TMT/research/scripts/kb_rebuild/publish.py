"""Project the independently generated model into the editor interface."""
from pathlib import Path
import json,sys,collections
root=Path(__file__).resolve().parents[2]
out=root/'outputs/kb_rebuild'
run=out/sys.argv[1]
dest=run/'preview' if '--preview' in sys.argv else root/'dfd_editor/kb'
dest.mkdir(exist_ok=True)
def read(p):return json.loads(p.read_bytes())
def save(name,v):(dest/name).write_text(json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':'))+'\n',encoding='utf8')
E=read((run if (run/'input.json').exists() else out)/'input.json')['objects']
D=read(run/'assets.json')
S=read(run/'catalog.json')['stencils']
T=read(run/'threat_catalog.json')['threats']
audit=read(run/'ttp_audit.json')
by={s['stencil_id']:s for s in S}
# Compatibility is derived only after the independent catalog has been compiled.
conversions=read(run/'conversions.json')
migrations=read(Path(__file__).with_name('audit_fixtures.json'))['migrations']
roleChanges=read(run/'catalog.json')['roleChanges']
for m in migrations:
    if m['stencil'] in roleChanges:
        change=roleChanges[m['stencil']]
        m.update(stencil=change['to'],attrs=m['attrs']|change['attrs'])
    assert m['stencil'] in by and all(v in by[m['stencil']]['attributes'][k].split('|') for k,v in m['attrs'].items())
for s in S:
    for k,domains in s['attribute_evidence'].items():
        s['attribute_evidence'][k]={'values':domains,'refs':sorted(set().union(*map(set,domains.values()))),
          'kind':'Modeling choice' if k in ('platform','deployment','medium','operation','source_authentication','message_freshness','input_validation','attempt_limiting','account_count','credential_reuse','path','link_medium','carrier','retention') or k.endswith('_parameter_update') or set(domains)=={'present','absent'} else 'Source classification',
          'note':'Choices describe a model instance. A source reference alone does not select a value.'}
sources=set(i for s in S for i in s['source_objects'])
for h in T:
    assets=sorted({r['asset'] for r in h['evidence']})
    ids=sorted({br['stencil_id'] for br in h['conditions']} or {D[i]['stencil'] for i in assets if D[i]['stencil']})
    related={k:[] for k in ('threat actor','mitigation','vulnerability')}
    for t in h['source_ttp_ids']:
        for link,i,rel in audit[t]['context']:
            if E[i]['type'] in related:
                related[E[i]['type']].append(dict(object_id=i,link_id=link,relation_as_written=rel,ttp=t))
    h.update(action_relation=h['action'],action_family=h['family'],target_stencil_ids=ids,
        target_asset_ids=assets,target_asset_objects=[dict(id=i) for i in assets],
        source_link_ids=sorted({r['link'] for r in h['evidence'] if r['link']}),
        source_ttp_objects=[dict(id=i) for i in h['source_ttp_ids']+h.get('additional_evidence',[])],
        dfd_kind=by[ids[0]]['dfd_type'] if ids else '',related_context=related)
    sources.update(assets+h['source_ttp_ids']+h.get('additional_evidence',[]))
sources.update(i for s in S for a in s['attribute_evidence'].values() for i in a['refs'])
boundaries=[s['stencil_id'] for s in S if s['dfd_type']=='TRUST BOUNDARY']
aliases=['B.trust_domain.'+x for x in ('network_enclave','command_acceptance','access_enforcement','software_update','provider_interface','internal_segmentation','inter_organization')]
save('catalog.json',dict(version='kb-rebuild/5',roleChanges=roleChanges,conversions=conversions,genericBoundary=boundaries[0] if len(boundaries)==1 else None,boundaryAliases=aliases,migrations=migrations,stencils=sorted(S,key=lambda x:x['name'].casefold()),tmt_ids={},
    sources=[dict(source_object=i,name=E[i]['name'].split(':')[0],description=' '.join((E[i]['definition'] or E[i]['name']).split())[:400]) for i in sorted(sources)]))
save('threat_catalog.json',dict(threats=sorted(T,key=lambda h:h['name'].casefold())))
