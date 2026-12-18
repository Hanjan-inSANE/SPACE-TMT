"""Render the current English library into browsable Markdown and verify all branch references."""
from collections import defaultdict
from pathlib import Path
import html
import json
import re
import sys

root=Path(__file__).resolve().parents[1]
out=root/'docs/reference'
out.mkdir(exist_ok=True)
def load(n):return json.loads((root/'web/kb'/(n+'.json')).read_bytes())
stencils=load('catalog')['stencils']
threats=load('threat_catalog')['threats']
rows={s['stencil_id']:s for s in stencils}
def slug(s):return re.sub('[^a-z0-9]+','-',s.lower()).strip('-')
def fmt(t):return html.escape(' '.join(str(t).split()),quote=False).replace('|','&#124;')
def codes(ids):return ', '.join('<code>'+fmt(i)+'</code>' for i in ids)
def page(s):return 'stencils-'+slug(s['dfd_type'])+'.md'
def ref(i):return '['+fmt(rows[i]['name'])+']('+page(rows[i])+'#'+slug(i)+')'
def facts(d,prefix=''):
    for key,val in sorted(d.items()):
        if isinstance(val,dict):yield from facts(val,prefix+key+'.')
        elif key in ('flow','source_role','target_role','stencil_id','party') and val in rows:
            yield prefix+key+' = '+ref(val)
        else:yield '<code>'+fmt(prefix+key+' = '+str(val))+'</code>'
def emit(name,lines):
    p=out/name
    body=('\n'.join(lines).strip()+'\n').encode()
    if '--check' in sys.argv:
        if not p.exists() or p.read_bytes()!=body:raise SystemExit('Stale reference: '+str(p))
    else:p.write_bytes(body)
index=['# Library reference','','[User guide](../USER_GUIDE.md) · [How to trace a finding](../EVIDENCE.md) · [Classification method](../METHODOLOGY.md)','',
       'These pages describe the packaged library. Stencil entries list the source for each property value. Threat entries separate alternative conditions and name the records behind each interpretation. Use the browser search function to find a source ID or a property key.','',
       '## Stencils','', 'Every instance also accepts the optional free-text **Product** field for CVE lookup. The field is outside the controlled domains below. A fixed property comes from the role. Every other property can be left unset.','']
for kind in sorted(set(s['dfd_type'] for s in stencils)):
    ss=[r for r in stencils if r['dfd_type']==kind]
    name=page(ss[0])
    index+=['### ['+kind.title()+']('+name+') · '+str(len(ss)),'']
    for p in (s for s in ss if not s['parents']):
        children=[ref(s['stencil_id']) for s in ss if p['stencil_id'] in s['parents']]
        index+=['- **'+ref(p['stencil_id'])+'**'+(' — '+', '.join(children) if children else '')]
    index+=['']
    lines=['# '+kind.title()+' stencils','','[Index](README.md) · [Runtime definitions](../../web/kb/catalog.json)','']
    for s in ss:
        sid=s['stencil_id']
        lines+=['<a id="'+slug(sid)+'"></a>','','## '+s['name'],'','<code>'+fmt(sid)+'</code> · '+s['level'].capitalize()+' level','',fmt(s['description']),'',fmt(s['placement']),'',fmt(s['distinction']),'']
        if s['parents']:lines+=['**Parents** · '+', '.join(map(ref,s['parents'])),'']
        lines+=['**Role sources** · '+(codes(s['role_sources']) or 'Derived from the supporting records below.'),'',
                '**Supporting records** · '+codes(s['source_objects']),'']
        for key,domain in s['attributes'].items():
            meta=s['property_info'][key]
            ev=s['attribute_evidence'][key]
            lines+=['### '+key.replace('_',' ').capitalize()+' · '+('<code>fixed</code>' if key in s['fixed'] else ev['kind']),'',
                    '<code>'+key+'</code> · '+fmt(meta['meaning']),'','| Allowed value | Source records |','|---|---|']
            for v in domain.split('|'):lines+=['| <code>'+fmt(v)+'</code> | '+codes(ev['values'][v])+' |']
            lines+=['']
    emit(name,lines)
index+=['## Threats','','A branch is one complete alternative. Within a branch all listed conditions must hold. The anchor identifies the affected element. Graph predicates refer to one directed exchange. Any before or after leg joins that exchange at the same endpoint.','']
for family in sorted(set(t['family'] for t in threats)):
    ts=[t for t in threats if t['family']==family]
    name='threats-'+slug(family)+'.md'
    index+=['### ['+family+']('+name+') · '+str(len(ts)),'']
    lines=['# '+family,'','[Index](README.md) · [Executable rules](../../web/kb/threat_catalog.json) · [Predicate semantics](../METHODOLOGY.md)','']
    for mechanism in sorted(set(t['mechanism'] for t in ts)):
        group=[t for t in ts if t['mechanism']==mechanism]
        index+=['- **'+fmt(mechanism)+'** — '+', '.join('['+fmt(t['name'])+']('+name+'#'+t['threat_id']+')' for t in group)]
        lines+=['## '+fmt(mechanism),'']
        for t in group:
            lines+=['<a id="'+t['threat_id']+'"></a>','','### '+fmt(t['name']),'',fmt(t['description']),'',fmt(t['distinction']),'',
                    '| Alternative | Affected role | Required observations |','|---:|---|---|']
            for i,branch in enumerate(t['conditions'],1):
                observed={k:v for k,v in branch.items() if k not in ('anchor_role','stencil_id')}
                lines+=['| '+str(i)+' | '+branch['anchor_role']+' · '+ref(branch['stencil_id'])+' | '+'<br>'.join(facts(observed))+' |']
            lines+=['','**Evidence**','']
            for e in t['evidence']:
                origin=e['table']+(' / '+e['link'] if e['link'] else '')
                lines+=['- '+codes([e['ttp']])+' → '+codes([e['asset']])+' ('+fmt(origin)+'). '+fmt(e['reason'])]
            lines+=['']
    emit(name,lines)
    index+=['']
emit('README.md',index)
print(len(rows),'stencils,',len(threats),'threat types,',sum(len(t['conditions']) for t in threats),'branches')
