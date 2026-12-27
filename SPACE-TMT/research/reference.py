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
index=['# Library reference','','These pages list every stencil, property, threat and attack path of the SPACE-TMT library.','','[Library and rules](../LIBRARY.md) · [User guide](../USER_GUIDE.md) · [Evidence guide](../EVIDENCE.md)','',
       'A stencil entry lists the KB objects behind each property value. A threat entry lists its attack paths with their conditions, protections and TTPs. Use the browser search to find an object ID or a property key.','',
       '## Stencils','', 'Every instance also accepts the optional free-text **Product** field for CVE lookup. The tables below list the controlled properties. A fixed property is part of the stencil. Every other property can stay open.','']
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
index+=['## Threats','','A threat is one action on one stencil. Each row below is one attack path. All conditions of a row must hold, and one row is enough to identify the threat. A value marked *if stated* may stay open in the model, but another value rules the path out. A protection that is in place closes the path. Its absence marks the threat as unprotected, and a missing value marks it as one to check.','']
VIA={'kind':'the general flow','part':'its functions or kinds','component':'the parts that it contains','system':'its system, for flows that enter from outside',
     'software':'the software that it runs, for attacks that arrive in the input','access':'the stores that it opens, for a path or a command in the input'}
byid={t['threat_id']:t for t in threats}
def tref(i):return '['+fmt(byid[i]['name'])+'](threats-'+slug(byid[i]['family'])+'.md#'+i+')'
def expected(c):
    e=c.get('expects',{})
    for side in ('anchor','flow'):
        for k,v in e.get(side,{}).items():yield '<code>'+fmt(('flow.' if side=='flow' else '')+k+' = '+' or '.join(v))+'</code> if stated'
    if e.get('flows'):yield 'flow = '+' or '.join(map(ref,e['flows']))+' if stated'
for family in sorted(set(t['family'] for t in threats)):
    ts=[t for t in threats if t['family']==family]
    name='threats-'+slug(family)+'.md'
    index+=['### ['+family+']('+name+') · '+str(len(ts)),'']
    lines=['# '+family,'','[Index](README.md) · [Executable rules](../../web/kb/threat_catalog.json) · [Library and rules](../LIBRARY.md)','']
    for kind in sorted(set(t['dfd_kind'] for t in ts)):
        group=sorted((t for t in ts if t['dfd_kind']==kind),key=lambda t:rows[t['target_stencil_ids'][0]]['name'])
        index+=['- **'+kind.capitalize()+'** — '+', '.join('['+fmt(rows[t['target_stencil_ids'][0]]['name'])+']('+name+'#'+t['threat_id']+')' for t in group)]
        lines+=['## '+kind.capitalize(),'']
        for t in group:
            lines+=['<a id="'+t['threat_id']+'"></a>','','### '+fmt(t['name']),'',fmt(t['description']),'','**Stencil** · '+ref(t['target_stencil_ids'][0]),'']
            if t['conditions']:lines+=['| Affected role | Conditions | Protections | Source TTP → affected asset |','|---|---|---|---|']
            for c in t['conditions']:
                observed=[*facts(c['attributes']),*facts({k:v for k,v in c['graph'].items()}),*expected(c)]
                if c['scope'].get('platform'):observed+=[c['scope']['platform']+' element']
                for leg in ('before','after'):
                    if leg in c:observed+=list(facts(c[leg],leg+'.'))
                shield=['<code>'+fmt(('flow.' if g['on']=='flow' else '')+g['key'])+'</code>' for g in c['guards']]
                lines+=['| '+c['anchor_role']+' | '+('<br>'.join(observed) or 'Any instance')+' | '+('<br>'.join(shield) or '—')+' | '+
                        '<br>'.join(codes([q])+' → '+codes([asset])+' ('+fmt(how)+')' for q,asset,how in c['evidence'])+' |']
            for via in VIA:
                extra=[f['threat'] for f in t.get('from',[]) if f['via']==via]
                if extra:lines+=['','**Paths from '+VIA[via]+'** · '+', '.join(map(tref,extra))]
            if t.get('covers'):lines+=['','**Also applies to** · '+', '.join(ref(i) for i in sorted({c['stencil'] for c in t['covers']},key=lambda i:rows[i]['name']))]
            lines+=['']
    emit(name,lines)
    index+=['']
emit('README.md',index)
print(len(rows),'stencils,',len(threats),'threats,',sum(len(t['conditions']) for t in threats),'paths')
