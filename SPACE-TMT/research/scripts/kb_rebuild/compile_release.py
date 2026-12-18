"""Compile the release in isolation from the normalized KB and the role compiler.

The English dictionary is display text only. Neither the editor nor a model is an input.
"""
from pathlib import Path
import json, re, sys
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

def read(p):
    return json.loads(p.read_bytes())

def write(path, value):
    path.write_bytes((json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))+'\n').encode())

def need(check, message):
    if not check:
        raise ValueError(message)

def slug(text):
    return re.sub('[^a-z0-9]+', '-', text.casefold()).strip('-')

def title(name):
    n = name.replace('Person-In-The-Middle','On-path interception').replace('Radio interference on wifi','Wi-Fi interference').replace('Radio interference on cellular','Cellular radio interference').replace('MacOS','macOS')
    if n == 'Access to File':
        return 'Unauthorized file read'
    for prefix, word in [('Modification of ','modification'),('Deletion of ','deletion'),('Creation of ','creation'),('Enumeration of ','enumeration'),('Access to ','access'),('Reading of ','reading')]:
        if n.startswith(prefix):
            obj = ' '.join(w if w.isupper() or any(c.isupper() for c in w[1:]) else w.lower() for w in n[len(prefix):].split())
            return 'Unauthorized '+word+(' to ' if word=='access' else ' of ')+obj
    return n.replace('Unauthorized cloud instance create','Unauthorized cloud instance creation').replace('Unauthorized cloud instance delete','Unauthorized cloud instance deletion').replace('Unauthorized cloud instance restore','Unauthorized cloud instance restoration')

def translate(catalog, threats):
    lang=read(HERE/'english.json')
    groups=dict(zip('역할과 대상,역할 세부 구분,실행 환경과 자원,운용 범위,신원과 접근,경로와 신호,보호와 검증,저장과 표현,부팅과 유지보수,기체와 물리 동작'.split(','),
                    'Role and target|Role details|Runtime and resources|Operating context|Identity and access|Path and signal|Protection and validation|Storage and format|Boot and maintenance|Vehicle and physical actions'.split('|'),strict=True))
    families={'정보 노출':'Information disclosure','가용성 저하':'Loss of availability','기만과 사칭':'Deception and impersonation','무결성 훼손':'Loss of integrity','인증·인가 실패':'Authentication and authorization failures'}
    rows={s['stencil_id']:s for s in catalog['stencils']}
    names={s['name']:s for s in rows.values()}
    catalog.pop('tmt_ids',None)
    catalog['common_attributes']={'product':{'type':'string','label':'Product','maxLength':160}}
    for sid,s in rows.items():
        s['input'],s['output'],_ = lang['interfaces'][sid]
        s['description']=s['input']+' → '+s['output']
        s['basis']['kind']='Direct source' if s['basis']['kind']=='직접 연결' else 'Derived from related objects'
        for k,v in s['property_info'].items():
            v.update(group=groups[v['group']],meaning=lang['meanings'][k])
        if sid in lang['examples']:
            s['product_examples']=lang['examples'][sid]
    def lower(s):return s[:1].lower()+s[1:]
    for sid,s in rows.items():
        parents=[rows[p]['name'] for p in s['parents']]
        if s['dfd_type']=='PROCESS':
            s['placement']=('Used within '+', '.join(parents)+'.'+(' The same function can be part of any of these systems.' if len(parents)>1 else '')) if parents else 'System process. Expand its internal functions when the diagram needs to show how it handles '+lower(s['input'])+'.'
        else:
            s['placement']={'DATA STORE':'A data store retains state between operations. Select it by the purpose of the stored records.','DATA FLOW':'A directed exchange. Choose the flow by its content and set the path and medium separately.','EXTERNAL ENTITY':'An independent participant outside the modeled system. Show only the information that crosses its interface.','TRUST BOUNDARY':'A change in trust between endpoints. The name of the boundary has no effect on detection.'}[s['dfd_type']]
        peer=next((n for n in sorted(names,key=len,reverse=True) if s['distinction'].startswith(n+'의')),None)
        s['distinction']=lang['interfaces'][sid][2] or (f"{s['name']} → {s['output']}. {peer} → {names[peer]['output']}." if peer else s['basis']['text'])
    keyed={t['threat_id']:t for t in threats}
    for t in threats:
        # Tag the source taxonomy before translating any display labels.
        if t['mechanism']=='신호 수신 방해':
            t['specific_for']='radio'
        t['name']=title(t['name'])
        t['threat_id']=slug(t['name'])
        t['family']=t['action_family']=families[t['family']]
        t['mechanism'],t['description']=lang['mechanisms'][t['mechanism']]
        if t['threat_id']=='unauthorized-file-read':
            t['description']='A process may read a file from a repository that does not check permission on the read operation.'
        if t['mechanism']=='Managed resource tampering':
            t['description']='An unchecked management request may change the '+t['name'].split(' · ')[0].removeprefix('Unauthorized change to ')+'.'
        roles={'source':'sender','target':'recipient','flow':'flow'}
        t['placement']=t['family']+' / '+t['mechanism']+'. Applies to the '+' or '.join(dict.fromkeys(roles[c['anchor_role']] for c in t['conditions']))+'.'
    sources={s['source_object']:s['name'] for s in catalog['sources']}
    for t in threats:
        other=keyed[t['compare_with']['id']]
        t['compare_with'].update(id=other['threat_id'],name=other['name'],mechanism=other['mechanism'],object=other['basis']['asset'])
        a,b=t['basis']['asset'],other['basis']['asset']
        if t['description']!=other['description']:
            t['distinction']='Compare with '+other['name']+'. '+other['description']
        elif a!=b:
            t['distinction']=f"This scenario concerns {sources[a]}. The related scenario “{other['name']}” concerns {sources[b]}."
        else:
            def scope(v):
                values=set()
                for c in v['conditions']:
                    facts=c['attributes']|c['graph'].get('flow_attrs',{})
                    values.update((k,val) for k,val in facts.items())
                return values
            def words(v):return ', '.join(sorted({val.replace('_',' ') for k,val in v})) or 'the broader scope'
            left,right=scope(t),scope(other)
            t['distinction']=f"Compare with {other['name']}. This case concerns {words(left-right)}. The other concerns {words(right-left)}."

def check_sources(data, catalog, threats):
    objects=data['objects']
    edges={(e[0],e[1]):e for e in data['edges']}
    rows={s['stencil_id']:s for s in catalog['stencils']}
    need(len(rows)==len(catalog['stencils']),'Repeated role')
    for sid,s in rows.items():
        need(s['basis']['id'] in objects and set(s['source_objects'])<=objects.keys(),sid)
        for p in s['parents']:
            need(rows[p]['dfd_type']==s['dfd_type'] and rows[p]['level']!='function',sid)
        need(set(s['attributes'])==set(s['attribute_evidence'])==set(s['property_info']),sid)
        for k,vs in s['attributes'].items():
            evidence=s['attribute_evidence'][k]['values']
            need(set(vs.split('|'))==set(evidence) and all(v and set(v)<=objects.keys() for v in evidence.values()),sid+' '+k)
    for t in threats:
        evidence=t['evidence']
        need({e['ttp'] for e in evidence}==set(t['source_ttp_ids']),t['name'])
        need({e['asset'] for e in evidence}==set(t['target_asset_ids']),t['name'])
        for e in evidence:
            need(objects[e['ttp']]['type']=='TTP' and objects[e['asset']]['type']=='asset' and e['reason'].strip(),str(e))
            if e['link']:
                link=edges[(e['table'],e['link'])]
                need({link[2],link[4]}=={e['ttp'],e['asset']},str(e))
            else:
                need(e['table']=='definition',str(e))
        basis=t['basis']
        need(any((e['ttp'],e['asset'])==(basis['id'],basis['asset']) for e in evidence),t['name']+' mismatched primary evidence')
        need(t['conditions'] and {c['stencil_id'] for c in t['conditions']}==set(t['target_stencil_ids']),t['name'])
        for branch in t['conditions']:
            r=rows[branch['stencil_id']]
            need((r['dfd_type']=='DATA FLOW')==(branch['anchor_role']=='flow'),t['name'])
            for k,v in branch['attributes'].items():
                need(v in r['attributes'][k].split('|'),t['name']+' '+k)
    need(len({t['threat_id'] for t in threats})==len(threats),'Repeated threat ID')

def choose_pair(threats,objects):
    # Do not combine a description from one path with an asset from a different path.
    for t in threats:
        b=t['basis']
        matches=[r for r in t['evidence'] if r['ttp']==b['id']]
        if not any(r['asset']==b['asset'] for r in matches):
            b['asset']=sorted(r['asset'] for r in matches)[0]
            b['assetText']=' '.join(objects[b['asset']]['definition'].split())[:400]
        # Prefer direct data collection over enumeration as representative of a file read.
        for row in t['evidence']:
            if row['ttp']=='ATTACK:T1005' and row['asset']==b['asset'] and t['action']=='accesses':
                b.update(id=row['ttp'],text=' '.join(objects[row['ttp']]['definition'].split())[:400])

def main(base, dest):
    data=read(base/'input.json')
    cat=read(base/'preview/catalog.json')
    items=read(base/'preview/threat_catalog.json')['threats']
    choose_pair(items,data['objects'])
    check_sources(data,cat,items)
    before=[json.dumps(t['conditions'],sort_keys=True) for t in items]
    translate(cat,items)
    need(before==[json.dumps(t['conditions'],sort_keys=True) for t in items],'Translation changed detection logic')
    extend(data,cat,items)
    check_sources(data,cat,items)
    items.sort(key=lambda x:x['name'].casefold())
    dest.mkdir(exist_ok=True,parents=True)
    write(dest/'catalog.json',cat)
    write(dest/'threat_catalog.json',dict(threats=items))
    print('Release:',len(cat['stencils']),'stencils,',len(items),'threats,',sum(len(t['conditions']) for t in items),'branches')

if __name__=='__main__':
    import runpy
    extend=runpy.run_path(str(HERE/'interactions.py'))['extend']
    base=ROOT/'outputs/kb_rebuild'/sys.argv[1]
    main(base,base/'release')
