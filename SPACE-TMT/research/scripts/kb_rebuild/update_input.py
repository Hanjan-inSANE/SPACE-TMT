"""Normalize a KB snapshot and validate changes before role classification."""
import hashlib, json, re, shutil, subprocess, sys
from pathlib import Path
from tempfile import TemporaryDirectory

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
BASE=ROOT/'outputs/kb_rebuild/current'
APP=ROOT.parent

def read(p):return json.loads(p.read_bytes())
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def encode(d):return json.dumps(d,ensure_ascii=False,sort_keys=True).encode()
def write(p,d):p.write_bytes(encode(d))
def require(ok,msg):
    if not ok:raise ValueError(msg)

def run(root,stage,*params):
    cmd=[sys.executable,'-I','-B','-X','utf8',str(root/'scripts/kb_rebuild'/stage),*params]
    r=subprocess.run(cmd,cwd=root,capture_output=True)
    if r.returncode:raise RuntimeError((r.stdout+r.stderr).decode('utf8','replace')[-1800:])

def normalize(m3=ROOT/'M3_elements'):
    with TemporaryDirectory() as folder:
        tree=Path(folder)
        inputs={}
        for rel in read(BASE/'clean_build.json')['inputs']:
            src=m3/Path(rel).name if rel.startswith('M3_elements/') else ROOT/rel
            dest=tree/rel
            dest.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(src,dest)
            inputs[rel]=digest(dest)
        run(tree,'prepare.py')
        run(tree,'enrich.py','r1')
        return read(tree/'outputs/kb_rebuild/r1/input.json'),inputs

def _ids(values, key):
    require(isinstance(values,list) and all(isinstance(i,str) and i.strip() for i in values),key+': expected a list of IDs')
    require(len(values)==len(set(values)),key+': duplicate ID')
    return set(values)

def _rows(values,width,key):
    require(isinstance(values,list) and all(isinstance(r,list) and len(r)==width
            and all(isinstance(v,str) for v in r) for r in values),f'{key}: expected rows of {width} strings')
    pairs={tuple(r[:2]) for r in values}
    require(len(pairs)==len(values),key+': duplicate key')
    return pairs

def apply(data,delta):
    """Upsert by stable identity. Reject conflicts before mutating the caller's snapshot."""
    require(isinstance(delta,dict) and not set(delta)-{'objects','edges','remove_objects','remove_edges','parents','remove_parents'},'Unknown change field')
    obj=data['objects'].copy()
    removed=_ids(delta.get('remove_objects',[]),'remove_objects')
    updates=delta.get('objects',[])
    require(isinstance(updates,list) and all(isinstance(r,dict) for r in updates),'objects: expected records')
    ids=_ids([r.get('element_id') for r in updates],'objects')
    require(not removed&ids and removed<=obj.keys(),'Unknown or conflicting object ID')
    for i in removed:del obj[i]
    for row in updates:
        key=row['element_id']
        obj[key]={**obj.get(key,{}),**row}
    edges={tuple(e[:2]):e for e in data['edges']}
    require(len(edges)==len(data['edges']),'Input contains duplicate link keys')
    drop=_rows(delta.get('remove_edges',[]),2,'remove_edges')
    add=delta.get('edges',[])
    keys=_rows(add,7,'edges')
    require(drop<=edges.keys() and not drop&keys,'Unknown or conflicting edge key')
    for k in drop:del edges[k]
    if removed:edges={k:e for k,e in edges.items() if removed.isdisjoint((e[2],e[4]))}
    for e in add:edges[tuple(e[:2])]=e
    parents=list(map(tuple,data['parents']))
    forget=_rows(delta.get('remove_parents',[]),2,'remove_parents')
    insert=delta.get('parents',[])
    pairs=_rows(insert,2,'parents')
    require(forget<=set(parents) and not forget & pairs,'Unknown or conflicting parent pair')
    kept=[list(p) for p in parents if p not in forget and removed.isdisjoint(p)]
    existing=set(parents)
    kept.extend(p for p in insert if tuple(p) not in existing)
    data.update(objects=obj,edges=list(edges.values()),parents=kept)
    return data

# Strong, directed predicates in the role compiler. A reference, a modal
# relation or a stage-2 association cannot support an action on its own.
VERBS={
    'modifies':r'modif(?:y|ies|ied|ying|ication[s]?)|chang(?:e[sd]?|ing)|(?:re|over)?writ(?:e[sn]?|ing|ten)|alter(?:s|ed|ing|ation)?|tamper\w*|updat\w*',
    'accesses':r'access(?:es|ed|ing)?|read(?:s|ing)?|collect\w*|obtain\w*|retriev\w*|gather\w*',
    'reads':r'read(?:s|ing)?|retriev\w*','creates':r'creat\w*|generat\w*',
    'deletes':r'delet\w*|remov\w*|eras\w*','enumerates':r'enumerat\w*|list(?:s|ed|ing)?',
    'jams':r'jam(?:s|med|ming)?|interfer\w*','spoofs':r'spoof\w*|deceiv\w*|falsif\w*|impersonat\w*',
    'copies':r'cop(?:y|ies|ied|ying)|duplicat\w*|export\w*','adds':r'add(?:s|ed|ing)?|append\w*|insert\w*',
    'monitors':r'monitor\w*|observ\w*','queries':r'quer(?:y|ies|ied|ying)',
    'forges':r'forg(?:e[sd]?|ing|ery)|fabricat\w*','injects':r'inject\w*',
    'encrypts':r'encrypt\w*','obfuscates':r'obfuscat\w*','hides':r'hid\w*|conceal\w*',
    'installs':r'install\w*','loads':r'load\w*','impairs':r'impair\w*|degrad\w*|disrupt\w*',
    'disables':r'disabl\w*|deactivat\w*','blocks':r'block\w*|den(?:y|ies|ied|ying)',
    'unmounts':r'unmount\w*|dismount\w*','executes':r'execut\w*|run(?:s|ning)?',
    'runs':r'run(?:s|ning)?|execut\w*','abuses':r'abus\w*|misus\w*'}
INACTIVE={'revoked','obsolete','deprecated','not found'}
NEGATED=r"\b(?:no|not|never|without|cannot|unable to|(?:does|did|do|can|could|would|is|are|will|must|should)n['’]t|prevent\w*|prohibit\w*|avoid\w*)\b"
def _evidence(e,objects):
    table,k,a,p,b,source,_=e
    if table=='link_stage2' or not p.startswith('d3f:') or p[4:] not in VERBS:return
    t,asset=objects[a],objects[b]
    if t['status'] in INACTIVE or asset['status'] in INACTIVE:return
    if {t['type'],asset['type']}!={'asset','TTP'}:return
    require(t['type']=='TTP',k+': reversed action link')
    require(source.strip(),k+': missing link provenance')
    text=t['definition'].casefold()
    pattern=r'\b(?:'+VERBS[p[4:]]+r')\b'
    match=re.search(pattern,text)
    require(match and not re.search(NEGATED+r'[^.;!?]*'+pattern,text)
            and not re.search(pattern+r"[^.;!?]*\b(?:is|are|was|were|can)\s+(?:not|never|prevented|blocked|prohibited)\b",text),
            f'{k}: action and definition disagree ({p})')
    # Check the action and its object within one clause. For a publisher's
    # pre-existing typed link, the target was already audited separately.
    return pattern

def _acyclic(pairs,kind):
    from graphlib import TopologicalSorter,CycleError
    graph=TopologicalSorter()
    for a,b in pairs:graph.add(a,b)
    try:graph.prepare()
    except CycleError as exc:raise ValueError(kind+' cycle: '+' -> '.join(exc.args[1])) from None

def validate(data,base):
    """Return changed object IDs. Existing unmodified evidence retains its source audit."""
    require(isinstance(data,dict) and isinstance(data.get('objects'),dict) and
            isinstance(data.get('edges'),list) and isinstance(data.get('parents'),list),'Invalid normalized snapshot')
    objects=data['objects']
    changed={i for i,r in objects.items() if base['objects'].get(i)!=r}
    for i in sorted(changed):
        row=objects[i]
        require(isinstance(row,dict),f'{i}: expected object')
        for field in ('element_id','name','kb','kb_version','type','item_kind','status'):
            require(isinstance(row.get(field),str) and row[field].strip(),f'{i}: missing {field}')
        require(i==row['element_id'] and row['type'] in {'TTP','asset','vulnerability','mitigation','threat actor'},f'{i}: invalid identity or type')
        require(row['status'] in {'current','not stated','catalog not received'}|INACTIVE,f'{i}: invalid status')
        require(isinstance(row.get('definition'),str),i+': definition must be a string')
        if row['type']=='TTP' and row['status'] not in INACTIVE:
            require(row['definition'].strip(),i+': missing action description')
        require(isinstance(row.get('aliases',[]),list) and all(isinstance(s,str) for s in row.get('aliases',[])),i+': invalid aliases')
    replacements=[]
    for i,row in objects.items():
        for key,kind in (('groups','gnd_fg'),('areas','gnd_area'),('instance_types',None)):
            if key not in row:continue
            for v in _ids(row[key],i+': '+key):
                require(v in objects and v!=i and objects[v]['type']=='asset' and
                        (kind is None or objects[v]['item_kind']==kind),i+': dangling or incompatible '+key)
        replacement=row.get('replaced_by','')
        if replacement:
            require(isinstance(replacement,str) and replacement in objects and objects[replacement]['type']==row['type'],i+': invalid replacement')
            replacements.append((i,replacement))
        ref=row.get('same_as','')
        if ref:
            require(isinstance(ref,str) and ref in objects and ref!=i and row['type']=='asset'
                    and objects[ref]['type']=='asset' and objects[ref]['item_kind']==row['item_kind']
                    and objects[ref]['status']=='current' and not objects[ref].get('same_as'),i+': invalid equivalence')
    _acyclic(replacements,'Replacement')
    known={tuple(e[:2]):e for e in base['edges']}
    _rows(data['edges'],7,'edges')
    for e in data['edges']:
        table,k,a,p,b,source,detail=e
        require(table in {'link','link_stage2','link_stage3'} and k.strip() and a in objects and b in objects and p.strip(),f'{k}: invalid or unresolved link')
        if known.get((table,k))==e:
            if changed.isdisjoint((a,b)):continue
            if all(all(objects[i].get(field)==base['objects'][i].get(field) for field in ('type','status','definition'))
                   for i in (a,b)):continue
        pattern=_evidence(e,objects)
        if pattern and known.get((table,k))!=e:
            names=[objects[b]['name'],*objects[b].get('aliases',[])]
            clauses=re.split(r'[.;!?\n]',objects[a]['definition'].casefold())
            def named(clause):
                words=set(re.findall(r'\w+',clause))
                for n in names:
                    parts=re.findall(r'\w+',n.casefold())
                    if parts and all(w in words or w+'s' in words for w in parts):return True
                return False
            require(any(re.search(pattern,c) and named(c) for c in clauses),
                    f'{k}: definition must identify the affected asset ({b})')
    pairs=_rows(data['parents'],2,'parents')
    for a,b in pairs:
        require(a!=b and all(i in objects and objects[i]['type']=='asset' for i in (a,b)),f'{a} -> {b}: invalid asset parent')
    _acyclic(pairs,'Asset hierarchy')
    return changed

def _norm(text):return ' '.join(text.casefold().split())

def classify(data,changed):
    """Resolve unique publisher aliases and exact definitions. Keep original records intact."""
    from collections import defaultdict
    obj=data['objects']
    decisions={}
    labels=defaultdict(set)
    meanings=defaultdict(set)
    for key,r in obj.items():
        if r['type']!='asset' or r['status']!='current' or key in changed or r.get('same_as'):continue
        kind=r['item_kind']
        for term in (r['name'],*r.get('aliases',[])):
            if term.strip():labels[kind,_norm(term)].add(key)
        definition=_norm(r['definition'])
        if len(definition)>=40:meanings[kind,definition].add(key)
    for i in sorted(changed):
        r=obj[i]
        if r['type']!='asset' or r['status']!='current':continue
        ref=r.get('same_as')
        if not ref and r['item_kind']=='d3f_art':
            text=_norm(r['definition'])
            ids=labels[r['item_kind'],_norm(r['name'])] | meanings[r['item_kind'],text]
            if len(ids)==1:
                candidate=next(iter(ids))
                if _norm(obj[candidate]['name'])!=_norm(r['name']):ref=candidate
            if not ids and (re.search(r'\b(?:software|program|code)\b',text) and
                re.search(r'\b(?:execut\w*|runs?|running)\b',text) and
                re.search(r'\bflight (?:control|guidance)\b',text) and
                re.search(r'\b(?:avionics|onboard|on-board)\b',text) and
                not re.search(r'\b(?:no|not|never|simulat\w*|ground|without|cannot|emulat\w*)\b',text)):
                ref='D3FEND:FlightSoftware'
        if not ref:continue
        other=obj.get(ref,{})
        require(ref!=i and other.get('type')=='asset' and other.get('item_kind')==r['item_kind'] and other.get('status')=='current' and not other.get('same_as'),i+': invalid equivalence')
        decisions[i]=ref
    projected=dict(data,objects=obj.copy())
    for i,ref in decisions.items():
        projected['objects'][i]=dict(obj[i],name=obj[ref]['name'])
    return projected,decisions
