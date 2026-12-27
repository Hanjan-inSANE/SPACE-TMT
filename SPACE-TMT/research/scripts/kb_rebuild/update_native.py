"""Synchronize TB7 and the embedded TM7 library using the same property domains."""
from copy import deepcopy
import json
from uuid import uuid5, UUID
from xml.etree import ElementTree as ET
from update_input import BASE, read, require

# Same namespace and property keys as server.list_property and build_dfd_template.
# A property is identified by its key across stencils, including newly added roles.
NS=UUID('d46e9b05-7336-4a2a-9fe1-dd778c130f60')

def uid(kind,key):
    return str(uuid5(NS,kind+':'+key))

def save(path,value):
    path.write_bytes((json.dumps(value,ensure_ascii=False,indent=2)+'\n').encode())

def child(e,k):
    v=e.find('{*}'+k)
    if v is None:raise ValueError(k)
    return v

def sync(path,rows,mapping,embedded):
    for _,(prefix,uri) in ET.iterparse(path,events=['start-ns']):
        if not prefix.startswith('ns'):ET.register_namespace(prefix,uri)
    tree=ET.parse(path)
    standard=tree.find('.//{*}StandardElements')
    idkey,parent=('Id','ParentId') if embedded else ('ID','ParentElement')
    prototypes={child(e,parent).text:e for e in standard}
    standard.clear()
    for sid,row in rows.items():
        kind=row['dfd_type']
        if kind=='TRUST BOUNDARY':continue
        native=mapping['tmt_ids'][sid]
        gid=mapping['generic_ids'][kind]
        elem=deepcopy(prototypes[gid])
        for key,value in [(idkey,native),(parent,gid),('Name',row['name']),('Description',row['description'])]:
            child(elem,key).text=value
        props=child(elem,'Attributes')
        exemplar=props[0]
        props.clear()
        values={'Canonical stencil ID':[sid],'KB source object IDs':['; '.join(row['source_objects'])]}
        for key,domain in row['attributes'].items():
            values[key]=([] if key in row['fixed'] else ['Not Selected'])+domain.split('|')
        for key,choices in values.items():
            a=deepcopy(exemplar)
            child(a,'Name').text=uid('attribute',key)
            if not embedded:child(a,'Id').text=uid('attribute-instance',key)
            child(a,'DisplayName').text=key
            child(a,'Mode').text='Dynamic' if key in row['attributes'] and key not in row['fixed'] else 'Static'
            options=child(a,'AttributeValues')
            tag=options[0].tag
            options.clear()
            for value in choices:ET.SubElement(options,tag).text=value
            props.append(a)
        standard.append(elem)
    if embedded:tree.getroot().set('xmlns:c','http://www.w3.org/2001/XMLSchema')
    path.write_bytes(ET.tostring(tree.getroot(),encoding='utf-8',xml_declaration=True)+b'\n')
    actual=ET.parse(path).find('.//{*}StandardElements')
    require(len(actual)==len(rows)-1,'Wrong native element count')
    return {child(e,idkey).text:(child(e,parent).text,child(e,'Name').text,child(e,'Description').text,
        [(child(a,'Name').text,child(a,'DisplayName').text,child(a,'Mode').text,[v.text for v in child(a,'AttributeValues')])
         for a in child(e,'Attributes')]) for e in actual}

def project(app,cat,data,release=BASE/'release'):
    web=app/'web'
    mapping=read(web/'tmt_map.json')
    rows={s['stencil_id']:s for s in cat['stencils']}
    require(len(rows)==len(cat['stencils']),'Duplicate stencil ID')
    boundaries=[sid for sid,s in rows.items() if s['dfd_type']=='TRUST BOUNDARY']
    require(boundaries==['B.trust_domain'],'Expected the generic trust boundary')
    mapping['tmt_ids']={sid:uid('stencil',sid) for sid in rows if sid not in boundaries}
    mapping['tmt_ids']['B.trust_domain']=mapping['generic_ids']['TRUST BOUNDARY']
    save(web/'tmt_map.json',mapping)
    left=sync(web/'SPACE_CURRENT.tb7',rows,mapping,False)
    right=sync(app/'resources/model_skeleton.xml',rows,mapping,True)
    require(left==right,'TB7/TM7 library mismatch')
    sources={s['source_object'] for s in cat['sources']}
    previous=read(web/'object_name_index.json')
    index={}
    ids={v['object_id'] for t in read(release/'threat_catalog.json')['threats']
         for group in t['related_context'].values() for v in group}
    objects=data['objects']
    for i in sorted((ids-sources) | (ids & previous.keys())):
        require(i in objects,'Unresolved context object '+i)
        obj=objects[i]
        if obj['name'].strip():
            index[i]={'name':obj['name']}
        elif previous.get(i,{}).get('referenceOnly'):
            index[i]=previous[i]
        else:
            index[i]={'name':'Referenced '+obj['type'],'referenceOnly':True}
    save(web/'object_name_index.json',index)
