"""Synthetic records for the isolated regression tests."""
import csv
def add_element(m3):
    with (m3/'element.tsv').open('a',encoding='utf8',newline='') as f:
        csv.writer(f,delimiter='\t').writerow(['AUDIT:asset','AUDIT','1','asset','d3f_art','asset','Portable Firmware','','','current',''])
def additions(case):
    for key,role,title,meaning in (
        ('exact','d3f_art','Flight Software','Software executing flight control on an avionics processor.'),
        ('synonym','d3f_art','Onboard Guidance Program','Software executing flight control on an avionics processor.'),
        ('variant','d3f_art','Portable Firmware','Firmware for a portable device.'),
        ('role','gnd_func','Contact conflict resolution','Resolves overlapping station bookings into a conflict-free contact plan.'),
        ('action','technique','Firmware integrity loss','Changes the portable firmware image.'),
        ('weakness','cwe','Missing change approval','An authorization check is absent on the modeled operation.'),
        ('second_role','gnd_func','Contact allocation reconciliation','Reconciles approved and requested station windows into a revised allocation plan.')):
        if key not in case:continue
        yield dict(element_id='AUDIT:'+key,kb='AUDIT',kb_version='1',local_id=key,
                   type={'action':'TTP','weakness':'vulnerability'}.get(key,'asset'),item_kind=role,
                   status='current',definition=meaning,name=title,
                   groups=['AEROGND:GFG:Mission Management'] if role=='gnd_func' else [])
def change(data,case):
    for row in additions(case):
        data['objects'][row['element_id']]=row
    if 'linked' in case:
        target='AUDIT:variant' if 'variant' in case else 'D3FEND:Firmware'
        data['edges'].append(['link','AUDIT#1','AUDIT:action','d3f:modifies',target,'test only',''])
    if 'context' in case:
        origin='ATTACK:T0839' if 'inactive' in case else 'ATTACK:T1005'
        data['edges'].append(['link','AUDIT#2',origin,'rdfs:seeAlso','AUDIT:weakness','test only',''])
    if 'revoked' in case:data['objects']['AUDIT:action']['status']='revoked'
    if 'empty' in case:data['objects']['AUDIT:action']['definition']=''
    if 'withdraw' in case:
        data['edges']=[x for x in data['edges'] if not(x[2]=='SPARTA:EX-0014.04' and x[3]=='d3f:spoofs')]
    if 'edit' in case:
        data['objects']['ATTACK:T1005']['definition']+=' Test-only editorial revision.'
    if 'edit_first' in case:
        data['objects']['ATTACK:T1005']['definition']='Test-only editorial revision. '+data['objects']['ATTACK:T1005']['definition']
    if 'retire' in case:
        data['objects']['CAPEC:CAPEC-601']['status']='revoked'
    if 'unrelated' in case:
        data['objects']['AUDIT:action']['definition']='The operation reads a public description without changing any stored data.'
        data['objects']['AUDIT:action']['name']='Read a description'
