"""Incremental decisions on normalized objects and their observable DFD properties.
No scenario, model name, instance, coordinates or expected finding count are inputs.
"""

def extend(data,catalog,threats):
    objects=data['objects']
    flows=sorted((r for r in catalog['stencils'] if r['dfd_type']=='DATA FLOW'),key=lambda r:r['stencil_id'])
    sources={s['source_object']:s for s in catalog['sources']}

    def active(oid,kind):
        record=objects.get(oid,{})
        return record.get('type')==kind and record.get('status')=='current' and bool(record.get('definition','').strip())

    def supports(row,key,value,origin=None):
        values=row['attribute_evidence'].get(key,{}).get('values',{})
        return value in values and (not origin or origin in values[value])

    def add(oid):
        obj=objects[oid]
        sources.setdefault(oid,dict(source_object=oid,name=obj['name'].split(':')[0],
                                    description=' '.join(obj['definition'].split())[:400]))

    def branch(row,facts,**graph):
        return dict(stencil_id=row['stencil_id'],anchor_role='flow',attributes=facts,graph=graph)

    def emit(key,name,family,mechanism,action,ttp,asset,why,description,peer,difference,paths,link=None,control=None):
        if not paths or not active(ttp,'TTP') or not active(asset,'asset'):
            return
        for oid in (ttp,asset):add(oid)
        other=next(t for t in threats if t['threat_id']==peer)
        evidence=dict(ttp=ttp,asset=asset,table=link[0] if link else 'definition',link=link[1] if link else '',reason=why)
        if control:
            add(control)
            evidence['control_source']=control
        # Context is descriptive only. Never turn a see-also edge into a positive predicate.
        related={k:[] for k in ['mitigation','threat actor','vulnerability']}
        for table,edge,a,p,b,*_ in sorted(data['edges']):
            if ttp not in (a,b):continue
            oid=b if a==ttp else a
            kind=objects[oid]['type']
            if kind in related:
                add(oid)
                related[kind].append(dict(object_id=oid,link_id=edge,relation_as_written=p,ttp=ttp))
        threats.append(dict(threat_id=key,name=name,family=family,action_family=family,action=action,
            action_relation=action,mechanism=mechanism,dfd_kind='DATA FLOW',description=description,
            placement=family+' / '+mechanism+'. '+why,distinction=difference,
            conditions=paths,basis=dict(id=ttp,text=sources[ttp]['description'],asset=asset,assetText=sources[asset]['description']),
            evidence=[evidence],source_link_ids=[link[1]] if link else [],source_ttp_ids=[ttp],source_ttp_objects=[dict(id=ttp)],
            target_stencil_ids=sorted({b['stencil_id'] for b in paths}),target_asset_ids=[asset],target_asset_objects=[dict(id=asset)],
            compare_with=dict(id=peer,name=other['name'],mechanism=other['mechanism'],object=other['basis']['asset']),
            related_context=related,fallback='authorization' if control else 'radio'))

    # Jamming affects a physical wireless link regardless of application message type.
    # Retain the actual reviewed action-target edge, not a string match on a radio name.
    jammer,wire='CAPEC:CAPEC-601','D3FEND:WirelessLink'
    edges=sorted(e for e in data['edges'] if tuple(e[2:5])==(jammer,'d3f:jams',wire))
    if edges and active(jammer,'TTP') and 'radio noise' in objects[jammer]['definition'].lower():
        paths=[branch(r,dict(link_medium='wireless',medium='RF')) for r in flows
               if supports(r,'link_medium','wireless',wire) and supports(r,'medium','RF')]
        emit('radio-link-interference','Radio link interference','Loss of availability','Reception interference','jams',
             jammer,wire,'The attack pattern describes disruptive radio signals. The affected object is a wireless link.',
             'Interference can prevent reception over a radio channel. The result describes exposure and does not establish actual interference.',
             'wi-fi-interference','Wi-Fi interference identifies a specific channel technology. This finding covers radio links without a more specific interference match.',
             paths,link=edges[0])

    # Research interpretation: a deliberately unguarded operation exposes an access path.
    # CAPEC does not publish a direct link to CWE-862 here. Only an explicit DFD value,
    # supported by the CWE on that property, can establish this narrower case.
    pattern,weakness='CAPEC:CAPEC-180','CWE:CWE-862'
    if (active(pattern,'TTP') and active(weakness,'vulnerability') and
        'access controls' in objects[pattern]['definition'] and
        'does not perform an authorization check' in objects[weakness]['definition']):
        paths=[]
        for r in flows:
            for control in ('authorization','release_authorization'):
                if not supports(r,control,'not_enforced',weakness):continue
                if r.get('direction')=='storage':
                    for op in sorted(r['attributes']['operation'].split('|')):
                        if op in ('read','export','enumerate'):
                            ends=dict(source_kind='DATA STORE',target_kind='PROCESS')
                        elif op in ('create','write','delete','append'):
                            ends=dict(source_kind='PROCESS',target_kind='DATA STORE')
                        else:raise ValueError('Unknown storage direction '+op)
                        paths.append(branch(r,{control:'not_enforced','operation':op},**ends))
                elif control=='release_authorization':
                    paths.append(branch(r,{control:'not_enforced'},source_kind='PROCESS',target_kind='EXTERNAL ENTITY',
                                        boundary=True,crossing='out'))
                else:
                    # Only a typed operation on a receiving process. Exclude status and alarm reports.
                    field='industrial_operation' if 'industrial_operation' in r['attributes'] else 'operation'
                    for op in sorted(r['attributes'][field].split('|')):
                        if field=='industrial_operation' and op.split('_')[0] not in {
                            'read','write','change','modify','create','delete','set','stop','run','pause','abort','control','download'}:
                            continue
                        paths.append(branch(r,{control:'not_enforced',field:op},target_kind='PROCESS'))
        emit('unchecked-operation','Operation without authorization','Authentication and authorization failures',
             'Missing operation authorization','accesses',pattern,'D3FEND:DigitalMessage',
             'The model explicitly marks an operation as lacking authorization. This is a project interpretation of the access-control pattern using the missing check described by CWE-862.',
             'A caller may perform the modeled operation without a permission check. No caller identity, data sensitivity or successful use is inferred.',
             'unauthorized-command-acceptance','Command acceptance concerns command authority at the receiver. This finding concerns the permission check on the particular exchange.',
             paths,control=weakness)
    for t in threats:
        if t.get('fallback'):continue
        if all(any(f.get(k)=='not_enforced' for f in (b['attributes'],b['graph'].get('flow_attrs',{}))
                     for k in ('authorization','release_authorization')) for b in t['conditions']):
            t['specific_for']='authorization'
    catalog['sources']=sorted(sources.values(),key=lambda s:s['source_object'])
