"""Compile extracted KB roles and atomic facts into one DFD schema.
This module has no dependency on an exported catalog, template or diagram.
"""
from collections import defaultdict
from copy import deepcopy
import re

ROOT='F.exchange'
PATHS={'uplink','downlink','crosslink','bus_transfer'}
GENERAL=PATHS|{'network_transfer','signal_transport','storage_exchange','traffic','message_exchange',
               'radio_transmission','optical_transmission','interprocess_communication'}
FLOW_NAMES={'provider_api':'scheduling_request','partner_exchange':'mission_data','parameter_transfer':'parameter_file',
            'maintenance_transfer':'maintenance_request','software_distribution':'software_update',
            'navigation_signal':'navigation_reference','sensor_input':'sensor_observation','session':'session',
            'industrial_message':'industrial_message','actuator_command':'actuator_command'}
ROLE={
 'P.computing.software_execution':'P.computing.application_execution',
 'P.ground_networking_services':'P.networking',
 'P.electrical_power.power_distribution_and_control_unit_power_distribution_unit':'P.electrical_power.power_distribution',
 'P.communications.radio':'P.communications.transmission_and_reception',
 'P.communications.laser_transmitters':'P.communications.transmission_and_reception',
 'P.communications.optical_receivers':'P.communications.transmission_and_reception',
 'P.communications.antennas':'P.communications.antenna_coupling',
 'P.communications.modulators':'P.communications.modulation',
 'P.communications.demodulators':'P.communications.demodulation',
 'P.electrical_power.power_conditioning_unit':'P.electrical_power.power_conditioning',
 'P.electrical_power.power_management_algorithms':'P.electrical_power.power_management',
 'P.ground_station.actuators_sensors':'P.ground_station.antenna_position_feedback',
 'P.launch_integration_operations.launch_control_software':'P.launch_integration_operations.launch_control',
 'P.launch_integration_operations.industrial_control_systems_operational_technology':'P.launch_integration_operations.launch_equipment_control',
 'P.mission_operations_center.patch_and_update_management':'P.shared.patch_management',
 'P.mission_operations_center.patch_and_vulnerability_management':'P.shared.patch_management',
 'P.computing.boot_loader':'P.computing.boot_loading',
 'P.computing.operating_system':'P.computing.operating_system_services',
 'P.computing.flight_software':'P.computing.flight_software_execution',
 'P.industrial_control.controller':'P.industrial_control.process_control',
 'P.sensors_and_actuators.position_receiver':'P.sensors_and_actuators.position_reception',
 'P.communications.ads_b_remote_id':'P.communications.identification_broadcast',
 'P.attitude_determination_and_control.control_algorithms':'P.attitude_determination_and_control.control_law_evaluation',
 'S.data_storage.limit_files':'S.data_storage.configuration',
 'S.data_storage.windows_registry':'S.data_storage.configuration',
 'E.provider_service':'E.service_provider',
 'E.operator':'E.participant',
}
BASE={
 'radio':dict(carrier='RF'),'laser_transmitters':dict(carrier='optical',transceiver_role='transmit',emitter='laser'),
 'optical_receivers':dict(carrier='optical',transceiver_role='receive'),
 'ground_networking_services':dict(deployment='ground'),
 'windows_registry':dict(backend='windows_registry'),'limit_files':dict(configuration_kind='limits',representation='file'),
 'provider_service':dict(service_domain='ground_station'),
 'radio_transmission':dict(medium='RF'),'optical_transmission':dict(medium='optical'),
 'traffic':dict(delivery='network'),'network_transfer':dict(delivery='network'),
 'interprocess_communication':dict(delivery='ipc'),
 **{p:dict(path=p) for p in PATHS},
}
LABELS={ROOT:'Information exchange','E.participant':'External participant',
 'P.communications.transmission_and_reception':'Transmission and reception',
 'P.shared.patch_management':'Patch management','P.computing.flight_software_execution':'Flight software execution',
 'P.communications.identification_broadcast':'Identification broadcast processing',
 'P.computing.security_monitoring':'Security monitoring','P.networking':'Networking',
 'P.computing.application_execution':'Application execution','S.data_storage.configuration':'Configuration',
 ROOT+'.command':'Control command',ROOT+'.telemetry':'Vehicle telemetry'}
CYBER=set('application_inventory_sensor cloud_service_sensor cyber_sensor endpoint_sensor file_system_sensor firmware_sensor host_configuration_sensor kernel_api_sensor network_flow_sensor network_protocol_analyzer network_scanner network_sensor'.split())
def role(i,a):
    n=i.split('.')[-1]
    if a.get('stored_content') in ('password_file','ca_certificate_file'):return 'S.data_storage.credential_storage'
    if a.get('stored_content')=='log_file':return 'S.data_storage.event_logs'
    if i.startswith('F.'):
        if a.get('transfer_unit','').endswith('command'):return ROOT+'.command'
        if n in GENERAL:
            if a.get('payload_kind') in ('command','telemetry','fault_telemetry'):
                return ROOT+'.'+a['payload_kind'].removeprefix('fault_')
            return ROOT
        return ROOT+'.'+FLOW_NAMES.get(n,n)
    if n=='sensing' and a.get('sensor_type') in CYBER:return 'P.computing.security_monitoring'
    if i.startswith('P.ground_networking_services.'):return 'P.networking.'+n
    return ROLE.get(i,i)
def title(i):
    return LABELS.get(i,i.split('.')[-1].replace('_',' ').capitalize().replace(' api',' API').replace(' dns',' DNS'))
FEATURES=dict(x.split('=') for x in """
23222=memory_access_control 11=microprocessor 322=custom_runtime 2721=shared_key_firmware_verification
321=engineering_program_deployment 3231=unconfined_native_execution 3232=sandboxed_execution 231=loadable_drivers
23221=os_account_enforcement 31=application_execution 121=external_memory_bus 241=containers 4113=sensitive_data_cryptography
3322=cryptographic_login 1241=ddr_dram 2722=signed_firmware 122=shared_physical_memory 411=sensitive_remote_services
14=external_peripheral_bus 242=hypervisor 33=interactive_services 12=external_memory 23=os_kernel 3321=password_login
13=integrated_peripheral_bus 42=packet_forwarding 312=programming_libraries 124=ram 123=rom_vram_or_removable_storage
252=immutable_root_of_trust 251=accessible_or_mutable_root_of_trust 232=os_user_isolation 25=root_of_trust
34=application_logging 3122=manual_memory_management 3121=object_oriented_runtime 323=executable_formats
324=program_retrieval 32=custom_program_deployment 311=web_application 273=plaintext_firmware_update
274=version_selection 24=virtualization_support
""".split())
def traffic(v):
    x={}
    for term in ('inbound','outbound','internet','intranet','encrypted','local_area','multicast','ot'):
        if v.startswith(term+'_'):
            k={'inbound':'perimeter_direction','outbound':'perimeter_direction','internet':'network_scope',
               'intranet':'network_scope','encrypted':'confidentiality','local_area':'network_extent',
               'multicast':'distribution','ot':'network_domain'}[term]
            x[k]=term
            v=v[len(term)+1:]
    v=v.removeprefix('network_').removesuffix('_traffic').removesuffix('_network').removesuffix('_resource')
    if v in ('traffic','network',''):return x
    if v in ('dns_lookup','dns_response'):return {**x,'service':'dns','dns_operation':v[4:]}
    if v=='tftp':return {**x,'service':'file_transfer','protocol':'tftp'}
    if v.endswith('_streaming'):return {**x,'service':'streaming','stream_content':v[:-10]}
    return {**x,'service':v}
def stored(k,v):
    x={}
    if k=='stored_content' and v=='password_file':return dict(credential_kind='password',representation='file')
    if k=='stored_content' and v=='ca_certificate_file':return dict(credential_kind='certificate',certificate_role='ca',representation='file')
    if k=='stored_content' and v=='log_file':return dict(representation='file')
    if k=='storage_kind':
        if v in ('storage','repository'):return {}
        if v.endswith('_storage') and v!='cloud_storage':return dict(storage_tier=v[:-8])
        if v=='cloud_storage':return dict(deployment='cloud')
        if v.endswith('_snapshot'):
            x['stored_content']='snapshot'
            if 'volume' in v:x['snapshot_scope']='volume'
            if v.startswith(('full','differential')):x['snapshot_mode']=v.split('_')[0]
            if v=='computing_snapshot':x['snapshot_scope']='computing'
            return x
        if v in ('ram','rom','boot_rom','flash_memory','processor_cache_memory','processor_register','removable_media_device'):
            return dict(storage_medium=v)
        if v in ('code_repository','software_repository'):return dict(stored_content=v[:-11])
        if v=='network_file_share_resource':return dict(storage_model='file_share',access_scope='network')
        if v=='time_series_database':return dict(storage_model='database',data_model='time_series')
        if v in ('file','directory'):return dict(representation=v)
        return dict(storage_model=v)
    if k=='credential_kind':
        if v=='credential':return {}
        if v=='cryptographic_key':return dict(credential_kind=v)
        if v in ('encrypted_password','encrypted_credential'):return dict(data_protection='encrypted',**({'credential_kind':'password'} if v=='encrypted_password' else {}))
        if v=='macos_keychain':return dict(backend=v)
        if v=='windows_registry_key':return dict(backend='windows_registry',representation='key')
        if v in ('trust_store','certificate_trust_store'):
            return dict(backend='trust_store',**({'credential_kind':'certificate'} if v.startswith('certificate') else {}))
        if 'password_' in v:
            x['credential_kind']='password'
            x['backend']='password_store' if v.endswith('store') else 'password_database'
            if v.startswith('system'):x['owner_scope']='system'
            if v.startswith('in_memory'):x['storage_medium']='ram'
            return x
        if v in ('public_key','private_key','symmetric_key','asymmetric_key'):
            return dict(credential_kind='cryptographic_key',key_family='symmetric' if v=='symmetric_key' else 'asymmetric',
                        **({'key_role':v[:-4]} if v in ('public_key','private_key') else {}))
        if v.startswith('kerberos_'):return dict(credential_kind=v[9:],protocol='kerberos')
    if k=='configuration_kind' and v=='windows_registry_value':return dict(backend='windows_registry',representation='value')
    if k=='stored_content' and v in ('ntfs_hard_link','ntfs_junction_point','ntfs_link','ntfs_symbolic_link','posix_symbolic_link','fast_symbolic_link','slow_symbolic_link'):
        pre,kind=v.split('_',1)
        return {'stored_content':kind,'filesystem' if pre in ('ntfs','posix') else 'link_resolution':pre}
    if v.endswith('_file_resource'):v=v[:-9]
    if v in ('bitmap_image_file','vector_image_file','image_file','digital_image'):
        return dict(stored_content='image',**({'representation':'file'} if v.endswith('file') else {}),**({'image_encoding':v.split('_')[0]} if v.startswith(('vector','bitmap')) else {}))
    if v in ('python_script_file','web_script_file','user_startup_script_file','network_init_script_file'):
        return dict(stored_content='script',representation='file',**({'language':'python'} if v.startswith('python') else {'script_context':v[:-12]}))
    if v.endswith('_script'):return {k:'script','script_context':v[:-7]}
    if v in ('web_file','network_file'):return dict(representation='file',access_scope=v[:-5])
    for suffix in ('database_record','database','file','directory','script','record'):
        if v==suffix or v.endswith('_'+suffix):
            x['representation']=suffix
            v=v[:-len(suffix)].rstrip('_')
            break
    if v and v!='configuration':x[k]=v
    if not x:return {k:v}
    return x

def fact(i,k,v):
    n=i.split('.')[-1]
    if k=='party':return {}
    if k=='account_scope':return {'account_count' if n=='authentication' else 'credential_reuse':v}
    if k=='account_type':
        if v.endswith('_user_account'):
            q=v[:-13]
            return {'account_type':'user','account_privilege' if q=='privileged' else 'provisioning' if q=='default' else 'identity_scope':q}
        return {k:v.removesuffix('_account')}
    if k=='actor_type':
        if v in ('person','organization','non_person_entity'):return dict(participant_type=v)
        if v.endswith('_developer'):return dict(participant_role='developer',development_context=v[:-10])
        return dict(participant_role=v)
    if k=='provider_type':
        if v=='cloud_service_provider':return dict(service_domain='cloud')
        return {} if v in ('provider','service_provider') else {k:v}
    if k=='firmware_kind':
        return dict(firmware_target=v.removesuffix('_firmware')) if v!='firmware' else {}
    if k=='service_kind':
        if v.startswith(('local_','remote_')):return dict(access_scope=v.split('_')[0])
        return dict(implementation='application') if v.endswith('_application') else {}
    if k=='process_type':
        x=v.removesuffix('_process')
        if x in ('bsd','linux','ios','macos','windows'):return dict(os_family=x)
        if x in ('parent','child'):return dict(process_relation=x)
        if x=='container':return dict(isolation='container')
        if x=='user':return dict(execution_identity='user')
        if x=='network_service_application':return dict(execution_role='service',network_service='present')
        if x=='script_application':return dict(execution_format='script')
        return {} if x=='process' else dict(execution_role=x.removesuffix('_application'))
    if k=='application_kind':
        if v=='user_application':return dict(execution_identity='user')
        if v in ('service_application','client_application'):return dict(execution_role=v[:-12])
        if v in ('cloud_based_database_application','embedded_database_application'):
            return dict(application_kind='database_application',database_hosting=v.split('_')[0])
        if v=='web_application':return dict(application_interface='web')
        if v=='developer_application':return dict(intended_user='developer')
        if v=='vehicle_software':return dict(application_domain='vehicle')
        if v.endswith('_test_execution_tool'):return dict(application_kind='test_execution_tool',test_scope=v.split('_')[0])
        if v.endswith('_analysis_tool'):return dict(application_kind='analysis_tool',analysis_mode=v.split('_')[0])
    if k=='compute_role':
        if v.endswith('_server'):return dict(compute_role='server',server_role=v[:-7])
        if v=='engineering_workstation':return dict(compute_role='workstation',workload='engineering')
        if v=='jump_host':return dict(compute_role='host',workload='jump')
    if k=='server_role':
        if v=='rtsp':return dict(protocol=v)
        if v.startswith('orchestration_'):return dict(server_role='orchestration',cluster_role=v[14:])
        if v in ('server','computing_server'):return dict(compute_role='server')
        return dict(server_role=v.removesuffix('_server'),compute_role='server')
    if k=='device_role':
        if v in ('computer_platform','hardware_device'):return {}
        if v=='legacy_system':return dict(lifecycle='legacy')
        if v in ('personal_computer','shared_computer'):return dict(usage_scope=v.split('_')[0])
        if v=='operations_center_computer':return dict(workload='operations_center')
        if v.endswith('_input_device'):return dict(input_device=v[:-13])
        if v.endswith('_client_computer') or v=='client_computer':return dict(client_type=v.removesuffix('_computer'))
        if v.endswith('_computer'):return {'form_factor':v.removesuffix('_computer').removeprefix('ot_'),**({'sector':'ot'} if v.startswith('ot_') else {})}
        if v.endswith('_node'):return dict(node_type=v)
        if v in ('mobile_phone','ip_phone','automotive_electronic_control_unit'):return dict(form_factor=v)
        return dict(peripheral=v)
    if k=='sensor_type':
        if v in CYBER:return dict(monitoring_target=v.removesuffix('_sensor')) if v not in ('network_scanner','network_protocol_analyzer') else dict(monitoring_method=v)
        if v in ('sensor','other_sensors'):return {}
        if v=='ot_sensor':return dict(sector='ot')
        if v=='optical':return dict(sensing_principle='optical')
        if v in ('attitude_sensors','motion_detector','proximity_sensor'):return dict(measurand=v.split('_')[0])
        return dict(sensor_device=v.removesuffix('s'))
    if k=='actuator_type':
        if v in ('actuator','actuators'):return {}
        if v=='ot_actuator':return dict(sector='ot')
        return {k:v.removesuffix('s')}
    if k=='capture_stage' and v in ('docking_mechanisms','capture_and_docking'):return {}
    if k=='clock_type':
        v=v.removesuffix('s').removesuffix('_clock')
        if v=='clock':return {}
        return {'implementation' if v in ('hardware','software') else 'clock_location' if v=='internal' else k:v}
    if k=='modem_type':
        if v=='modem':return {}
        return dict(carrier={'radio_modem':'RF','optical_modem':'optical'}[v]) if v!='dial_up_modem' else dict(access_method='dial_up')
    if k in ('stored_content','storage_kind','configuration_kind','credential_kind','log_kind'):return stored(k,v)
    if k=='payload_kind':return dict(telemetry_kind='fault') if v=='fault_telemetry' else {}
    if k=='network_type':
        v=v.removesuffix('_network')
        if v=='network':return {}
        return {'network_scope' if v in ('internet','intranet') else 'network_domain' if v=='ot' else 'network_extent':v}
    if k=='link_type':
        if v=='logical_link':return {'link_abstraction':'logical'}
        return dict(protocol_layer=v.removesuffix('_link').removesuffix('_layer'))
    if k=='medium' and v=='wired':return dict(link_medium='wired')
    if k=='signal_type' and n=='sensor_input':return dict(stimulus=v)
    if k=='signal_type':
        if v=='signal':return {}
        if v=='electromagnetic_signal':return dict(signal_family='electromagnetic')
        return dict(medium=v.removesuffix('_signal'))
    if k=='traffic_class':return traffic(v)
    if k=='transfer_unit':
        if v.endswith('pipe'):return dict(ipc_mechanism=v)
        if v.endswith('dns_lookup'):return dict(service='dns',dns_operation='lookup',**({'network_scope':v.split('_')[0]} if '_' in v[:-7] else {}))
        if v.startswith('network_'):return dict(protocol_unit=v[8:])
        if v.endswith('command'):return dict(**({'interface':'shell'} if 'shell' in v else {}),**({'access_scope':'remote'} if 'remote' in v else {}))
        return dict(message_purpose=v)
    if k=='protocol' and n=='session':
        if v=='session':return {}
        if v in ('ssh_session','rdp_session'):return dict(protocol=v[:-8])
        return {**({'access_scope':'remote'} if v.startswith('remote') else {}),**({'session_kind':v.removeprefix('remote_')[:-8]} if v!='remote_session' else {})}
    if k=='message_type':
        v=v.removeprefix('ot_')
        return dict(industrial_operation=v.removesuffix('_command').removesuffix('_message'))
    if k=='exposure' and v=='public':return dict(exposure='external',audience='public')
    if k=='energy_storage':return {k:v.removeprefix('power_storage_via_')}
    if k=='energy_source':return dict(power_source=v)
    if k=='os_type':return dict(scheduling_class=v)
    if k=='radio_network' and v=='dedicated':return dict(channel_allocation=v)
    return {k:v}
def join(x,y):
    for k,v in y.items():
        if k in x and x[k]!=v:raise ValueError((k,x,v))
        x[k]=v
    return x
def translate(i,a):
    x=BASE.get(i.split('.')[-1],{}).copy()
    for k,v in a.items():join(x,fact(i,k,v))
    return role(i,a),x

def compile_schema(old,decisions,pool,E):
    rows={}; moves={}; aliases={}
    for k,a in old.get('P.computing',{}).get('attribute_evidence',{}).items():
        if k.startswith('feature_'):
            pid=a['present'][0].split('-')[-1]
            aliases[k]=FEATURES.get(pid,k)
    def canonical(i,a):
        return translate(i,{aliases.get(k,k):v for k,v in a.items()})
    def add(j,k,v,refs):
        assert refs,(j,k,v)
        ev=rows[j]['attribute_evidence'].setdefault(k,{}).setdefault(v,[])
        ev[:]=sorted(set(ev).union(refs))
    def ensure(i,j,src):
        s=old[i]
        if j not in rows:
            r=rows[j]=deepcopy(s)
            r.update(stencil_id=j,attributes={},attribute_evidence={},source_objects=[],role_sources=[],fixed=[],parents=[])
            if i!=j or j in LABELS:
                r.update(name=title(j),description=title(j)+' · '+s['dfd_type'].lower())
            if j.startswith('F.'):
                r.pop('direction',None)
                r['level']='system' if j==ROOT else 'function'
                if j!=ROOT:r['relation']='specializes exchange of'
                else:r.pop('relation',None)
                if j.endswith('.store_access'):r['direction']='storage'
                if j.endswith('.navigation_reference'):r['direction']='navigation_signal'
            if j.endswith('.transmission_and_reception'):r['direction']='transceiver'
            if j.endswith('.security_monitoring'):r.update(input='Host and network observations',output='Security events')
        r=rows[j]
        parents=[role(p,{}) for p in s['parents']]
        if j.startswith('F.'):parents=[] if j==ROOT else [ROOT]
        if j.endswith('.security_monitoring'):parents=['P.computing']
        r['parents']=sorted(set(r['parents']+parents))
        r['source_objects']=sorted(set(r['source_objects']).union(src))
        return r
    for i,s in old.items():
        j,base=canonical(i,{})
        ensure(i,j,s['source_objects'])
        m=moves[i]=dict(name=s['name'],to=j,base=base,values={},fixed={k:s['attributes'][k] for k in s['fixed']})
        for k,v in base.items():
            refs=s['role_sources'] or s['source_objects']
            if k=='path' and v in ('uplink','downlink'):
                refs=[oid for oid in s['source_objects'] if v in E[oid]['name'].lower()]
                if not refs:refs=[oid for oid,e in E.items() if e['type']=='asset' and v in e['name'].split(':')[0].lower()]
            if k=='carrier' and v=='RF':refs=[oid for oid in refs if 'radio' in E[oid]['name'].lower() and not E[oid]['name'].endswith(('Configuration','Application'))]
            add(j,k,v,refs)
        for k,domain in s['attribute_evidence'].items():
            for v,refs in domain.items():
                dest,attrs=canonical(i,{k:v})
                ensure(i,dest,refs)
                delta={p:w for p,w in attrs.items() if p not in base}
                m['values'].setdefault(k,{})[v]=dict(to=dest,attrs=delta)
                for p,w in delta.items():add(dest,p,w,refs)
                if k in s['fixed'] and dest==j:
                    rows[j]['fixed'].extend(delta)
        if j.endswith('.sensing') and 'P.computing.security_monitoring' in rows:
            for key in ('platform','deployment'):
                for value,refs in s['attribute_evidence'].get(key,{}).items():add('P.computing.security_monitoring',key,value,refs)
    # Vehicle commands and telemetry are meaningful even when no route was specified.
    # The channel controls apply to any eligible payload, never to a storage operation.
    transport={'platform','medium','path','link_medium','radio_network','channel_allocation','management_frame_protection',
               'source_authentication','message_freshness','confidentiality','rate_limiting','delivery','bus_protocol'}
    routed=set()
    # Do not propagate a carrier or a bus to unrelated logical exchanges.
    local_paths={'scheduling_request':set(),'session':{'uplink','downlink','crosslink'},
        'data_release':{'downlink','crosslink'},'database_query':set(),
        'routing_advertisement':{'uplink','downlink','crosslink'},
        'software_update':{'uplink','crosslink','bus_transfer'},
        'parameter_file':{'uplink','crosslink','bus_transfer'},
        'maintenance_request':{'uplink','crosslink','bus_transfer'},
        'command':{'uplink','crosslink','bus_transfer'},'telemetry':{'downlink','crosslink','bus_transfer'}}
    for j,r in rows.items():
        if not j.startswith('F.') or j==ROOT or j.split('.')[-1] in ('store_access','navigation_reference','sensor_observation','actuator_command','identification_broadcast'):continue
        routed.add(j)
        for k,domain in rows[ROOT]['attribute_evidence'].items():
            if k not in transport and not (k=='operation' and j==ROOT+'.command'):continue
            for v,refs in domain.items():
                if k=='medium' and v not in ('RF','optical','electrical'):continue
                paths=local_paths.get(j.split('.')[-1],PATHS)
                if k=='path' and v not in paths or k=='bus_protocol' and 'bus_transfer' not in paths:continue
                add(j,k,v,refs)
        for k in ('medium','link_medium','path'):r['fixed']=[x for x in r['fixed'] if x!=k]
    # A device, its settings and an application using it are distinct state/processing roles.
    for oid,d in decisions.items():
        i=d['stencil']
        if not i:continue
        j,x=canonical(i,d['attributes'])
        if i.endswith('.radio') and 'radio' not in E[oid]['name'].lower():x.pop('carrier',None)
        if oid=='D3FEND:Software-definedRadioConfiguration':j,x='S.data_storage.configuration',dict(configuration_kind='software_defined_radio')
        if oid=='D3FEND:Software-definedRadioWaveformApplication':j,x='P.computing.application_execution',dict(application_kind='waveform_processing')
        if oid=='D3FEND:WirelessCommand':x=dict(link_medium='wireless')
        if oid=='D3FEND:WirelessCommand' or i.endswith('.downlink') and 'ground' not in E[oid]['name'].lower() and 'downlink' not in E[oid]['name'].lower():x.pop('path',None)
        if i.endswith('.crosslink') and 'medium' in x:x.pop('path',None)
        r=rows[j]
        for k,v in x.items():add(j,k,v,[oid])
        if oid not in r['source_objects']:r['source_objects'].append(oid)
        r['role_sources'].append(oid)
        facets=set(x)-{'platform','deployment'}
        d.update(stencil=j,attributes=x,decision='attribute' if facets else 'stencil',
                 reason=('Specializes ' if facets else 'Represents ')+r['name']+(' by '+', '.join(sorted(facets)) if facets else ''))
    # Generic operations preserve incomplete models without inferring a command.
    for j,r in rows.items():
        # Keep source evidence distinct from roles reached through a different specialization.
        owners=set(r['role_sources'])
        r['source_objects']=sorted(set(r['source_objects']) if r['level']=='system' or not owners else
            {oid for oid in r['source_objects'] if oid in owners or not decisions.get(oid,{}).get('stencil') or oid not in old.get(j,{}).get('role_sources',[])})
        r['role_sources']=sorted(set(r['role_sources']))
        r['attributes']={k:'|'.join(sorted(values)) for k,values in sorted(r['attribute_evidence'].items())}
        r['fixed']=sorted({k for k in r['fixed'] if k in r['attributes'] and '|' not in r['attributes'][k]})
        if j==ROOT:r['fixed']=[]
        if j.endswith('.transmission_and_reception'):r['fixed']=[]
        if j.endswith('.command') or j.endswith('.telemetry'):r['fixed']=[]
        if j=='P.computing.security_monitoring':
            r['description']='Observe hosts, applications and network activity to produce security events.'
        if j==ROOT:r['description']='Choose a specific message when its purpose is known. Set the route, medium and protection separately.'
        if j==ROOT+'.command':r['description']='An instruction sent to a receiving process. Select the path independently of the command.'
        if j==ROOT+'.telemetry':r['description']='Measurements or status reported by a system, including fault reports.'
        if j=='P.communications.transmission_and_reception':
            r['description']='Transmit, receive or relay a signal using the selected carrier.'
            r['source_objects']=sorted(owners)
    for h in pool.values():
        final=[]
        for b in h['conditions']:
            c=deepcopy(b)
            g=c['graph']
            c['stencil_id'],c['attributes']=canonical(b['stencil_id'],b['attributes'])
            for key in ('source_role','target_role','party'):
                if key in g:
                    orig=g[key]
                    g[key],extra=canonical(orig,{})
                    if extra:
                        assert key!='party'
                        g[key.replace('_role','_attrs')]=extra
            if 'flow' in g:
                g['flow'],g['flow_attrs']=canonical(g['flow'],g['flow_attrs'])
                f,a=g['flow'],g['flow_attrs']
            else:f,a=c['stencil_id'],c['attributes']
            # Explicitly enumerate compatible roles. No string prefix matching in the runtime.
            variants=[f]
            if f==ROOT and ('path' in a or 'delivery' in a):
                for z in sorted(routed):
                    if all(v in rows[z]['attribute_evidence'].get(k,{}) for k,v in a.items()):variants.append(z)
            for z in variants:
                v=deepcopy(c)
                if 'flow' in g:v['graph']['flow']=z
                else:v['stencil_id']=z
                if v not in final:final.append(v)
        h['conditions']=final
        for i,m in moves.items():
            if m['to']==i or i.startswith('F.') and m['to']==ROOT:continue
            suffix=' · '+m['name']
            if h['name'].endswith(suffix):h['name']=h['name'][:-len(suffix)]+' · '+rows[m['to']]['name']
        h['name']=h['name'].replace('Network transfer','Network communication').replace(' · Traffic',' · Network traffic')
    # Multiple transport witnesses for one mechanism must produce one result per edge.
    seen={}
    for key,h in list(pool.items()):
        if not h['action'].startswith(('Radio interference on ','Forced disconnection of UAV link','Interception of unencrypted mission traffic')):continue
        sig=(h['action'],tuple(h['source_ttp_ids']),h['family'])
        if sig not in seen:
            seen[sig]=h
            h['name']=h['action']
        else:
            target=seen[sig]
            for field in ('conditions','evidence','additional_evidence'):
                for v in h.get(field,[]):
                    if v not in target.setdefault(field,[]):target[field].append(v)
            del pool[key]
    return rows,moves
