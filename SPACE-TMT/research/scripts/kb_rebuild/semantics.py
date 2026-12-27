"""Semantic contracts for the DFD vocabulary. Only local rules and KB records."""
from pathlib import Path
from collections import defaultdict
import re
def read(name):
    return Path(__file__).with_name(name+'.en.txt').read_text(encoding='utf8').splitlines()
roles={line.split(' ',1)[0]:line.split(' ',1)[1].split('|') for line in read('roles') if line}
software={line.split('\t')[0]:line.split('\t')[2].split('|') for line in
          Path(__file__).with_name('software_functions.tsv').read_text(encoding='utf8').splitlines()[1:]}
facets={}
for line in read('attributes'):
    if line.startswith('# '):group=line[2:]
    elif line:
        k,label=line.split(' ',1)
        assert k not in facets,k
        facets[k]=(group,label)
AD='P.attitude_determination_and_control.'
SA='P.sensors_and_actuators.'
NET='P.networking.'
CD='P.command_and_data_handling.'
CR='P.cryptographic_processing.'
PWR='P.electrical_power.'
MOC='P.mission_operations_center.'
# Each merge retains the facet which explained the original difference.
changes={
AD+'navigation':(AD+'attitude_determination',{}),
AD+'control_law_evaluation':(AD+'attitude_control',{}),
AD+'attitude_actuation':(SA+'actuation',dict(actuation_purpose='attitude')),
'P.thermal_control.temperature_sensing':(SA+'sensing',dict(measurand='temperature')),
PWR+'power_conditioning':(PWR+'power_regulation',{}),
CD+'real_time_monitoring':(CD+'health_monitoring_health_and_safety',dict(observation_mode='real_time')),
'P.payload.mounting_and_deployment':('P.vehicle.mechanism_deployment',dict(deployment_target='payload')),
MOC+'host_monitoring':('P.computing.security_monitoring',dict(monitoring_target='host')),
NET+'network_traffic_monitoring':('P.computing.security_monitoring',dict(monitoring_target='network_traffic')),
'P.shared.cryptographic_services':(CR+'encryption',dict(protection_scope='command_telemetry')),
'P.ground_station_as_a_service.gaas_link_encryption':(CR+'encryption',dict(protection_scope='customer_link')),
NET+'transport_network_layer_encryption':(CR+'encryption',dict(protection_scope='network_transport')),
NET+'routing_and_switching_operations':('P.networking',dict(forwarding_service='routing_and_switching')),
'P.communications.signal_conversion':('P.communications',dict(modem='present')),
}
names={'attitude_determination':'Attitude determination','attitude_control':'Attitude control',
'actuation':'Actuator drive','health_monitoring_health_and_safety':'Vehicle health monitoring',
'control_logic':'Control law execution','process_control':'Industrial controller operation',
'encryption':'Encryption and decryption','access_control':'Access enforcement',
'position_reception':'GNSS reception','data_storage':'Generic store','exchange':'Generic flow',
'mechanism_deployment':'Mechanism deployment','ips_and_dns':'IP address and DNS management',
'power_regulation':'Power regulation','security_monitoring':'Security event collection',
'receiving_commands':'Command acceptance','real_time_commanding_interface':'Interactive commanding',
'payload_command_processing':'Onboard payload command processing','payload_command_and_control':'Ground payload commanding',
'payload_telemetry_tracking_and_command':'Payload telemetry and command link',
'participant':'External requester','repository':'File and volume repository',
'ground_station_as_a_service':'Ground station service','data_processing':'Onboard data processing'}
contrast={
    'trust_domain': 'A boundary groups elements with shared trust assumptions. It cannot send, receive or retain data.',
    'exchange': 'Choose a specific flow when you know the message purpose. A path or signal medium alone does not establish what the message contains.',
    'command': 'This message directs an operation. Use Vehicle telemetry for a report of the resulting state.',
    'database_query': 'This flow expresses a query to a database. Store access describes the movement of data into or out of a store.',
    'management_request': 'A management request operates on a resource. Use Control command for an instruction to the vehicle.',
    'session': 'Choose this for a continuing interaction. Authentication request represents a specific identity check.',
    'store_access': 'Show the direction in which stored data moves. A read returns data from the store and a write sends data into it.',
    'telemetry': 'This message reports vehicle status. A control command requests an action.',
    'authorization': 'Authorization decides permission. Access enforcement applies that decision to an actual request.',
    'attitude_control': 'Attitude determination estimates the current orientation. Control uses the error relative to a target to calculate the required torque. Actuator drive converts this demand into device commands.',
    'attitude_determination': 'Choose this for orientation in a reference frame. Position determination estimates spatial coordinates.',
    'position_determination': 'GNSS reception produces measurements. Position determination converts observations into coordinates.',
    'sensor_fusion': 'Fusion combines multiple observations. Use attitude or position determination if a separate step estimates orientation or coordinates.',
    'approach_guidance': 'Guidance determines motion before contact. Capture and latching confirms mechanical engagement.',
    'capture_and_latching': 'Capture starts at contact. The approach trajectory is calculated before contact.',
    'proximity_sensing': 'This function measures proximity. Approach guidance uses those observations to calculate motion.',
    'ground_control': 'This system closes the loop between the pilot and vehicle. Interactive commanding covers only the conversion of live input to commands.',
    'ground_station': 'The station terminates the physical link. Ground station service represents the service that allocates contact time to customers.',
    'ground_station_as_a_service': 'This role manages customer access to station resources. Ground Station handles the physical link.',
    'control_logic': 'This is the calculation of a control output. Industrial controller operation also manages operating modes and field devices.',
    'process_control': 'This function handles controller modes and field operations. Control law execution calculates the control output.',
    'thrust_actuation': 'Thrusters may change attitude or trajectory. Use this role for valve commands and firing feedback, even when attitude control requests the maneuver.',
    'actuation': 'Use this when the interface carries wheel speeds, motor drive signals or magnetic torquer settings. Use Thrust actuation for valve commands and firing times.',
    'sensing': 'Sensing converts a physical quantity into a signal. Data acquisition collects and timestamps samples.',
    'access_control': 'This step allows or blocks the operation after a permission decision has been made.',
    'authentication': 'Authentication establishes identity. Authorization decides what that identity may do.',
    'data_storage': 'Choose a specific store when you know what it retains. A file format alone does not establish the purpose of the store.',
    'credential_storage': 'Use this for secrets, keys and certificates. Account profiles and group memberships belong in Identity records.',
    'identity_records': 'This store holds identity and membership records. Use Credential storage for the material that proves identity.',
    'repository': 'Use this for object-level access when no dedicated storage purpose is known. Use Credential storage for a store dedicated to credentials.',
}
pairs="""api_credential_and_token_management scheduling_api_access
antenna_position_feedback auto_tracking
servo_driving auto_tracking
beam_pattern_calibration polarization_handling
command_telemetry_dictionary_management command_history_logging_and_playback
command_sequencing real_time_commanding_interface
command_uplink_gateway telemetry_downlink_gateway
data_distribution_services mission_data_processing
ephemeris_management orbit_determination
resource_estimation_modeling_and_allocation asset_resource_modeling
telemetry_ingestion_and_decoding telemetry_collection
adversary_deception_techniques active_defense_execution
soc_automation_orchestration cyber_incident_coordination
threat_intelligence_correlation asset_and_threat_telemetry_aggregation
anomaly_detection_and_trend_analysis rate_checkers
infrastructure_as_code_platform_as_code secure_configuration_management
operator_console_management operator_interface
patch_management secure_over_the_air_update
spacecraft_performance_monitoring telemetry_trending_and_visualization
enterprise_it_integration mission_partner_integration
launch_equipment_control launch_control
anti_jamming_systems beam_pattern_calibration
malware_and_artifact_analysis threat_intelligence_correlation
data_analysis test_management
flight_system_safety flight_termination
launch_visualization telemetry_trending_and_visualization
cybersecurity_operations cyber_incident_coordination
audit_logging_centralized_log_management event_logging
remote_access_security_session_management out_of_band_access_control
bootstrapping_protocols dhcp_service
orbit_propagation_pass_predictions orbit_determination
red_team_integration_adversary_emulation adversary_deception_techniques
vulnerability_risk_management patch_management
perimeter_enforcement traffic_filtering
protocol_stack_management protocol_handling
routing_and_traffic_integrity routing
amplification frequency_conversion
data_mux_demux signal_processing_analog_to_digital_conversion
ranging_doppler_measure position_determination
transmission_and_reception modulation
telemetry_and_commanding_relay command_uplink_gateway
vpn_termination encryption
field_input_and_output data_acquisition
asset_inventory security_monitoring
boot_loading secure_boot_and_firmware_verification
database_service directory_service
operating_system_services application_execution
file_share_service database_service
mail_service mail_relay
network_reporting security_monitoring
one_way_forwarding traffic_filtering
wireless_access transmission_and_reception
privilege_management authorization
error_handling diagnostic_algorithms
sensor_data_analytics software_monitoring
health_monitoring_health_and_safety software_monitoring
redundancy_analysis autonomous_recovery
safe_mode autonomous_recovery
integrity_check encryption
secure_key_exchange_key_management encryption
maneuver_execution thrust_actuation
temperature_regulation sensing
payload_data_handling mission_data_processing
fault_detection_and_recovery autonomous_recovery
autonomous_command_processing command_execution
ips_and_dns dhcp_service
flight_software_execution application_execution
operator_interface human_machine_interface
security_monitoring intrusion_detection
ground_station communications
ground_control mission_operations_center
command_execution receiving_commands
protocol_handling command_execution
power_management power_distribution
power_monitoring power_regulation
actuation attitude_control
modulation demodulation
antenna_coupling air_to_cable
mechanism_deployment capture_and_latching
payload_command_processing payload_command_and_control
gateway proxy_forwarding
planning scheduling
timekeeping time_synchronization_services
time_distribution_management timekeeping
routing switching
task_scheduling scheduling
data_processing mission_data_processing
mission_archive process_history
event_logs process_history
configuration firmware
job_schedule control_program
service_provider partner_service
participant peer_vehicle
navigation_source measurement_source
mission_data data_release
authentication_request session
scheduling_request management_request
maintenance_request parameter_file
software_update parameter_file
navigation_reference time_synchronization
industrial_message actuator_command
routing_advertisement identification_broadcast
sensor_observation telemetry
actuator_command command
thermal_control electrical_power
docking propulsion
vehicle payload
computing networking
access_management cryptographic_processing
launch_integration_operations mission_operations_center
ground_security_operations_center mission_operations_center
industrial_control sensors_and_actuators
attitude_determination_and_control propulsion
command_and_data_handling computing"""
near={}
for line in pairs.splitlines():
    a,b=line.split()
    near.setdefault(a,b);near.setdefault(b,a)
def excerpt(e):
    original=e.get('definition','').strip() or e['name']
    if e.get('kb')=='AEROGND' and ':' in e['name'] and len(original)<24:original=e['name'].split(':',1)[1]
    text=' '.join(original.split())
    return text if len(text)<=360 else text[:356].rsplit(' ',1)[0]+'…'
def words(text):return set(re.findall('[a-z0-9]{3,}',text.lower()))-{'and','the','from','for','with','that','are','system'}
def ref(E,ids,hint):
    w=words(hint)
    def rank(i):
        e=E[i];title=words(e['name'].split(':')[0]);text=words(excerpt(e))
        return (-(4*len(w&title)+len(w&text)+int(bool(e['definition']))),i)
    return min(sorted(ids),key=rank)
def union_evidence(r,k,v,ids):
    vals=r['attribute_evidence'].setdefault(k,{})
    vals[v]=sorted(set(vals.get(v,[]))|set(ids))
    r['attributes'][k]='|'.join(sorted(vals))
def apply(S,A,H,E):
    upgrade={}
    for old,(new,attrs) in changes.items():
        if old not in S:continue
        s=S.pop(old);upgrade[old]=dict(to=new,attrs=attrs,name=s['name'])
        if new not in S:
            s['stencil_id']=new;S[new]=s
        r=S[new]
        for k in ('source_objects','role_sources','parents'):
            if k=='parents' and r['level']=='system':continue
            r[k]=sorted(set(r[k]+s[k]))
        for k,d in s['attribute_evidence'].items():
            for v,ids in d.items():union_evidence(r,k,v,ids)
        for k,v in attrs.items():union_evidence(r,k,v,s['role_sources'] or s['source_objects'])
        r['fixed']=[k for k in r['fixed'] if '|' not in r['attributes'][k]]
        for oid,d in A.items():
            if d['stencil']!=old:continue
            d['stencil']=new
            d['attributes'].update(attrs)
            for k,v in d['attributes'].items():union_evidence(r,k,v,[oid])
        for h in H.values():
            for b in h['conditions']:
                if b['stencil_id']==old:b.update(stencil_id=new,attributes=b['attributes']|attrs)
                for key in ('source_role','target_role','party'):
                    if b['graph'].get(key)==old:
                        assert not attrs
                        b['graph'][key]=new
    # The propulsion entry describes a pointing use case. It does not define a control algorithm.
    ctl=S[AD+'attitude_control'];thr=S['P.propulsion.thrust_actuation']
    for oid in list(ctl['role_sources']):
        if 'propulsion systems' not in E[oid]['definition'].lower():continue
        ctl['role_sources'].remove(oid)
        for k in ('source_objects','role_sources'):thr[k]=sorted(set(thr[k]+[oid]))
        A[oid].update(stencil=thr['stencil_id'],attributes={'actuation_purpose':'attitude'})
        union_evidence(thr,'actuation_purpose','attitude',[oid])
    # Structural specialization alone cannot distinguish the former deployable=true tautology.
    deploy=S['P.vehicle.mechanism_deployment']
    for k in ('attributes','attribute_evidence'):deploy[k].pop('mechanism_kind',None)
    for i in deploy['role_sources']:A[i]['attributes'].pop('mechanism_kind',None)
    thr['parents']=sorted(set(thr['parents']+[AD[:-1]]))
    receive=S[CD+'receiving_commands']
    receive['parents']=sorted(set(receive['parents']+['P.payload']))
    for oid in S[CD+'command_execution']['role_sources']:
        if 'command' in E[oid]['name'].lower():
            receive['source_objects']=sorted(set(receive['source_objects']+[oid]))
    for j in ['S.data_storage','F.exchange','B.trust_domain']:
        S[j].update(level='generic')
    for i,d in A.items():
        if not d['stencil']:continue
        s=S[d['stencil']];short=s['stencil_id'].split('.')[-1]
        what=names.get(short,s['name'])
        facts=sorted(set(d['attributes'])-{'deployment','platform'})
        d['decision']='attribute' if facts else 'stencil'
        d['reason']=what+' · '+(' / '.join(facets[k][1] for k in facts) if facts else roles.get(s['stencil_id'],['',s['name']])[1])
    shorts={i.split('.')[-1]:i for i in S}
    for i,s in S.items():
        short=i.split('.')[-1];s['name']=names.get(short,s['name'])
        if i in roles:a,z=roles[i]
        else:
            # Newly supplied KB functions keep their own definition on replay.
            record=E[s['role_sources'][0]];a=record['name'];z=excerpt(record)
        s['input']=a;s['output']=z
    for i,s in S.items():
        short=i.split('.')[-1];a,z=s['input'],s['output']
        kind=s['dfd_type'];p=s['parents']
        meaning=f'{a} → {z}'
        if s['level']=='generic':why='Use the basic DFD symbol directly.'
        elif kind=='PROCESS' and p:why='Part of '+', '.join(S[j]['name'] for j in p)+f'. The function produces {z}.'
        elif kind=='PROCESS':why=f'This system processes {a} and produces {z}.'
        elif kind=='EXTERNAL ENTITY':why=f'The participant is outside the modeled scope. Its interface provides {z}.'
        elif kind=='DATA STORE':why=f'Records are retained for later use. The store provides {z}.'
        else:why=f'This flow carries {a}. Choose the path and medium separately.'
        peer=shorts.get(near.get(short))
        if not peer:
            peers=[j for j,t in S.items() if j!=i and t['dfd_type']==kind and t['level']==s['level'] and set(p)&set(t['parents'])]
            if peers:
                def overlap(j):
                    return len(words(i)&words(j))+len(set(z.split())&set(S[j]['output'].split()))
                peer=max(sorted(peers),key=overlap)
        s['comparison_stencil']=peer if short not in contrast else None
        diff=contrast.get(short) or (f"{S[peer]['name']} produces {S[peer]['output']}. This role produces {z}." if peer else f'Select this role for {z}.')
        ids=s['role_sources'] or s['source_objects']
        if not any(E[k]['definition'] for k in ids):
            more=[x for c in S.values() if i in c['parents'] for x in c['role_sources'] if E[x]['definition']]
            ids=more or ids
        oid=ref(E,ids,s['name']+' '+short)
        preferred={'communications':'SPARTA:SD-0.0_1.0_1.0_15.0','networking':'D3FEND:Network',
            'ground_station_as_a_service':'AEROGND:GF:Access Scheduling Interface/Scheduling API Access',
            'exchange':'D3FEND:DigitalMessage','command':'D3FEND:Command','telemetry':'SPARTA:SD-0.0_1.0_1.0_5.0',
            'time_synchronization':'AEROGND:GF:Engineering Operations/Time Synchronization Services',
            'management_request':'D3FEND:OTDeviceManagementMessage','maintenance_request':'AEROGND:GF:Engineering Operations/Patch and Update Management',
            'peer_vehicle':'SPARTA:SD-0.0_2.0_8.0','service_provider':'D3FEND:ServiceProvider',
            'partner_service':'AEROGND:GF:External Connectivity Services/Mission Partner Integration',
            'actuator_command':'D3FEND:Actuator','sensor_observation':'D3FEND:Sensor','measurement_source':'D3FEND:Sensor',
            'store_access':'ATTACK:T1005','data_storage':'D3FEND:Storage','thrust_actuation':'SPARTA:SD-0.0_1.0_9.0_2.0_2.0_2.0',
            'actuation':'SPARTA:SD-0.0_1.0_9.0_2.0_2.0','sensing':'D3FEND:Sensor',
            'transmission_and_reception':'D3FEND:Transceiver','command_execution':'SPARTA:SD-0.0_1.0_1.0_4.0'}
        if preferred.get(short) in E and E[preferred[short]]['definition']:oid=preferred[short]
        s['source_objects']=sorted(set(s['source_objects']+[oid]))
        s.update(description=meaning,placement=why,distinction=diff,basis=dict(id=oid,text=excerpt(E[oid]),
            kind='Direct source' if oid in s['role_sources'] else 'Derived from related objects'))
        s['property_info']={k:dict(group=facets[k][0],meaning=facets[k][1]) for k in s['attributes']}
    threats(H,S,E)
    return upgrade

# Taxonomy of observable risk scenarios. Dimensions of a single mechanism stay in the branch.
# Only group variants that share the same effect, interaction and evidentiary scope.
causes={
    'jams': ('Loss of availability', 'Reception interference', 'Interference can prevent the receiver from recovering a usable signal.'),
    'impairs': ('Loss of availability', 'Function disruption', 'Disruption of the input or processing path can prevent the component from performing its function.'),
    'spoofs': ('Deception and impersonation', 'False signal acceptance', 'A receiver may treat a fabricated observation or message as genuine.'),
    'modifies': ('Loss of integrity', 'Unauthorized modification', 'A write operation may change existing data or behavior without authorization.'),
    'creates': ('Loss of integrity', 'Unauthorized creation', 'A new record or resource may be created without permission.'),
    'deletes': ('Loss of availability', 'Unauthorized deletion', 'A request may remove stored information without authorization.'),
    'reads': ('Information disclosure', 'Content disclosure', 'Data can reach a reader without an authorization check.'),
    'accesses': ('Information disclosure', 'Content disclosure', 'Data can reach a reader without an authorization check.'),
    'enumerates': ('Information disclosure', 'Resource enumeration', 'A requester may discover which objects exist without permission to list them.'),
    'abuses': ('Loss of availability', 'Log capacity exhaustion', 'New entries may exhaust log capacity or overwrite records needed for investigation.'),
}
scenarios="""Deception and impersonation|Command injection|The recipient may act on a command from an unverified sender.|Command Injection
Deception and impersonation|On-path interception|An intermediary may intercept messages while both endpoints believe they are communicating directly.|Person-In-The-Middle
Deception and impersonation|Live relay|Forwarding a live signal to a different location can defeat assumptions about distance or proximity.|Relay Attack
Deception and impersonation|Message replay|A previously valid message may trigger a repeated operation.|Replay
Authentication and authorization failures|Single-account password guessing|Repeated password attempts against one account may succeed when attempts are unlimited.|Password Guessing
Authentication and authorization failures|Password spraying|A small set of passwords may be tried across many accounts without effective limits.|Password Spraying
Loss of availability|Reception interference|Interference can prevent the receiver from recovering a usable signal.|Telemetry interference
Loss of integrity|Parameter tampering|An unapproved parameter change may alter subsystem behavior.|Parameter modification
Information disclosure|Traffic interception|An observer on this path may obtain the contents of the exchange.|Interception across
Authentication and authorization failures|Missing command authorization|An identified sender may issue a command beyond its assigned privileges.|Unauthorized command acceptance
Deception and impersonation|Sender impersonation|The receiver may accept traffic from a transmitter posing as a trusted sender.|Unverified ground transmitter
Authentication and authorization failures|Reduced recovery checks|A command rejected in normal operation may be accepted during recovery.|Reduced checks
Loss of integrity|Update image tampering|A modified software or firmware image may be installed without adequate verification.|Unverified onboard software update;Unverified UAV firmware delivery
Loss of integrity|Boot image tampering|Unverified code may run before the operating system starts.|Unverified pre-OS
Authentication and authorization failures|Cross-tenant access|A customer may act on resources assigned to another tenant.|Excessive partner
Authentication and authorization failures|Cross-zone credential reuse|Credentials accepted across a trust boundary can extend access into another zone.|Credential reuse
Authentication and authorization failures|External session abuse|An external session may retain access after entering a more restricted zone.|External remote
Authentication and authorization failures|Partner access abuse|Shared credentials may extend remote access beyond a partner’s intended scope.|Third-party remote
Authentication and authorization failures|Remote login abuse|A remote login may retain access without renewed verification.|Unrestricted remote
Loss of integrity|Missing input validation|A handler may accept data outside the expected format or range.|Unvalidated public
Loss of availability|Resource exhaustion|Unbounded requests or workloads may consume resources needed for normal operation.|Unrestricted public;Unrestricted repeated;Unrestricted UAV command;Unbounded battery
Information disclosure|Traffic interception|An observer on this path may obtain the contents of the exchange.|Interception of unencrypted;Capture of unencrypted
Deception and impersonation|Sender impersonation|The receiver may accept traffic from a transmitter posing as a trusted sender.|Unauthenticated UAV peer
Loss of availability|Reception interference|Interference can prevent the receiver from recovering a usable signal.|Radio interference;Interference at a subscriber;ADS-B reception
Deception and impersonation|Command injection|The recipient may act on a command from an unverified sender.|Unverified inter-vehicle
Loss of integrity|Managed resource tampering|An unchecked management request may change a protected resource.|Unauthorized change to
Loss of integrity|Cloud instance lifecycle abuse|A management operation may change the state of a cloud instance without permission.|Unauthorized cloud
Deception and impersonation|False time reference|The local clock may follow a false reference and lose synchronization.|False time
Loss of integrity|Industrial control tampering|The controller may accept unauthorized parameter writes or mode changes.|Unauthorized firmware;Unauthorized operating;Unauthorized logic;Unverified industrial command
Deception and impersonation|Forged identification broadcast|A false broadcast may be accepted as the identity or position of a real vehicle.|Unverified identification
Loss of availability|Actuator signal interference|Interference can alter or interrupt a drive signal before it reaches the actuator.|Actuator signal
Deception and impersonation|Forged actuator instruction|An actuator may follow a set point that the controller did not issue.|Unverified actuator
Loss of integrity|Measurement distortion|A disturbed physical input may produce misleading measurements.|Interference with sensor
Loss of integrity|Unchecked measurements|A control decision may use an implausible sensor value.|Unvalidated sensor
Information disclosure|Uncontrolled disclosure|Information may leave its intended audience without a release decision.|Unauthorized release;Ground station data
Deception and impersonation|Forged route advertisement|A router may select a path based on false routing information.|Unverified route
Deception and impersonation|Routing identity impersonation|A routing identity may be presented by a different sender.|Unbound routing
Deception and impersonation|Neighbor impersonation|A node posing as a legitimate neighbor may be allowed to advertise routes.|Unverified routing
Loss of availability|Loss of connectivity|Traffic can lose its only usable route.|Packet loss
Loss of availability|Wireless disconnection|Unprotected management traffic can interrupt the wireless association.|Forced disconnection
Loss of integrity|Query manipulation|Untrusted data may alter the structure of a database query.|Untrusted input
Loss of integrity|Missing length checks|An application may process input beyond its expected size.|Unchecked length
Authentication and authorization failures|Excessive OS privileges|A connected user may invoke operating system services beyond their assigned permissions.|Unrestricted onboard
Loss of availability|Service interruption|An unauthorized stop or restart may interrupt normal processing.|Unrestricted controller;Unrestricted service
Deception and impersonation|False process reporting|An operator may see a fabricated account of industrial process state.|Unverified industrial reporting
Loss of integrity|Missing input validation|A handler may accept data outside the expected format or range.|Unvalidated UAV
Loss of availability|Loss of recovery path|A failed control component may leave the operator without a working alternative.|Loss of control
Information disclosure|Credential exposure|A receiving process can obtain an unprotected password.|Readable ground"""

def threats(pool,S,E):
    for line in scenarios.splitlines():
        family,mode,meaning,terms=line.split('|')
        for term in terms.split(';'):causes[term]=(family,mode,meaning)
    grouped={}
    for key,h in list(pool.items()):
        b=h['conditions'][0]
        action=h['action']
        if h['name']=='Password Guessing':
            for branch in h['conditions']:branch['attributes']['account_count']='single'
        if action in ('Unauthenticated UAV peer','Unauthorized command acceptance','Unverified ground transmitter'):
            sig=action,tuple(h['source_ttp_ids'])
            if sig in grouped:
                main=grouped[sig]
                for k in ('conditions','evidence','additional_evidence'):
                    for v in h.get(k,[]):
                        if v not in main.setdefault(k,[]):main[k].append(v)
                del pool[key];continue
            grouped[sig]=h
            h['name']=action
    for h in pool.values():
        name=h['name'];action=h['action']
        term=next((k for k in sorted(causes,key=len,reverse=True) if name.startswith(k)),action)
        family,mechanism,meaning=causes[term]
        h.update(family=family,mechanism=mechanism)
        subject=name.split(' · ')[0]
        for old,new in (('Navigation signal','Navigation reference'),('Receiving Commands','Command acceptance'),(' · Actuation',' · Actuator drive')):
            name=name.replace(old,new)
        if ' · ' in name:
            targets={b['stencil_id'] for b in h['conditions']}
            if len(targets)==1 and not next(iter(targets)).startswith('F.'):name=subject+' · '+S[next(iter(targets))]['name']
        h['name']=name
        roles=sorted(set(b['anchor_role'] for b in h['conditions']))
        endpoints=sorted({b['stencil_id'] for b in h['conditions']})
        focus=', '.join(S[i]['name'] for i in endpoints) if len(endpoints)<4 else 'shared communication path'
        which=' / '.join({'target':'recipient','source':'sender','flow':'flow'}[r] for r in roles)
        anchors=sorted(set(r['asset'] for r in h['evidence']))
        oid=ref(E,h['source_ttp_ids'],subject)
        asset=ref(E,anchors,subject)
        h['basis']=dict(id=oid,text=excerpt(E[oid]),asset=asset,assetText=excerpt(E[asset]))
        action_target=E[asset]['name'].split(':')[0].strip()
        h['description']=(action_target+' · ' if action in ('accesses','modifies','reads','creates','deletes','enumerates') else '')+meaning
        h['placement']=family+' · '+mechanism+' · '+which+' ('+focus+')'
        h['distinction']=subject+' · '+which+' · '+action_target
    for h in pool.values():
        def keyset(x):return {b['stencil_id'] for b in x['conditions']}
        def score(x):
            return (int(x['mechanism']==h['mechanism'])+int(bool(keyset(x)&keyset(h))),len(words(x['name'])&words(h['name'])),int(x['family']==h['family']))
        candidates=[x for x in pool.values() if x!=h and (x['family']==h['family'] or keyset(x)&keyset(h))]
        def sortkey(x):
            same_action=x['mechanism']==h['mechanism']
            common_terms=len(words(x['name'])&words(h['name']))
            return (int(bool(keyset(x)&keyset(h)))+int(same_action),common_terms,int(x['family']==h['family']),int(same_action))
        if candidates:
            adjacent=max(sorted(candidates,key=lambda x:x['name']),key=sortkey)
            h['compare_with']=dict(id=adjacent['threat_id'],name=adjacent['name'],mechanism=adjacent['mechanism'],object=adjacent['basis']['asset'])
            other=adjacent['name']
            if h['mechanism']!=adjacent['mechanism']:
                h['distinction']=f"This scenario involves {h['mechanism']}. {other} involves {adjacent['mechanism']}."
            else:
                h['distinction']=f"Compare {h['name']} with {other}. The same mechanism affects different assets or paths."
            a=h['basis']['id'];z=adjacent['basis']['id']
            if a!=z:
                h['distinction']+=' '+E[a]['name'].split(':')[0]+' ↔ '+E[z]['name'].split(':')[0]
            special={
                'Password Guessing':'Many passwords are tried on one account. Spraying distributes attempts across accounts.',
                'Password Spraying':'A small set of passwords is tried across multiple accounts.',
                'Unauthorized command acceptance':'An authenticated sender may lack permission for this command.',
                'Unverified ground transmitter':'The identity of the transmitting station has not been established.',
                'Relay Attack':'A live signal is forwarded to extend its reach or bypass a proximity check.',
                'Replay Attack':'A previously recorded message is reused at a later time.',
                'Command Injection':'The operation introduces a control instruction into an existing exchange.',
                'Reduced checks during recovery':'The check changes specifically when the system enters recovery.'}
            if h['name'] in special:h['distinction']=special[h['name']]
            elif h['mechanism']==adjacent['mechanism']:
                def differentiator(v):
                    choices=[]
                    for br in v['conditions']:
                        facts=br['attributes']|br['graph'].get('flow_attrs',{})
                        for k in ('managed_resource','data_class','industrial_operation','account_count','identity_scope','backend','configuration_kind','storage_medium','credential_kind','stored_content','log_kind','firmware_target','representation','radio_network','path','platform'):
                            if k in facts:
                                label=facets[k][1]+' · '+facts[k].replace('_',' ')
                                if label not in choices:choices.append(label)
                    return choices
                def distinct(x,y):
                    a,b=differentiator(x),differentiator(y)
                    targets={c['stencil_id'] for c in x['conditions']}
                    role=S[next(iter(targets))]['name'] if len(targets)==1 else x['name'].split(' · ')[0]
                    diff=[c for c in a if c not in b]
                    if diff:return role+' / '+', '.join(diff[:2])
                    if set(a)<set(b):return role+' / behavior common to the specific variants'
                    return role+' / '+E[x['basis']['asset']]['name'].split(':')[0]
                left=distinct(h,adjacent);right=distinct(adjacent,h)
                if left!=right:h['distinction']=f'This scenario concerns {left}. {other} concerns {right}.'
            if h['name'].startswith('Parameter modification'):
                target=S[h['conditions'][0]['stencil_id']]
                h['description']='A change to the settings may affect '+target['output']+'.'
            if h['action'].startswith('Unauthorized change to '):
                res=h['conditions'][0]['graph']['flow_attrs']['managed_resource']
                h['description']='Resource affected by this unauthorized change: '+res.replace('_',' ')+'. '+h['description']

