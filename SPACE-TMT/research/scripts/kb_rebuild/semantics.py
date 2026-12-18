"""Semantic contracts for the DFD vocabulary. Only local rules and KB records."""
from pathlib import Path
from collections import defaultdict
import re
def read(name):
    return Path(__file__).with_name(name+'.ko.txt').read_text(encoding='utf8').splitlines()
roles={line.split(' ',1)[0]:line.split(' ',1)[1].split('|') for line in read('roles') if line}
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
'attitude_control':'자세 추정은 현재 방향을 구하고, 제어는 목표와의 차이로 필요한 회전량을 계산한다. 장치별 전류·회전수는 구동 단계에서 정한다.',
'attitude_determination':'위치 결정의 결과는 좌표다. 이 기능의 결과는 기준 좌표계에 대한 기체 방향이다.',
'actuation':'자세 제어가 요구한 토크를 받아 휠 속도나 자기토커 구동값으로 옮긴다. 추진기 분사 명령은 추력 구동으로 모델링한다.',
'thrust_actuation':'추진기 밸브·분사 명령과 피드백이 인터페이스다. 같은 자세 변경 목적이라도 휠 회전수 지시는 구동 장치 쪽에 둔다.',
'position_determination':'GNSS 수신은 측정값을 공급한다. 위치 결정은 관측을 모아 현재 좌표를 추정한다.',
'sensor_fusion':'목적은 복수 관측의 결합이다. 특정 방향이나 좌표 계산이 외부 출력으로 따로 보일 때만 그 계산을 분리한다.',
'sensing':'센서가 물리량을 신호로 바꾼다. 시간 정렬과 표본 수집은 데이터 수집 기능의 책임이다.',
'proximity_sensing':'도킹 상대까지의 거리·접촉을 관측한다. 접근 유도는 이 관측을 사용해 다음 움직임을 계산한다.',
'approach_guidance':'접촉 전의 상대 운동을 계산한다. 접촉 후 래치 체결 여부는 포획·결합에서 결정한다.',
'capture_and_latching':'기계적 결합을 확인하는 단계다. 접근 속도와 방향 계산은 접근 유도의 책임이다.',
'authorization':'허용 여부를 결정한다. 요청을 실제 통과·차단하는 단계가 접근 집행이다.',
'authentication':'신원을 증명한다. 검증된 주체의 작업 권한은 인가 단계에서 판정한다.',
'access_control':'인가 결과에 따라 실제 자원 접근을 차단하거나 통과시킨다.',
'process_control':'현장 I/O를 포함한 제어기의 운전·모드 관리다. 공정 제어량 계산만 별도 프로세스로 보일 때는 제어 로직을 쓴다.',
'control_logic':'제어 법칙을 실행해 값을 계산한다. 제어기 운전 모드 변경과 단자 입출력은 별개다.',
'ground_control':'조종자와 기체 사이의 제어 루프를 담당한다. 임무 계획과 자원 배정은 임무운영센터에 둔다.',
'ground_station':'전파와 프레임의 실제 송수신을 담당한다. 고객 예약·임대 관리는 지상국 서비스에 둔다.',
'ground_station_as_a_service':'고객에게 제공하는 교신 예약과 중계가 경계다. 안테나 추적·신호 처리는 지상국에 둔다.',
'command':'수신 프로세스가 수행할 작업을 지시한다. 구동기에 직접 주는 설정점과 상태를 보고하는 원격측정을 구별한다.',
'telemetry':'기체가 보고하는 상태다. 센서에 들어오는 물리적 관측이나 외부 배포용 임무 산출물과 구별한다.',
'management_request':'특정 자원과 관리 연산이 식별되는 요청이다. 정비용 채널이라는 사실만으로 일반 제어 명령을 관리 요청으로 바꾸지 않는다.',
'session':'접속의 유지와 재인증이 분석 대상일 때 쓴다. 개별 로그인 증명은 인증 요청에서 다룬다.',
'store_access':'저장소가 한쪽 끝점이며 읽기는 저장소에서, 쓰기는 프로세스에서 출발한다. 질의는 데이터베이스 서비스가 해석한다.',
'database_query':'질의를 해석하는 서비스로 보낸다. 지속 저장소의 읽기·쓰기 동작과 구분한다.',
'identity_records':'누구의 계정인가를 저장한다. 그 주체의 신원을 증명할 비밀은 자격증명 저장소에 둔다.',
'credential_storage':'신원 증명에 쓰는 비밀이나 인증 자료를 보관한다. 파일이라는 표현 형식보다 내용의 목적이 우선한다.',
'repository':'파일·볼륨 자체가 분석 대상인 경우다. 설정·인증·로그처럼 보존 목적을 알면 전용 역할을 쓴다.',
'trust_domain':'포함 여부가 달라지는 흐름만 경계를 통과한다. 시스템을 분해한 영역 자체는 신뢰경계가 아니다.',
'exchange':'세부 목적을 모를 때 쓰는 기본 화살표다. 전송 매체나 방향으로 정보의 종류를 추정하지 않는다.',
'data_storage':'저장 목적을 모를 때 쓰는 기본 저장소다. 목적이 확인되면 그 목적에 맞는 역할을 선택한다.'}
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
        d['reason']=what+' · '+(' / '.join(facets[k][1] for k in facts) if facts else roles.get(short,['',s['name']])[1])
    shorts={i.split('.')[-1]:i for i in S}
    for i,s in S.items():
        short=i.split('.')[-1];s['name']=names.get(short,s['name'])
        if short in roles:a,z=roles[short]
        else:
            # Newly supplied KB functions keep their own definition on replay.
            record=E[s['role_sources'][0]];a=record['name'];z=excerpt(record)
        s['input']=a;s['output']=z
    for i,s in S.items():
        short=i.split('.')[-1];a,z=s['input'],s['output']
        kind=s['dfd_type'];p=s['parents']
        meaning={'PROCESS':f'{a} → {z}','DATA STORE':f'{a} 보존 · {z}','DATA FLOW':f'{a} 전달 · {z}',
                 'EXTERNAL ENTITY':f'{a} · {z}','TRUST BOUNDARY':f'{a} · {z}'}[kind]
        if s['level']=='generic':why='DFD 기본 기호로 직접 사용한다. 별도의 분류 단계를 추가하지 않는다.'
        elif kind=='PROCESS' and p:why=' / '.join(S[j]['name'] for j in p)+f'의 내부 처리다. 이 단계를 분리해 그릴 때 경계 밖으로 나가는 결과는 「{z}」이다.'
        elif kind=='PROCESS':why=f'시스템의 입력 범위는 「{a}」이고, 외부에 제공하는 결과는 「{z}」이다.'
        elif kind=='EXTERNAL ENTITY':why='분석 범위 밖에 있는 참여자다. 외부 인터페이스의 역할은 「'+z+'」이다.'
        elif kind=='DATA STORE':why='기록 후 다시 참조하는 목적이 「'+z+'」인 저장 대상이다.'
        else:why='흐름에서 주고받는 내용이 「'+a+'」이다. 매체와 경로는 별도로 선택한다.'
        peer=shorts.get(near.get(short))
        if not peer:
            peers=[j for j,t in S.items() if j!=i and t['dfd_type']==kind and t['level']==s['level'] and set(p)&set(t['parents'])]
            if peers:
                def overlap(j):
                    return len(words(i)&words(j))+len(set(z.split())&set(S[j]['output'].split()))
                peer=max(sorted(peers),key=overlap)
        diff=contrast.get(short) or (f"{S[peer]['name']}의 결과는 「{S[peer]['output']}」이다. 이 역할의 판별 기준은 「{z}」이다." if peer else f'선택 기준은 「{z}」이다.')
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
            kind='직접 연결' if oid in s['role_sources'] else '관련 객체로부터 도출'))
        s['property_info']={k:dict(group=facets[k][0],meaning=facets[k][1]) for k in s['attributes']}
    threats(H,S,E)
    return upgrade

# Taxonomy of observable risk scenarios. Dimensions of a single mechanism stay in the branch.
# Only group variants that share the same effect, interaction and evidentiary scope.
causes={
'jams':('가용성 저하','신호 수신 방해','필요한 신호의 수신이 방해되어 정상 정보를 얻지 못할 수 있다.'),
'impairs':('가용성 저하','기능 중단','정상 입력에 응답하거나 처리를 계속하지 못할 수 있다.'),
'spoofs':('기만과 사칭','거짓 신호 수용','수신자가 위조한 관측값이나 메시지를 진짜로 사용할 수 있다.'),
'modifies':('무결성 훼손','기존 상태 변경','기존 내용을 권한 없이 바꿔 이후 동작이나 판단을 왜곡할 수 있다.'),
'creates':('무결성 훼손','새 객체 생성','허가되지 않은 새 객체가 추가되어 이후 작업에 사용될 수 있다.'),
'deletes':('가용성 저하','저장 객체 삭제','저장된 객체가 제거되어 이후 조회나 처리가 불가능해질 수 있다.'),
'reads':('정보 노출','내용 열람','보관된 자료의 내용이 허가받지 않은 주체에게 전달될 수 있다.'),
'accesses':('정보 노출','내용 열람','접근 권한을 확인하지 않은 자료가 외부 프로세스에 전달될 수 있다.'),
'enumerates':('정보 노출','목록 조회','항목의 본문을 읽지 않고도 존재와 식별자를 알아낼 수 있다.'),
'abuses':('가용성 저하','기록 공간 소진','로그를 계속 추가하면 오래된 증거가 밀려나 사라질 수 있다.')}
scenarios="""기만과 사칭|명령 삽입|송신자를 확인하지 못한 명령이 정상 제어 지시로 전달될 수 있다.|Command Injection
기만과 사칭|통신 중간자 개입|두 끝점이 서로 직접 통신한다고 믿는 동안 중간자가 양쪽 통신을 가로챌 수 있다.|Person-In-The-Middle
기만과 사칭|실시간 중계|수신 신호를 다른 위치로 즉시 중계해 통신 거리나 근접성에 관한 가정을 무너뜨릴 수 있다.|Relay Attack
기만과 사칭|기록 메시지 재사용|과거의 유효한 메시지를 다시 보내 중복 작업이 수행될 수 있다.|Replay
인증·인가 실패|단일 계정 추측|같은 계정에 서로 다른 암호를 반복해 볼 수 있다.|Password Guessing
인증·인가 실패|다중 계정 추측|같은 소수의 암호를 여러 계정에 분산해 시도할 수 있다.|Password Spraying
가용성 저하|신호 수신 방해|원격측정 신호를 수신하지 못해 지상에서 기체 상태를 확인할 수 없게 된다.|Telemetry interference
무결성 훼손|설정값 변경|설정 변경 경로를 통해 운용 파라미터가 바뀌어 해당 계통의 동작이 달라질 수 있다.|Parameter modification
정보 노출|통신 내용 가로채기|협력기관과 교환하는 임무 자료가 조직 간 전송 중 노출될 수 있다.|Interception across
인증·인가 실패|명령 권한 누락|발신자가 확인되어도 해당 명령의 실행 권한을 따로 확인하지 않으면 부당한 명령을 수락할 수 있다.|Unauthorized command acceptance
기만과 사칭|송신자 사칭|지상 송신자의 신원을 확인하지 못해 가짜 지상국의 명령을 수신할 수 있다.|Unverified ground transmitter
인증·인가 실패|비상 절차의 검증 축소|복구 중 완화된 검사를 통해 정상 운용에서 거부할 명령이 수락될 수 있다.|Reduced checks
무결성 훼손|배포 이미지 위변조|이미지의 출처와 무결성을 확인하지 않으면 변조된 패키지가 설치될 수 있다.|Unverified onboard software update;Unverified UAV firmware delivery
무결성 훼손|부팅 이미지 위변조|실행 전 이미지 검증이 없으면 변조된 코드에 제어권이 넘어갈 수 있다.|Unverified pre-OS
인증·인가 실패|고객 간 권한 침범|고객별 권한을 분리하지 않은 예약 API가 다른 고객의 교신 일정을 변경할 수 있다.|Excessive partner
인증·인가 실패|구역 간 자격증명 재사용|한 신뢰 구역에서 확보한 인증 자료를 다른 구역의 세션에서 다시 사용할 수 있다.|Credential reuse
인증·인가 실패|외부 세션 악용|외부에서 접근할 수 있는 원격 서비스에서 재인증 없이 세션을 이어갈 수 있다.|External remote
인증·인가 실패|협력기관 접근 악용|공유 인증 자료가 협력기관 경계를 넘어 원격 접근에 쓰일 수 있다.|Third-party remote
인증·인가 실패|원격 로그인 악용|재인증이 없는 원격 로그인에서 공유 자격증명이 다른 주체에게 이용될 수 있다.|Unrestricted remote
무결성 훼손|입력 검증 누락|공개 서비스가 외부 입력을 검사하지 않은 채 처리에 사용할 수 있다.|Unvalidated public
가용성 저하|처리 자원 소진|요청 횟수나 작업량이 제한되지 않아 정상 처리에 필요한 자원이 부족해질 수 있다.|Unrestricted public;Unrestricted repeated;Unrestricted UAV command;Unbounded battery
정보 노출|통신 내용 가로채기|보호되지 않은 통신 내용을 전송 구간에서 읽을 수 있다.|Interception of unencrypted;Capture of unencrypted
기만과 사칭|송신자 사칭|상대의 신원을 확인하지 못해 다른 장치가 정상 통신 상대처럼 행동할 수 있다.|Unauthenticated UAV peer
가용성 저하|신호 수신 방해|무선 채널의 간섭이 정상 수신을 방해할 수 있다.|Radio interference;Interference at a subscriber;ADS-B reception
기만과 사칭|명령 삽입|다른 기체의 발신 여부가 검증되지 않은 명령이 기체 사이에서 수락될 수 있다.|Unverified inter-vehicle
무결성 훼손|관리 자원 변경|관리 요청의 권한을 검사하지 않아 해당 자원의 값이 임의로 변경될 수 있다.|Unauthorized change to
무결성 훼손|클라우드 수명주기 변경|인가되지 않은 관리 작업이 클라우드 인스턴스의 생성·제거·복원 상태를 바꿀 수 있다.|Unauthorized cloud
기만과 사칭|거짓 시각 수용|검증되지 않은 기준 시각으로 로컬 시계가 보정될 수 있다.|False time
무결성 훼손|공정 제어값 변경|공정 제어기가 권한을 확인하지 않은 쓰기나 모드 변경 지시를 처리할 수 있다.|Unauthorized firmware;Unauthorized operating;Unauthorized logic;Unverified industrial command
기만과 사칭|식별 방송 위조|방송 출처가 확인되지 않아 타 기체의 식별·위치로 잘못 인식할 수 있다.|Unverified identification
가용성 저하|구동 신호 방해|차폐가 없는 제어선에 간섭이 들어와 구동기가 정상 설정점을 받지 못할 수 있다.|Actuator signal
기만과 사칭|구동 지시 위조|송신 제어기를 검증하지 않아 가짜 설정점이 실제 구동으로 이어질 수 있다.|Unverified actuator
무결성 훼손|물리 측정 왜곡|센서가 외부 자극을 실제 환경 변화로 해석해 잘못된 값을 보낼 수 있다.|Interference with sensor
무결성 훼손|측정값 검증 누락|물리적으로 타당한지 확인하지 않은 관측이 후속 계산에 반영될 수 있다.|Unvalidated sensor
정보 노출|외부 공개 통제 누락|자료를 내보내는 쪽에서 권한을 확인하지 않아 정보가 신뢰 영역 밖으로 전달될 수 있다.|Unauthorized release;Ground station data
기만과 사칭|경로 광고 위조|경로의 정당성이 확인되지 않아 허위 경로가 선택될 수 있다.|Unverified route
기만과 사칭|라우팅 신원 사칭|라우팅 식별자를 실제 송신자와 결속하지 않아 다른 노드로 가장할 수 있다.|Unbound routing
기만과 사칭|이웃 노드 사칭|인접 관계를 검증하지 않아 정상 이웃으로 가장한 노드의 광고를 받을 수 있다.|Unverified routing
가용성 저하|경로 단절|유일한 전달 경로가 잘못 선택되면 우회하지 못하고 패킷이 손실될 수 있다.|Packet loss
가용성 저하|무선 연결 해제|보호되지 않는 무선 관리 프레임으로 연결이 끊길 수 있다.|Forced disconnection
무결성 훼손|질의 구조 변경|외부 입력이 질의문에 직접 이어져 데이터 대신 질의 명령으로 해석될 수 있다.|Untrusted input
무결성 훼손|입력 크기 검사 누락|입력 크기 검사가 없어 예상 범위를 넘는 내용을 처리할 수 있다.|Unchecked length
인증·인가 실패|운영체제 권한 통제 누락|접속한 사용자가 허가 범위를 넘는 운영체제 서비스를 이용할 수 있다.|Unrestricted onboard
가용성 저하|서비스 중단|권한 없는 정지·재시작 지시로 정상적인 처리가 끊길 수 있다.|Unrestricted controller;Unrestricted service
기만과 사칭|공정 보고 위조|위조된 현장 경보나 상태가 운전원에게 전달될 수 있다.|Unverified industrial reporting
무결성 훼손|입력 검증 누락|비행 소프트웨어가 형식과 내용을 확인하지 않은 명령을 처리할 수 있다.|Unvalidated UAV
가용성 저하|복구 경로 상실|지상 제어 애플리케이션이 중단되면 단일 경로에 의존하던 조종 명령이 끊길 수 있다.|Loss of control
정보 노출|인증 자료 열람|보호되지 않은 암호가 지상 제어 프로세스로 읽혀 노출될 수 있다.|Readable ground"""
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
        focus=', '.join(S[i]['name'] for i in endpoints) if len(endpoints)<4 else '여러 전송 내용에 공통인 통신 구간'
        which=' / '.join({'target':'수신자','source':'송신자','flow':'흐름 자체'}[r] for r in roles)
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
                h['distinction']=f"이 위협은 {h['mechanism']}에 해당한다. {other}에서는 {adjacent['mechanism']}이 발생한다."
            else:
                h['distinction']=f"{h['name']} ↔ {other} · {h['mechanism']}이 발생하는 대상이나 통신 구간이 다르다."
            a=h['basis']['id'];z=adjacent['basis']['id']
            if a!=z:
                h['distinction']+=' '+E[a]['name'].split(':')[0]+' ↔ '+E[z]['name'].split(':')[0]
            special={'Password Guessing':'한 계정에 여러 암호를 시도한다. 여러 계정에 같은 암호를 시도하는 Password Spraying과 대상 분포가 다르다.',
            'Password Spraying':'여러 계정에 소수의 공통 암호를 시도한다. 한 계정에 집중하는 추측과 구별한다.',
            'Unauthorized command acceptance':'검증된 발신자라도 해당 명령을 실행할 권한이 없을 수 있다. 발신자 사칭과 실행 권한 누락은 별개다.',
            'Unverified ground transmitter':'발신 지상국의 신원 자체가 문제다. 인증된 지상국이 권한을 넘긴 경우는 명령 인가 문제다.',
            'Relay Attack':'수신한 신호를 실시간으로 전달해 거리를 연장한다. 과거 메시지를 나중에 다시 쓰는 재전송과 구별한다.',
            'Replay Attack':'기록해 둔 과거 메시지를 재사용한다. 실시간 신호 중계와 시간 관계가 다르다.',
            'Command Injection':'제어 명령을 끼워 넣는 것이 핵심이다. 통신 주체의 신원만 가장한 경우와 구분한다.',
            'Reduced checks during recovery':'복구 상태에서만 달라지는 검사 수준에 근거한다.'}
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
                    if set(a)<set(b):return role+' / 세부 변형에 공통인 상위 행위'
                    return role+' / '+E[x['basis']['asset']]['name'].split(':')[0]
                left=distinct(h,adjacent);right=distinct(adjacent,h)
                if left!=right:h['distinction']='판별 대상은 '+left+'이다. '+other+'의 판별 대상은 '+right+'이다.'
            if h['name'].startswith('Parameter modification'):
                target=S[h['conditions'][0]['stencil_id']]
                h['description']='변경된 설정값이 「'+target['output']+'」에 영향을 미칠 수 있다.'
            if h['action'].startswith('Unauthorized change to '):
                res=h['conditions'][0]['graph']['flow_attrs']['managed_resource']
                h['description']='권한 없는 변경의 대상은 '+res.replace('_',' ')+'이다. '+h['description']

