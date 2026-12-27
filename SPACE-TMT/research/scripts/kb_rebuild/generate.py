"""Deterministic DFD vocabulary and applicability compiler. Only normalized KB data is readable."""
from collections import Counter, defaultdict
from pathlib import Path
from functools import cache
import hashlib, json, re, sys
ROOT=Path(__file__).resolve().parents[2]/'outputs'/'kb_rebuild'
SRC=ROOT/'input.json'
run=sys.argv[1]
assert re.fullmatch(r'(?:current|r[0-9]+)',run)
dest=ROOT/run
dest.mkdir(exist_ok=True)
if (dest/'input.json').is_file():SRC=dest/'input.json'
def guard(event,args):
    if event=='open':
        f,mode,flags=args
        if not isinstance(f,(str,bytes)):raise PermissionError(f)
        path=Path(f).resolve()
        if path==SRC and mode=='r':return
        if path.parent==dest and mode=='w':return
        raise PermissionError(f)
import runpy
compile_schema=runpy.run_path(str(Path(__file__).with_name('taxonomy.py')))['compile_schema']
semantics=runpy.run_path(str(Path(__file__).with_name('semantics.py')))
sys.addaudithook(guard)
raw=SRC.read_text(encoding='utf8')
data=json.loads(raw)
E,L=data['objects'],data['edges']
def dump(name,v):
    (dest/(name+'.json')).write_text(json.dumps(v,ensure_ascii=False,sort_keys=True,indent=1)+'\n',encoding='utf8')
def slug(v):return re.sub('[^a-z0-9]+','_',v.lower()).strip('_')
def name(i):return E[i]['name'].split(':')[0].strip()
def base(s):return re.sub(r'\s*\([^()]*\)','',s).strip()
def active(i):return E[i]['status'] not in ('deprecated','revoked','not found','obsolete')
A={i for i in E if E[i]['type']=='asset'}
T={i for i in E if E[i]['type']=='TTP'}
P=defaultdict(set)
for a,b in data['parents']:P[a].add(b)
def lineage(i):
    seen=set(); q=[i]
    while q:
        k=q.pop()
        if k not in seen:seen.add(k);q.extend(P[k])
    return {name(k).lower() for k in seen}
# Grammar: kind, system role, functional role or "-", matching designations,
# optional discriminating property. '*' retains the source role as a child.
grammar=r"""
P|Sensors and actuators|Data acquisition|data acquisition agent$|implementation=software
P|Networking|Traffic filtering|web application firewall$|filter_scope=web_application
P|Networking|Traffic filtering|application layer firewall$|filter_scope=application_layer
P|Networking|Routing|wireless router$|access_point=present
P|Networking|Wireless access|wireless access point$
P|Networking|Proxy forwarding|(?:forward |reverse )?proxy server$|proxy_type
P|Communications|Signal conversion|(?:optical |radio |dial.up )?modem$|modem_type
P|Industrial control|Controller|ot controller$|controller_type
P|Industrial control|Human machine interface|hmi application$
P|Access management|Authentication|authentication service application$|service_kind
P|Computing|DHCP Service|dhcp service application$
P|Computing|Database Service|database service application$
P|Computing|-|(?:aircraft|vehicle) computer$|deployment=vehicle
P|Vehicle|-|vehicle$
P|Access management|Access control|access mediator$
P|Industrial control|Field input and output|ot i/o module$
P|Sensors and actuators|Data acquisition|data acquisition unit$|implementation=hardware
P|Computing|Task scheduling|(?:scheduled job|job scheduler software)$
P|Computing|Asset inventory|asset inventory agent$
P|Computing|Timekeeping|system time application$
P|Computing|Operator interface|user interface$|interface_type=generic
P|Computing|Application execution|(?:application shim|utility software)$|application_kind
P|Computing|Operating system|(?:system service software|system software|hardware driver)$|os_component
P|Computing|-|processor$|processor_type
P|Computing|-|write protect switch$|hardware_write_protect=present
P|Computing|-|(?:display adapter|output device|network interface card|memory protection unit|memory management unit)$|device_role
P|Computing|-|rtsp server$|server_role=rtsp
P|Networking|One-way forwarding|physical data diode$
P|Networking|Mail relay|message transfer agent$
P|Networking|Network reporting|network agent$
P|Networking|-|network node$
P|Command and data handling|Protocol handling|communication protocols$
P|Vehicle|Mechanism deployment|deployable structures$|mechanism_kind=deployable
P|Thermal control|Temperature regulation|electric heaters$|actuation_kind=heater
P|Docking|Capture and latching|docking ports$|interface_kind=docking_port
S|Data storage|Control program|ot control program$
S|Data storage|Configuration|(?:content policy|control flow policy|startup directory|user startup directory|user logon init resource|system configuration init resource|user profile)$|configuration_kind
S|Data storage|Repository|(?:network file resource|network directory resource|web file resource|clipboard|binary large object|digital document|digital multimedia|digital audio visual media|software library|software package|software patch|python package|codec library|system utilization record|digital event record|boot sector|volume boot record|partition table|kernel process table)$|stored_content
S|Data storage|Identity records|digital identity$|account_type=digital_identity
F|Network transfer|Database Query|remote database query$|access_scope=remote
F|Network transfer|Session|(?:remote terminal session|session)$|protocol
F|Network transfer|Message exchange|(?:command|shell command|remote shell command|remote procedure call|user to user message|dns lookup|internet dns lookup|intranet dns lookup)$|transfer_unit
F|Network transfer|-|(?:application layer link|data link link|network link|physical link|transport link|logical link)$|link_type
F|Network transfer|Traffic|network .*streaming resource$|traffic_class
B|Trust domain|-|enclave$
P|Vehicle|-|spacecraft$|platform=satellite
P|Vehicle|-|uav hardware$|platform=UAV
P|Vehicle|-|satellite$|platform=satellite
P|Vehicle|-|spacecraft bus$|vehicle_part=bus
P|Computing|-|radiation hardened obc|radiation_hardening=present
P|Computing|-|reliability and redundancy|redundancy=present
P|Computing|Operating system|(?:cpu allocation|network stack|process isolation|memory allocation|task prioritization|device drivers|fault tolerance|real.time constraints|security hardenings|input/output operations)$|os_capability
P|Computing|Operating system|kernel$|os_component=kernel
P|Computing|Timekeeping|(?:atomic|internal) clocks$|clock_type
P|Attitude determination and control|Timekeeping|timing \(timekeeping\)
P|Command and data handling|Telemetry collection|telemetry \(tlm\)
P|Payload|Telemetry collection|telemetry$
P|Command and data handling|*|redundancy analysis$
P|Cryptographic processing|-|tamper resistance$|tamper_resistance=present
P|Electrical power|-|power storage via|energy_storage
P|Electrical power|-|(?:solar arrays|radioisotope power systems)|energy_source
F|Network transfer|Downlink|data transmission$|payload_kind=fault_telemetry
F|Network transfer|Bus transfer|(?:time.triggered )?ethernet|bus_protocol
F|Signal transport|Optical transmission|optical$|medium=optical
F|Network transfer|Message exchange|positional information$|transfer_unit=position
P|Networking|Traffic filtering|intrusion prevention system$|filter_scope=intrusion_prevention
P|Computing|Operating system|(?:operating system|system init) process$|process_type
P|Computing|Application execution|(?!(?:ot control logic|hmi application) process$)(?:.* )?process$|process_type
P|Computing|-|(?:.* )?processing unit$|processor_type
P|Computing|-|(?:hardware device|computer platform|legacy system)$|device_role
P|Computing|Operating system|(?:.* )?device driver$|driver_type
P|Computing|Operator interface|display server$|interface_type=display_server
S|Data storage|Repository|(?:computing image|container image|process image|digital media|digital audio|digital image|digital text|digital video|database record|dns record|boot record|time record|gnss time record|file metadata|file system metadata)$|stored_content
F|Network transfer|-|(?!bus network$)(?:.* )?network$|network_type
F|Network transfer|Interprocess communication|(?:anonymous |named )?pipe$|transfer_unit
P|Vehicle|Flight termination|flight termination system
P|Vehicle|Mechanism deployment|latch and release mechanisms
P|Propulsion|Thrust actuation|thrusters?$
P|Propulsion|Maneuver execution|(?:collision avoidance maneuvers|trajectory corrections|station keeping|orbit insertion|orbit-.+ maneuvers|spin up|deorbit)|maneuver_kind
P|Electrical power|Power monitoring|voltage and current monitoring
P|Electrical power|Power regulation|(?:ot )?power supply$
P|Docking|Proximity sensing|proximity sensors
P|Docking|-|automated and manual docking|control_mode=manual_and_automatic
P|Attitude determination and control|Attitude actuation|(?:reaction wheels|magnetic torquers|momentum wheels)|actuator_type
P|Thermal control|Temperature sensing|thermal sensors
P|Payload|Payload data handling|data handling$
P|Payload|Payload command processing|commands and instruction$
P|Communications|Radio|transceiver$|transceiver_role=bidirectional
P|Communications|Radio|transponder$|transceiver_role=relay
P|Computing|Timekeeping|.*clock$|clock_type
P|Computing|Operating system|real.time operating system|os_type=real_time
P|Computing|Boot loader|.*stage boot loader|boot_stage
P|Industrial control|Human machine interface|hmi application process
P|Access management|Authorization|(?:local |remote )?authorization service$|service_kind
P|Access management|Authentication|local authentication service$|service_kind
P|Networking|Traffic filtering|host.based firewall|filter_scope=host
P|Sensors and actuators|Position receiver|gnss receiver$|navigation_source=GNSS
P|Sensors and actuators|Actuation|ot actuator$|actuator_type
P|Computing|Operator interface|(?:graphical user|command line) interface$|interface_type
S|Data storage|Firmware|.+ firmware$|firmware_kind
S|Data storage|Event logs|(?:authorization log|packet log|log)$|log_kind
S|Data storage|Configuration|cloud instance metadata|configuration_kind=cloud_metadata
S|Data storage|Repository|(?:file system|.*repository|.*storage|flash memory|partition|.*snapshot|time series database)$|storage_kind
S|Data storage|Credential storage|(?:.*password database|trust store|(?:.* )?key|certificate(?: file)?|session cookie|.*token)$|credential_kind
E|Navigation source|-|gnss satellite$|navigation_source=GNSS
E|Operator|-|(?:agent|non.person entity)$|actor_type
F|Signal transport|-|(?:electromagnetic |electrical )?signal$|signal_type
F|Network transfer|Bus transfer|bus (?:network (?:traffic|frame)|message|network)$
F|Network transfer|Crosslink|controlled interface$
F|Network transfer|Session|(?:remote )?login session$|protocol
F|Network transfer|Traffic|.*traffic$|traffic_class
F|Network transfer|Message exchange|(?:network (?:flow|packet|frame)|digital message|remote command)$|transfer_unit
P|Ground control|-|ground control station|deployment=ground
P|Computing|-|server/cloud|deployment=cloud
P|Computing|-|on.board computer|deployment=vehicle
P|Computing|-|spacecraft computer|deployment=vehicle
P|Computing|-|host$|compute_role=host
P|Computing|-|workstation$|compute_role=workstation
P|Computing|-|application server$|compute_role=application_server
P|Computing|-|control server$|compute_role=control_server
P|Computing|-|jump host$|compute_role=jump_host
P|Computing|-|ot engineering workstation|compute_role=engineering_workstation
P|Computing|Operating system|operating system(?: \(os\))?$
P|Computing|Boot loader|boot ?loader$
P|Computing|Flight software|flight software
P|Computing|Application execution|application$
P|Computing|Software execution|uav software$|platform=UAV
P|Computing|Software execution|software$
P|Industrial control|Controller|programmable .+controller|controller_type
P|Industrial control|Controller|remote terminal unit|controller_type
P|Industrial control|Controller|intelligent electronic device|controller_type
P|Industrial control|Controller|distributed control system|controller_type
P|Industrial control|Controller|safety controller|controller_type
P|Industrial control|Human machine interface|(?:ot )?human.machine interface
P|Industrial control|Field input and output|(?:field i/o|i/o module)$
P|Industrial control|Control logic|ot control logic process
P|Networking|Routing|routers?$
P|Networking|Switching|switch$
P|Networking|Traffic filtering|firewall$
P|Networking|VPN termination|(?:virtual private network.*server|vpn server)
P|Networking|Gateway|data gateway
P|Access management|Authentication|(?:remote )?authentication service$|service_kind
P|Access management|Access control|(?:cyber )?access control$
P|Access management|*|privilege management
P|Cryptographic processing|-|cryptography module
P|Cryptographic processing|*|(?:encryption$|authentication$|integrity check$|secure key exchange|secure boot)
P|Communications|-|communication equipment
P|Communications|Radio|(?:software.defined radio|software defined radio)|radio_type=software_defined
P|Communications|Radio|receivers?$|transceiver_role=receive
P|Communications|Radio|transmitters?$|transceiver_role=transmit
P|Communications|Radio|satellite transponder|transceiver_role=relay
P|Communications|*|(?:modulators|demodulators|optical receivers|laser transmitters|antennas|ads-b)
P|Propulsion|-|propulsion subsystem
P|Propulsion|-|(?:electric propulsion|nuclear propulsion|nuclear thermal propulsion)|propulsion_kind
P|Electrical power|-|electrical power system
P|Electrical power|*|power (?:management|conditioning|distribution)
P|Thermal control|-|thermal control subsystem
P|Thermal control|Temperature regulation|(?:thermal controllers|temperature regulation)
P|Attitude determination and control|-|attitude determination and control subsystem
P|Attitude determination and control|*|(?:position determination|navigation|sensor fusion|control algorithms|attitude control$)
P|Attitude determination and control|Sensor fusion|kalman filtering|algorithm=kalman
P|Sensors and actuators|Position receiver|gps(?: receivers)?$|navigation_source=GNSS
P|Sensors and actuators|Sensing|(?:inertial measurement|sun sensors|thermal sensors|magnetometers|star trackers|horizon sensors|proximity sensors|digital camera|optical \(cameras|attitude sensors|other sensors)|sensor_type
P|Sensors and actuators|Actuation|(?:actuators?$|thrusters?$|magnetic torquers|reaction wheels|momentum wheels|gimbal mechanisms)|actuator_type
P|Docking|-|docking$
P|Docking|Approach guidance|guidance and control
P|Docking|Capture and latching|(?:mechanical alignment|capture and docking|soft capture|hard docking|docking mechanisms)|capture_stage
P|Command and data handling|-|command and data handling
P|Command and data handling|*|(?:command execution|receiving commands|autonomous operations|timekeeping|fault detection|health monitoring|sensor data analytics|safe mode|event logging|error handling|data processing$|time synchronization|real.time monitoring|software monitoring|diagnostic algorithms|secure over.the.air|autonomous recovery|flight termination)
P|Computing|Intrusion detection system|intrusion detection
P|Payload|-|spacecraft payload
P|Payload|*|(?:payload telemetry|mounting and deployment)
S|Data storage|Process history|(?:ot process )?data historian
S|Data storage|Mission archive|(?:data storage/recorder|telemetry & mission data archival|mission storage services)
S|Data storage|Firmware|(?:system |peripheral )?firmware$|firmware_kind
S|Data storage|Event logs|(?:event log|authentication log|command history log|operating system log)(?: file)?$|log_kind
S|Data storage|Configuration|.*configuration(?: file| database| resource)?$|configuration_kind
S|Data storage|Credential storage|(?:password store|certificate trust store|macos keychain|in.memory password store)$|credential_kind
S|Data storage|Repository|cloud storage$|deployment=cloud
S|Data storage|Repository|(?:storage|file|database|code repository|primary storage|removable media device|block device|volume|directory|network file share resource)$|storage_kind
S|Data storage|*|(?:limit files|windows registry|job schedule)$
E|Service provider|-|(?:cloud service provider|service provider|vendor|provider)$|provider_type
E|Operator|-|(?:person|user|organization|product developer|open.source developer)$|actor_type
F|Signal transport|Navigation signal|gnss signal$|navigation_source=GNSS
F|Signal transport|Radio transmission|radio frequency|medium=RF
F|Signal transport|Optical transmission|laser beams|medium=optical
F|Network transfer|-|network/communication link
F|Network transfer|-|wireless link$|link_medium=wireless
F|Network transfer|-|wired link$|link_medium=wired
F|Network transfer|Session|(?:remote|ssh|rdp|network) session$|protocol
F|Network transfer|Industrial message|ot .*?(?:command|message)$|message_type
F|Network transfer|Bus transfer|(?:bus network (?:traffic|frame)|communication bus|intra.bus communications|interbus communications|intrabus communications)
F|Network transfer|Bus transfer|.*\(serial bus\)|bus_protocol
F|Network transfer|Crosslink|crosslinks?$
F|Network transfer|Downlink|transmission to ground|payload_kind=telemetry
F|Network transfer|Uplink|wireless command$|payload_kind=command
F|Network transfer|*|(?:interprocess communication|database query)$
"""
# Split on separators outside regular-expression groups.
def parse(line):
    k,s,f,rest=line.split('|',3)
    m=re.fullmatch(r'(.+?)\|([a-z_]+(?:=[a-zA-Z_]+)?)',rest)
    return k,s,f,re.compile(m[1] if m else rest,re.I),m[2] if m else ''
rules=[parse(line) for line in grammar.strip().splitlines()]
kinds=dict(P='PROCESS',S='DATA STORE',E='EXTERNAL ENTITY',F='DATA FLOW',B='TRUST BOUNDARY')
catalog={};decisions={};values=defaultdict(lambda:defaultdict(lambda:defaultdict(set)))
def prop(s,k,v,i):
    if v:values[s][k][v].add(i)
def add(k,s,f,i):
    sid=k+'.'+slug(s)
    if f!='-':
        parent=add(k,s,'-',i)
        sid+='.'+slug(f)
    entry=catalog.setdefault(sid,dict(stencil_id=sid,dfd_type=kinds[k],name=s if f=='-' else f,
        parents=[] if f=='-' else [parent],level='system' if f=='-' else 'function',source_objects=set()))
    entry['source_objects'].add(i)
    return sid
def record(i,reason,sid=None,facts=None,attribute=False):
    facts=facts or {}
    for k,v in facts.items():prop(sid,k,v,i)
    decisions[i]=dict(decision='attribute' if attribute else 'stencil' if sid else 'context',
                      stencil=sid,attributes=facts,reason=reason)
def ground(i):
    e=E[i]
    if e['item_kind']=='gnd_area':return [(i,None)]
    groups=e.get('groups',[i])
    return sorted({(a,g) for g in groups for a in E[g].get('areas',[])})
def context_reason(e):
    # Keep negative decisions auditable. Absence of text is a separate evidence gap.
    if not e['definition']:return 'publisher definition unavailable in snapshot'
    n=e['name']
    if e['item_kind']=='sparta_subsys':
        if re.search('analysis|effects|critical systems|longevity|cost|data security',n,re.I):
            return 'design concern or assessment, no distinct runtime exchange specified'
        if re.search('lasers|pointing structure',n,re.I):
            return 'possible sensing or pointing hardware, no specified independent signal interface'
        if re.search('ionization|grids|magnets|reactor|heat exchanger|nozzle',n,re.I):
            return 'physical propulsion component, control and telemetry interfaces not specified'
        return 'physical structure or thermal mechanism, no independent data interface specified'
    for pat,reason in [
        ('dependency','dependency relation, not a directed message or endpoint'),
        ('domain name|domain registration|address|hostname|identifier|url|fingerprint','identifier or address, requires a specific owning exchange or store'),
        ('file (?:content|footer|header|magic|section|hash)|file system link|hard link|unix link|resource fork','internal file structure or reference, no separate persistence interface'),
        ('stack|segment|memory|pointer|page|thread|process tree|translation lookaside|microcode|processor component','internal execution state or implementation unit'),
        ('lock|cabinet|computer case|enclosure','physical enclosure or lock without an identified signal interface'),
        ('bitmap|vector image|elf file|javascript blob','representation format alone does not identify a distinct store or flow'),
        ('user action|user behavior|resource access|api function','activity or callable operation, not a separately identified component'),
        ('dis[a] fso|internet persona','named participant or identity without a specified external exchange'),
        ('decoy artifact','deception purpose alone does not determine the imitated role'),
        ('control flow graph','program structure, not a modeled interchange'),
        ('shim','implementation adapter without a stated separate endpoint'),
        ('web api resource|web resource|network resource|remote resource|local resource','resource scope alone does not distinguish data, service and storage'),
        ('^(?:artifact|digital artifact|digital information|digital information bearer|digital system|link|metadata|resource|record|system)$','abstract class without an instance-level responsibility')]:
        if re.search(pat,n,re.I):return reason
    return 'no independent role or representable property established by vocabulary'
def classify(i):
    e=E[i];n=name(i);kind=e['item_kind'];anc=lineage(i)
    if not active(i):return record(i,'withdrawn or missing record')
    types=set(e.get('instance_types',[]))
    if types and not types & {'D3FEND:Process','D3FEND:Organization'}:
        group=', '.join(sorted(types))
        content=types & {'D3FEND:DocumentFile','D3FEND:ExecutableScript','D3FEND:ExecutableBinary','D3FEND:Email'}
        if len(content)==1 and content<=A:
            target=next(iter(content))
            return record(i,'rdf:type '+group+' identifies stored content, not a separate store',add('S','Data storage','Repository',i),{'stored_content':slug(name(target))},True)
        if 'D3FEND:UserAccount' in types:
            return record(i,'rdf:type '+group+' identifies an account record',add('S','Data storage','Identity records',i),{'account_type':'user_account'},True)
        if types & {'D3FEND:URL','D3FEND:DomainName','D3FEND:DomainRegistration'}:
            return record(i,'rdf:type '+group+' is a reference without an identified owner or exchange')
        if types & {'D3FEND:ImageCodeSegment','D3FEND:ProcessCodeSegment','D3FEND:SystemCall','D3FEND:GetOpenWindows','D3FEND:GetSystemConfigValue','D3FEND:SetSystemConfigValue'}:
            return record(i,'rdf:type '+group+' is an implementation unit or API call without a separate interface')
    if e.get('class_constraint'):
        return record(i,e['class_constraint']+' does not specify a data interface or responsibility')
    if kind in ('atk_dc','atk_datasrc','d3f_event') or anc & {'digital event','system call','subroutine','runtime variable','os api system function'}:
        return record(i,'observation, event or implementation detail')
    if kind=='emb_prop':
        # A property assertion about a device does not imply it has a new I/O role.
        key=slug(re.sub('^device (includes |has |lacks )?','',n,flags=re.I))
        for pat,label,negative in [
            ('firmware/software update support|support for firmware/software updates','update_support','lacks'),
            ('access enforcement/privilege mechanism','privilege_enforcement','lacks'),
            ('unauthenticated services|authenticated services','service_authentication','unauthenticated'),
            ('cryptographically checked for integrity|firmware/software integrity protection','firmware_integrity','not cryptographically'),
            ('message authentication','message_authentication','lacks'),('message encryption','message_encryption','lacks'),
            ('remotely.initiated','remote_update','lacks'),('debugging capabilities','debug_port','lacks'),
            ('hardware access port','hardware_port','lacks'),('exposes remote network','remote_services','lacks'),
            ('bootloader','bootloader','lacks'),('stores logs of system','system_logging','lacks')]:
            if re.search(pat,n,re.I):
                return record(i,'explicit device capability',add('P','Computing','-',i),{label:'absent' if negative in n else 'present'},True)
        # Orthogonal device features coexist. A separate question per assertion avoids
        # an invalid single-choice list and preserves the polarity of the source.
        return record(i,'boolean feature assertion',add('P','Computing','-',i),
            {'feature_'+key:'absent' if 'lacks ' in n else 'present'},True)
    if kind in ('gnd_func','gnd_fg','gnd_area'):
        # Mission area supplies the external responsibility. Groups organize functions.
        pairs=ground(i)
        if not pairs:return record(i,'ground membership not stated')
        area,group=pairs[0];system=base(name(area))
        if kind=='gnd_fg':
            return record(i,'functional grouping, no separate interface specified')
        if kind=='gnd_area':return record(i,'published mission responsibility',add('P',system,'-',i),{'deployment':'ground'})
        if re.search(r'archival|storage services',n,re.I):
            return record(i,'persistent mission data',add('S','Data storage','Mission archive',i),{'deployment':'ground'})
        if re.search('subscription tiers',n,re.I):return record(i,'contract, no independently modeled transformation')
        if re.search('software defined radio',n,re.I):
            return record(i,'radio signal processing',add('P','Communications','Radio',i),{'radio_type':'software_defined'})
        sid=add('P',system,base(n),i)
        for a,g in pairs:
            parent=add('P',base(name(a)),'-',a)
            if parent not in catalog[sid]['parents']:catalog[sid]['parents'].append(parent)
        return record(i,'mission area → function via '+group,sid,{'deployment':'ground'})
    for k,s,f,pat,attr in rules:
        if pat.match(n):
            if kind=='sparta_subsys':
                ancestor=i
                while '_' in ancestor:
                    ancestor=ancestor.rsplit('_',1)[0]
                    if ancestor not in E:continue
                    owner=base(name(ancestor)).lower()
                    if owner=='electrical power system' and n.startswith('Fault Detection'):s='Electrical power'
                    if owner=='command and data handling' and n.startswith('Intrusion Detection'):s='Command and data handling'
            sid=add(k,s,base(n) if f=='*' else f,i)
            facts={}
            if attr:
                key,_,v=attr.partition('=')
                facts[key]=v or slug(base(n))
            if attr=='os_capability':facts={slug(n):'present'}
            # The reason records the semantic decision. Pattern IDs live in the implementation only.
            facet=bool(attr and (attr.split('=')[0] in ('bus_protocol','algorithm','propulsion_kind','os_capability','os_component','radiation_hardening','redundancy','tamper_resistance','processor_type','energy_storage','energy_source','transfer_unit','network_type','stored_content','clock_type','driver_type','process_type','hardware_write_protect','link_type','device_role','actuation_kind','interface_kind','mechanism_kind','application_kind','access_scope','server_role') or 'traffic' in attr and n!='Network Traffic'))
            reason=('implementation or specialization of ' if facet else 'independent '+kinds[k].lower()+' role in ')+s
            return record(i,reason,sid,facts,facet)
    if re.fullmatch(r'.+ Service',n) and e['definition']:
        return record(i,'service interface with a published definition',add('P','Computing',n,i))
    if anc & {'server','service application','user application','application','sensor','input device','computer network node'}:
        key='server_role' if 'server' in anc else 'sensor_type' if 'sensor' in anc else 'application_kind' if 'application' in anc else 'device_role'
        sid=add('P','Sensors and actuators','Sensing',i) if key=='sensor_type' else add('P','Computing','Application execution' if key=='application_kind' else '-',i)
        return record(i,'published class specialization',sid,{key:slug(n)},True)
    for root,role,key in [('user account','Identity records','account_type'),('credential','Credential storage','credential_kind'),('configuration resource','Configuration','configuration_kind'),('file','Repository','stored_content'),('primary storage','Repository','storage_kind')]:
        if root in anc:
            return record(i,'published stored content class',add('S','Data storage',role,i),{key:slug(n)},True)
    record(i,context_reason(e))
for i in sorted(A):classify(i)
# A repeated function is one selectable role under all responsible systems.
# Equivalence of labels alone is deliberately insufficient.
def share(pattern,canonical,contract):
    found=[s for s,d in catalog.items() if d['level']=='function' and s[0]=='P' and re.fullmatch(pattern,d['name'],re.I)]
    if not found:return
    key='P.shared.'+slug(canonical)
    for s in found:
        old=catalog.pop(s)
        d=catalog.setdefault(key,dict(stencil_id=key,dfd_type='PROCESS',name=canonical,parents=[],level='function',source_objects=set(),interface=contract))
        d['source_objects'].update(old['source_objects'])
        d['parents']=sorted(set(d['parents']+old['parents']))
        for k,domain in values.pop(s,{}).items():
            for v,refs in domain.items():values[key][k][v].update(refs)
        for i in old['source_objects']:
            if decisions[i]['stencil']==s:decisions[i]['stencil']=key
share('(?:Cyber )?Access control','Access control','Access request and policy → permit or deny')
share('Crypto(?:graphic)? services','Cryptographic services','Key reference and data → cryptographic result')
share('Timekeeping','Timekeeping','Timing reference → local time')
share('Telemetry collection','Telemetry collection','Status observations → telemetry records')
share('Authentication','Authentication','Claim and credential → authenticated identity or refusal')
share('Fault detection and recovery(?:/FMS)?','Fault detection and recovery','Health measurements → fault report and recovery request')
share('Intrusion detection(?: system|/intrusion prevention| / anomaly detection)','Intrusion detection','Observed activity → alert')
share('Autonomous Operations(?:/Stored Commanding)?','Autonomous command processing','Stored command or trigger → execution request')
for i in sorted(A):
    if active(i) and 'controls the uav remotely' in E[i]['definition'].lower() and 'operator' in E[i]['definition'].lower():
        # The controller's remote command interface is a function of ground control.
        for s,d in catalog.items():
            if d['name']=='Real-time Commanding Interface' and decisions[i]['stencil']:
                d['parents']=sorted(set(d['parents']+[decisions[i]['stencil']]))
                d['source_objects'].add(i)
                d['interface']='Operator control request → remote vehicle command'
# Exact correspondences may supply a missing role, never override a conflict or an observation.
for table,link,a,p,b,*_ in sorted(L):
    if a not in A or b not in A or p not in ('skos:exactMatch','d3f:exactly'):continue
    for i,j in [(a,b),(b,a)]:
        d=decisions[j]
        if not d['stencil'] or decisions[i]['stencil'] or not E[i]['definition'] or not active(i) or E[i]['item_kind'] in ('atk_dc','atk_datasrc','d3f_event','gnd_fg'):continue
        record(i,'equivalent published description via '+link,d['stencil'],d['attributes'].copy(),d['decision']=='attribute')
        catalog[d['stencil']]['source_objects'].add(i)
# An interface is inferred from the semantics of its endpoints, not from the diagram under test.
def inferred(k,s,f,pattern,key,val):
    for i in sorted(A):
        if decisions[i]['stencil'] and re.search(pattern,name(i),re.I):
            sid=add(k,s,f,i)
            prop(sid,key,val,i)
inferred('E','Navigation source','-',r'^GNSS Signal$','navigation_source','GNSS')
inferred('F','Network transfer','Uplink',r'command uplink gateway','payload_kind','command')
inferred('F','Network transfer','Downlink',r'telemetry downlink gateway','payload_kind','telemetry')
inferred('F','Network transfer','Software distribution',r'over.the.air|update management','payload_kind','software_update')
inferred('F','Network transfer','Provider API',r'scheduling API access','payload_kind','scheduling')
inferred('E','Partner service','-',r'mission partner integration','party','mission_partner')
inferred('E','Provider service','-',r'ground station as a service','party','ground_service')
inferred('E','Peer vehicle','-',r'^crosslinks','party','peer')
inferred('F','Network transfer','Parameter transfer',r'^command execution','payload_kind','parameter_file')
inferred('F','Network transfer','Partner exchange',r'mission partner integration','payload_kind','mission_data')
inferred('F','Network transfer','Maintenance transfer',r'patch and update management','payload_kind','maintenance')
# A store exchange identifies the direction of the data, not the request.
# Read/write system calls are evidence for operations, never standalone processes.
for label,operation in [('Read File','read'),('Write File','write'),('Create File','create'),('Delete File','delete')]:
    for i in sorted(A):
        if active(i) and name(i)==label:
            prop(add('F','Storage exchange','Store access',i),'operation',operation,i)
for i in sorted(A):
    if active(i) and name(i) in ('OT Control Program','Firmware','Cloud Storage','Configuration Resource','Credential','OT Process Data Historian','User Account'):
        for op in ('enumerate','export','append'):
            prop(add('F','Storage exchange','Store access',i),'operation',op,i)
for i in sorted(A):
    if active(i) and name(i) in ('Authentication Service','Remote Authentication Service'):
        add('F','Network transfer','Authentication request',i)
for i in sorted(T):
    if not active(i):continue
    description=E[i]['definition'].lower()
    if 'guess passwords' in description or 'password spraying' in description or 'session cookies to authenticate' in description:
        mechanism='session_cookie' if 'session cookies to authenticate' in description else 'password'
        prop('F.network_transfer.authentication_request','credential_type',mechanism,i)
        if mechanism=='password':
            for flag in ('enabled','disabled'):prop('P.shared.authentication','attempt_limiting',flag,i)
            for scope in ('single','multiple'):prop('P.shared.authentication','account_scope',scope,i)
    if 'previously accepted' in description and 'telecommands' in description or 'retransmitting messages on the spacecraft bus' in description or 'replay it later' in description:
        for sid in ('F.network_transfer','F.network_transfer.uplink','F.network_transfer.bus_transfer','F.network_transfer.crosslink','F.network_transfer.downlink'):
            if sid in catalog:
                for value in ('verified','not_checked'):prop(sid,'message_freshness',value,i)
    if 'programmable sdr' in description or 'waveforms' in description and 'sdr' in description or 'regenerative transponders' in description:
        for value in ('enabled','disabled'):prop('P.communications.radio','remote_configuration',value,i)
    if 'command and telemetry handlers' in description:
        for value in ('validated','not_validated'):prop('P.computing.flight_software','input_validation',value,i)
    if 'exhausting finite' in description and 'logging' in description:
        for value in ('overwrite_oldest','stop_when_full'):prop('S.data_storage.event_logs','retention',value,i)
    if 'tasking of a controller' in description:
        for value in ('enabled','disabled'):prop('P.industrial_control.control_logic','task_reassignment',value,i)
for i in sorted(A):
    if active(i) and name(i)=='GNSS Receiver':
        for sid in ('P.vehicle','P.attitude_determination_and_control','P.sensors_and_actuators','P.computing.flight_software'):
            for value in ('present','absent'):prop(sid,'gnss_receiver',value,i)
# An interaction is a directed exchange with one observable owner. Its
# certificate combines publisher text, DFD roles and explicit model choices.
# No reference template or old decisions participate in compilation.
def exchange(group,label,asset,description):
    if asset not in A or not active(asset):return
    sid=add('F',group,label,asset)
    catalog[sid]['interface']=description
exchange('Signal transport','Identification broadcast','A38:HW/ADS-B, Remote ID','Air traffic or remote identification broadcast delivered to a receiver.')
exchange('Signal transport','Sensor input','A38:HW/Other Sensors','A physical measurement delivered to a sensing process.')
if 'A38:HW/Other Sensors' in A:
    outside=add('E','Measurement source','-','A38:HW/Other Sensors')
    catalog[outside]['interface']='Source of an observation outside the modeled sensing system.'
exchange('Signal transport','Actuator command','A38:HW/Actuator','A controller set point delivered to a physical actuator.')
exchange('Network transfer','Time synchronization','D3FEND:TimeRecord','Timing reference delivered to the clock discipline process.')
exchange('Network transfer','Management request','D3FEND:Host','A remote request to change a managed resource or its lifecycle.')
exchange('Network transfer','Data release','A38:4.2.5','Data sent by a service to an external consumer.')
exchange('Network transfer','Routing advertisement','D3FEND:NetworkTraffic','A peer advertises reachability or route metrics to a forwarding process.')
net='F.network_transfer.'
sig='F.signal_transport.'
store='F.storage_exchange.store_access'
air=[net+x for x in ('uplink','downlink','crosslink')]
sat={'platform':'satellite'}
uav={'platform':'UAV'}
profiles=[]
def support(refs):
    return [i for i in refs.split() if i in T and active(i) and E[i]['definition'].strip()]
def domain(roles,key,choices,refs):
    for role in roles.split():
        if role not in catalog:continue
        for i in support(refs):
            for choice in choices.split():prop(role,key,choice,i)
def interaction(refs,title,owner,role,facts,flow,observed,why,**graph):
    ids=support(refs)
    if not ids or owner not in catalog or flow not in catalog:return
    if any(graph[k] not in catalog for k in ('source_role','target_role','party') if k in graph):return
    assert role in ('source','target','flow') and why and observed
    if role=='flow':
        assert owner==flow and not facts
        facts=observed
    else:graph.update(flow=flow,flow_attrs=observed)
    if 'boundary' in graph:assert graph['boundary'] is True and graph.get('crossing') in ('in','out')
    profiles.append((ids,title,owner,role,facts,graph,why))
def incoming(refs,title,target,facts,flow,observed,why,**g):
    interaction(refs,title,target,'target',facts,flow,observed,why,**g)
def channel(refs,title,flow,observed,why,**g):
    interaction(refs,title,flow,'flow',{},flow,observed,why,**g)
# Trust transitions describe the path being evaluated. The controls are
# separate facts, never inferred from the presence or absence of a rectangle.
accept='P.command_and_data_handling.receiving_commands'
ota='P.command_and_data_handling.secure_over_the_air_update'
api='P.ground_station_as_a_service.scheduling_api_access'
auth='P.shared.authentication'
app='P.computing.application_execution'
routing='P.networking.routing'
session=net+'session'
update=net+'software_distribution'
mgmt=net+'management_request'
traffic=net+'traffic'
domain(accept+' P.command_and_data_handling','command_authorization','enforced not_enforced','SPARTA:IA-0007.02 SPARTA:IA-0008.01 A38:NL-CJ')
domain(ota+' P.computing.boot_loader P.computing','image_verification','enforced not_enforced','SPARTA:IA-0007.01 SPARTA:EX-0010.04 A38:SW-SCA ATTACK:T1195.002')
domain(api,'tenant_authorization','enforced not_enforced','SPARTA:IA-0009')
domain(net+'provider_api','credential_scope','per_tenant shared','SPARTA:IA-0009')
domain(session,'account_scope','per_zone shared','SPARTA:LM-0007 ATTACK:T1078')
domain(session,'reauthentication','required not_required','ATTACK:T1563.001 ATTACK:T1563.002 ATTACK:T1563 SPARTA:LM-0007')
domain(session,'exposure','internal external','ATTACK:T1133 ATTACK:T1021 ATTACK:T0886')
domain(traffic,'exposure','internal public','ATTACK:T1190 ATTACK:T0819 ATTACK:T1498.001')
domain(traffic,'rate_limiting','enabled disabled','ATTACK:T1498.001 A38:NL-PBJam')
domain(app,'input_validation','validated not_validated','ATTACK:T1190 ATTACK:T0819 A38:SW-BO')
domain('P.command_and_data_handling.safe_mode','contingency_checks','nominal reduced','SPARTA:DE-0005')
for target in (accept,'P.command_and_data_handling'):
    incoming('SPARTA:IA-0007.02','Unauthorized command acceptance',target,sat|{'command_authorization':'not_enforced'},air[0],
        sat|{'payload_kind':'command','source_authentication':'present'},'A recognized ground origin does not authorize every command.',source_deployment='ground',target_deployment='vehicle')
    incoming('SPARTA:IA-0008.01','Unverified ground transmitter',target,sat,air[0],sat|{'payload_kind':'command','source_authentication':'absent'},
        'An unauthenticated ground command enters the spacecraft command acceptance domain.',source_deployment='ground',target_deployment='vehicle')
incoming('SPARTA:DE-0005','Reduced checks during recovery','P.command_and_data_handling.safe_mode',sat|{'contingency_checks':'reduced'},air[0],sat|{'payload_kind':'command'},
         'The recovery handler accepts contingency commands with checks relaxed relative to nominal mode.')
incoming('SPARTA:IA-0007.01','Unverified onboard software update',ota,sat|{'image_verification':'not_enforced'},update,sat|{'payload_kind':'software_update'},
        'The on-orbit update handler accepts images without verifying them.',target_deployment='vehicle')
incoming('A38:SW-SCA','Unverified UAV firmware delivery','P.computing',uav|{'deployment':'vehicle','update_support':'present','image_verification':'not_enforced'},update,uav|{'payload_kind':'software_update'},
        'An onboard update-capable processor receives unverified software through the software delivery path.')
incoming('SPARTA:EX-0010.04','Unverified pre-OS image','P.computing.boot_loader',sat|{'deployment':'vehicle','image_verification':'not_enforced'},update,sat|{'payload_kind':'software_update'},
        'The pre-OS loader accepts a replaceable image without verification.',target_deployment='vehicle')
incoming('SPARTA:IA-0009','Excessive partner scheduling access',api,sat|{'tenant_authorization':'not_enforced'},net+'provider_api',
        sat|{'credential_scope':'shared','payload_kind':'scheduling'},'A partner uses a shared API credential across the provider boundary without tenant-specific checks.',source_role='E.partner_service',boundary=True,crossing='in')
for protocol in ('ssh_session','rdp_session','remote_login_session'):
    channel('SPARTA:LM-0007','Credential reuse across trust zones',session,sat|{'protocol':protocol,'account_scope':'shared','reauthentication':'not_required'},
            'A remotely authenticated session enters another trust domain under shared credentials.',boundary=True,crossing='in')
    channel('ATTACK:T1133 ATTACK:T0886 ESTM:EST000038','External remote service access',session,{'protocol':protocol,'exposure':'external','reauthentication':'not_required'},
            'An external remote session enters a controlled access zone without renewed verification.',boundary=True,crossing='in')
    channel('ATTACK:T1199','Third-party remote access',session,{'protocol':protocol,'account_scope':'shared','exposure':'external'},
            'A partner initiates a shared-account session into a separate trust domain.',source_role='E.partner_service',boundary=True,crossing='in')
for protocol,ref in [('ssh_session','ATTACK:T1021.004'),('rdp_session','ATTACK:T1021.001')]:
    channel(ref,'Unrestricted remote login',session,{'protocol':protocol,'account_scope':'shared','reauthentication':'not_required'},
            'A remote login can cross access enforcement under a shared account.',boundary=True,crossing='in')
incoming('ATTACK:T1190 ATTACK:T0819','Unvalidated public service input',app,{'process_type':'network_service_application_process','input_validation':'not_validated'},
        traffic,{'exposure':'public','traffic_class':'network_traffic'},'Internet-facing input reaches a service without validation across an enclave boundary.',boundary=True,crossing='in')
channel('ATTACK:T1498.001','Unrestricted public network traffic',traffic,{'exposure':'public','rate_limiting':'disabled','traffic_class':'network_traffic'},
        'Public ingress has no configured rate limit at the enclave boundary.',boundary=True,crossing='in')
domain(' '.join(air+[traffic,'F.network_transfer']),'confidentiality','plaintext encrypted','SPARTA:EXF-0003 ATTACK:T1040 ATTACK:T0887 A38:NL-PS/A')
domain(' '.join(air+['F.network_transfer']),'radio_network','wifi cellular dedicated','CAPEC:CAPEC-604 CAPEC:CAPEC-605 A38:NL-D')
for f in air:
    for medium in ('RF','optical'):
        channel('SPARTA:EXF-0003','Interception of unencrypted mission traffic',f,sat|{'medium':medium,'confidentiality':'plaintext'},
                'The observed space link carries readable mission traffic.')
    channel('A38:NL-M','Unauthenticated UAV peer',f,uav|{'source_authentication':'absent'},
            'The communication channel accepts a peer without source authentication.')
for kind,ref in [('wifi','CAPEC:CAPEC-604'),('cellular','CAPEC:CAPEC-605')]:
    for f in air+['F.network_transfer']:
        channel(ref,'Radio interference on '+kind,f,{'medium':'RF','radio_network':kind},'The RF network technology matches the affected wireless channel.')
channel('ATTACK:T1040 ATTACK:T0842','Capture of unencrypted traffic',traffic,{'traffic_class':'network_traffic','confidentiality':'plaintext'},
        'The modeled network traffic can be read without decryption.')
channel('ATTACK:T0887','Capture of unencrypted wireless traffic','F.network_transfer',{'medium':'RF','confidentiality':'plaintext'},
        'An RF communication path carries unencrypted data.')
channel('SPARTA:IA-0003 SPARTA:LM-0003','Unverified inter-vehicle command',air[2],sat|{'payload_kind':'command','source_authentication':'absent'},
        'A command from a peer vehicle enters a distinct trust zone without verifying its origin.',source_role='E.peer_vehicle',boundary=True,crossing='in')
channel('CAPEC:CAPEC-599','Interference at a subscriber receiver',air[1],sat|{'medium':'RF'},
        'An RF downlink terminates at a subscriber installation.',source_deployment='vehicle',target_deployment='user_site')
# Distinguish a controlled variable from the process allowed to change it.
# Each choice below denotes command semantics, not a threat or an attack ID.
domain(mgmt,'authorization','enforced not_enforced','SPARTA:EX-0012 SPARTA:DE-0003 ATTACK:T1578.002 ATTACK:T0858')
domain(mgmt,'operation','set_value read_value','SPARTA:DE-0003 SPARTA:EX-0012')
for refs,target,field,title in [
 ('SPARTA:DE-0003.01',accept,'accepted_command_counter','Accepted command count'),
 ('SPARTA:DE-0003.02',accept,'rejected_command_counter','Rejected command count'),
 ('SPARTA:DE-0003.03','P.communications.radio','receiver_enable','Receiver enable state'),
 ('SPARTA:DE-0003.04','P.communications.radio','receiver_signal_strength','Reported signal strength'),
 ('SPARTA:DE-0003.05','P.communications.radio','receiver_lock','Receiver lock status'),
 ('SPARTA:DE-0003.06','P.shared.telemetry_collection','downlink_mode','Telemetry delivery mode'),
 ('SPARTA:DE-0003.07','P.cryptographic_processing','cryptographic_mode','Protection mode'),
 ('SPARTA:DE-0003.09 SPARTA:EX-0012.12','P.shared.timekeeping','system_clock','Spacecraft clock'),
 ('SPARTA:DE-0003.11 SPARTA:EX-0012.11','P.shared.fault_detection_and_recovery','watchdog_timeout','Watchdog timeout'),
 ('SPARTA:EX-0012.01','P.computing.flight_software','processor_register','Processor register'),
 ('SPARTA:EX-0012.02',routing,'routing_table','Onboard routing table'),
 ('SPARTA:EX-0012.03','P.computing.flight_software','memory_region','Onboard memory region'),
 ('SPARTA:EX-0012.04','P.command_and_data_handling.protocol_handling','subscription_table','Message subscriptions'),
 ('SPARTA:EX-0012.05','P.computing.task_scheduling','scheduling_policy','Task scheduling policy'),
 ('SPARTA:EX-0012.06','P.payload.payload_data_handling','payload_product','Science data')]:
    domain(mgmt,'managed_resource',field,refs)
    incoming(refs,'Unauthorized change to '+title.lower(),target,sat|{'deployment':'vehicle'},mgmt,
        sat|{'managed_resource':field,'operation':'set_value','authorization':'not_enforced'},
        'A management write specifically addresses '+field+' at the onboard owner without an authorization check.')
for op,ref in [('create','ATTACK:T1578.002'),('delete','ATTACK:T1578.003'),('restore','ATTACK:T1578.004')]:
    domain(mgmt,'operation',op,ref)
    domain(mgmt,'managed_resource','cloud_instance',ref)
    incoming(ref,'Unauthorized cloud instance '+op,'P.computing',{'deployment':'cloud','compute_role':'host'},mgmt,
        {'managed_resource':'cloud_instance','operation':op,'authorization':'not_enforced'},
        'A cloud management request changes the instance itself and lacks authorization.')
time=net+'time_synchronization'
domain(time,'source_authentication','present absent','SPARTA:EX-0014.01')
incoming('SPARTA:EX-0014.01','False time reference','P.shared.timekeeping',sat|{'deployment':'vehicle'},time,
        sat|{'source_authentication':'absent'},'An onboard clock accepts an unauthenticated time reference.')
domain(net+'industrial_message','authorization','enforced not_enforced','ATTACK:T0800 ATTACK:T0858 ATTACK:T0836')
for ref,operation,title in [('ATTACK:T0800','ot_device_firmware_command','Unauthorized firmware mode command'),
    ('ATTACK:T0858 ESTM:EST000022','ot_modify_device_operating_mode_command','Unauthorized operating mode change'),
    ('ATTACK:T0836 ESTM:EST000209','ot_write_command','Unauthorized logic parameter write')]:
    incoming(ref,title,'P.industrial_control.controller',{},net+'industrial_message',{'message_type':operation,'authorization':'not_enforced'},
            'A controller receives the specified operation without checking authorization.')
# Both ends of control or sensing paths must have the right role. Radio
# interference and acceptance of false data have different preconditions.
broadcast=sig+'identification_broadcast'
sensor=sig+'sensor_input'
actuator=sig+'actuator_command'
domain(broadcast,'broadcast_type','ads_b remote_id','A38:HW-S/ADSB-ID')
domain(broadcast+' '+actuator,'source_authentication','absent present','A38:HW-S/ADSB-ID A38:HW-S/ADSB-ID#2')
domain(sensor,'plausibility_check','present absent','A38:HW-S/OS')
domain(sensor,'signal_type','acoustic optical electromagnetic','A38:HW-J/OS')
domain(actuator,'signal_protection','shielded unshielded','A38:HW-J/A')
ads='P.communications.ads_b_remote_id'
domain(ads,'transceiver_role','transmit receive bidirectional','A38:HW-J/ADSB-ID')
for radio in ('receive','bidirectional'):
    receiver=uav|{'deployment':'vehicle','transceiver_role':radio}
    incoming('A38:HW-J/ADSB-ID','ADS-B reception interference',ads,receiver,broadcast,uav|{'medium':'RF','broadcast_type':'ads_b'},
            'The onboard unit receives an ADS-B broadcast on an RF channel.')
    for protocol in ('ads_b','remote_id'):
        incoming('A38:HW-S/ADSB-ID','Unverified identification broadcast',ads,receiver,broadcast,
                uav|{'medium':'RF','broadcast_type':protocol,'source_authentication':'absent'},'The identification receiver accepts an unauthenticated broadcast.')
for ref,key,value,title in [('A38:HW-J/A','signal_protection','unshielded','Actuator signal interference'),('A38:HW-S/ADSB-ID#2','source_authentication','absent','Unverified actuator set point')]:
    incoming(ref,title,'P.sensors_and_actuators.actuation',uav|{'deployment':'vehicle'},actuator,uav|{key:value},
            'The controller-to-actuator signal lacks the modeled protection.',source_kind='PROCESS',source_deployment='vehicle')
for signal in ('acoustic','optical','electromagnetic'):
    incoming('A38:HW-J/OS','Interference with sensor input','P.sensors_and_actuators.sensing',uav|{'deployment':'vehicle'},sensor,uav|{'signal_type':signal},
            'The onboard sensor relies on an externally supplied physical measurement.',source_kind='EXTERNAL ENTITY',source_role='E.measurement_source')
incoming('A38:HW-S/OS','Unvalidated sensor measurement','P.sensors_and_actuators.sensing',uav|{'deployment':'vehicle'},sensor,uav|{'plausibility_check':'absent'},
         'An external measurement enters onboard sensing without a plausibility check.',source_kind='EXTERNAL ENTITY',source_role='E.measurement_source')
release=net+'data_release'
domain(release,'release_authorization','enforced not_enforced','A38:SRV-DL A38:GCS-DE')
for ref,content in [('A38:SRV-DL','camera_feed'),('A38:SRV-LL','vehicle_location'),('A38:SRV-PIL','pilot_identity')]:
    domain(release,'data_class',content,ref)
    interaction(ref,'Unauthorized release of '+content.replace('_',' '),'P.computing','source',uav|{'deployment':'cloud'},release,
        uav|{'data_class':content,'release_authorization':'not_enforced'},'The cloud service releases this data class to an external consumer across a trust boundary.',target_kind='EXTERNAL ENTITY',boundary=True,crossing='out')
    interaction('A38:GCS-DE','Ground station data disclosure','P.ground_control','source',uav,release,
        uav|{'data_class':content,'release_authorization':'not_enforced'},'Sensitive ground station data exits the controlled network to an external recipient.',target_kind='EXTERNAL ENTITY',boundary=True,crossing='out')
ad=net+'routing_advertisement'
domain(ad,'route_validation','enforced not_enforced','A38:NL-Sink A38:NL-BH/GH')
domain(ad,'identity_binding','enforced not_enforced','A38:NL-Syb A38:NL-M')
domain(ad,'neighbor_validation','enforced not_enforced','A38:NL-W')
domain(routing,'forwarding','single_path multipath','A38:NL-BH/GH')
for ref,key,title in [('A38:NL-Sink','route_validation','Unverified route preference'),('A38:NL-Syb','identity_binding','Unbound routing identities'),('A38:NL-W','neighbor_validation','Unverified routing adjacency')]:
    incoming(ref,title,routing,uav,ad,uav|{key:'not_enforced'},'A routing process relies on peer advertisements without '+key.replace('_',' ')+'.',source_role='E.peer_vehicle')
incoming('A38:NL-BH/GH','Packet loss through a single advertised route',routing,uav|{'forwarding':'single_path'},ad,uav|{'route_validation':'not_enforced'},
         'The only forwarding path depends on an unchecked peer advertisement.',source_role='E.peer_vehicle')
domain(' '.join(air),'management_frame_protection','enabled disabled','A38:NL-D')
for f in air[:2]:
    channel('A38:NL-D','Forced disconnection of UAV link',f,uav|{'medium':'RF','radio_network':'wifi','management_frame_protection':'disabled'},
            'The vehicle-to-ground Wi-Fi link lacks protected management frames.')
domain(net+'database_query','query_binding','parameterized concatenated','A38:SW-DI ATTACK:T1190')
incoming('A38:SW-DI','Untrusted input in database query','P.computing.database_service',uav,net+'database_query',uav|{'query_binding':'concatenated','access_scope':'remote'},
         'Remote input is concatenated into queries at a database service.')
# Apply the same control vocabulary to all branches with the same precondition.
# These are explicit design alternatives. The source never sets an instance value.
domain(store,'authorization','enforced not_enforced','ATTACK:T1565.001 ATTACK:T1005 ATTACK:T1070.004')
domain(store,'data_protection','plaintext protected','A38:GCS-PB ATTACK:T1552.001')
domain(traffic,'message_protection','authenticated unauthenticated','A38:NL-M ATTACK:T1557')
domain(mgmt,'managed_resource','controller_state service_state','ATTACK:T0816 ATTACK:T1489')
domain(mgmt,'operation','restart shutdown stop','ATTACK:T0816 ATTACK:T1489')
domain(air[0],'rate_limiting','enabled disabled','A38:NL-PBJam A38:NL-F')
domain('P.computing.flight_software','input_validation','validated not_validated','A38:NL-F A38:SW-BO')
domain('P.ground_control','recovery_path','redundant single','A38:GCS-FQA')
domain('P.computing','workload_limit','enforced not_enforced','A38:SW-BD')
domain('P.computing','power_source','battery external','A38:SW-BD')
domain('P.computing','update_support','present absent','A38:SW-SCA')
domain(mgmt,'managed_resource','scheduled_workload','A38:SW-BD')
domain(mgmt,'operation','schedule','A38:SW-BD')
domain(net+'industrial_message','source_authentication','present absent','ESTM:EST000104 ATTACK:T1692.002')
domain(net+'industrial_message','rate_limiting','enabled disabled','ATTACK:T0806 ATTACK:T0814')
domain('P.industrial_control.control_logic','recovery_path','redundant single','ATTACK:T0813')
incoming('ATTACK:T0806','Unrestricted repeated control writes','P.industrial_control.field_input_and_output',{},net+'industrial_message',
         {'message_type':'ot_write_command','rate_limiting':'disabled','authorization':'not_enforced'},'Repeated input or output writes face neither an authorization check nor a rate limit.')
domain(app,'bounds_checking','enforced not_enforced','A38:SW-BO')
incoming('A38:SW-BO','Unchecked length of input to a UAV application',app,uav|{'deployment':'vehicle','bounds_checking':'not_enforced'},traffic,
         uav|{'traffic_class':'network_traffic'},'The onboard application processes external data without bounds checking.',boundary=True,crossing='in')
domain('P.computing.operating_system','privilege_enforcement','present absent','SPARTA:EX-0009.02')
incoming('SPARTA:EX-0009.02','Unrestricted onboard OS service access','P.computing.operating_system',sat|{'deployment':'vehicle','privilege_enforcement':'absent'},
         session,sat|{'protocol':'remote_terminal_session'},'The onboard operating system accepts a remote terminal session without enforcing privilege separation.',boundary=True,crossing='in')
for ref,op in [('ATTACK:T0816','shutdown'),('ATTACK:T0816','restart')]:
    incoming(ref,'Unrestricted controller restart or shutdown','P.industrial_control.controller',{},mgmt,
             {'operation':op,'managed_resource':'controller_state','authorization':'not_enforced'},'A controller management operation can stop current processing without checking authority.')
incoming('ATTACK:T1489','Unrestricted service stop',app,{'process_type':'service_application_process'},mgmt,
         {'operation':'stop','managed_resource':'service_state','authorization':'not_enforced'},'A remote service management request can stop a running service without authorization.')
incoming('ATTACK:T1692.001 ESTM:EST000215','Unverified industrial command','P.industrial_control.controller',{},net+'industrial_message',
         {'message_type':'ot_control_command','authorization':'not_enforced'},'The receiver accepts an industrial control command with no authorization check.')
for payload in ('ot_alarm_message','ot_diagnostics_message','ot_process_data_command'):
    incoming('ATTACK:T1692.002 ESTM:EST000104 ESTM:EST000214','Unverified industrial reporting','P.industrial_control.human_machine_interface',{},net+'industrial_message',
             {'message_type':payload,'source_authentication':'absent'},'A supervisory interface consumes reports with no source authentication.',source_kind='PROCESS')
incoming('A38:NL-F','Unvalidated UAV command input','P.computing.flight_software',uav|{'input_validation':'not_validated'},air[0],
        uav|{'payload_kind':'command','rate_limiting':'disabled'},'The onboard handler accepts repeated commands without input validation or rate limits.')
channel('A38:NL-PBJam','Unrestricted UAV command traffic',air[0],uav|{'rate_limiting':'disabled','payload_kind':'command'},
        'Protocol traffic to a UAV command endpoint has no rate limit.')
interaction('A38:GCS-FQA','Loss of control after application failure','P.ground_control','source',uav|{'recovery_path':'single'},air[0],
            uav|{'payload_kind':'command'},'The only control application sends commands to the vehicle with no redundant path.',target_deployment='vehicle')
incoming('A38:SW-BD','Unbounded battery-powered work','P.computing',uav|{'deployment':'vehicle','power_source':'battery','workload_limit':'not_enforced'},mgmt,
        uav|{'operation':'schedule','managed_resource':'scheduled_workload','authorization':'not_enforced'},'A battery-powered processor permits unrestricted remote work scheduling.')
interaction('A38:GCS-PB','Readable ground station password','S.data_storage.credential_storage','source',uav|{'deployment':'ground','credential_kind':'password'},store,
            {'operation':'read','data_protection':'plaintext','authorization':'not_enforced'},'The ground station reads unprotected passwords from a local store.',target_role='P.ground_control')
for i in ('CWE:CWE-862','ATTACK:M1022'):
    if i in E and active(i):
        for flag in ('enforced','not_enforced'):prop(store,'authorization',flag,i)
# Explicit semantic crosswalk. Each reference defines the control, not its observed state.
controls={
 'authorization':'CWE:CWE-862 ATTACK:M0801','command_authorization':'CWE:CWE-862 ATTACK:M0801',
 'tenant_authorization':'CWE:CWE-862','release_authorization':'CWE:CWE-862','source_authentication':'CWE:CWE-345',
 'confidentiality':'CWE:CWE-319','image_verification':'CWE:CWE-494 ATTACK:M1045',
 'input_validation':'CWE:CWE-20','rate_limiting':'CWE:CWE-770','query_binding':'CWE:CWE-89',
 'data_protection':'CWE:CWE-256','attempt_limiting':'CWE:CWE-307','identity_binding':'CWE:CWE-287',
 'workload_limit':'CWE:CWE-400','plausibility_check':'CWE:CWE-20','message_freshness':'CWE:CWE-294'}
def norm_role(s):
    return re.sub(r'\b(system|subsystem)\b','',base(s).replace('&','and').lower()).strip()
update_parents=[t for t in sorted(T) if active(t) and all(z in E[t]['definition'].lower() for z in ('read/write commands','file transfers','maintenance procedures'))]
updates={}
for t in sorted(T):
    parent=t.rsplit('.',1)[0]
    if parent not in update_parents or not active(t) or not re.search('parameter|tables|limits',E[t]['definition'],re.I):continue
    matches=[s for s,d in catalog.items() if d['level']=='system' and s[0]=='P' and norm_role(d['name'])==norm_role(name(t))]
    if len(matches)==1:updates[t]=(matches[0],parent)
@cache
def sources(pattern):return sorted(i for i in A if active(i) and re.search(pattern,name(i),re.I))
# Architecture choices. These are permitted values, never default facts.
for sid,d in catalog.items():
    if sid[0] in 'PSFE':
        for v,p in [('satellite','^spacecraft$'),('UAV','^UAV Hardware$')]:
            for i in sources(p):prop(sid,'platform',v,i)
    for k,vs in list(values[sid].items()):
        if set(vs) in ({'present'},{'absent'}):
            for i in sorted(next(iter(vs.values()))):
                for v in ('present','absent'):prop(sid,k,v,i)
    # Mission-area membership controls placement regardless of the publisher.
    ground_only=all(E[i]['item_kind'] in ('gnd_area','gnd_fg','gnd_func','gnd_did') for i in d['source_objects'])
    if sid[0] in 'PSE' and sid!='E.measurement_source' and (not ground_only or sid[0]=='E'):
        for v,p in [('vehicle','^spacecraft$|^UAV Hardware$'),('ground','^Ground Station$'),('cloud','^cloud service provider$'),('user_site','^user$')]:
            if d['name'] in ('Vehicle','Propulsion','Electrical power','Attitude determination and control','Command and data handling','Docking','Thermal control','Payload','Peer vehicle') and v!='vehicle':continue
            if d['name']=='Ground control' and v!='ground':continue
            if d['name']=='Radio' and v=='cloud':continue
            if (d['name'] in ('Flight software','Flight termination','Position receiver','Command Execution','Receiving Commands','Safe Mode','Thrust actuation','Maneuver execution') or
                any(p in ('P.docking','P.propulsion','P.command_and_data_handling','P.attitude_determination_and_control','P.thermal_control','P.payload','P.vehicle','P.electrical_power') for p in d['parents']) and len(d['parents'])==1) and v!='vehicle':continue
            for i in sources(p):prop(sid,'deployment',v,i)
    if sid=='B.trust_domain':
        d['name']='Generic Trust Boundary'
        d['interface']='Enclose elements governed by the same trust assumptions. A crossing changes the trust context.'
    if sid[0]=='F' and not sid.startswith('F.storage_exchange'):
        if sid in (sensor,actuator):continue
        for v,p in [('RF','^radio frequency'),('optical','^laser beams'),('wired','^wired link$')]:
            if d['name'] in ('Navigation signal','Radio transmission') and v!='RF':continue
            if sid==broadcast and v!='RF':continue
            if d['name']=='Optical transmission' and v!='optical':continue
            if d['name']=='Bus transfer' and v!='wired':continue
            if d['name'] in ('Uplink','Downlink','Crosslink') and v=='wired':continue
            for i in sources(p):prop(sid,'medium',v,i)
        if d['name'] in ('Bus transfer','Crosslink','Network transfer'):
            for v,p in [('command','^command execution'),('telemetry','^telemetry$')]:
                for i in sources(p):prop(sid,'payload_kind',v,i)
        if d['name'] in ('Uplink','Bus transfer','Crosslink','Network transfer','Software distribution','Downlink'):
            for i in sources('message authentication'):
                for v in ('present','absent'):prop(sid,'source_authentication',v,i)
        if d['name'] in ('Bus transfer','Uplink','Crosslink','Parameter transfer','Maintenance transfer'):
            for t in update_parents:
                for v in ('parameter_write','other'):prop(sid,'operation',v,t)
    for target,parent in updates.values():
        if sid==target:
            for v in ('command','file','maintenance'):
                for flag in ('enabled','disabled'):prop(sid,v+'_parameter_update',flag,parent)
for sid,d in catalog.items():
    for k,refs in controls.items():
        for value in list(values[sid].get(k,{})):
            for ref in refs.split():
                if ref in E and active(ref):prop(sid,k,value,ref)
    d['source_objects']=sorted(d['source_objects'])
    d['attributes']={k:'|'.join(sorted(vs)) for k,vs in values[sid].items()}
    d['attribute_evidence']={k:{v:sorted(ids) for v,ids in vs.items()} for k,vs in values[sid].items()}
    direct=[i for i in d['source_objects'] if decisions[i]['stencil']==sid]
    d['role_sources']=direct
    description=next((E[i]['definition'][:320] for i in direct if base(name(i)).casefold()==d['name'].casefold() and E[i]['definition']),None)
    d['description']=d.get('interface') or description or d['name']+' · '+kinds[sid[0]].lower()
    if d['level']=='function':
        d['relation']={'P':'performs part of','F':'specializes exchange of','S':'logical partition of','B':'refines trust check of','E':'specializes external role of'}[sid[0]]
        assert all(catalog[parent]['level']=='system' and catalog[parent]['dfd_type']==d['dfd_type'] for parent in d['parents'])
    d['evidence_kind']='direct' if direct else 'inferred interface or grouping'
    if d['name']=='Radio':d['direction']='transceiver'
    if sid=='F.storage_exchange.store_access':d['direction']='storage'
    if d['name'] in ('Uplink','Downlink','Crosslink','Navigation signal','Bus transfer'):
        d['direction']=slug(d['name'])
    d['fixed']=[k for k,v in d['attributes'].items() if '|' not in v and k in ('deployment','medium','payload_kind','party','navigation_source')]
    for key in d['attributes']:
        assert all(i in E for refs in d['attribute_evidence'][key].values() for i in refs)
# Architecture contracts are interpretation rules. No instance or deployment is inferred from them.
contracts="""
Vehicle|Mission instructions and observations|Vehicle status and mission products
Computing|Programs, workload and service requests|Execution results and platform status
Ground control|Operator instructions and vehicle reports|Vehicle commands and operator feedback
Communications|Frames or received waveforms|Transmitted waveforms or recovered frames
Sensors and actuators|Measurements or actuator requests|Sampled data or actuator feedback
Ground Networking Services|Traffic and provisioning requests|Delivered traffic and network status
Ground Security Operations Center|Security observations and asset state|Alerts and incident decisions
Ground Station|Contact requests, signals and frames|RF transmissions, recovered data and tracking observations
Ground Station as a Service|Customer requests, commands and telemetry|Booked contacts, forwarded commands and delivered telemetry
Launch Integration & Operations|Test plans, launch commands and status|Readiness reports, interlocks and launch sequences
Mission Operations Center|Mission objectives, orbital data and telemetry|Schedules, command sequences and mission products
Industrial control|Set points and field observations|Control outputs and process status
Networking|Packets and forwarding policy|Forwarded traffic and policy decisions
Access management|Claims, credentials and policies|Access decisions and privilege changes
Electrical power|Power requests and electrical readings|Switch commands, fault reports and power state
Command and data handling|Commands and onboard data|Dispatched instructions and telemetry products
Cryptographic processing|Keys, credentials and protected data|Transformed data and verification results
Propulsion|Maneuver requests and engine state|Thrust commands and burn status
Attitude determination and control|Observations and pointing targets|State estimates and torque commands
Thermal control|Thermal observations and set points|Heater requests and thermal status
Payload|Tasking and instrument observations|Instrument commands, products and status
Docking|Relative motion, contact state and docking request|Approach commands and capture status
"""
interfaces="""
wireless access|Wireless client frames|Network frames and association status
proxy forwarding|Client requests and forwarding rules|Proxied requests and responses
signal conversion|Carrier signal or bit stream|Demodulated data or modulated carrier
data acquisition|Raw sensor streams|Time-stamped samples
task scheduling|Schedule and trigger|Task activation request
asset inventory|Device observations|Inventory report
one-way forwarding|Ingress data|Forwarded data in a single permitted direction
mail relay|Inbound mail and destination|Relayed mail
network reporting|Network observations|Management report
protocol handling|Encoded ground or onboard messages|Decoded commands or formatted telemetry
approach guidance|Relative pose and approach reference|Alignment and closing commands
capture and latching|Contact signal and capture authorization|Latch command and lock confirmation
proximity sensing|Proximity observations|Relative range and contact indication
command uplink gateway|Authorized command frames|Uplink frames for transmission
telemetry downlink gateway|Recovered telemetry|Telemetry delivered to the customer
command sequencing|Timed activities and constraints|Ordered command list
ephemeris management|Orbit records and revisions|Versioned orbital data
orbit propagation|Orbital state and time interval|Predicted positions and contact windows
orbit determination|Tracking observations|Estimated orbital state
flight software|Flight state and mission commands|Control decisions and spacecraft or aircraft status
thrust actuation|Thrust set point|Valve or drive command and status
maneuver execution|Maneuver plan and constraints|Burn request and completion report
sensor fusion|Time-aligned samples|Fused state estimate
position receiver|Navigation signals|Position and time measurements
temperature sensing|Sensor samples|Temperature readings
temperature regulation|Temperature and set point|Heater or cooling request
attitude actuation|Torque request|Actuator commands and wheel state
power monitoring|Voltage and current samples|Power status and limit alarms
power regulation|Requested supply and voltage feedback|Regulator setting and status
flight termination|Abort authorization and safety state|Termination request and status
mechanism deployment|Release request and limit state|Release signal and deployment status
payload data handling|Instrument samples|Formatted payload products
payload command processing|Payload tasking|Instrument configuration commands
telemetry ingestion|Telemetry stream and dictionary|Decoded measurements
radio|Frames or a modulated carrier|Radiated waveform or decoded frames
human machine interface|Operator input and process state|Control request and display data
operator interface|User input and execution feedback|Operation request and displayed result
field input and output|Field samples or output requests|Process values or device signals
controller|Process values and set points|Control requests and status
control logic|Process state and control law|Updated control output
control program|Program instructions and process inputs|Computed process outputs
routing|Packet and forwarding table|Next-hop packet
switching|Frame and forwarding state|Forwarded frame
traffic filtering|Packet and security policy|Forward or discard decision
gateway|Ingress messages|Translated or relayed messages
vpn termination|Tunnel frames and keys|Decoded packets or encapsulated frames
authorization|Identity and resource policy|Access decision
application execution|Application request and data|Application response
software execution|Instructions and input data|Execution results
actuation|Actuator set point|Drive command and feedback
sensing|Sensor observations|Digitized measurements
"""
pairs={x.split('|')[0]:x.split('|')[1:] for x in contracts.strip().splitlines()}
functions=[x.split('|') for x in interfaces.strip().splitlines()]
for sid,d in catalog.items():
    if sid[0]!='P':continue
    if d['level']=='system':
        d['input'],d['output']=pairs[d['name']]
        d['description']=d['input']+' → '+d['output']
        d['basis']='system responsibility'
    else:
        pair=next((r[1:] for r in functions if d['name'].casefold().startswith(r[0])),None)
        if pair:
            d['input'],d['output']=pair
            d['description']=' → '.join(pair)
        d['basis']='functional transformation' if pair or d.get('interface') else 'source-defined function'
        assert d['description']!=d['name']+' · process',d['name']
        assert all(d['name'].casefold()!=catalog[p]['name'].casefold() for p in d['parents'])

actions={
 'observation':'accesses reads copies monitors enumerates queries',
 'impersonation':'spoofs forges injects',
 'modification':'modifies adds deletes encrypts obfuscates hides creates installs loads',
 'interruption':'jams impairs disables blocks unmounts',
 'execution':'executes runs abuses'}
family={a:k for k,v in actions.items() for a in v.split()}
context=defaultdict(list);relations=defaultdict(list);reasons=defaultdict(Counter)
for table,link,a,p,b,where,detail in L:
    # Reverse only reference associations. A reverse action is not an attack on its subject.
    if a in A and b in T and p!='rdfs:seeAlso':
        reasons[b]['reverse relation is not an attack on its subject']+=1
        continue
    if a in A and b in T:a,b=b,a
    if a not in T and b in T:a,b=b,a
    if a not in T:continue
    if b not in A:
        context[a].append([link,b,p])
        continue
    if not active(a) or not active(b):
        reasons[a]['inactive source or target']+=1
        continue
    action=p.removeprefix('d3f:')
    if action in family and p.startswith('d3f:') and table!='link_stage2':
        relations[a].append((action,b,link,table))
    elif link.startswith(('U01#','U06#','E044#','E190#')):
        relations[a].append(('associated',b,link,table))
    else:reasons[a]['indirect, modal, product or nonspecific association']+=1
def branch(s,attrs,role='node',**g):
    return dict(stencil_id=s,attributes=attrs,anchor_role=role,graph=g)
def store_rules(s,facts,action):
    operations={'reads':'read','accesses':'read','copies':'export','enumerates':'enumerate',
                'modifies':'write','creates':'create','deletes':'delete','adds':'append'}
    if action not in operations:return [],'a store alone cannot establish fabrication or use of a credential'
    op=operations[action]
    role='source' if op in ('read','export','enumerate') else 'target'
    return [branch(s,facts,role,flow='F.storage_exchange.store_access',flow_attrs={'operation':op,'authorization':'not_enforced'})], 'the named storage operation lacks authorization on this exact read or write path'
def radio_paths(s,facts):
    return [branch(s,dict(facts,remote_configuration='enabled'),'target',flow='F.network_transfer.'+flow,
        flow_attrs={'platform':'satellite','payload_kind':payload})
        for flow,payload in [('uplink','command'),('bus_transfer','command'),('software_distribution','software_update')]]
def vehicle_links():
    # A38 4.2.4 covers GCS-to-aircraft, aircraft-to-GCS and peer aircraft.
    # A bus inside a single vehicle is not one of these external channels.
    return [k for k in ('F.network_transfer.uplink','F.network_transfer.downlink','F.network_transfer.crosslink') if k in catalog]
def compile_rule(t,action,b):
    d=decisions[b];s=d['stencil'];facts=d['attributes'].copy()
    title=name(t).lower();target=name(b).lower();kb=E[t]['kb']
    if not s:return [],'no model representation of target'
    if kb=='SPARTA':facts['platform']='satellite'
    if kb=='A38':facts['platform']='UAV'
    text=E[t]['definition'].lower()
    # Preserve the action's object semantics. Reading a stored password is not login.
    if target=='password' and action=='accesses':
        if 'guess passwords' in text or 'password spraying' in text:
            auth={'attempt_limiting':'disabled'}
            if 'password spraying' in text:auth['account_scope']='multiple'
            return [branch('P.shared.authentication',auth,'target',flow='F.network_transfer.authentication_request',flow_attrs={'credential_type':'password'})],'password-bearing authentication requests with unrestricted attempts'
        return [],'offline recovery requires an obtained verifier, not a password read'
    if target=='session cookie' and action=='adds':
        return [],'using a stolen session cookie is not an append to a credential store'
    if target=='cloud instance metadata' and action in ('creates','deletes','modifies'):
        return [],'cloud instance lifecycle is not a metadata-store write'
    if target=='system configuration database' and action=='creates':
        return [],'creating a database is not privilege elevation'
    if target=='configuration resource' and action=='accesses':
        return [],'a generic configuration read does not identify system location information'
    if target=='compiler configuration file' and action=='modifies':
        return [],'a compiler input alone does not establish an executing build tool'
    if target=='access token' and action=='copies':
        return [],'a stored token export does not demonstrate process token impersonation'
    if action=='associated':
        if E[b]['item_kind']=='a38_component' and s.startswith('F.'):
            if re.fullmatch('replay attack',title):
                return [branch(k,dict(facts,message_freshness='not_checked'),'flow') for k in [s,*vehicle_links()]],'recordable UAV exchange without a freshness check'
            if re.fullmatch('relay attack',title):
                return [branch(s,dict(facts,link_medium='wireless'),'flow')]+[branch(k,dict(facts,medium='RF'),'flow') for k in vehicle_links()],'wireless communication path'
            if re.fullmatch('person.in.the.middle',title):
                return [branch(k,dict(facts,source_authentication='absent'),'flow') for k in [s,*vehicle_links()]],'unauthenticated communication between peers'
            if 'radio frequency' in title and 'jamming' in title:
                return [branch(s,dict(facts,medium='RF'),'flow')],'RF transfer required'
            if 'command injection' in title and 'control unit' in E[t]['definition'].lower():
                return [branch('F.network_transfer.uplink',dict(facts,payload_kind='command',source_authentication='absent'),'flow',source_deployment='ground',target_deployment='vehicle')],'unauthenticated control command path'
        return [],'target association does not establish mechanism'
    if 'signal' in target and 'gnss' in target:
        return [branch(s,dict(facts,medium='RF'),'flow',source_kind='EXTERNAL ENTITY',source_role='E.navigation_source',target_deployment='vehicle',receiver='GNSS')],'GNSS source to a modeled navigation receiver'
    if ('uplink' in title or 'downlink' in title) and 'jamming' in title:
        up='uplink' in title
        flow='F.network_transfer.'+('uplink' if up else 'downlink')
        sd,td=('ground','vehicle') if up else ('vehicle','ground')
        attrs={'medium':'RF','platform':facts['platform']} if 'platform' in facts else {'medium':'RF'}
        if target=='receiver':
            return [branch(s,dict(facts,deployment=td,transceiver_role=role),'target',flow=flow,flow_attrs=attrs,source_deployment=sd,target_deployment=td) for role in ('receive','bidirectional')],'receiver at receiving end of directed RF link'
        if target=='wireless link':
            return [branch(flow,attrs,'flow',source_deployment=sd,target_deployment=td)],'directed RF link'
    if action=='jams' and target=='wireless link':
        if 'radio frequency' in title:return [branch(s,dict(facts,medium='RF'),'flow')]+[branch(k,{'medium':'RF','platform':facts['platform']},'flow') for k in vehicle_links() if 'platform' in facts],'RF transfer, including directed vehicle links'
        return [],'link subtype or location not represented'
    if s.startswith('F.'):
        if 'bus network' in target and kb=='SPARTA':
            return [branch(s,dict(facts,source_authentication='absent'),'flow',source_deployment='vehicle',target_deployment='vehicle')],'unauthenticated onboard bus messages'
        if action=='monitors' and 'packet sniffing' in title:return [],'same readable traffic exposure as the shared network capture rule'
        return [],'path, protocol or direction requires additional evidence'
    if s=='S.data_storage.event_logs' and 'exhausting finite' in E[t]['definition'].lower():
        return [branch(s,dict(facts,deployment='vehicle',retention='overwrite_oldest'),'target',flow='F.storage_exchange.store_access',flow_attrs={'operation':'append'})],'onboard circular log with an incoming append path'
    if s=='S.data_storage.control_program' and 'project file' in title:
        return [],'a controller program does not establish the existence of an engineering project file'
    if s=='S.data_storage.event_logs' and target.startswith('command history log') and action in ('modifies','accesses'):
        if kb=='SPARTA':facts['deployment']='vehicle'
        return store_rules(s,facts,action)
    if s in ('S.data_storage.job_schedule','S.data_storage.windows_registry') and action=='modifies':
        return store_rules(s,facts,action)
    if s=='S.data_storage.repository':
        # Only the exposed object and operation are inferred, never execution,
        # credential extraction, persistence or the intent of a particular actor.
        if target=='file' and action=='modifies' and not ('stored data manipulation' in title or 'wiper' in title):return [],'a generic file write cannot establish the named mechanism'
        if action in ('reads','accesses','modifies','deletes','creates') and target in {
          'file','password file','directory','volume','network file share resource','code repository',
          'web file resource','user init script','network init script file resource','powershell profile script',
          'kernel module','email','clipboard','web script file','operating system file','block device','removable media device',
          'property list file','archive file','custom archive file','file system metadata','office application file'}:
            if action=='accesses' and any(x in title for x in ('hijack','injection','proc memory')):return [],'memory access requires an executing process context'
            return store_rules(s,facts,action)
    if s.startswith('S.') and action in ('modifies','reads','accesses','deletes','copies','enumerates','creates','forges','adds'):
        # Compile the minimal action–object applicability statement, not an exploit claim.
        if target.startswith('cloud '):facts['deployment']='cloud'
        if s.endswith(('.configuration','.identity_records','.credential_storage','.firmware','.process_history','.control_program')) or target in ('cloud storage','primary storage','computing snapshot'):
            return store_rules(s,facts,action)
    if s=='P.industrial_control.control_logic':
        if action=='modifies' and 'tasking' in title:
            return [branch(s,dict(facts,task_reassignment='enabled'),'target',flow='F.network_transfer.industrial_message',flow_attrs={'message_type':'ot_device_configuration_command'})],'controller tasking over a configuration interface'
        if action=='impairs' and 'control' in title:
            return [branch(s,dict(facts,recovery_path='single'),'target',flow='F.network_transfer.industrial_message',flow_attrs={'message_type':'ot_control_command','rate_limiting':'disabled'})],'a single control path accepts unthrottled control commands'
        return [],'industrial control role does not establish the cited mechanism'
    if target in ('satellite transponder','software-defined radio') and action=='modifies' and kb=='SPARTA':
        if target=='satellite transponder':facts['deployment']='vehicle'
        return radio_paths(s,facts),'programmable radio with a modeled remote command or software update path'
    if target=='flight software' and action=='modifies' and kb=='SPARTA':
        return [branch(s,dict(facts,input_validation='not_validated'),'target',flow='F.network_transfer.'+f,
                    flow_attrs={'platform':'satellite','payload_kind':payload}) for f,payload in
                    [('uplink','command'),('bus_transfer','command'),('bus_transfer','telemetry'),('parameter_transfer','parameter_file')]],'incoming data to a handler with explicitly missing input validation'
    if action in ('abuses','executes','runs','loads','installs','injects','creates','adds','hides','obfuscates','encrypts'):
        return [],'target existence cannot establish execution or prerequisite'
    if s.startswith('S.') and ('configuration' in target or 'log' in target or 'firmware' in target or 'account' in target or 'credential' in target):
        if action in ('modifies','reads','deletes','accesses','copies','enumerates') and target in title:
            return store_rules(s,facts,action)
    return [],'specific target, access path or mechanism not established'
def basis_for(sid,facts):
    """Use only the owning concept or an explicitly selected specialization.
    Membership in a palette group is insufficient evidence for a threat."""
    info=catalog[sid]
    if not info['role_sources']:
        return sorted({i for k,v in facts.items() for i in info['attribute_evidence'].get(k,{}).get(v,[]) if i in info['source_objects']}) or info['source_objects']
    specifics=[];general=[]
    for i in info['role_sources']:
        attrs=decisions[i]['attributes']
        if any(k in facts and facts[k]!=v for k,v in attrs.items()):continue
        if any(k not in ('platform','deployment') and k in facts for k in attrs):specifics.append(i)
        elif not attrs or set(attrs)<={'deployment','platform'}:general.append(i)
    if specifics:return sorted(specifics)
    anchors={
      'F.network_transfer.uplink':['D3FEND:WirelessCommand'],
      'F.network_transfer.downlink':['SPARTA:SD-0.0_2.0_7.0_2.0'],
      'P.sensors_and_actuators.sensing':['A38:HW/Other Sensors'],
      'P.industrial_control.controller':['D3FEND:OTController'],
      'P.communications.radio':['D3FEND:Receiver','D3FEND:Transceiver'],
      'F.network_transfer':['D3FEND:WirelessLink'] if facts.get('medium')=='RF' else ['A38:4.2.4'],
      'P.computing':['A38:4.2.5'] if facts.get('deployment')=='cloud' else ['D3FEND:VehicleComputer'],
      'F.network_transfer.traffic':['D3FEND:NetworkTraffic']}
    exact=sorted(set(info['role_sources'])&set(anchors.get(sid,[])))
    if exact:return exact
    local=[i for i in general if E[i]['kb']=={'satellite':'SPARTA','UAV':'A38'}.get(facts.get('platform'))]
    return sorted(local or general)
pool={};audit={}
for t in sorted(T):
    for action,b,link,table in sorted(relations[t]):
        branches,why=compile_rule(t,action,b)
        # Group only the architecture-level applicability statement. The contributing
        # technique IDs and their different preconditions remain evidence, not findings.
        key=(action,b,json.dumps(branches,sort_keys=True)) if branches and action!='associated' else (t,action,b if action!='associated' else '')
        if key not in pool:
            pool[key]=dict(threat_id='K-'+hashlib.sha256(repr(key).encode()).hexdigest()[:16],
                name=(action.capitalize()+' · '+name(b) if branches and action!='associated' else name(t)+(' / '+action+' '+name(b) if action!='associated' else '')),
                family=family.get(action,'associated behavior'),action=action,source_ttp_ids=[t],
                evidence=[],conditions=[])
        item=pool[key]
        if t not in item['source_ttp_ids']:item['source_ttp_ids'].append(t)
        item['evidence'].append(dict(ttp=t,asset=b,link=link,table=table,reason=why))
        if action=='associated' and any(a!='associated' and compile_rule(t,a,obj)[0] for a,obj,_,_ in relations[t]):
            branches=[];item['evidence'][-1]['reason']='superseded by explicit action relation'
        for br in branches:
            if br not in item['conditions']:item['conditions'].append(br)
        reasons[t][item['evidence'][-1]['reason']]+=1
    def derived(action,sid,reason,branches,additional=()):
        key=(t,action,sid)
        assets=sorted({i for b in branches for i in basis_for(sid,b['attributes'])})
        assert assets,(sid,action)
        pool[key]=dict(threat_id='K-'+hashlib.sha256(repr(key).encode()).hexdigest()[:16],name=action+' · '+catalog[sid]['name'],
            family='architecture interaction',action=action,source_ttp_ids=[t],additional_evidence=list(additional),
            evidence=[dict(ttp=t,asset=i,link='',table='definition',reason=reason) for i in assets],
            conditions=branches)
        reasons[t][reason]+=1
    if t in updates:
        sid,parent=updates[t]
        paths=[]
        for path,flow in [('command','uplink'),('command','bus_transfer'),('command','crosslink'),('file','parameter_transfer'),('maintenance','maintenance_transfer')]:
            attrs={'platform':'satellite','deployment':'vehicle',path+'_parameter_update':'enabled'}
            f={'platform':'satellite','operation':'parameter_write'}
            f['payload_kind']={'command':'command','file':'parameter_file','maintenance':'maintenance'}[path]
            origin={'source_deployment':'vehicle'} if flow in ('bus_transfer','crosslink') else {}
            paths.append(branch(sid,attrs,'target',flow='F.network_transfer.'+flow,flow_attrs=f,target_deployment='vehicle',**origin))
        derived('Parameter modification',sid,'subsystem title and editable values in definition, update paths in parent',paths,[parent])
    text=E[t]['definition'].lower()
    if active(t) and E[t]['kb']=='SPARTA' and ('previously accepted' in text and 'telecommands' in text or 'retransmitting messages on the spacecraft bus' in text):
        bus='spacecraft bus' in text
        sid='F.network_transfer.'+('bus_transfer' if bus else 'uplink')
        facts={'platform':'satellite','message_freshness':'not_checked'}
        if not bus:facts['payload_kind']='command'
        derived('Replay',sid,'replayable message on the indicated channel without a freshness check',
                [branch(sid,facts,'flow',source_deployment='vehicle' if bus else 'ground',target_deployment='vehicle')])
    if active(t) and 'cross-organization links' in text and 'mission data' in text and 'partner' in text:
        sid='F.network_transfer.partner_exchange'
        derived('Interception across organizations',sid,'explicit partner-to-operations communication across organizations',
            [branch(sid,{'platform':'satellite','payload_kind':'mission_data'},'flow',boundary=True,party='E.partner_service')])
    if active(t) and 'jam the downlink signal' in text and 'telemetry' in text and 'ground' in text:
        sid='F.network_transfer.downlink'
        derived('Telemetry interference',sid,'telemetry delivery from vehicle to ground',
            [branch(sid,{'platform':'satellite','payload_kind':'telemetry'},'flow',source_deployment='vehicle',target_deployment='ground')])
    audit[t]={'reasons':dict(reasons[t]) or {'no direct asset relation':1},'context':sorted(context[t])}
# Merge identical architecture statements across publications. Keep all
# contributing techniques and the graph required by each alternative.
for ids,title,owner,role,facts,graph,why in profiles:
    key=('interaction',title,owner)
    if key not in pool:
        pool[key]=dict(threat_id='K-'+hashlib.sha256(repr(key).encode()).hexdigest()[:16],
            name=title+' · '+catalog[owner]['name'],family='architecture interaction',action=title,
            source_ttp_ids=[],evidence=[],conditions=[])
    entry=pool[key]
    b=branch(owner,facts,role,**graph)
    if b not in entry['conditions']:entry['conditions'].append(b)
    for ref in ids:
        if ref not in entry['source_ttp_ids']:entry['source_ttp_ids'].append(ref)
        reasons[ref][why]+=1
        audit[ref]['reasons']=dict(reasons[ref])
        for sid in sorted({owner,graph.get('flow',owner)}):
            for a in basis_for(sid,facts if sid==owner else graph['flow_attrs']):
                evidence=dict(ttp=ref,asset=a,link='',table='definition',reason=why)
                if evidence not in entry['evidence']:entry['evidence'].append(evidence)
# A generic and a platform-specific instance of the same action on the very
# same object are a single finding. Preserve the scope of each evidence path.
generic={}
def without_platform(h):
    if h['action'] not in family or len(h['conditions'])!=1:return None
    b=h['conditions'][0]
    attrs={k:v for k,v in b['attributes'].items() if k!='platform'}
    return h['action'],h['evidence'][0]['asset'],json.dumps(dict(b,attributes=attrs),sort_keys=True)
for h in pool.values():
    key=without_platform(h)
    if key and 'platform' not in h['conditions'][0]['attributes']:generic[key]=h
for ident,h in list(pool.items()):
    base_row=generic.get(without_platform(h))
    if base_row and h is not base_row:
        for r in h['evidence']:r['scope']=h['conditions'][0]['attributes']['platform']
        base_row['source_ttp_ids']=sorted(set(base_row['source_ttp_ids']+h['source_ttp_ids']))
        base_row['evidence'].extend(h['evidence'])
        del pool[ident]
for h in pool.values():
    if h['conditions'] and h['action'] in family:
        facts=h['conditions'][0]['attributes']
        h['name']=dict(modifies='Modification of',accesses='Access to',impairs='Disruption of',reads='Reading of',
            copies='Copying of',jams='Jamming of',spoofs='Spoofing of',creates='Creation of',deletes='Deletion of',
            forges='Forgery of',monitors='Monitoring of',enumerates='Enumeration of',adds='Addition to',
            disables='Disabling of',abuses='Overflow of').get(h['action'],h['action'])+' '+name(h['evidence'][0]['asset'])
        qualifier=[facts.get('platform')]
        flows={b['graph'].get('flow') for b in h['conditions']}
        if len(flows)==1 and flows <= {'F.network_transfer.uplink','F.network_transfer.downlink'}:
            qualifier.append(catalog[next(iter(flows))]['name'])
        if h['conditions'][0]['anchor_role']=='flow':qualifier.append(catalog[h['conditions'][0]['stencil_id']]['name'])
        if any(qualifier):h['name']+=' ('+', '.join(filter(None,qualifier))+')'
        if h['conditions'][0]['stencil_id']=='P.shared.authentication':
            h['name']=name(h['source_ttp_ids'][0])
    for br in h['conditions']:
        for sid,attrs in [(br['stencil_id'],br['attributes']),(br['graph'].get('flow'),br['graph'].get('flow_attrs',{}))]:
            if not sid:continue
            assert sid in catalog and all(v in values[sid][k] for k,v in attrs.items()),(sid,attrs,h)
# One result per modeled event. Reading and accessing the same record
# on the same operation are indistinguishable from a DFD perspective.
seen_reads={}
for key,h in list(pool.items()):
    if not h['conditions'] or h['action'] not in ('reads','accesses'):continue
    if not all(b['anchor_role']=='source' and b['graph'].get('flow')==store for b in h['conditions']):continue
    sig=json.dumps(h['conditions'],sort_keys=True)
    if sig not in seen_reads:
        seen_reads[sig]=h
        continue
    base_row=seen_reads[sig]
    base_row['evidence'].extend(h['evidence'])
    base_row['source_ttp_ids']=sorted(set(base_row['source_ttp_ids']+h['source_ttp_ids']))
    del pool[key]
# Supporting references must describe the same path. Do not manufacture
# another alert for a second publisher or infer each individual technique.
corroboration=[
 ('ATTACK:T1040','A38:NL-PS/A','capture of readable UAV traffic','UAV'),
 ('SPARTA:EX-0016.01','CAPEC:CAPEC-559 SPACESHIELD:T2049 AERO:SV-AV-1','RF interference with spacecraft reception','satellite'),
 ('SPARTA:EX-0016.02','SPACESHIELD:T2050 AERO:SV-AV-1','RF interference with ground reception','satellite'),
 ('SPARTA:EXF-0003','AERO:SV-CF-2','space-link interception','satellite'),
 ('SPARTA:IA-0007.01','AERO:SV-SP-9 ATTACK:T1195.002','software delivery integrity','satellite'),
 ('SPARTA:EX-0014.01','AERO:SV-AV-2','disruption of time-dependent functions','satellite'),
 ('ATTACK:T1110.001','A38:NL-PB','guessing a password on a UAV authentication path','UAV'),
 ('A38:NL-RFJam','CAPEC:CAPEC-601','radio channel interference','UAV')]
for prior,more,reason,scope in corroboration:
    for h in list(pool.values()):
        if not h['conditions'] or prior not in h['source_ttp_ids']:continue
        if prior.startswith('SPARTA:EX-0016') and h['action']!='jams':continue
        for t in support(more):
            if t in h['source_ttp_ids']:continue
            h['source_ttp_ids'].append(t)
            h['evidence'].append(dict(ttp=t,asset=h['evidence'][0]['asset'],link='',table='definition',reason=reason,scope=scope))
            audit[t]['reasons'][reason]=1
# A catalog item with no testable branch is a KB record, not a threat rule.
# Preserve that evidence in a separately addressable register.
references=[]
for key,h in list(pool.items()):
    if not h['conditions']:
        references.append(pool.pop(key))
        continue
    h['source_ttp_ids']=sorted(set(h['source_ttp_ids']))
    assert h['evidence'] and h['source_ttp_ids']
    assert set(h['source_ttp_ids'])=={r['ttp'] for r in h['evidence']},h['name']
    for b in h['conditions']:
        g=b['graph']
        assert b['anchor_role'] in ('source','target','flow')
        assert bool(g.get('flow'))==(b['anchor_role']!='flow')
        assert not g.get('boundary') or g['boundary'] is True
        assert not g.get('crossing') or g['boundary'] is True
        assert all(g[k] in catalog for k in ('source_role','target_role','party') if k in g)
catalog,conversions=compile_schema(catalog,decisions,pool,E)
changes=semantics['apply'](catalog,decisions,pool,E)
# A function that runs as software checks its input or passes it on unchecked (software_functions.tsv).
for sid,basis in semantics['software'].items():
    if sid not in catalog:continue
    for i in ['CWE:CWE-20',*basis]:
        if i in E and active(i):
            for v in ('validated','not_validated'):semantics['union_evidence'](catalog[sid],'input_validation',v,[i])
    if 'input_validation' in catalog[sid]['attributes']:
        group,label=semantics['facets']['input_validation']
        catalog[sid]['property_info']['input_validation']=dict(group=group,meaning=label)
dump('catalog',{'stencils':list(catalog.values()),'roleChanges':changes})
for m in conversions.values():
    prev=m['to']
    for v in m['values'].get('mechanism_kind',{}).values():v['attrs'].pop('mechanism_kind',None)
    if prev in changes:
        m['to']=changes[prev]['to']
        m['base'].update(changes[prev]['attrs'])
    for values in m['values'].values():
        for change in values.values():
            if change['to'] in changes:
                moved=changes[change['to']]
                change['to']=moved['to']
                change['attrs'].update(moved['attrs'])
dump('conversions',conversions)
dump('assets',decisions)
by_ttp=defaultdict(set)
for h in pool.values():
    for i in h['source_ttp_ids']:by_ttp[i].add(h['threat_id'])
for h in references:
    h['related_rule_ids']=sorted(set().union(*(by_ttp[i] for i in h['source_ttp_ids'])))
for t,entry in audit.items():
    e=E[t]
    entry['rules']=sorted(by_ttp[t])
    if not active(t) or e['status']=='catalog not received':result='source_unavailable_or_withdrawn'
    elif e['item_kind'] in ('atk_soft','atk_camp','atk_tactic','sparta_tactic','ss_tactic','estm_tactic'):result='software_campaign_or_tactic_context'
    elif entry['rules']:result='rule_evidence'
    elif not e['definition']:result='no_publisher_mechanism'
    elif relations[t]:result='unproven_interaction'
    else:result='no_verified_asset_path'
    entry['interpretation']=result
dump('references',{'records':references})
dump('threat_catalog',{'threats':list(pool.values())})
dump('ttp_audit',audit)
counts=dict(references=len(references),objects=len(E),kbs=len({e['kb'] for e in E.values()}),links=sum(data['stats'].values()),assets=Counter(d['decision'] for d in decisions.values()),stencils=len(catalog),levels=Counter(d['level'] for d in catalog.values()),properties=sum(len(d['attributes']) for d in catalog.values()),ttp=len(T),threats=len(pool),active=sum(bool(h['conditions']) for h in pool.values()),branches=sum(len(h['conditions']) for h in pool.values()),input_sha256=hashlib.sha256(raw.encode()).hexdigest())
dump('counts',counts)
print(counts)
