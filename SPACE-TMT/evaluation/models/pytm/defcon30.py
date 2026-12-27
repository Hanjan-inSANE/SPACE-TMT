"""pytm model of the system description defcon30.json.

Call tm.resolve() directly: tm.check() and tm.process() of pytm 1.4.0 overwrite the protocol,
encryption and destination controls of every flow with the defaults of its sink and source.
"""
from pytm import (TM, Actor, Boundary, Classification, Data, Dataflow, Datastore, DatastoreType,
                  ExternalEntity, Lifetime, Process, Server)

TM.reset()
tm = TM('Spacecraft with VxWorks flight computer')
tm.description = 'Spacecraft with VxWorks flight computer. Elements, stores and flows as documented in the system description.'

# Boundaries
b_internet = Boundary('Internet', description='Internet')
b_mission_ground_network = Boundary('Mission Ground Network', description='Mission Ground Network')
b_space_segment = Boundary('Space Segment', description='Space Segment')
b_research_environment = Boundary('Research Environment', description='Research Environment. Where the digital twin runs. Not part of the operational mission.')

# Data
d_requests_to_the_public_portal = Data('requests to the public portal', classification=Classification.PUBLIC)
d_login_tasking_and_data_requests = Data('login, tasking and data requests', classification=Classification.SECRET, isCredentials=True, credentialsLife=Lifetime.UNKNOWN)
d_command_entry = Data('command entry', classification=Classification.SECRET)
d_tasking_requests = Data('tasking requests', classification=Classification.RESTRICTED)
d_telecommands_including_memory_loads = Data('telecommands, including memory loads', classification=Classification.SECRET)
d_protected_telecommands = Data('protected telecommands', classification=Classification.SECRET)
d_telemetry_memory_dumps = Data('telemetry, memory dumps', classification=Classification.RESTRICTED)
d_decrypted_telecommands = Data('decrypted telecommands', classification=Classification.SECRET)
d_user_credentials = Data('user credentials', classification=Classification.SECRET, isCredentials=True, credentialsLife=Lifetime.UNKNOWN, isStored=True)
d_operator_credentials = Data('operator credentials', classification=Classification.SECRET, isCredentials=True, credentialsLife=Lifetime.UNKNOWN, isStored=True)
d_flight_software_code_and_data_kernel_memory = Data('flight software code and data, kernel memory', classification=Classification.SECRET, isStored=True)

# External parties
a_remote_attacker = Actor('Remote Attacker', inBoundary=b_internet, description='External untrusted party on the Internet, as contained in the published model')
a_mission_operator = Actor('Mission Operator', inBoundary=b_mission_ground_network, description='Operator who commands the spacecraft from the mission ground system. Functions: prepare and release telecommands; review telemetry', isAdmin=True)
a_mission_data_user = Actor('Mission Data User', inBoundary=b_internet, description="User of the mission's data. Functions: log in to the portal; request tasking and fetch mission data")

# System elements and their stores
e_mission_portal = Server('Mission-Portal', inBoundary=b_mission_ground_network, OS='Linux', description='Internet-facing web portal for mission data and tasking. Functions: authenticate data users; deliver mission data; accept tasking requests and forward them to the command module. Software: Mission data and tasking portal. Documented controls: internet_facing=True; user_authentication=True')
e_mission_portal.controls.implementsAuthenticationScheme = True
e_mission_portal.controls.hasAccessControl = True
s_mission_portal_credentials = Datastore('Mission-Portal.credentials', inBoundary=b_mission_ground_network, storesSensitiveData=True, description='Data store of Mission-Portal. Holds: user credentials')
e_command_module = Server('Command-Module', inBoundary=b_mission_ground_network, OS='Linux', description='Mission control server that builds and authorises telecommands. Functions: authenticate operators; build command packets, including memory load and memory dump commands; authorise telecommands; send telecommands to the ground station. Software: Mission control software (telecommand builder). Documented controls: operator_authentication=True; telecommand_authorisation=True')
e_command_module.controls.implementsAuthenticationScheme = True
e_command_module.controls.hasAccessControl = True
e_command_module.controls.authorizesSource = True
s_command_module_credentials = Datastore('Command-Module.credentials', inBoundary=b_mission_ground_network, storesSensitiveData=True, description='Data store of Command-Module. Holds: operator credentials')
e_ground_station = Server('Ground-Station', inBoundary=b_mission_ground_network, OS='Linux', description='Ground station that protects telecommands and exchanges radio frames with the spacecraft. Functions: encrypt and authenticate telecommands before uplink (SDLS); build CCSDS transfer frames with security header and trailer; transmit the uplink; receive the downlink and recover telemetry. Software: TT&C front end (CCSDS, SDLS). Documented controls: telecommand_encryption=True; telecommand_authentication=True')
e_ground_station.controls.providesConfidentiality = True
e_ground_station.controls.authenticatesSource = True
e_ground_station.controls.providesIntegrity = True
e_spacecraft_communication_module = Process('Spacecraft-Communication-Module', inBoundary=b_space_segment, OS='Radio firmware', description='Spacecraft transceiver that recovers telecommands and forwards them to the C&DH computer. Functions: receive and demodulate the uplink; decode CCSDS telecommand frames; verify and decrypt telecommands (receiving end of SDLS); forward accepted telecommands over the bus; transmit protected telemetry. Software: CCSDS telecommand decoder with SDLS. Documented controls: telecommand_decryption=True; telecommand_authentication=True')
e_spacecraft_communication_module.controls.providesConfidentiality = True
e_spacecraft_communication_module.controls.authenticatesSource = True
e_spacecraft_communication_module.controls.providesIntegrity = True
e_spacecraft_cdh_vxworks = Process('Spacecraft-CDH-VxWorks', inBoundary=b_space_segment, OS='VxWorks', description='Command and data handling computer that runs the flight software. Functions: receive telecommands from the bus; interpret and dispatch command packets; execute memory load and memory dump services; schedule flight software tasks (VxWorks kernel); produce telemetry. Software: Flight software with memory load/dump services. Hardware: PowerPC')
s_spacecraft_cdh_vxworks_flight_software_memory = Datastore('Spacecraft-CDH-VxWorks.Flight-Software-Memory', inBoundary=b_space_segment, isSQL=False, storesSensitiveData=True, description='Data store of Spacecraft-CDH-VxWorks. Holds: flight software code and data, kernel memory. Medium: RAM')

# Dataflows
f_attacker_to_portal = Dataflow(a_remote_attacker, e_mission_portal, 'Attacker-to-Portal', protocol='HTTPS', data=d_requests_to_the_public_portal, description='Carries: requests to the public portal. Medium: internet')
f_attacker_to_portal.controls.isEncrypted = True
f_attacker_to_portal.controls.authenticatesSource = False
f_attacker_to_portal.controls.implementsAuthenticationScheme = False
f_user_to_portal = Dataflow(a_mission_data_user, e_mission_portal, 'User-to-Portal', protocol='HTTPS', data=d_login_tasking_and_data_requests, description='Carries: login, tasking and data requests. Medium: internet')
f_user_to_portal.controls.isEncrypted = True
f_user_to_portal.controls.authenticatesSource = True
f_user_to_portal.controls.implementsAuthenticationScheme = True
f_operator_to_command = Dataflow(a_mission_operator, e_command_module, 'Operator-to-Command', protocol='HTTPS', data=d_command_entry, description='Carries: command entry. Medium: LAN')
f_operator_to_command.controls.isEncrypted = True
f_operator_to_command.controls.authenticatesSource = True
f_operator_to_command.controls.implementsAuthenticationScheme = True
f_operator_to_command.controls.authorizesSource = True
f_portal_to_command = Dataflow(e_mission_portal, e_command_module, 'Portal-to-Command', protocol='HTTPS', data=d_tasking_requests, description='Carries: tasking requests. Medium: LAN')
f_portal_to_command.controls.isEncrypted = True
f_portal_to_command.controls.authenticatesSource = True
f_portal_to_command.controls.implementsAuthenticationScheme = True
f_command_to_ground_station = Dataflow(e_command_module, e_ground_station, 'Command-to-Ground-Station', protocol='TCP', data=d_telecommands_including_memory_loads, description='Carries: telecommands, including memory loads. Medium: LAN')
f_command_to_ground_station.controls.isEncrypted = True
f_command_to_ground_station.controls.authenticatesSource = True
f_command_to_ground_station.controls.implementsAuthenticationScheme = True
f_uplink = Dataflow(e_ground_station, e_spacecraft_communication_module, 'Uplink', protocol='CCSDS TC with SDLS', data=d_protected_telecommands, description='Carries: protected telecommands. Medium: RF')
f_uplink.controls.isEncrypted = True
f_uplink.controls.authenticatesSource = True
f_uplink.controls.implementsAuthenticationScheme = True
f_downlink = Dataflow(e_spacecraft_communication_module, e_ground_station, 'Downlink', protocol='CCSDS', data=d_telemetry_memory_dumps, description='Carries: telemetry, memory dumps. Medium: RF')
f_downlink.controls.isEncrypted = True
f_downlink.controls.authenticatesSource = True
f_downlink.controls.implementsAuthenticationScheme = True
f_internal_bus = Dataflow(e_spacecraft_communication_module, e_spacecraft_cdh_vxworks, 'Internal-Bus', protocol='MIL-STD-1553', data=d_decrypted_telecommands, description='Carries: decrypted telecommands. Medium: bus')
f_internal_bus.controls.isEncrypted = False
f_internal_bus.controls.authenticatesSource = False
f_internal_bus.controls.implementsAuthenticationScheme = False
f_mission_portal_credentials_write = Dataflow(e_mission_portal, s_mission_portal_credentials, 'Mission-Portal.credentials.write', protocol='', data=d_user_credentials, description='Mission-Portal writes its own store Mission-Portal.credentials')
f_mission_portal_credentials_read = Dataflow(s_mission_portal_credentials, e_mission_portal, 'Mission-Portal.credentials.read', protocol='', data=d_user_credentials, description='Mission-Portal reads its own store Mission-Portal.credentials')
f_command_module_credentials_write = Dataflow(e_command_module, s_command_module_credentials, 'Command-Module.credentials.write', protocol='', data=d_operator_credentials, description='Command-Module writes its own store Command-Module.credentials')
f_command_module_credentials_read = Dataflow(s_command_module_credentials, e_command_module, 'Command-Module.credentials.read', protocol='', data=d_operator_credentials, description='Command-Module reads its own store Command-Module.credentials')
f_spacecraft_cdh_vxworks_flight_software_memory_write = Dataflow(e_spacecraft_cdh_vxworks, s_spacecraft_cdh_vxworks_flight_software_memory, 'Spacecraft-CDH-VxWorks.Flight-Software-Memory.write', protocol='', data=d_flight_software_code_and_data_kernel_memory, description='Spacecraft-CDH-VxWorks writes its own store Spacecraft-CDH-VxWorks.Flight-Software-Memory')
f_spacecraft_cdh_vxworks_flight_software_memory_read = Dataflow(s_spacecraft_cdh_vxworks_flight_software_memory, e_spacecraft_cdh_vxworks, 'Spacecraft-CDH-VxWorks.Flight-Software-Memory.read', protocol='', data=d_flight_software_code_and_data_kernel_memory, description='Spacecraft-CDH-VxWorks reads its own store Spacecraft-CDH-VxWorks.Flight-Software-Memory')

# Relations that pytm normally derives in check()
for _f in (f_attacker_to_portal, f_user_to_portal, f_operator_to_command, f_portal_to_command, f_command_to_ground_station, f_uplink, f_downlink, f_internal_bus, f_mission_portal_credentials_write, f_mission_portal_credentials_read, f_command_module_credentials_write, f_command_module_credentials_read, f_spacecraft_cdh_vxworks_flight_software_memory_write, f_spacecraft_cdh_vxworks_flight_software_memory_read):
    _f.sink.inputs = [*_f.sink.inputs, _f]
    _f.source.outputs = [*_f.source.outputs, _f]
