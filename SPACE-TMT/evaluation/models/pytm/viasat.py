"""pytm model of the system description viasat.json.

Call tm.resolve() directly: tm.check() and tm.process() of pytm 1.4.0 overwrite the protocol,
encryption and destination controls of every flow with the defaults of its sink and source.
"""
from pytm import (TM, Actor, Boundary, Classification, Data, Dataflow, Datastore, DatastoreType,
                  ExternalEntity, Lifetime, Process, Server)

TM.reset()
tm = TM('Satellite broadband network')
tm.description = 'Satellite broadband network. Elements, stores and flows as documented in the system description.'

# Boundaries
b_internet = Boundary('Internet', description='Internet')
b_ground_management_network = Boundary('Ground Management Network', description='Ground Management Network. Viasat calls it the trusted management segment of the KA-SAT network, used to manage and operate the network.')
b_ground_segment = Boundary('Ground Segment', description='Ground Segment')
b_space_segment = Boundary('Space Segment', description='Space Segment')
b_user_segment = Boundary('User Segment', description='User Segment')

# Data
d_connection_attempts_to_the_public_vpn_service = Data('connection attempts to the public VPN service', classification=Classification.PUBLIC)
d_remote_login_and_management_session = Data('remote login and management session', classification=Classification.SECRET, isCredentials=True, credentialsLife=Lifetime.UNKNOWN)
d_operator_session_into_the_management_segment = Data('operator session into the management segment', classification=Classification.SECRET)
d_management_and_command_requests = Data('management and command requests', classification=Classification.SECRET)
d_telecommands_for_uplink = Data('telecommands for uplink', classification=Classification.SECRET)
d_gateway_configuration_and_modem_management_traffic = Data('gateway configuration and modem management traffic', classification=Classification.SECRET)
d_user_traffic_management_traffic_and_telecommands = Data('user traffic, management traffic and telecommands', classification=Classification.SECRET)
d_telecommands = Data('telecommands', classification=Classification.SECRET)
d_user_traffic_and_management_traffic = Data('user traffic and management traffic', classification=Classification.SENSITIVE)
d_management_commands_configuration_firmware = Data('management commands, configuration, firmware', classification=Classification.SECRET)
d_terminal_status_and_management_responses = Data('terminal status and management responses', classification=Classification.RESTRICTED)
d_recovery_firmware_image = Data('recovery firmware image', classification=Classification.SECRET)
d_user_traffic = Data('user traffic', classification=Classification.SENSITIVE)
d_user_traffic_and_terminal_status = Data('user traffic and terminal status', classification=Classification.SENSITIVE)
d_intermediate_frequency_signal_and_control = Data('intermediate frequency signal and control', classification=Classification.SENSITIVE)
d_received_signal = Data('received signal', classification=Classification.SENSITIVE)
d_user_traffic_access_to_the_status_page = Data('user traffic, access to the status page', classification=Classification.SENSITIVE)
d_internet_traffic = Data('Internet traffic', classification=Classification.SENSITIVE)
d_redirected_browser_session_of_a_new_terminal = Data('redirected browser session of a new terminal', classification=Classification.SENSITIVE)
d_web_traffic_to_be_accelerated = Data('web traffic to be accelerated', classification=Classification.SENSITIVE)
d_user_and_management_traffic = Data('user and management traffic', classification=Classification.SENSITIVE)
d_snmp_traps_mib_values_configuration_files = Data('SNMP traps, MIB values, configuration files', classification=Classification.RESTRICTED)
d_operator_actions_on_the_network_and_terminals = Data('operator actions on the network and terminals', classification=Classification.SECRET)
d_user_credentials = Data('user credentials', classification=Classification.SECRET, isCredentials=True, credentialsLife=Lifetime.UNKNOWN, isStored=True)
d_management_credentials = Data('management credentials', classification=Classification.SECRET, isCredentials=True, credentialsLife=Lifetime.UNKNOWN, isStored=True)
d_modem_firmware_and_configuration = Data('modem firmware and configuration', classification=Classification.SECRET, isStored=True)
d_operator_credentials = Data('operator credentials', classification=Classification.SECRET, isCredentials=True, credentialsLife=Lifetime.UNKNOWN, isStored=True)
d_boot_loader_uboot_partition_512_kb = Data('boot loader (uboot partition, 512 KB)', classification=Classification.SECRET, isStored=True)
d_two_firmware_images_swimage0_and_swimage1_14_mb_each = Data('two firmware images (SWImage0 and SWImage1, 14 MB each)', classification=Classification.SECRET, isStored=True)
d_certificates_certs_partition_128_kb = Data('certificates (certs partition, 128 KB)', classification=Classification.SECRET, isStored=True)
d_jffs2_file_system_partition_3328_kb_content_not_documente = Data('jffs2 file system partition (3328 KB); content not documented', classification=Classification.UNKNOWN, isStored=True)
d_default_tr_069_configuration_cwmpdefault_xml = Data('default TR-069 configuration (cwmpdefault.xml)', classification=Classification.RESTRICTED, isStored=True, format='XML')

# External parties
a_remote_attacker = Actor('Remote Attacker', inBoundary=b_internet, description='External untrusted party on the Internet, as contained in the published model')
a_network_operator = Actor('Network Operator', inBoundary=b_internet, description='Person who operates the KA-SAT ground network and logs in remotely. Functions: log in through the remote-access VPN; operate and manage the network and terminals', isAdmin=True)
a_subscriber = Actor('Subscriber', inBoundary=b_user_segment, description='Residential or business user who reaches the Internet through a modem. Functions: connect a PC or router to the modem by Ethernet; open the modem status page in a browser')
a_internet_services = ExternalEntity('Internet-Services', inBoundary=b_internet, description='Public Internet reached by subscribers through the gateways. Functions: exchange user traffic')

# System elements and their stores
e_remote_access_vpn = Server('Remote-Access-VPN', inBoundary=b_ground_management_network, OS='Vendor appliance OS', description='VPN appliance that gives remote access to the trusted management segment. Functions: terminate remote VPN sessions; authenticate remote users; give admitted users network access to the management segment. Software: SSL VPN service. Documented controls: internet_facing=True; remote_user_authentication=True')
e_remote_access_vpn.usesVPN = True
e_remote_access_vpn.controls.implementsAuthenticationScheme = True
e_remote_access_vpn.controls.hasAccessControl = True
s_remote_access_vpn_credentials = Datastore('Remote-Access-VPN.credentials', inBoundary=b_ground_management_network, storesSensitiveData=True, description='Data store of Remote-Access-VPN. Holds: user credentials')
e_network_management_server = Server('Network-Management-Server', inBoundary=b_ground_management_network, OS='Linux', description='Server that manages gateways and user modems, including their configuration and firmware. Functions: manage gateways; send management commands to modems; push configuration and firmware to modems; collect status from gateways and modems; manage subscribers and automated service provisioning. Software: Network and terminal management software; TR-069 (CWMP) management of terminals')
s_network_management_server_credentials = Datastore('Network-Management-Server.credentials', inBoundary=b_ground_management_network, storesSensitiveData=True, description='Data store of Network-Management-Server. Holds: management credentials')
s_network_management_server_firmware = Datastore('Network-Management-Server.firmware', inBoundary=b_ground_management_network, storesSensitiveData=True, description='Data store of Network-Management-Server. Holds: modem firmware and configuration')
e_noc = Server('NOC', inBoundary=b_ground_management_network, description='Skylogic network operations centre in Turin from which the service is centrally operated. Functions: monitor the network; operate the unmanned gateways remotely; receive SNMP traps, MIB values and configuration files from gateway element managers; integrate performance, provisioning and billing')
e_noc.usesVPN = True
e_provisioning_network = Server('Provisioning-Network', inBoundary=b_ground_management_network, description='Part of the ground network that activates a new modem. Functions: receive the browser redirected by the gateway network; activate the terminal and bind it to a service')
e_command_module = Server('Command-Module', inBoundary=b_ground_segment, OS='Linux', description='Ground module that commands the satellite and its payload. Functions: build satellite and payload telecommands; send commands to the gateway for uplink. Software: Satellite command and control software')
s_command_module_credentials = Datastore('Command-Module.credentials', inBoundary=b_ground_segment, storesSensitiveData=True, description='Data store of Command-Module. Holds: operator credentials')
e_ground_gateway = Server('Ground-Gateway', inBoundary=b_ground_segment, OS='Linux', description="Ka-band earth station that links spot beams to the terrestrial network and carries user and management traffic. Functions: transmit to and receive from the satellite; terminate the modem links (Satellite Modem Termination System); modulate and demodulate DVB-S2 with adaptive coding; route user traffic to the Internet; carry management traffic to modems; redirect an unprovisioned modem's browser to the provisioning network; expose status to its element manager. Software: Gateway baseband and transmission/reception software; ViaSat SurfBeam 2 SMTS; element management system. Hardware: Ka-band antenna of about 9 m; SurfBeam 2 baseband equipment")
e_ground_gateway.usesVPN = True
e_acceleration_server = Server('Acceleration-Server', inBoundary=b_ground_segment, description='Server in the gateway that speeds up web traffic for terminals. Functions: work with the acceleration client in the modem; accelerate TCP and HTTP traffic')
e_ka_sat_ring = Server('KA-SAT-Ring', inBoundary=b_ground_segment, description='Terrestrial high-speed network that links the gateways and points of presence. Functions: carry traffic between gateways, points of presence and the operations centre; connect to Internet operators. Hardware: routers and optical fibre')
e_ka_sat_communication_module = Process('KA-SAT-Communication-Module', inBoundary=b_space_segment, OS='Flight software (RTOS)', description='Satellite communication payload that relays traffic between gateways and modems. Functions: receive uplink in Ka band; convert and retransmit to spot beams; relay user and management traffic; pass telecommands to the C&DH module. Software: Bent-pipe transponder payload. Hardware: Eurostar E3000 GEO satellite, 82 spot beams, four multi-feed antennas')
e_ka_sat_cdh_module = Process('KA-SAT-CDH-Module', inBoundary=b_space_segment, OS='Flight software (RTOS)', description='On-board command and data handling of the satellite bus. Functions: receive and execute telecommands; control the satellite bus. Software: Command and data handling software')
e_surfbeam2_modem = Process('SurfBeam2-Modem', inBoundary=b_user_segment, OS='Embedded Linux (kernel 3.10.20-rt14 on the RM4100 unit of S5)', description="Customer indoor unit that connects the user to the satellite network. Functions: satellite MAC layer and link to the gateway (ut_mac); TR-069 client that receives management operations (cwmpclient); execute operations on the vendor TR-069 application object (ut_app); SNMP MIB for status (vsatSb2Ut.so); download application images (app_img_dwnid); download and install new firmware; validate a firmware image (swValidate in ut_mac); unpack software packages according to terminal configuration (sw_unwrap.sh); emergency firmware recovery over a multicast group (mim, mimIf, lifelineClient); optional service on TCP port 8700 when activated (bbagent); embedded web acceleration client; local status and installation web page; Ethernet access for the user's PC or router; boot from flash through the boot loader. Software: UT_BOOT boot loader based on U-Boot; ut_mac; ut_app; cwmpclient (Axiros AXACT); bbagent; app_img_dwnid; vsatSb2Ut.so; sw_unwrap.sh; mim / mimIf / lifelineClient. Hardware: Cavium OCTEON CN5020 SoC (MIPS), 256 MB RAM, 32 MB NOR flash. Documented controls: firmware_crc_check=True")
s_surfbeam2_modem_bootloader = Datastore('SurfBeam2-Modem.bootloader', inBoundary=b_user_segment, type=DatastoreType.FILE_SYSTEM, isSQL=False, storesSensitiveData=True, description='Data store of SurfBeam2-Modem. Holds: boot loader (uboot partition, 512 KB). Medium: NOR flash')
s_surfbeam2_modem_firmware = Datastore('SurfBeam2-Modem.firmware', inBoundary=b_user_segment, type=DatastoreType.FILE_SYSTEM, isSQL=False, storesSensitiveData=True, description='Data store of SurfBeam2-Modem. Holds: two firmware images (SWImage0 and SWImage1, 14 MB each). Medium: NOR flash')
s_surfbeam2_modem_certificates = Datastore('SurfBeam2-Modem.certificates', inBoundary=b_user_segment, type=DatastoreType.FILE_SYSTEM, isSQL=False, storesSensitiveData=True, description='Data store of SurfBeam2-Modem. Holds: certificates (certs partition, 128 KB). Medium: NOR flash')
s_surfbeam2_modem_config = Datastore('SurfBeam2-Modem.config', inBoundary=b_user_segment, type=DatastoreType.FILE_SYSTEM, isSQL=False, description='Data store of SurfBeam2-Modem. Holds: jffs2 file system partition (3328 KB); content not documented. Medium: NOR flash')
s_surfbeam2_modem_cwmp_defaults = Datastore('SurfBeam2-Modem.cwmp-defaults', inBoundary=b_user_segment, description='Data store of SurfBeam2-Modem. Holds: default TR-069 configuration (cwmpdefault.xml)')
e_outdoor_unit = Process('Outdoor-Unit', inBoundary=b_user_segment, description='Dish and radio unit at the customer site. Functions: receive Ka-band downlink for the modem; transmit the modem uplink; switch polarisation on command from the indoor side. Hardware: 60 to 77 cm dish with transmit/receive unit, coaxial cable to the modem')

# Dataflows
f_attacker_to_vpn = Dataflow(a_remote_attacker, e_remote_access_vpn, 'Attacker-to-VPN', protocol='HTTPS', data=d_connection_attempts_to_the_public_vpn_service, description='Carries: connection attempts to the public VPN service. Medium: internet')
f_attacker_to_vpn.controls.isEncrypted = True
f_attacker_to_vpn.controls.authenticatesSource = False
f_attacker_to_vpn.controls.implementsAuthenticationScheme = False
f_operator_to_vpn = Dataflow(a_network_operator, e_remote_access_vpn, 'Operator-to-VPN', protocol='HTTPS', data=d_remote_login_and_management_session, usesVPN=True, description='Carries: remote login and management session. Medium: internet')
f_operator_to_vpn.controls.isEncrypted = True
f_operator_to_vpn.controls.authenticatesSource = True
f_operator_to_vpn.controls.implementsAuthenticationScheme = True
f_operator_to_vpn.controls.usesVPN = True
f_vpn_to_nms = Dataflow(e_remote_access_vpn, e_network_management_server, 'VPN-to-NMS', protocol='SSH', data=d_operator_session_into_the_management_segment, description='Carries: operator session into the management segment. Medium: LAN')
f_vpn_to_nms.controls.isEncrypted = True
f_vpn_to_nms.controls.authenticatesSource = True
f_vpn_to_nms.controls.implementsAuthenticationScheme = True
f_nms_to_command = Dataflow(e_network_management_server, e_command_module, 'NMS-to-Command', protocol='TCP', data=d_management_and_command_requests, description='Carries: management and command requests. Medium: LAN')
f_nms_to_command.controls.isEncrypted = False
f_nms_to_command.controls.authenticatesSource = True
f_nms_to_command.controls.implementsAuthenticationScheme = True
f_command_to_gateway = Dataflow(e_command_module, e_ground_gateway, 'Command-to-Gateway', protocol='TCP', data=d_telecommands_for_uplink, description='Carries: telecommands for uplink. Medium: LAN')
f_command_to_gateway.controls.isEncrypted = False
f_command_to_gateway.controls.authenticatesSource = True
f_command_to_gateway.controls.implementsAuthenticationScheme = True
f_nms_to_gateway = Dataflow(e_network_management_server, e_ground_gateway, 'NMS-to-Gateway', protocol='TCP', data=d_gateway_configuration_and_modem_management_traffic, description='Carries: gateway configuration and modem management traffic. Medium: LAN')
f_nms_to_gateway.controls.isEncrypted = False
f_nms_to_gateway.controls.authenticatesSource = True
f_nms_to_gateway.controls.implementsAuthenticationScheme = True
f_gateway_uplink = Dataflow(e_ground_gateway, e_ka_sat_communication_module, 'Gateway-Uplink', protocol='RF', data=d_user_traffic_management_traffic_and_telecommands, description='Carries: user traffic, management traffic and telecommands. Medium: RF Ka band 27.5-29.5 GHz')
f_gateway_uplink.controls.isEncrypted = False
f_gateway_uplink.controls.authenticatesSource = False
f_gateway_uplink.controls.implementsAuthenticationScheme = False
f_sat_internal_bus = Dataflow(e_ka_sat_communication_module, e_ka_sat_cdh_module, 'Sat-Internal-Bus', protocol='SpaceWire', data=d_telecommands, description='Carries: telecommands. Medium: bus')
f_sat_internal_bus.controls.isEncrypted = False
f_sat_internal_bus.controls.authenticatesSource = False
f_sat_internal_bus.controls.implementsAuthenticationScheme = False
f_sat_downlink_to_modem = Dataflow(e_ka_sat_communication_module, e_surfbeam2_modem, 'Sat-Downlink-to-Modem', protocol='DVB-S2', data=d_user_traffic_and_management_traffic, description='Carries: user traffic and management traffic. Medium: RF Ka band 19.7-20.2 GHz')
f_sat_downlink_to_modem.controls.isEncrypted = False
f_sat_downlink_to_modem.controls.authenticatesSource = False
f_sat_downlink_to_modem.controls.implementsAuthenticationScheme = False
f_modem_management = Dataflow(e_network_management_server, e_surfbeam2_modem, 'Modem-Management', protocol='TR-069 (CWMP) over TCP', data=d_management_commands_configuration_firmware, description='Carries: management commands, configuration, firmware. Medium: via gateway and satellite')
f_modem_management.controls.isEncrypted = False
f_modem_management.controls.authenticatesSource = True
f_modem_management.controls.implementsAuthenticationScheme = True
f_modem_status = Dataflow(e_surfbeam2_modem, e_network_management_server, 'Modem-Status', protocol='TR-069 (CWMP), SNMP', data=d_terminal_status_and_management_responses, description='Carries: terminal status and management responses. Medium: via satellite and gateway')
f_emergency_firmware_multicast = Dataflow(e_ground_gateway, e_surfbeam2_modem, 'Emergency-Firmware-Multicast', protocol='IP multicast', data=d_recovery_firmware_image, description='Carries: recovery firmware image. Medium: via satellite')
f_modem_uplink = Dataflow(e_surfbeam2_modem, e_ka_sat_communication_module, 'Modem-Uplink', protocol='SurfBeam 2 (DOCSIS derived)', data=d_user_traffic, description='Carries: user traffic. Medium: RF Ka band 29.5-30 GHz')
f_sat_downlink_to_gateway = Dataflow(e_ka_sat_communication_module, e_ground_gateway, 'Sat-Downlink-to-Gateway', protocol='', data=d_user_traffic_and_terminal_status, description='Carries: user traffic and terminal status. Medium: RF Ka band 17.7-19.7 GHz')
f_modem_to_odu = Dataflow(e_surfbeam2_modem, e_outdoor_unit, 'Modem-to-ODU', protocol='', data=d_intermediate_frequency_signal_and_control, description='Carries: intermediate frequency signal and control. Medium: coaxial cable')
f_odu_to_modem = Dataflow(e_outdoor_unit, e_surfbeam2_modem, 'ODU-to-Modem', protocol='', data=d_received_signal, description='Carries: received signal. Medium: coaxial cable')
f_subscriber_to_modem = Dataflow(a_subscriber, e_surfbeam2_modem, 'Subscriber-to-Modem', protocol='IP, HTTP', data=d_user_traffic_access_to_the_status_page, description='Carries: user traffic, access to the status page. Medium: Ethernet')
f_modem_to_subscriber = Dataflow(e_surfbeam2_modem, a_subscriber, 'Modem-to-Subscriber', protocol='IP', data=d_internet_traffic, description='Carries: Internet traffic. Medium: Ethernet')
f_gateway_to_provisioning = Dataflow(e_ground_gateway, e_provisioning_network, 'Gateway-to-Provisioning', protocol='', data=d_redirected_browser_session_of_a_new_terminal, description='Carries: redirected browser session of a new terminal. Medium: LAN')
f_gateway_to_acceleration = Dataflow(e_ground_gateway, e_acceleration_server, 'Gateway-to-Acceleration', protocol='', data=d_web_traffic_to_be_accelerated, description='Carries: web traffic to be accelerated. Medium: LAN')
f_gateway_to_ring = Dataflow(e_ground_gateway, e_ka_sat_ring, 'Gateway-to-Ring', protocol='', data=d_user_and_management_traffic, description='Carries: user and management traffic. Medium: optical fibre')
f_ring_to_gateway = Dataflow(e_ka_sat_ring, e_ground_gateway, 'Ring-to-Gateway', protocol='', data=d_user_and_management_traffic, description='Carries: user and management traffic. Medium: optical fibre')
f_ring_to_internet = Dataflow(e_ka_sat_ring, a_internet_services, 'Ring-to-Internet', protocol='IP', data=d_user_traffic, description='Carries: user traffic. Medium: internet')
f_internet_to_ring = Dataflow(a_internet_services, e_ka_sat_ring, 'Internet-to-Ring', protocol='IP', data=d_user_traffic, description='Carries: user traffic. Medium: internet')
f_gateway_to_noc = Dataflow(e_ground_gateway, e_noc, 'Gateway-to-NOC', protocol='SNMP', data=d_snmp_traps_mib_values_configuration_files, usesVPN=True, description='Carries: SNMP traps, MIB values, configuration files. Medium: VPN')
f_gateway_to_noc.controls.usesVPN = True
f_noc_to_nms = Dataflow(e_noc, e_network_management_server, 'NOC-to-NMS', protocol='', data=d_operator_actions_on_the_network_and_terminals, description='Carries: operator actions on the network and terminals. Medium: LAN')
f_remote_access_vpn_credentials_write = Dataflow(e_remote_access_vpn, s_remote_access_vpn_credentials, 'Remote-Access-VPN.credentials.write', protocol='', data=d_user_credentials, description='Remote-Access-VPN writes its own store Remote-Access-VPN.credentials')
f_remote_access_vpn_credentials_read = Dataflow(s_remote_access_vpn_credentials, e_remote_access_vpn, 'Remote-Access-VPN.credentials.read', protocol='', data=d_user_credentials, description='Remote-Access-VPN reads its own store Remote-Access-VPN.credentials')
f_network_management_server_credentials_write = Dataflow(e_network_management_server, s_network_management_server_credentials, 'Network-Management-Server.credentials.write', protocol='', data=d_management_credentials, description='Network-Management-Server writes its own store Network-Management-Server.credentials')
f_network_management_server_credentials_read = Dataflow(s_network_management_server_credentials, e_network_management_server, 'Network-Management-Server.credentials.read', protocol='', data=d_management_credentials, description='Network-Management-Server reads its own store Network-Management-Server.credentials')
f_network_management_server_firmware_write = Dataflow(e_network_management_server, s_network_management_server_firmware, 'Network-Management-Server.firmware.write', protocol='', data=d_modem_firmware_and_configuration, description='Network-Management-Server writes its own store Network-Management-Server.firmware')
f_network_management_server_firmware_read = Dataflow(s_network_management_server_firmware, e_network_management_server, 'Network-Management-Server.firmware.read', protocol='', data=d_modem_firmware_and_configuration, description='Network-Management-Server reads its own store Network-Management-Server.firmware')
f_command_module_credentials_write = Dataflow(e_command_module, s_command_module_credentials, 'Command-Module.credentials.write', protocol='', data=d_operator_credentials, description='Command-Module writes its own store Command-Module.credentials')
f_command_module_credentials_read = Dataflow(s_command_module_credentials, e_command_module, 'Command-Module.credentials.read', protocol='', data=d_operator_credentials, description='Command-Module reads its own store Command-Module.credentials')
f_surfbeam2_modem_bootloader_write = Dataflow(e_surfbeam2_modem, s_surfbeam2_modem_bootloader, 'SurfBeam2-Modem.bootloader.write', protocol='', data=d_boot_loader_uboot_partition_512_kb, description='SurfBeam2-Modem writes its own store SurfBeam2-Modem.bootloader')
f_surfbeam2_modem_bootloader_read = Dataflow(s_surfbeam2_modem_bootloader, e_surfbeam2_modem, 'SurfBeam2-Modem.bootloader.read', protocol='', data=d_boot_loader_uboot_partition_512_kb, description='SurfBeam2-Modem reads its own store SurfBeam2-Modem.bootloader')
f_surfbeam2_modem_firmware_write = Dataflow(e_surfbeam2_modem, s_surfbeam2_modem_firmware, 'SurfBeam2-Modem.firmware.write', protocol='', data=d_two_firmware_images_swimage0_and_swimage1_14_mb_each, description='SurfBeam2-Modem writes its own store SurfBeam2-Modem.firmware')
f_surfbeam2_modem_firmware_read = Dataflow(s_surfbeam2_modem_firmware, e_surfbeam2_modem, 'SurfBeam2-Modem.firmware.read', protocol='', data=d_two_firmware_images_swimage0_and_swimage1_14_mb_each, description='SurfBeam2-Modem reads its own store SurfBeam2-Modem.firmware')
f_surfbeam2_modem_certificates_write = Dataflow(e_surfbeam2_modem, s_surfbeam2_modem_certificates, 'SurfBeam2-Modem.certificates.write', protocol='', data=d_certificates_certs_partition_128_kb, description='SurfBeam2-Modem writes its own store SurfBeam2-Modem.certificates')
f_surfbeam2_modem_certificates_read = Dataflow(s_surfbeam2_modem_certificates, e_surfbeam2_modem, 'SurfBeam2-Modem.certificates.read', protocol='', data=d_certificates_certs_partition_128_kb, description='SurfBeam2-Modem reads its own store SurfBeam2-Modem.certificates')
f_surfbeam2_modem_config_write = Dataflow(e_surfbeam2_modem, s_surfbeam2_modem_config, 'SurfBeam2-Modem.config.write', protocol='', data=d_jffs2_file_system_partition_3328_kb_content_not_documente, description='SurfBeam2-Modem writes its own store SurfBeam2-Modem.config')
f_surfbeam2_modem_config_read = Dataflow(s_surfbeam2_modem_config, e_surfbeam2_modem, 'SurfBeam2-Modem.config.read', protocol='', data=d_jffs2_file_system_partition_3328_kb_content_not_documente, description='SurfBeam2-Modem reads its own store SurfBeam2-Modem.config')
f_surfbeam2_modem_cwmp_defaults_write = Dataflow(e_surfbeam2_modem, s_surfbeam2_modem_cwmp_defaults, 'SurfBeam2-Modem.cwmp-defaults.write', protocol='', data=d_default_tr_069_configuration_cwmpdefault_xml, description='SurfBeam2-Modem writes its own store SurfBeam2-Modem.cwmp-defaults')
f_surfbeam2_modem_cwmp_defaults_read = Dataflow(s_surfbeam2_modem_cwmp_defaults, e_surfbeam2_modem, 'SurfBeam2-Modem.cwmp-defaults.read', protocol='', data=d_default_tr_069_configuration_cwmpdefault_xml, description='SurfBeam2-Modem reads its own store SurfBeam2-Modem.cwmp-defaults')

# Relations that pytm normally derives in check()
for _f in (f_attacker_to_vpn, f_operator_to_vpn, f_vpn_to_nms, f_nms_to_command, f_command_to_gateway, f_nms_to_gateway, f_gateway_uplink, f_sat_internal_bus, f_sat_downlink_to_modem, f_modem_management, f_modem_status, f_emergency_firmware_multicast, f_modem_uplink, f_sat_downlink_to_gateway, f_modem_to_odu, f_odu_to_modem, f_subscriber_to_modem, f_modem_to_subscriber, f_gateway_to_provisioning, f_gateway_to_acceleration, f_gateway_to_ring, f_ring_to_gateway, f_ring_to_internet, f_internet_to_ring, f_gateway_to_noc, f_noc_to_nms, f_remote_access_vpn_credentials_write, f_remote_access_vpn_credentials_read, f_network_management_server_credentials_write, f_network_management_server_credentials_read, f_network_management_server_firmware_write, f_network_management_server_firmware_read, f_command_module_credentials_write, f_command_module_credentials_read, f_surfbeam2_modem_bootloader_write, f_surfbeam2_modem_bootloader_read, f_surfbeam2_modem_firmware_write, f_surfbeam2_modem_firmware_read, f_surfbeam2_modem_certificates_write, f_surfbeam2_modem_certificates_read, f_surfbeam2_modem_config_write, f_surfbeam2_modem_config_read, f_surfbeam2_modem_cwmp_defaults_write, f_surfbeam2_modem_cwmp_defaults_read):
    _f.sink.inputs = [*_f.sink.inputs, _f]
    _f.source.outputs = [*_f.source.outputs, _f]
