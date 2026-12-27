"""pytm model of the system description opssat.json.

Call tm.resolve() directly: tm.check() and tm.process() of pytm 1.4.0 overwrite the protocol,
encryption and destination controls of every flow with the defaults of its sink and source.
"""
from pytm import (TM, Actor, Boundary, Classification, Data, Dataflow, Datastore, DatastoreType,
                  ExternalEntity, Lifetime, Process, Server)

TM.reset()
tm = TM('Experimental CubeSat with hosted applications')
tm.description = 'Experimental CubeSat with hosted applications. Elements, stores and flows as documented in the system description.'

# Boundaries
b_internet = Boundary('Internet', description='Internet')
b_esoc_ground_network = Boundary('ESOC Ground Network', description='ESOC Ground Network')
b_space_segment = Boundary('Space Segment', description='Space Segment')
b_data_relay_network = Boundary('Data Relay Network', description='Data Relay Network. Internet-facing domain, separate from the operational LAN.')
b_operational_network = Boundary('Operational Network', description='Operational Network. Strictly isolated from all external networks.')
b_development_and_validation_network = Boundary('Development and Validation Network', description='Development and Validation Network')
b_sepp_execution_environment = Boundary('SEPP Execution Environment', description='SEPP Execution Environment')
b_spacecraft_bus = Boundary('Spacecraft Bus', description='Spacecraft Bus')
b_data_relay_network.inBoundary = b_esoc_ground_network
b_operational_network.inBoundary = b_esoc_ground_network
b_development_and_validation_network.inBoundary = b_esoc_ground_network
b_sepp_execution_environment.inBoundary = b_space_segment
b_spacecraft_bus.inBoundary = b_space_segment

# Data
d_requests_to_the_public_portal = Data('requests to the public portal', classification=Classification.PUBLIC)
d_experiment_app = Data('experiment app', classification=Classification.SECRET)
d_submitted_app = Data('submitted app', classification=Classification.SECRET)
d_approved_app_package = Data('approved app package', classification=Classification.SECRET)
d_operator_commands = Data('operator commands', classification=Classification.SECRET)
d_telecommands_and_app_uploads = Data('telecommands and app uploads', classification=Classification.SECRET)
d_telecommands_app_files = Data('telecommands, app files', classification=Classification.SECRET)
d_telemetry_images_experiment_files = Data('telemetry, images, experiment files', classification=Classification.RESTRICTED)
d_telecommands = Data('telecommands', classification=Classification.SECRET)
d_commands_gnss_data = Data('commands, GNSS data', classification=Classification.SECRET)
d_telecommands_wrapped_in_space_packets_requests = Data('telecommands wrapped in space packets, requests', classification=Classification.SECRET)
d_images = Data('images', classification=Classification.RESTRICTED)
d_images_and_experiment_data = Data('images and experiment data', classification=Classification.RESTRICTED)
d_experiment_data = Data('experiment data', classification=Classification.RESTRICTED)
d_software_uploads_file_requests_live_space_packets = Data('software uploads, file requests, live space packets', classification=Classification.SECRET)
d_experiment_data_live_space_packets = Data('experiment data, live space packets', classification=Classification.RESTRICTED)
d_submitted_software = Data('submitted software', classification=Classification.SECRET)
d_package_under_test = Data('package under test', classification=Classification.SECRET)
d_test_results = Data('test results', classification=Classification.RESTRICTED)
d_app_commands_and_monitoring = Data('app commands and monitoring', classification=Classification.SECRET)
d_browser_session_for_app_control = Data('browser session for app control', classification=Classification.SECRET)
d_mo_commands_and_telemetry = Data('MO commands and telemetry', classification=Classification.SECRET)
d_app_commands_as_space_packets = Data('app commands as space packets', classification=Classification.SECRET)
d_experimenter_space_packets = Data('experimenter space packets', classification=Classification.RESTRICTED)
d_filtered_experiment_telemetry = Data('filtered experiment telemetry', classification=Classification.RESTRICTED)
d_routed_command_and_telemetry_data = Data('routed command and telemetry data', classification=Classification.SECRET)
d_telemetry_and_downlinked_files = Data('telemetry and downlinked files', classification=Classification.RESTRICTED)
d_received_telecommand_frames = Data('received telecommand frames', classification=Classification.SECRET)
d_telemetry_frames = Data('telemetry frames', classification=Classification.RESTRICTED)
d_telecommand_space_packets = Data('telecommand space packets', classification=Classification.SECRET)
d_housekeeping_telemetry = Data('housekeeping telemetry', classification=Classification.RESTRICTED)
d_files_and_app_commands = Data('files and app commands', classification=Classification.SECRET)
d_files_app_telemetry = Data('files, app telemetry', classification=Classification.RESTRICTED)
d_contingency_telecommands = Data('contingency telecommands', classification=Classification.SECRET)
d_beacon_and_low_rate_telemetry = Data('beacon and low-rate telemetry', classification=Classification.RESTRICTED)
d_telemetry = Data('telemetry', classification=Classification.RESTRICTED)
d_image_requests = Data('image requests', classification=Classification.SECRET)
d_pointing_mode_and_target = Data('pointing mode and target', classification=Classification.SECRET)
d_attitude_and_status = Data('attitude and status', classification=Classification.RESTRICTED)
d_sampled_radio_signals_optical_uplink_data = Data('sampled radio signals, optical uplink data', classification=Classification.RESTRICTED)
d_experimenter_credentials = Data('experimenter credentials', classification=Classification.SECRET, isCredentials=True, credentialsLife=Lifetime.UNKNOWN, isStored=True)
d_submitted_apps_and_experiment_data = Data('submitted apps and experiment data', classification=Classification.SECRET, isStored=True)
d_uploaded_software_images_and_downlinked_experiment_data = Data('uploaded software images and downlinked experiment data', classification=Classification.SECRET, isStored=True)
d_version_controlled_software_interface_definitions_and_confi = Data('version-controlled software, interface definitions and configuration', classification=Classification.SECRET, isStored=True)
d_operator_credentials = Data('operator credentials', classification=Classification.SECRET, isCredentials=True, credentialsLife=Lifetime.UNKNOWN, isStored=True)
d_command_and_telemetry_definitions_mib = Data('command and telemetry definitions (MIB)', classification=Classification.RESTRICTED, isStored=True)
d_telemetry_history_must = Data('telemetry history (MUST)', classification=Classification.RESTRICTED, isStored=True)
d_parameter_database = Data('parameter database', classification=Classification.RESTRICTED, isStored=True)
d_on_board_file_system = Data('on-board file system', classification=Classification.RESTRICTED, isStored=True)
d_installed_experiment_apps_home_exp_id = Data('installed experiment apps (/home/exp<ID>)', classification=Classification.SECRET, isStored=True)
d_images_logs_and_results = Data('images, logs and results', classification=Classification.RESTRICTED, isStored=True)
d_linux_system_image_and_fpga_images = Data('Linux system image and FPGA images', classification=Classification.SECRET, isStored=True)

# External parties
a_remote_attacker = Actor('Remote Attacker', inBoundary=b_internet, description='External untrusted party on the Internet, as contained in the published model')
a_experimenter = Actor('Experimenter', inBoundary=b_internet, description='External user who develops an app, submits it and works with its data. Functions: develop and test an app with the NMF SDK or native toolchain; submit the app package; command and monitor the running app; fetch results')
a_flight_control_team = Actor('Flight Control Team', inBoundary=b_operational_network, description='ESA team that operates the platform and payload and handles experiments. Functions: operate the spacecraft; validate and schedule experiments; release uploads', isAdmin=True)

# System elements and their stores
e_experimenter_portal = Server('Experimenter-Portal', inBoundary=b_data_relay_network, OS='Linux', description='Internet-facing entry point for submitting apps and downloading experiment data. Functions: authenticate experimenters; accept experiment submissions; deliver experiment data. Software: Experiment submission and data delivery portal. Documented controls: internet_facing=True; user_authentication=True')
e_experimenter_portal.controls.implementsAuthenticationScheme = True
e_experimenter_portal.controls.hasAccessControl = True
s_experimenter_portal_credentials = Datastore('Experimenter-Portal.credentials', inBoundary=b_data_relay_network, storesSensitiveData=True, description='Data store of Experimenter-Portal. Holds: experimenter credentials')
s_experimenter_portal_submissions = Datastore('Experimenter-Portal.submissions', inBoundary=b_data_relay_network, storesSensitiveData=True, description='Data store of Experimenter-Portal. Holds: submitted apps and experiment data')
e_data_relay_server = Server('Data-Relay-Server', inBoundary=b_data_relay_network, description='Main interface for experimenters to upload software and retrieve mission artefacts. Functions: exchange files by SFTP; store uploaded software and downlinked experiment data; give a live TCP/IP stream of CCSDS space packets to and from the spacecraft; isolate experimenters from each other (chroot). Software: SSH server; SFTP server. Documented controls: internet_facing=True; strong_authentication=True; chroot_isolation=True; audit_logging=True')
e_data_relay_server.controls.implementsAuthenticationScheme = True
e_data_relay_server.controls.hasAccessControl = True
e_data_relay_server.controls.implementsPOLP = True
s_data_relay_server_experiment_files = Datastore('Data-Relay-Server.experiment-files', inBoundary=b_data_relay_network, storesSensitiveData=True, description='Data store of Data-Relay-Server. Holds: uploaded software images and downlinked experiment data')
e_ground_mo_proxy = Server('Ground-MO-Proxy', inBoundary=b_data_relay_network, description='Ground bridge between experimenter tools and their apps on board. Functions: convert MAL/TCP traffic to MAL over space packets; run a directory service synchronised with the on-board supervisor; relay monitoring and control of apps. Software: NanoSat MO Framework ground MO proxy (Java)')
e_lwmcs = Server('LWMCS', inBoundary=b_data_relay_network, description="Lightweight web-based mission control tool for experimenters. Functions: show experiment telemetry and logs; send commands to the experimenter's app; discover available app services. Software: MO-based web application")
e_experiment_validation = Server('Experiment-Validation', inBoundary=b_development_and_validation_network, OS='Linux', description='Ground check of experiment apps before upload. Functions: review and scan code; test the app on simulator and flat satellite; approve the app for upload. Software: Code review and static scanning of experiment apps; NMF SDK simulator. Documented controls: mandatory_validation_before_flight=True')
e_packaging_pipeline = Server('Packaging-Pipeline', inBoundary=b_development_and_validation_network, description="ESA-side servers that build the installable experiment package. Functions: build and test software automatically; generate the IPK package from the experimenter's file tree; generate mission database definitions from MO interface descriptions. Software: GitLab; Jenkins. Documented controls: auditable_packaging=True; version_control=True")
s_packaging_pipeline_repositories = Datastore('Packaging-Pipeline.repositories', inBoundary=b_development_and_validation_network, storesSensitiveData=True, description='Data store of Packaging-Pipeline. Holds: version-controlled software, interface definitions and configuration')
e_engineering_model_flatsat = Server('Engineering-Model-FlatSat', inBoundary=b_development_and_validation_network, description='Ground copy of the satellite for testing before flight. Functions: run experiments and software updates before flight; offer remote test sessions to experimenters and team. Documented controls: vpn_access=True')
e_engineering_model_flatsat.usesVPN = True
e_mission_control_system = Server('Mission-Control-System', inBoundary=b_operational_network, OS='Linux', description='Mission control system that commands the spacecraft and uploads software. Functions: build and send telecommands; process telemetry; upload and download files by CFDP; run automated passes and scheduled commanding (MATIS); trigger service restarts and recovery procedures. Software: EGS-CC; SCOS-2000; MATIS automation; CFDP; WebMUST / MUST telemetry storage and plotting. Documented controls: isolated_from_external_networks=True')
s_mission_control_system_credentials = Datastore('Mission-Control-System.credentials', inBoundary=b_operational_network, storesSensitiveData=True, description='Data store of Mission-Control-System. Holds: operator credentials')
s_mission_control_system_mission_database = Datastore('Mission-Control-System.mission-database', inBoundary=b_operational_network, description='Data store of Mission-Control-System. Holds: command and telemetry definitions (MIB)')
s_mission_control_system_telemetry_archive = Datastore('Mission-Control-System.telemetry-archive', inBoundary=b_operational_network, description='Data store of Mission-Control-System. Holds: telemetry history (MUST)')
e_mcs_data_proxy = Server('MCS-Data-Proxy', inBoundary=b_operational_network, description='Multiplexer that routes commands and telemetry between the control system, the experimenter services and the spacecraft link. Functions: switch and convert data streams; filter traffic by APID; enforce policy on data to and from experimenters; keep audit trails. Documented controls: apid_filtering=True; audit_logging=True')
e_mcs_data_proxy.controls.hasAccessControl = True
e_ground_station = Server('Ground-Station', inBoundary=b_operational_network, OS='Linux', description='SMILE ground stations at ESOC and partner sites that hold the radio link. Functions: transmit the S-band uplink; receive S-band and X-band downlink; low-rate UHF contingency link; pass received data to the control system. Software: TT&C and payload data front end (CCSDS). Hardware: ESOC-1 S/X-band antenna; UHF stations ESOC-2 (Darmstadt), TUG-1 (Graz) and IE-01 (Cork)')
e_ops_sat_ttc = Process('OPS-SAT-TTC', inBoundary=b_space_segment, description='Radio equipment of the spacecraft. Functions: receive the S-band uplink (up to 256 kbit/s); transmit the S-band downlink (up to 1 Mbit/s); transmit payload data in X band. Software: S-band TT&C transceiver, X-band payload downlink. Hardware: Syrlinks EWC31 S-band transceiver, Syrlinks EWC27 X-band transmitter')
e_ccsds_engine = Process('CCSDS-Engine', inBoundary=b_space_segment, description='FPGA unit that handles CCSDS framing between the radios, the platform computer and the experimental processor. Functions: decode telecommand frames in hardware; encode telemetry frames; decrypt S-band traffic; route space packets to the OBC and the SEPP; multiplex S-band and X-band data; allow a protocol bypass for non-CCSDS links. Hardware: FPGA with ESA TM/TC IP core. Documented controls: telecommand_decryption=True')
e_ccsds_engine.controls.providesConfidentiality = True
e_uhf_transceiver = Process('UHF-Transceiver', inBoundary=b_spacecraft_bus, description='Backup radio of the satellite bus. Functions: receive contingency telecommands; send low-rate telemetry and beacon. Hardware: GomSpace AX100, 437.2 MHz, 9.6 kbit/s')
e_platform_obc = Process('Platform-OBC', inBoundary=b_spacecraft_bus, OS='FreeRTOS 8.2.1', description='Platform on-board computer that controls the satellite bus. Functions: receive and execute telecommands from UHF, the CCSDS engine and the SEPP; collect housekeeping telemetry; coarse attitude control; switch power of subsystems through the EPS; keep on-board time with GNSS; distribute GNSS data. Software: Platform flight software built with the GomSpace NanoMind SDK; libCSP; file system and parameter database of the SDK. Hardware: GomSpace NanoMind A3200, redundant, AVR32')
s_platform_obc_parameters = Datastore('Platform-OBC.parameters', inBoundary=b_spacecraft_bus, description='Data store of Platform-OBC. Holds: parameter database')
s_platform_obc_files = Datastore('Platform-OBC.files', inBoundary=b_spacecraft_bus, description='Data store of Platform-OBC. Holds: on-board file system')
e_experimental_processor = Process('Experimental-Processor', inBoundary=b_sepp_execution_environment, OS='Embedded Linux (Angstrom, built with OpenEmbedded)', description='Satellite Experimental Processing Platform (SEPP) that runs experimenter apps. Functions: run experimenter apps (Java NMF apps, C/C++, Python scripts); NMF supervisor: discover, start and stop apps; offer platform services for camera, ADCS, GNSS, SDR and optical receiver; give native driver access to payloads; receive and send files (CFDP); install app packages (IPK); load FPGA experiment images; store logs, images and experiment data; send commands to the platform OBC. Software: NanoSat MO Framework (Java) and supervisor; experimenter apps in folders named exp<ID>; C/C++ experiment binaries and payload driver libraries; Python scripts; CFDP; U-Boot. Hardware: Critical Link MitySOM/MityARM 5CSX: dual Cortex-A9 800 MHz, Cyclone V FPGA, 1 GB RAM; cold redundant. Documented controls: sandboxed_non_privileged_execution=True; cold_redundancy=True')
e_experimental_processor.controls.implementsPOLP = True
e_experimental_processor.controls.isResilient = True
s_experimental_processor_apps = Datastore('Experimental-Processor.apps', inBoundary=b_sepp_execution_environment, type=DatastoreType.FILE_SYSTEM, isSQL=False, storesSensitiveData=True, description='Data store of Experimental-Processor. Holds: installed experiment apps (/home/exp<ID>). Medium: mass memory (SD card)')
s_experimental_processor_experiment_data = Datastore('Experimental-Processor.experiment-data', inBoundary=b_sepp_execution_environment, type=DatastoreType.FILE_SYSTEM, isSQL=False, storesLogData=True, description='Data store of Experimental-Processor. Holds: images, logs and results. Medium: mass memory (SD card)')
s_experimental_processor_system_image = Datastore('Experimental-Processor.system-image', inBoundary=b_sepp_execution_environment, type=DatastoreType.FILE_SYSTEM, isSQL=False, storesSensitiveData=True, description='Data store of Experimental-Processor. Holds: Linux system image and FPGA images. Medium: mass memory (SD card)')
e_camera_payload = Process('Camera-Payload', inBoundary=b_space_segment, description='Optical camera for Earth images. Functions: take images on request of the SEPP. Hardware: BST IMS-100 colour camera')
e_fine_adcs = Process('Fine-ADCS', inBoundary=b_space_segment, description='Experimental attitude control unit with precise pointing. Functions: measure attitude with a star tracker; point the satellite with reaction wheels; accept pointing modes from the SEPP. Hardware: iADCS-100')
e_sdr_and_optical_receiver = Process('SDR-and-Optical-Receiver', inBoundary=b_space_segment, description='Experimental receivers connected to the SEPP. Functions: sample radio signals for experiments; receive data sent by laser from ground (about 2 kbit/s). Hardware: LMS6002D software-defined radio; optical receiver')

# Dataflows
f_attacker_to_portal = Dataflow(a_remote_attacker, e_experimenter_portal, 'Attacker-to-Portal', protocol='HTTPS', data=d_requests_to_the_public_portal, description='Carries: requests to the public portal. Medium: internet')
f_attacker_to_portal.controls.isEncrypted = True
f_attacker_to_portal.controls.authenticatesSource = False
f_attacker_to_portal.controls.implementsAuthenticationScheme = False
f_experimenter_upload = Dataflow(a_experimenter, e_experimenter_portal, 'Experimenter-Upload', protocol='HTTPS', data=d_experiment_app, description='Carries: experiment app. Medium: internet')
f_experimenter_upload.controls.isEncrypted = True
f_experimenter_upload.controls.authenticatesSource = True
f_experimenter_upload.controls.implementsAuthenticationScheme = True
f_portal_to_validation = Dataflow(e_experimenter_portal, e_experiment_validation, 'Portal-to-Validation', protocol='HTTPS', data=d_submitted_app, description='Carries: submitted app. Medium: LAN')
f_portal_to_validation.controls.isEncrypted = True
f_portal_to_validation.controls.authenticatesSource = True
f_portal_to_validation.controls.implementsAuthenticationScheme = True
f_validated_app = Dataflow(e_experiment_validation, e_mission_control_system, 'Validated-App', protocol='HTTPS', data=d_approved_app_package, description='Carries: approved app package. Medium: LAN')
f_validated_app.controls.isEncrypted = True
f_validated_app.controls.authenticatesSource = True
f_validated_app.controls.implementsAuthenticationScheme = True
f_operator_console = Dataflow(a_flight_control_team, e_mission_control_system, 'Operator-Console', protocol='HTTPS', data=d_operator_commands, description='Carries: operator commands. Medium: LAN')
f_operator_console.controls.isEncrypted = True
f_operator_console.controls.authenticatesSource = True
f_operator_console.controls.implementsAuthenticationScheme = True
f_command_and_upload = Dataflow(e_mission_control_system, e_ground_station, 'Command-and-Upload', protocol='TCP', data=d_telecommands_and_app_uploads, description='Carries: telecommands and app uploads. Medium: LAN')
f_command_and_upload.controls.isEncrypted = True
f_command_and_upload.controls.authenticatesSource = True
f_command_and_upload.controls.implementsAuthenticationScheme = True
f_uplink = Dataflow(e_ground_station, e_ops_sat_ttc, 'Uplink', protocol='CCSDS TC, CFDP', data=d_telecommands_app_files, description='Carries: telecommands, app files. Medium: RF S-band')
f_uplink.controls.isEncrypted = True
f_uplink.controls.authenticatesSource = True
f_uplink.controls.implementsAuthenticationScheme = True
f_downlink = Dataflow(e_ops_sat_ttc, e_ground_station, 'Downlink', protocol='CCSDS TM, CFDP', data=d_telemetry_images_experiment_files, description='Carries: telemetry, images, experiment files. Medium: RF S-band and X-band')
f_downlink.controls.isEncrypted = False
f_downlink.controls.authenticatesSource = False
f_downlink.controls.implementsAuthenticationScheme = False
f_ttc_to_obc = Dataflow(e_ops_sat_ttc, e_platform_obc, 'TTC-to-OBC', protocol='CAN', data=d_telecommands, description='Carries: telecommands. Medium: bus')
f_ttc_to_obc.controls.isEncrypted = False
f_ttc_to_obc.controls.authenticatesSource = False
f_ttc_to_obc.controls.implementsAuthenticationScheme = False
f_obc_to_processor = Dataflow(e_platform_obc, e_experimental_processor, 'OBC-to-Processor', protocol='CAN', data=d_commands_gnss_data, description='Carries: commands, GNSS data. Medium: bus')
f_obc_to_processor.controls.isEncrypted = False
f_obc_to_processor.controls.authenticatesSource = False
f_obc_to_processor.controls.implementsAuthenticationScheme = False
f_processor_to_obc = Dataflow(e_experimental_processor, e_platform_obc, 'Processor-to-OBC', protocol='CAN', data=d_telecommands_wrapped_in_space_packets_requests, description='Carries: telecommands wrapped in space packets, requests. Medium: bus')
f_processor_to_obc.controls.isEncrypted = False
f_processor_to_obc.controls.authenticatesSource = False
f_processor_to_obc.controls.implementsAuthenticationScheme = False
f_camera_images = Dataflow(e_camera_payload, e_experimental_processor, 'Camera-Images', protocol='SPI', data=d_images, description='Carries: images. Medium: high-speed data link')
f_camera_images.controls.isEncrypted = False
f_camera_images.controls.authenticatesSource = False
f_camera_images.controls.implementsAuthenticationScheme = False
f_image_downlink = Dataflow(e_experimental_processor, e_ops_sat_ttc, 'Image-Downlink', protocol='CAN', data=d_images_and_experiment_data, description='Carries: images and experiment data. Medium: bus')
f_image_downlink.controls.isEncrypted = False
f_image_downlink.controls.authenticatesSource = False
f_image_downlink.controls.implementsAuthenticationScheme = False
f_data_to_portal = Dataflow(e_ground_station, e_experimenter_portal, 'Data-to-Portal', protocol='HTTPS', data=d_experiment_data, description='Carries: experiment data. Medium: LAN')
f_data_to_portal.controls.isEncrypted = True
f_data_to_portal.controls.authenticatesSource = True
f_data_to_portal.controls.implementsAuthenticationScheme = True
f_experimenter_sftp = Dataflow(a_experimenter, e_data_relay_server, 'Experimenter-SFTP', protocol='SFTP; space packets over TCP/IP', data=d_software_uploads_file_requests_live_space_packets, description='Carries: software uploads, file requests, live space packets. Medium: internet')
f_experimenter_sftp.controls.isEncrypted = True
f_experimenter_sftp.controls.authenticatesSource = True
f_experimenter_sftp.controls.implementsAuthenticationScheme = True
f_drs_to_experimenter = Dataflow(e_data_relay_server, a_experimenter, 'DRS-to-Experimenter', protocol='SFTP; space packets over TCP/IP', data=d_experiment_data_live_space_packets, description='Carries: experiment data, live space packets. Medium: internet')
f_drs_to_experimenter.controls.isEncrypted = True
f_drs_to_experimenter.controls.authenticatesSource = True
f_drs_to_experimenter.controls.implementsAuthenticationScheme = True
f_drs_to_packaging = Dataflow(e_data_relay_server, e_packaging_pipeline, 'DRS-to-Packaging', protocol='', data=d_submitted_software, description='Carries: submitted software')
f_packaging_to_flatsat = Dataflow(e_packaging_pipeline, e_engineering_model_flatsat, 'Packaging-to-FlatSat', protocol='', data=d_package_under_test, description='Carries: package under test')
f_flatsat_to_validation = Dataflow(e_engineering_model_flatsat, e_experiment_validation, 'FlatSat-to-Validation', protocol='', data=d_test_results, description='Carries: test results')
f_experimenter_to_mo_proxy = Dataflow(a_experimenter, e_ground_mo_proxy, 'Experimenter-to-MO-Proxy', protocol='MAL/TCP', data=d_app_commands_and_monitoring, description='Carries: app commands and monitoring. Medium: internet')
f_experimenter_to_lwmcs = Dataflow(a_experimenter, e_lwmcs, 'Experimenter-to-LWMCS', protocol='', data=d_browser_session_for_app_control, description='Carries: browser session for app control. Medium: internet')
f_lwmcs_to_mo_proxy = Dataflow(e_lwmcs, e_ground_mo_proxy, 'LWMCS-to-MO-Proxy', protocol='CCSDS MO services', data=d_mo_commands_and_telemetry, description='Carries: MO commands and telemetry')
f_mo_proxy_to_data_proxy = Dataflow(e_ground_mo_proxy, e_mcs_data_proxy, 'MO-Proxy-to-Data-Proxy', protocol='MAL/SPP', data=d_app_commands_as_space_packets, description='Carries: app commands as space packets')
f_drs_to_data_proxy = Dataflow(e_data_relay_server, e_mcs_data_proxy, 'DRS-to-Data-Proxy', protocol='space packets over TCP/IP', data=d_experimenter_space_packets, description='Carries: experimenter space packets')
f_data_proxy_to_drs = Dataflow(e_mcs_data_proxy, e_data_relay_server, 'Data-Proxy-to-DRS', protocol='space packets over TCP/IP', data=d_filtered_experiment_telemetry, description='Carries: filtered experiment telemetry')
f_data_proxy_to_mcs = Dataflow(e_mcs_data_proxy, e_mission_control_system, 'Data-Proxy-to-MCS', protocol='', data=d_routed_command_and_telemetry_data, description='Carries: routed command and telemetry data')
f_mcs_to_data_proxy = Dataflow(e_mission_control_system, e_mcs_data_proxy, 'MCS-to-Data-Proxy', protocol='', data=d_routed_command_and_telemetry_data, description='Carries: routed command and telemetry data')
f_telemetry_to_mcs = Dataflow(e_ground_station, e_mission_control_system, 'Telemetry-to-MCS', protocol='', data=d_telemetry_and_downlinked_files, description='Carries: telemetry and downlinked files. Medium: LAN')
f_ttc_to_ccsds_engine = Dataflow(e_ops_sat_ttc, e_ccsds_engine, 'TTC-to-CCSDS-Engine', protocol='CCSDS TC', data=d_received_telecommand_frames, description='Carries: received telecommand frames')
f_ccsds_engine_to_ttc = Dataflow(e_ccsds_engine, e_ops_sat_ttc, 'CCSDS-Engine-to-TTC', protocol='CCSDS TM', data=d_telemetry_frames, description='Carries: telemetry frames')
f_ccsds_engine_to_obc = Dataflow(e_ccsds_engine, e_platform_obc, 'CCSDS-Engine-to-OBC', protocol='space packets over CAN', data=d_telecommand_space_packets, description='Carries: telecommand space packets. Medium: bus')
f_obc_to_ccsds_engine = Dataflow(e_platform_obc, e_ccsds_engine, 'OBC-to-CCSDS-Engine', protocol='space packets over CAN', data=d_housekeeping_telemetry, description='Carries: housekeeping telemetry. Medium: bus')
f_ccsds_engine_to_sepp = Dataflow(e_ccsds_engine, e_experimental_processor, 'CCSDS-Engine-to-SEPP', protocol='space packets over CAN (up to 256 bytes)', data=d_files_and_app_commands, description='Carries: files and app commands. Medium: bus')
f_sepp_to_ccsds_engine = Dataflow(e_experimental_processor, e_ccsds_engine, 'SEPP-to-CCSDS-Engine', protocol='space packets over CAN (up to 256 bytes)', data=d_files_app_telemetry, description='Carries: files, app telemetry. Medium: bus')
f_uhf_uplink = Dataflow(e_ground_station, e_uhf_transceiver, 'UHF-Uplink', protocol='CSP carrying space packets', data=d_contingency_telecommands, description='Carries: contingency telecommands. Medium: RF UHF 437.2 MHz')
f_uhf_downlink = Dataflow(e_uhf_transceiver, e_ground_station, 'UHF-Downlink', protocol='', data=d_beacon_and_low_rate_telemetry, description='Carries: beacon and low-rate telemetry. Medium: RF UHF 437.2 MHz')
f_uhf_to_obc = Dataflow(e_uhf_transceiver, e_platform_obc, 'UHF-to-OBC', protocol='CSP over I2C', data=d_contingency_telecommands, description='Carries: contingency telecommands. Medium: bus')
f_obc_to_uhf = Dataflow(e_platform_obc, e_uhf_transceiver, 'OBC-to-UHF', protocol='CSP over I2C', data=d_telemetry, description='Carries: telemetry. Medium: bus')
f_sepp_to_camera = Dataflow(e_experimental_processor, e_camera_payload, 'SEPP-to-Camera', protocol='', data=d_image_requests, description='Carries: image requests')
f_sepp_to_fine_adcs = Dataflow(e_experimental_processor, e_fine_adcs, 'SEPP-to-Fine-ADCS', protocol='', data=d_pointing_mode_and_target, description='Carries: pointing mode and target')
f_fine_adcs_to_sepp = Dataflow(e_fine_adcs, e_experimental_processor, 'Fine-ADCS-to-SEPP', protocol='', data=d_attitude_and_status, description='Carries: attitude and status')
f_receivers_to_sepp = Dataflow(e_sdr_and_optical_receiver, e_experimental_processor, 'Receivers-to-SEPP', protocol='', data=d_sampled_radio_signals_optical_uplink_data, description='Carries: sampled radio signals, optical uplink data')
f_experimenter_portal_credentials_write = Dataflow(e_experimenter_portal, s_experimenter_portal_credentials, 'Experimenter-Portal.credentials.write', protocol='', data=d_experimenter_credentials, description='Experimenter-Portal writes its own store Experimenter-Portal.credentials')
f_experimenter_portal_credentials_read = Dataflow(s_experimenter_portal_credentials, e_experimenter_portal, 'Experimenter-Portal.credentials.read', protocol='', data=d_experimenter_credentials, description='Experimenter-Portal reads its own store Experimenter-Portal.credentials')
f_experimenter_portal_submissions_write = Dataflow(e_experimenter_portal, s_experimenter_portal_submissions, 'Experimenter-Portal.submissions.write', protocol='', data=d_submitted_apps_and_experiment_data, description='Experimenter-Portal writes its own store Experimenter-Portal.submissions')
f_experimenter_portal_submissions_read = Dataflow(s_experimenter_portal_submissions, e_experimenter_portal, 'Experimenter-Portal.submissions.read', protocol='', data=d_submitted_apps_and_experiment_data, description='Experimenter-Portal reads its own store Experimenter-Portal.submissions')
f_data_relay_server_experiment_files_write = Dataflow(e_data_relay_server, s_data_relay_server_experiment_files, 'Data-Relay-Server.experiment-files.write', protocol='', data=d_uploaded_software_images_and_downlinked_experiment_data, description='Data-Relay-Server writes its own store Data-Relay-Server.experiment-files')
f_data_relay_server_experiment_files_read = Dataflow(s_data_relay_server_experiment_files, e_data_relay_server, 'Data-Relay-Server.experiment-files.read', protocol='', data=d_uploaded_software_images_and_downlinked_experiment_data, description='Data-Relay-Server reads its own store Data-Relay-Server.experiment-files')
f_packaging_pipeline_repositories_write = Dataflow(e_packaging_pipeline, s_packaging_pipeline_repositories, 'Packaging-Pipeline.repositories.write', protocol='', data=d_version_controlled_software_interface_definitions_and_confi, description='Packaging-Pipeline writes its own store Packaging-Pipeline.repositories')
f_packaging_pipeline_repositories_read = Dataflow(s_packaging_pipeline_repositories, e_packaging_pipeline, 'Packaging-Pipeline.repositories.read', protocol='', data=d_version_controlled_software_interface_definitions_and_confi, description='Packaging-Pipeline reads its own store Packaging-Pipeline.repositories')
f_mission_control_system_credentials_write = Dataflow(e_mission_control_system, s_mission_control_system_credentials, 'Mission-Control-System.credentials.write', protocol='', data=d_operator_credentials, description='Mission-Control-System writes its own store Mission-Control-System.credentials')
f_mission_control_system_credentials_read = Dataflow(s_mission_control_system_credentials, e_mission_control_system, 'Mission-Control-System.credentials.read', protocol='', data=d_operator_credentials, description='Mission-Control-System reads its own store Mission-Control-System.credentials')
f_mission_control_system_mission_database_write = Dataflow(e_mission_control_system, s_mission_control_system_mission_database, 'Mission-Control-System.mission-database.write', protocol='', data=d_command_and_telemetry_definitions_mib, description='Mission-Control-System writes its own store Mission-Control-System.mission-database')
f_mission_control_system_mission_database_read = Dataflow(s_mission_control_system_mission_database, e_mission_control_system, 'Mission-Control-System.mission-database.read', protocol='', data=d_command_and_telemetry_definitions_mib, description='Mission-Control-System reads its own store Mission-Control-System.mission-database')
f_mission_control_system_telemetry_archive_write = Dataflow(e_mission_control_system, s_mission_control_system_telemetry_archive, 'Mission-Control-System.telemetry-archive.write', protocol='', data=d_telemetry_history_must, description='Mission-Control-System writes its own store Mission-Control-System.telemetry-archive')
f_mission_control_system_telemetry_archive_read = Dataflow(s_mission_control_system_telemetry_archive, e_mission_control_system, 'Mission-Control-System.telemetry-archive.read', protocol='', data=d_telemetry_history_must, description='Mission-Control-System reads its own store Mission-Control-System.telemetry-archive')
f_platform_obc_parameters_write = Dataflow(e_platform_obc, s_platform_obc_parameters, 'Platform-OBC.parameters.write', protocol='', data=d_parameter_database, description='Platform-OBC writes its own store Platform-OBC.parameters')
f_platform_obc_parameters_read = Dataflow(s_platform_obc_parameters, e_platform_obc, 'Platform-OBC.parameters.read', protocol='', data=d_parameter_database, description='Platform-OBC reads its own store Platform-OBC.parameters')
f_platform_obc_files_write = Dataflow(e_platform_obc, s_platform_obc_files, 'Platform-OBC.files.write', protocol='', data=d_on_board_file_system, description='Platform-OBC writes its own store Platform-OBC.files')
f_platform_obc_files_read = Dataflow(s_platform_obc_files, e_platform_obc, 'Platform-OBC.files.read', protocol='', data=d_on_board_file_system, description='Platform-OBC reads its own store Platform-OBC.files')
f_experimental_processor_apps_write = Dataflow(e_experimental_processor, s_experimental_processor_apps, 'Experimental-Processor.apps.write', protocol='', data=d_installed_experiment_apps_home_exp_id, description='Experimental-Processor writes its own store Experimental-Processor.apps')
f_experimental_processor_apps_read = Dataflow(s_experimental_processor_apps, e_experimental_processor, 'Experimental-Processor.apps.read', protocol='', data=d_installed_experiment_apps_home_exp_id, description='Experimental-Processor reads its own store Experimental-Processor.apps')
f_experimental_processor_experiment_data_write = Dataflow(e_experimental_processor, s_experimental_processor_experiment_data, 'Experimental-Processor.experiment-data.write', protocol='', data=d_images_logs_and_results, description='Experimental-Processor writes its own store Experimental-Processor.experiment-data')
f_experimental_processor_experiment_data_read = Dataflow(s_experimental_processor_experiment_data, e_experimental_processor, 'Experimental-Processor.experiment-data.read', protocol='', data=d_images_logs_and_results, description='Experimental-Processor reads its own store Experimental-Processor.experiment-data')
f_experimental_processor_system_image_write = Dataflow(e_experimental_processor, s_experimental_processor_system_image, 'Experimental-Processor.system-image.write', protocol='', data=d_linux_system_image_and_fpga_images, description='Experimental-Processor writes its own store Experimental-Processor.system-image')
f_experimental_processor_system_image_read = Dataflow(s_experimental_processor_system_image, e_experimental_processor, 'Experimental-Processor.system-image.read', protocol='', data=d_linux_system_image_and_fpga_images, description='Experimental-Processor reads its own store Experimental-Processor.system-image')

# Relations that pytm normally derives in check()
for _f in (f_attacker_to_portal, f_experimenter_upload, f_portal_to_validation, f_validated_app, f_operator_console, f_command_and_upload, f_uplink, f_downlink, f_ttc_to_obc, f_obc_to_processor, f_processor_to_obc, f_camera_images, f_image_downlink, f_data_to_portal, f_experimenter_sftp, f_drs_to_experimenter, f_drs_to_packaging, f_packaging_to_flatsat, f_flatsat_to_validation, f_experimenter_to_mo_proxy, f_experimenter_to_lwmcs, f_lwmcs_to_mo_proxy, f_mo_proxy_to_data_proxy, f_drs_to_data_proxy, f_data_proxy_to_drs, f_data_proxy_to_mcs, f_mcs_to_data_proxy, f_telemetry_to_mcs, f_ttc_to_ccsds_engine, f_ccsds_engine_to_ttc, f_ccsds_engine_to_obc, f_obc_to_ccsds_engine, f_ccsds_engine_to_sepp, f_sepp_to_ccsds_engine, f_uhf_uplink, f_uhf_downlink, f_uhf_to_obc, f_obc_to_uhf, f_sepp_to_camera, f_sepp_to_fine_adcs, f_fine_adcs_to_sepp, f_receivers_to_sepp, f_experimenter_portal_credentials_write, f_experimenter_portal_credentials_read, f_experimenter_portal_submissions_write, f_experimenter_portal_submissions_read, f_data_relay_server_experiment_files_write, f_data_relay_server_experiment_files_read, f_packaging_pipeline_repositories_write, f_packaging_pipeline_repositories_read, f_mission_control_system_credentials_write, f_mission_control_system_credentials_read, f_mission_control_system_mission_database_write, f_mission_control_system_mission_database_read, f_mission_control_system_telemetry_archive_write, f_mission_control_system_telemetry_archive_read, f_platform_obc_parameters_write, f_platform_obc_parameters_read, f_platform_obc_files_write, f_platform_obc_files_read, f_experimental_processor_apps_write, f_experimental_processor_apps_read, f_experimental_processor_experiment_data_write, f_experimental_processor_experiment_data_read, f_experimental_processor_system_image_write, f_experimental_processor_system_image_read):
    _f.sink.inputs = [*_f.sink.inputs, _f]
    _f.source.outputs = [*_f.source.outputs, _f]
