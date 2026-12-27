"""pytm model of the system description rosat.json.

Call tm.resolve() directly: tm.check() and tm.process() of pytm 1.4.0 overwrite the protocol,
encryption and destination controls of every flow with the defaults of its sink and source.
"""
from pytm import (TM, Actor, Boundary, Classification, Data, Dataflow, Datastore, DatastoreType,
                  ExternalEntity, Lifetime, Process, Server)

TM.reset()
tm = TM('X-ray observatory and its ground network, about 1998')
tm.description = 'X-ray observatory and its ground network, about 1998. Elements, stores and flows as documented in the system description.'

# Boundaries
b_internet = Boundary('Internet', description='Internet')
b_goddard_campus_network = Boundary('Goddard-Campus-Network', description='Goddard Campus Network')
b_science_operations_network = Boundary('Science-Operations-Network', description='Science Operations Network')
b_gsoc_mission_control_network = Boundary('GSOC-Mission-Control-Network', description='GSOC Mission Control Network')
b_space_segment = Boundary('Space-Segment', description='Space Segment')
b_mpe_garching_network = Boundary('MPE-Garching-Network', description='MPE Garching science data centre')
b_radio_environment = Boundary('Radio-Environment', description='Open radio environment of the S-band links')
b_nasa_contingency_network = Boundary('NASA-Contingency-Network', description='NASA stations used for additional contacts')

# Data
d_remote_login_session = Data('remote login session', classification=Classification.SECRET, isCredentials=True, credentialsLife=Lifetime.UNKNOWN)
d_remote_login_session_with_password = Data('remote login session with password', classification=Classification.SECRET, isCredentials=True, credentialsLife=Lifetime.UNKNOWN)
d_observing_proposals = Data('observing proposals', classification=Classification.RESTRICTED)
d_shared_home_directories_and_sessions = Data('shared home directories and sessions', classification=Classification.SENSITIVE)
d_terminal_session_data_access = Data('terminal session, data access', classification=Classification.RESTRICTED)
d_observation_requests_pointing_targets = Data('observation requests (pointing targets)', classification=Classification.RESTRICTED)
d_operator_commands_and_displays = Data('operator commands and displays', classification=Classification.SECRET)
d_telecommands_for_one_day_of_operations = Data('telecommands for one day of operations', classification=Classification.SECRET, isStored=True)
d_telecommands_software_patches = Data('telecommands, software patches', classification=Classification.SECRET)
d_tape_dump_and_housekeeping_telemetry = Data('tape dump and housekeeping telemetry', classification=Classification.RESTRICTED)
d_telemetry_and_science_data = Data('telemetry and science data', classification=Classification.RESTRICTED)
d_slew_and_attitude_commands = Data('slew and attitude commands', classification=Classification.SECRET)
d_pointing_of_the_telescope = Data('pointing of the telescope', classification=Classification.SECRET)
d_file_requests_catalogue_queries = Data('file requests, catalogue queries', classification=Classification.PUBLIC)
d_anonymous_ftp_and_on_line_session = Data('anonymous FTP and on-line session', classification=Classification.PUBLIC)
d_proposal_forms_planning_queries_rps_download = Data('proposal forms, planning queries, RPS download', classification=Classification.RESTRICTED)
d_archive_data_timelines_software = Data('archive data, timelines, software', classification=Classification.PUBLIC)
d_electronic_proposals_and_mission_information = Data('electronic proposals and mission information', classification=Classification.RESTRICTED)
d_processed_data_for_the_public_archive = Data('processed data for the public archive', classification=Classification.PUBLIC)
d_processed_data_products = Data('processed data products', classification=Classification.RESTRICTED)
d_rosat_observation_requests_from_approved_proposals = Data('ROSAT Observation Requests from approved proposals', classification=Classification.RESTRICTED)
d_science_attitude_and_housekeeping_data = Data('science, attitude and housekeeping data', classification=Classification.RESTRICTED, isStored=True)
d_us_observation_data = Data('US observation data', classification=Classification.RESTRICTED)
d_releases_of_the_sass_processing_software = Data('releases of the SASS processing software', classification=Classification.SECRET)
d_attitude_aspect_solutions = Data('attitude (aspect) solutions', classification=Classification.RESTRICTED)
d_on_board_software_patches_under_test = Data('on-board software patches under test', classification=Classification.SECRET)
d_telecommands_in_extra_contacts = Data('telecommands in extra contacts', classification=Classification.SECRET)
d_telemetry_in_extra_contacts = Data('telemetry in extra contacts', classification=Classification.RESTRICTED)
d_contact_requests_and_commands = Data('contact requests and commands', classification=Classification.SECRET)
d_received_telecommands = Data('received telecommands', classification=Classification.SECRET)
d_tape_dump_housekeeping_telemetry = Data('tape dump, housekeeping telemetry', classification=Classification.RESTRICTED)
d_slew_commands_software_patches_parameters = Data('slew commands, software patches, parameters', classification=Classification.SECRET)
d_attitude_data_and_amcs_telemetry = Data('attitude data and AMCS telemetry', classification=Classification.RESTRICTED)
d_star_positions_rates_sun_angle_magnetic_field = Data('star positions, rates, sun angle, magnetic field', classification=Classification.RESTRICTED)
d_wheel_torque_and_torquer_commands = Data('wheel torque and torquer commands', classification=Classification.SECRET)
d_detector_high_voltage_and_filter_commands = Data('detector, high voltage and filter commands', classification=Classification.SECRET)
d_event_data_housekeeping_particle_detector_signal = Data('event data, housekeeping, particle detector signal', classification=Classification.RESTRICTED)
d_instrument_commands = Data('instrument commands', classification=Classification.SECRET)
d_science_and_housekeeping_data = Data('science and housekeeping data', classification=Classification.RESTRICTED)
d_star_positions_of_the_wfc_star_tracker_from_august_1998 = Data('star positions of the WFC star tracker (from August 1998)', classification=Classification.RESTRICTED)
d_electrical_power = Data('electrical power', classification=Classification.PUBLIC)
d_radio_signals_in_the_uplink_band = Data('radio signals in the uplink band', classification=Classification.PUBLIC)
d_downlink_signal_as_received_by_any_station_in_view = Data('downlink signal as received by any station in view', classification=Classification.PUBLIC)
d_staff_account_credentials = Data('staff account credentials', classification=Classification.SECRET, isCredentials=True, credentialsLife=Lifetime.UNKNOWN, isStored=True)
d_user_files_and_stored_credentials = Data('user files and stored credentials', classification=Classification.SECRET, isCredentials=True, credentialsLife=Lifetime.UNKNOWN, isStored=True)
d_raw_and_processed_observation_data = Data('raw and processed observation data', classification=Classification.RESTRICTED, isStored=True)
d_observation_log_proposals_timeline_information = Data('observation log, proposals, timeline information', classification=Classification.RESTRICTED, isStored=True)
d_incoming_observation_data = Data('incoming observation data', classification=Classification.RESTRICTED, isStored=True)
d_electronic_proposal_forms = Data('electronic proposal forms', classification=Classification.RESTRICTED, isStored=True)
d_schedule_proposal_and_data_shipment_information = Data('schedule, proposal and data shipment information', classification=Classification.RESTRICTED, isStored=True)
d_processed_data_timelines_calibration_data_software_docum = Data('processed data, timelines, calibration data, software, documents', classification=Classification.PUBLIC, isStored=True)
d_rors_from_approved_proposals = Data('RORs from approved proposals', classification=Classification.RESTRICTED, isStored=True)
d_survey_and_pointed_data = Data('survey and pointed data', classification=Classification.RESTRICTED, isStored=True)
d_long_term_and_short_term_timelines = Data('long term and short term timelines', classification=Classification.RESTRICTED, isStored=True)
d_operator_accounts = Data('operator accounts', classification=Classification.SECRET, isCredentials=True, credentialsLife=Lifetime.UNKNOWN, isStored=True)
d_time_tagged_telecommands_for_one_day_about_30_pointing_posi = Data('time-tagged telecommands for one day; about 30 pointing positions', classification=Classification.SECRET, isStored=True)
d_targets_of_stored_slews = Data('targets of stored slews', classification=Classification.SECRET, isStored=True)
d_gyro_scale_factors_alignment_and_control_parameters = Data('gyro scale factors, alignment and control parameters', classification=Classification.SECRET, isStored=True)

# External parties
a_remote_internet_party = Actor('Remote-Internet-Party', inBoundary=b_internet, description='Any remote party that can reach the publicly reachable hosts of the campus. Functions: reaches the public login, FTP and web hosts')
a_rf_party = Actor('RF-Party', inBoundary=b_radio_environment, description='Any party with a suitable S-band antenna in view of the satellite. Functions: can receive the S-band downlink; can radiate towards the satellite receiver')
a_goddard_staff = Actor('Goddard-Staff', inBoundary=b_internet, description='Staff who log in to campus computers from outside. Functions: log in remotely to the campus host')
a_guest_observer = Actor('Guest-Observer', inBoundary=b_internet, description='Scientist who proposes observations and receives the data. Functions: prepares proposal forms with the RPS software on the home machine; submits proposals electronically; downloads software and archive data; receives processed data products. Software: Remote Proposal Submission (RPS) client for VAX/VMS, DECstation/Ultrix and Sun/UNIX')
a_flight_operator = Actor('Flight-Operator', inBoundary=b_gsoc_mission_control_network, description='Operates the satellite from the control centre. Functions: runs passes over Weilheim; checks telemetry; sends commands and software patches', isAdmin=True)

# System elements and their stores
e_campus_login_host = Server('Campus-Login-Host', inBoundary=b_goddard_campus_network, OS='SunOS / Solaris (1990s)', description='Unix host that gives staff remote login to the campus. Functions: accepts remote terminal sessions; accepts file transfers; checks user passwords; gives access to other campus computers. Software: telnetd; ftpd; rlogind. Documented controls: password_login=True; encrypted_login=False')
e_campus_login_host.controls.implementsAuthenticationScheme = True
e_campus_login_host.controls.hasAccessControl = True
e_campus_login_host.controls.authenticationScheme = 'password'
s_staff_passwords = Datastore('Staff-Passwords', inBoundary=b_goddard_campus_network, storesSensitiveData=True, description='Data store of Campus-Login-Host. Holds: staff account credentials')
e_staff_workstation = Server('Staff-Workstation', inBoundary=b_goddard_campus_network, OS='Unix workstation (1990s)', description='Scientist and engineer workstation used for analysis and mission support. Functions: data analysis; uses shared home directories; opens sessions to the science data centre. Software: X11; NFS client; Telnet/FTP clients; PROS on IRAF; SAOIMAGE; XANADU (XIMAGE, XSPEC, XRONOS); IDL. Hardware: Sun workstations')
s_workstation_home_directories = Datastore('Workstation-Home-Directories', inBoundary=b_goddard_campus_network, storesSensitiveData=True, isShared=True, description='Data store of Staff-Workstation. Holds: user files and stored credentials')
e_science_data_center = Server('Science-Data-Center', inBoundary=b_science_operations_network, OS='Unix (1990s) in the published model; SASS ran on DEC VMS, later on DEC Alpha workstations', description='Runs the US guest investigator programme and processes, archives and distributes pointed data. Functions: supports proposal preparation; receives incoming observation data; runs the SASS pipeline: save input (SAV), telemetry day by day (TEL), observation intervals (OBI), merged sequence products (SEQ); reprocesses data when better aspect solutions arrive; reformats products to RDF/FITS; distributes data to observers; keeps observation log and database; makes tape backups. Software: SASS (FORTRAN 77, developed by MPE, HRI part by SAO); INGRES relational database; proposal handling and timeline tools; FTP data archive. Hardware: VAX, later DEC Alpha')
s_us_data_archive = Datastore('US-Data-Archive', inBoundary=b_science_operations_network, type=DatastoreType.FILE_SYSTEM, isSQL=False, description='Data store of Science-Data-Center. Holds: raw and processed observation data. Medium: optical disk jukebox (1991)')
s_observation_database = Datastore('Observation-Database', inBoundary=b_science_operations_network, type=DatastoreType.SQL, isSQL=True, storesLogData=True, description='Data store of Science-Data-Center. Holds: observation log, proposals, timeline information. Medium: INGRES (SASS)')
s_data_tapes = Datastore('Data-Tapes', inBoundary=b_science_operations_network, type=DatastoreType.FILE_SYSTEM, isSQL=False, description='Data store of Science-Data-Center. Holds: incoming observation data. Medium: 8 mm tape')
e_mips_host = Server('MIPS-Host', inBoundary=b_goddard_campus_network, description='On-line information and proposal system for guest observers. Functions: computes target viewing windows; estimates source count rates and precesses coordinates; shows mission, proposal and investigator information; runs a bulletin board; generates and submits proposals; gives access to archive data; offers the RPS package by anonymous FTP. Software: MIPS; RPS distribution; ARMS archive access. Hardware: VAX. Documented controls: anonymous_ftp=True')
s_proposal_files = Datastore('Proposal-Files', inBoundary=b_goddard_campus_network, description='Data store of MIPS-Host. Holds: electronic proposal forms')
s_mission_information = Datastore('Mission-Information', inBoundary=b_goddard_campus_network, description='Data store of MIPS-Host. Holds: schedule, proposal and data shipment information')
e_heasarc_archive_host = Server('HEASARC-Archive-Host', inBoundary=b_goddard_campus_network, OS="Ultrix (host 'legacy')", description='Public host that serves ROSAT archive data, timelines and software. Functions: serves files by anonymous FTP; serves web pages and catalogue search (Browse); offers a captive on-line account for database browsing; decompresses files on transfer. Software: anonymous FTP server; WWW server; BROWSE / W3Browse. Documented controls: anonymous_ftp=True; captive_account=True')
s_public_rosat_archive = Datastore('Public-ROSAT-Archive', inBoundary=b_goddard_campus_network, description='Data store of HEASARC-Archive-Host. Holds: processed data, timelines, calibration data, software, documents')
e_mpe_science_data_center = Server('MPE-Science-Data-Center', inBoundary=b_mpe_garching_network, description='Home of the project scientist: prepares observation requests and processes and distributes data. Functions: converts approved proposals into ROSAT Observation Requests (RORs) with unique sequence numbers; takes part in mission planning and schedule changes; develops SASS and releases it to Goddard; processes survey and pointed data; sends US data to Goddard; runs on-line services. Software: SASS; EXSAS; FTP server; WWW server; BROWSE (Telnet). Documented controls: anonymous_ftp=True')
s_observation_requests_store = Datastore('Observation-Requests-Store', inBoundary=b_mpe_garching_network, description='Data store of MPE-Science-Data-Center. Holds: RORs from approved proposals')
s_rosat_data_archive = Datastore('ROSAT-Data-Archive', inBoundary=b_mpe_garching_network, description='Data store of MPE-Science-Data-Center. Holds: survey and pointed data')
e_mission_control_system = Server('Mission-Control-System', inBoundary=b_gsoc_mission_control_network, OS='Unix / VMS (1990s)', description='Plans the mission, generates commands and processes telemetry. Functions: builds the long term mission timeline for a proposal period; builds the short term timeline about one week before execution; generates spacecraft commands automatically from the short term timeline; prepares the time-tagged command load for one day; verifies commands; processes and monitors telemetry; computes the aspect (attitude) solution, with star tracker thermal correction; prepares and uplinks on-board software patches. Software: mission planning software; telecommand generation and telemetry processing; attitude solution software')
s_mission_timeline = Datastore('Mission-Timeline', inBoundary=b_gsoc_mission_control_network, description='Data store of Mission-Control-System. Holds: long term and short term timelines')
s_command_load = Datastore('Command-Load', inBoundary=b_gsoc_mission_control_network, storesSensitiveData=True, description='Data store of Mission-Control-System. Holds: telecommands for one day of operations')
s_received_telemetry = Datastore('Received-Telemetry', inBoundary=b_gsoc_mission_control_network, description='Data store of Mission-Control-System. Holds: science, attitude and housekeeping data')
s_operator_credentials = Datastore('Operator-Credentials', inBoundary=b_gsoc_mission_control_network, storesSensitiveData=True, description='Data store of Mission-Control-System. Holds: operator accounts')
e_gsoc_simulator = Server('GSOC-Simulator', inBoundary=b_gsoc_mission_control_network, description='Ground simulator for testing on-board software changes before uplink. Functions: tests on-board software patches')
e_ground_station = Server('Ground-Station', inBoundary=b_gsoc_mission_control_network, description='Radio contact with the satellite, 5 to 6 consecutive orbits per day of up to about 10 minutes each. Functions: tracks the satellite; transmits telecommands; receives dumped and real-time telemetry; forwards data to mission control. Software: TT&C front end. Hardware: 15 m S-band antenna. Documented controls: command_encryption=False')
e_nasa_contingency_stations = Server('NASA-Contingency-Stations', inBoundary=b_nasa_contingency_network, description='Give extra contacts with the satellite in contingencies. Functions: additional telemetry and command contacts')
e_rosat_ttc = Process('ROSAT-TTC', inBoundary=b_space_segment, description='S-band transponder and antennas of the satellite. Functions: receives and demodulates telecommands; transmits the tape dump at about 1 Mbit/s; transmits housekeeping at 8 kbit/s on a second S-band link. Software: telecommand decoder. Hardware: redundant transponder, S-band bidirectional antenna system. Documented controls: redundancy=True; command_authentication=False')
e_rosat_ttc.controls.isResilient = True
e_command_data_handling = Process('Command-Data-Handling', inBoundary=b_space_segment, description='Central computer that decodes and distributes commands and collects and stores data. Functions: decodes command addresses and distributes commands to subsystems; executes time-tagged commands; stores the pointing positions of the timeline; collects science, attitude and housekeeping data; records data on tape and dumps it during contacts; accepts software updates of subsystems by command; switches to the redundant processor; lowers detector high voltage when the particle detectors trigger. Software: on-board software, updatable by command. Hardware: redundant Intel processor system with ROM and 74 kbyte RAM; two tape recorders (one redundant). Documented controls: redundancy=True')
e_command_data_handling.controls.isResilient = True
s_tape_recorders = Datastore('Tape-Recorders', inBoundary=b_space_segment, type=DatastoreType.FILE_SYSTEM, isSQL=False, description='Data store of Command-Data-Handling. Holds: science, attitude and housekeeping data. Medium: magnetic tape, 700 Mbit')
s_stored_command_load = Datastore('Stored-Command-Load', inBoundary=b_space_segment, storesSensitiveData=True, description='Data store of Command-Data-Handling. Holds: time-tagged telecommands for one day; about 30 pointing positions')
e_attitude_control_computer = Process('Attitude-Control-Computer', inBoundary=b_space_segment, OS='Flight software (1980s design)', description='Determines and controls the pointing of the telescope. Functions: identifies guide star patterns and determines attitude; closes the control loop with gyros and reaction wheels; slews to stored targets, 180 degrees in about 15 minutes; performs the 400 s wobble around a target; keeps the sun within the allowed angle of about 20 degrees to the sun axis; unloads reaction wheels with magnetic torquers; enters safe mode, which switches the instruments off and points the spacecraft at the sun. Software: attitude measurement and control software, patched in flight several times. Documented controls: safe_mode=True; sun_angle_monitoring=True')
s_slew_targets = Datastore('Slew-Targets', inBoundary=b_space_segment, storesSensitiveData=True, description='Data store of Attitude-Control-Computer. Holds: targets of stored slews')
s_amcs_parameters = Datastore('AMCS-Parameters', inBoundary=b_space_segment, storesSensitiveData=True, description='Data store of Attitude-Control-Computer. Holds: gyro scale factors, alignment and control parameters')
e_attitude_sensors_actuators = Process('Attitude-Sensors-Actuators', inBoundary=b_space_segment, description='Measure attitude and turn the spacecraft. Functions: star position measurement; angular rate measurement; coarse and fine sun direction measurement; magnetic field measurement; torque by reaction wheels; wheel unloading by magnetic torquers. Hardware: 2 CCD star trackers on the XRT and 1 on the WFC, 4 gyros (X, Y, Z, skewed S), 3 reaction wheels, coarse and fine sun sensors, 3-axis magnetometer on the antenna boom, magnetic torquers. Documented controls: redundancy=False')
e_x_ray_telescope_payload = Process('X-ray-Telescope-Payload', inBoundary=b_space_segment, description='Main instrument for soft X-ray imaging. Functions: images X-rays with four nested Wolter-I mirrors; rotates PSPC or HRI into the focus with a carousel; selects the PSPC boron filter; controls detector high voltage, with a safe mode in radiation belts; sends event and housekeeping data. Hardware: XRT mirror, 2 PSPC, 1 HRI, filter wheels, 2 South Atlantic Anomaly particle detectors. Documented controls: detector_safe_mode=True')
e_wide_field_camera = Process('Wide-Field-Camera', inBoundary=b_space_segment, description='Extreme ultraviolet telescope aligned with the main telescope. Functions: images extreme ultraviolet light; selects one of 8 filters; closes a sun shutter; provides its own star tracker. Hardware: 3 nested mirrors, microchannel plate detector, filter carousel, star tracker')
e_power_subsystem = Process('Power-Subsystem', inBoundary=b_space_segment, description='Supplies the spacecraft with power. Functions: generates 1 kW in sunlight; supplies power from the battery in shadow, up to 40 minutes per orbit. Hardware: 3 solar panels, rechargeable battery')

# Dataflows
f_internet_party_to_login = Dataflow(a_remote_internet_party, e_campus_login_host, 'Internet-Party-to-Login', protocol='Telnet', data=d_remote_login_session, description='Internet Party to Login. Carries: remote login session. Medium: internet')
f_internet_party_to_login.controls.isEncrypted = False
f_internet_party_to_login.controls.authenticatesSource = True
f_internet_party_to_login.controls.implementsAuthenticationScheme = True
f_staff_remote_login = Dataflow(a_goddard_staff, e_campus_login_host, 'Staff-Remote-Login', protocol='Telnet', data=d_remote_login_session_with_password, description='Staff Remote Login. Carries: remote login session with password. Medium: internet')
f_staff_remote_login.controls.isEncrypted = False
f_staff_remote_login.controls.authenticatesSource = True
f_staff_remote_login.controls.implementsAuthenticationScheme = True
f_observer_proposals = Dataflow(a_guest_observer, e_science_data_center, 'Observer-Proposals', protocol='FTP', data=d_observing_proposals, description='Observer Proposals. Carries: observing proposals. Medium: internet')
f_observer_proposals.controls.isEncrypted = False
f_observer_proposals.controls.authenticatesSource = True
f_observer_proposals.controls.implementsAuthenticationScheme = True
f_login_to_workstation = Dataflow(e_campus_login_host, e_staff_workstation, 'Login-to-Workstation', protocol='NFS', data=d_shared_home_directories_and_sessions, description='Login to Workstation. Carries: shared home directories and sessions. Medium: LAN')
f_login_to_workstation.controls.isEncrypted = False
f_login_to_workstation.controls.authenticatesSource = False
f_login_to_workstation.controls.implementsAuthenticationScheme = False
f_workstation_to_science_center = Dataflow(e_staff_workstation, e_science_data_center, 'Workstation-to-Science-Center', protocol='Telnet', data=d_terminal_session_data_access, description='Workstation to Science Center. Carries: terminal session, data access. Medium: LAN')
f_workstation_to_science_center.controls.isEncrypted = False
f_workstation_to_science_center.controls.authenticatesSource = True
f_workstation_to_science_center.controls.implementsAuthenticationScheme = True
f_observation_requests = Dataflow(e_science_data_center, e_mission_control_system, 'Observation-Requests', protocol='FTP', data=d_observation_requests_pointing_targets, description='Observation Requests. Carries: observation requests (pointing targets)')
f_observation_requests.controls.isEncrypted = False
f_observation_requests.controls.authenticatesSource = True
f_observation_requests.controls.implementsAuthenticationScheme = True
f_operator_console = Dataflow(a_flight_operator, e_mission_control_system, 'Operator-Console', protocol='TCP', data=d_operator_commands_and_displays, description='Operator Console. Carries: operator commands and displays. Medium: LAN')
f_operator_console.controls.isEncrypted = False
f_operator_console.controls.authenticatesSource = True
f_operator_console.controls.implementsAuthenticationScheme = True
f_command_load = Dataflow(e_mission_control_system, e_ground_station, 'Command-Load', protocol='TCP', data=d_telecommands_for_one_day_of_operations, description='Command Load. Carries: telecommands for one day of operations')
f_command_load.controls.isEncrypted = False
f_command_load.controls.authenticatesSource = True
f_command_load.controls.implementsAuthenticationScheme = True
f_uplink = Dataflow(e_ground_station, e_rosat_ttc, 'Uplink', protocol='TC (S-band command link)', data=d_telecommands_software_patches, description='Carries: telecommands, software patches. Medium: RF')
f_uplink.controls.isEncrypted = False
f_uplink.controls.authenticatesSource = False
f_uplink.controls.implementsAuthenticationScheme = False
f_downlink = Dataflow(e_rosat_ttc, e_ground_station, 'Downlink', protocol='TM (S-band)', data=d_tape_dump_and_housekeeping_telemetry, description='Carries: tape dump and housekeeping telemetry. Medium: RF')
f_downlink.controls.isEncrypted = False
f_downlink.controls.authenticatesSource = False
f_downlink.controls.implementsAuthenticationScheme = False
f_telemetry_to_science = Dataflow(e_mission_control_system, e_science_data_center, 'Telemetry-to-Science', protocol='FTP', data=d_telemetry_and_science_data, description='Telemetry to Science. Carries: telemetry and science data')
f_telemetry_to_science.controls.isEncrypted = False
f_telemetry_to_science.controls.authenticatesSource = True
f_telemetry_to_science.controls.implementsAuthenticationScheme = True
f_onboard_commands = Dataflow(e_rosat_ttc, e_attitude_control_computer, 'Onboard-Commands', protocol='Spacecraft-Bus', data=d_slew_and_attitude_commands, description='Onboard Commands. Carries: slew and attitude commands. Medium: bus (spacecraft)')
f_onboard_commands.controls.isEncrypted = False
f_onboard_commands.controls.authenticatesSource = False
f_onboard_commands.controls.implementsAuthenticationScheme = False
f_pointing_control = Dataflow(e_attitude_control_computer, e_x_ray_telescope_payload, 'Pointing-Control', protocol='Spacecraft-Bus', data=d_pointing_of_the_telescope, description='Pointing Control. Carries: pointing of the telescope. Medium: bus (spacecraft)')
f_pointing_control.controls.isEncrypted = False
f_pointing_control.controls.authenticatesSource = False
f_pointing_control.controls.implementsAuthenticationScheme = False
f_internet_party_to_archive = Dataflow(a_remote_internet_party, e_heasarc_archive_host, 'Internet-Party-to-Archive', protocol='FTP, HTTP', data=d_file_requests_catalogue_queries, description='Internet Party to Archive. Carries: file requests, catalogue queries. Medium: internet')
f_internet_party_to_archive.controls.authenticatesSource = False
f_internet_party_to_archive.controls.implementsAuthenticationScheme = False
f_internet_party_to_mips = Dataflow(a_remote_internet_party, e_mips_host, 'Internet-Party-to-MIPS', protocol='FTP', data=d_anonymous_ftp_and_on_line_session, description='Internet Party to MIPS. Carries: anonymous FTP and on-line session. Medium: internet')
f_observer_to_mips = Dataflow(a_guest_observer, e_mips_host, 'Observer-to-MIPS', protocol='FTP (download)', data=d_proposal_forms_planning_queries_rps_download, description='Observer to MIPS. Carries: proposal forms, planning queries, RPS download. Medium: internet')
f_archive_to_observer = Dataflow(e_heasarc_archive_host, a_guest_observer, 'Archive-to-Observer', protocol='FTP, HTTP', data=d_archive_data_timelines_software, description='Archive to Observer. Carries: archive data, timelines, software. Medium: internet')
f_archive_to_observer.controls.authenticatesSource = False
f_archive_to_observer.controls.implementsAuthenticationScheme = False
f_mips_to_science_center = Dataflow(e_mips_host, e_science_data_center, 'MIPS-to-Science-Center', protocol='', data=d_electronic_proposals_and_mission_information, description='MIPS to Science Center. Carries: electronic proposals and mission information')
f_science_center_to_archive = Dataflow(e_science_data_center, e_heasarc_archive_host, 'Science-Center-to-Archive', protocol='', data=d_processed_data_for_the_public_archive, description='Science Center to Archive. Carries: processed data for the public archive')
f_data_to_observer = Dataflow(e_science_data_center, a_guest_observer, 'Data-to-Observer', protocol='', data=d_processed_data_products, description='Data to Observer. Carries: processed data products. Medium: tape by mail')
f_requests_mpe_to_gsoc = Dataflow(e_mpe_science_data_center, e_mission_control_system, 'Requests-MPE-to-GSOC', protocol='', data=d_rosat_observation_requests_from_approved_proposals, description='Requests MPE to GSOC. Carries: ROSAT Observation Requests from approved proposals')
f_data_gsoc_to_mpe = Dataflow(e_mission_control_system, e_mpe_science_data_center, 'Data-GSOC-to-MPE', protocol='', data=d_science_attitude_and_housekeeping_data, description='Data GSOC to MPE. Carries: science, attitude and housekeeping data')
f_us_data_to_goddard = Dataflow(e_mpe_science_data_center, e_science_data_center, 'US-Data-to-Goddard', protocol='', data=d_us_observation_data, description='US Data to Goddard. Carries: US observation data. Medium: 8 mm tape')
f_sass_releases = Dataflow(e_mpe_science_data_center, e_science_data_center, 'SASS-Releases', protocol='', data=d_releases_of_the_sass_processing_software, description='SASS Releases. Carries: releases of the SASS processing software')
f_aspect_solution = Dataflow(e_mission_control_system, e_science_data_center, 'Aspect-Solution', protocol='', data=d_attitude_aspect_solutions, description='Aspect Solution. Carries: attitude (aspect) solutions')
f_patch_test = Dataflow(e_mission_control_system, e_gsoc_simulator, 'Patch-Test', protocol='', data=d_on_board_software_patches_under_test, description='Patch Test. Carries: on-board software patches under test')
f_contingency_commands = Dataflow(e_nasa_contingency_stations, e_rosat_ttc, 'Contingency-Commands', protocol='', data=d_telecommands_in_extra_contacts, description='Contingency Commands. Carries: telecommands in extra contacts. Medium: RF')
f_contingency_telemetry = Dataflow(e_rosat_ttc, e_nasa_contingency_stations, 'Contingency-Telemetry', protocol='', data=d_telemetry_in_extra_contacts, description='Contingency Telemetry. Carries: telemetry in extra contacts. Medium: RF')
f_contingency_coordination = Dataflow(e_mission_control_system, e_nasa_contingency_stations, 'Contingency-Coordination', protocol='', data=d_contact_requests_and_commands, description='Contingency Coordination. Carries: contact requests and commands')
f_ttc_to_cdhs = Dataflow(e_rosat_ttc, e_command_data_handling, 'TTC-to-CDHS', protocol='', data=d_received_telecommands, description='TTC to CDHS. Carries: received telecommands. Medium: bus (spacecraft)')
f_cdhs_to_ttc = Dataflow(e_command_data_handling, e_rosat_ttc, 'CDHS-to-TTC', protocol='', data=d_tape_dump_housekeeping_telemetry, description='CDHS to TTC. Carries: tape dump, housekeeping telemetry. Medium: bus (spacecraft)')
f_cdhs_to_amcs = Dataflow(e_command_data_handling, e_attitude_control_computer, 'CDHS-to-AMCS', protocol='', data=d_slew_commands_software_patches_parameters, description='CDHS to AMCS. Carries: slew commands, software patches, parameters. Medium: bus (spacecraft)')
f_amcs_to_cdhs = Dataflow(e_attitude_control_computer, e_command_data_handling, 'AMCS-to-CDHS', protocol='', data=d_attitude_data_and_amcs_telemetry, description='AMCS to CDHS. Carries: attitude data and AMCS telemetry. Medium: bus (spacecraft)')
f_sensors_to_amcs = Dataflow(e_attitude_sensors_actuators, e_attitude_control_computer, 'Sensors-to-AMCS', protocol='', data=d_star_positions_rates_sun_angle_magnetic_field, description='Sensors to AMCS. Carries: star positions, rates, sun angle, magnetic field. Medium: bus (spacecraft)')
f_amcs_to_actuators = Dataflow(e_attitude_control_computer, e_attitude_sensors_actuators, 'AMCS-to-Actuators', protocol='', data=d_wheel_torque_and_torquer_commands, description='AMCS to Actuators. Carries: wheel torque and torquer commands. Medium: bus (spacecraft)')
f_cdhs_to_xrt = Dataflow(e_command_data_handling, e_x_ray_telescope_payload, 'CDHS-to-XRT', protocol='', data=d_detector_high_voltage_and_filter_commands, description='CDHS to XRT. Carries: detector, high voltage and filter commands. Medium: bus (spacecraft)')
f_xrt_to_cdhs = Dataflow(e_x_ray_telescope_payload, e_command_data_handling, 'XRT-to-CDHS', protocol='', data=d_event_data_housekeeping_particle_detector_signal, description='XRT to CDHS. Carries: event data, housekeeping, particle detector signal. Medium: bus (spacecraft)')
f_cdhs_to_wfc = Dataflow(e_command_data_handling, e_wide_field_camera, 'CDHS-to-WFC', protocol='', data=d_instrument_commands, description='CDHS to WFC. Carries: instrument commands. Medium: bus (spacecraft)')
f_wfc_to_cdhs = Dataflow(e_wide_field_camera, e_command_data_handling, 'WFC-to-CDHS', protocol='', data=d_science_and_housekeeping_data, description='WFC to CDHS. Carries: science and housekeeping data. Medium: bus (spacecraft)')
f_wfc_star_data = Dataflow(e_wide_field_camera, e_attitude_control_computer, 'WFC-Star-Data', protocol='', data=d_star_positions_of_the_wfc_star_tracker_from_august_1998, description='WFC Star Data. Carries: star positions of the WFC star tracker (from August 1998). Medium: bus (spacecraft)')
f_power_supply = Dataflow(e_power_subsystem, e_command_data_handling, 'Power-Supply', protocol='', data=d_electrical_power, description='Power Supply. Carries: electrical power. Medium: power line')
f_rf_party_to_uplink = Dataflow(a_rf_party, e_rosat_ttc, 'RF-Party-to-Uplink', protocol='', data=d_radio_signals_in_the_uplink_band, description='RF Party to Uplink. Carries: radio signals in the uplink band. Medium: RF')
f_downlink_to_rf_party = Dataflow(e_rosat_ttc, a_rf_party, 'Downlink-to-RF-Party', protocol='', data=d_downlink_signal_as_received_by_any_station_in_view, description='Downlink to RF Party. Carries: downlink signal as received by any station in view. Medium: RF')
f_staff_passwords_write = Dataflow(e_campus_login_host, s_staff_passwords, 'Staff-Passwords.write', protocol='', data=d_staff_account_credentials, description='Campus-Login-Host writes its own store Staff-Passwords')
f_staff_passwords_read = Dataflow(s_staff_passwords, e_campus_login_host, 'Staff-Passwords.read', protocol='', data=d_staff_account_credentials, description='Campus-Login-Host reads its own store Staff-Passwords')
f_workstation_home_directories_write = Dataflow(e_staff_workstation, s_workstation_home_directories, 'Workstation-Home-Directories.write', protocol='', data=d_user_files_and_stored_credentials, description='Staff-Workstation writes its own store Workstation-Home-Directories')
f_workstation_home_directories_read = Dataflow(s_workstation_home_directories, e_staff_workstation, 'Workstation-Home-Directories.read', protocol='', data=d_user_files_and_stored_credentials, description='Staff-Workstation reads its own store Workstation-Home-Directories')
f_us_data_archive_write = Dataflow(e_science_data_center, s_us_data_archive, 'US-Data-Archive.write', protocol='', data=d_raw_and_processed_observation_data, description='Science-Data-Center writes its own store US-Data-Archive')
f_us_data_archive_read = Dataflow(s_us_data_archive, e_science_data_center, 'US-Data-Archive.read', protocol='', data=d_raw_and_processed_observation_data, description='Science-Data-Center reads its own store US-Data-Archive')
f_observation_database_write = Dataflow(e_science_data_center, s_observation_database, 'Observation-Database.write', protocol='', data=d_observation_log_proposals_timeline_information, description='Science-Data-Center writes its own store Observation-Database')
f_observation_database_read = Dataflow(s_observation_database, e_science_data_center, 'Observation-Database.read', protocol='', data=d_observation_log_proposals_timeline_information, description='Science-Data-Center reads its own store Observation-Database')
f_data_tapes_write = Dataflow(e_science_data_center, s_data_tapes, 'Data-Tapes.write', protocol='', data=d_incoming_observation_data, description='Science-Data-Center writes its own store Data-Tapes')
f_data_tapes_read = Dataflow(s_data_tapes, e_science_data_center, 'Data-Tapes.read', protocol='', data=d_incoming_observation_data, description='Science-Data-Center reads its own store Data-Tapes')
f_proposal_files_write = Dataflow(e_mips_host, s_proposal_files, 'Proposal-Files.write', protocol='', data=d_electronic_proposal_forms, description='MIPS-Host writes its own store Proposal-Files')
f_proposal_files_read = Dataflow(s_proposal_files, e_mips_host, 'Proposal-Files.read', protocol='', data=d_electronic_proposal_forms, description='MIPS-Host reads its own store Proposal-Files')
f_mission_information_write = Dataflow(e_mips_host, s_mission_information, 'Mission-Information.write', protocol='', data=d_schedule_proposal_and_data_shipment_information, description='MIPS-Host writes its own store Mission-Information')
f_mission_information_read = Dataflow(s_mission_information, e_mips_host, 'Mission-Information.read', protocol='', data=d_schedule_proposal_and_data_shipment_information, description='MIPS-Host reads its own store Mission-Information')
f_public_rosat_archive_write = Dataflow(e_heasarc_archive_host, s_public_rosat_archive, 'Public-ROSAT-Archive.write', protocol='', data=d_processed_data_timelines_calibration_data_software_docum, description='HEASARC-Archive-Host writes its own store Public-ROSAT-Archive')
f_public_rosat_archive_read = Dataflow(s_public_rosat_archive, e_heasarc_archive_host, 'Public-ROSAT-Archive.read', protocol='', data=d_processed_data_timelines_calibration_data_software_docum, description='HEASARC-Archive-Host reads its own store Public-ROSAT-Archive')
f_observation_requests_store_write = Dataflow(e_mpe_science_data_center, s_observation_requests_store, 'Observation-Requests-Store.write', protocol='', data=d_rors_from_approved_proposals, description='MPE-Science-Data-Center writes its own store Observation-Requests-Store')
f_observation_requests_store_read = Dataflow(s_observation_requests_store, e_mpe_science_data_center, 'Observation-Requests-Store.read', protocol='', data=d_rors_from_approved_proposals, description='MPE-Science-Data-Center reads its own store Observation-Requests-Store')
f_rosat_data_archive_write = Dataflow(e_mpe_science_data_center, s_rosat_data_archive, 'ROSAT-Data-Archive.write', protocol='', data=d_survey_and_pointed_data, description='MPE-Science-Data-Center writes its own store ROSAT-Data-Archive')
f_rosat_data_archive_read = Dataflow(s_rosat_data_archive, e_mpe_science_data_center, 'ROSAT-Data-Archive.read', protocol='', data=d_survey_and_pointed_data, description='MPE-Science-Data-Center reads its own store ROSAT-Data-Archive')
f_mission_timeline_write = Dataflow(e_mission_control_system, s_mission_timeline, 'Mission-Timeline.write', protocol='', data=d_long_term_and_short_term_timelines, description='Mission-Control-System writes its own store Mission-Timeline')
f_mission_timeline_read = Dataflow(s_mission_timeline, e_mission_control_system, 'Mission-Timeline.read', protocol='', data=d_long_term_and_short_term_timelines, description='Mission-Control-System reads its own store Mission-Timeline')
f_command_load_write = Dataflow(e_mission_control_system, s_command_load, 'Command-Load.write', protocol='', data=d_telecommands_for_one_day_of_operations, description='Mission-Control-System writes its own store Command-Load')
f_command_load_read = Dataflow(s_command_load, e_mission_control_system, 'Command-Load.read', protocol='', data=d_telecommands_for_one_day_of_operations, description='Mission-Control-System reads its own store Command-Load')
f_received_telemetry_write = Dataflow(e_mission_control_system, s_received_telemetry, 'Received-Telemetry.write', protocol='', data=d_science_attitude_and_housekeeping_data, description='Mission-Control-System writes its own store Received-Telemetry')
f_received_telemetry_read = Dataflow(s_received_telemetry, e_mission_control_system, 'Received-Telemetry.read', protocol='', data=d_science_attitude_and_housekeeping_data, description='Mission-Control-System reads its own store Received-Telemetry')
f_operator_credentials_write = Dataflow(e_mission_control_system, s_operator_credentials, 'Operator-Credentials.write', protocol='', data=d_operator_accounts, description='Mission-Control-System writes its own store Operator-Credentials')
f_operator_credentials_read = Dataflow(s_operator_credentials, e_mission_control_system, 'Operator-Credentials.read', protocol='', data=d_operator_accounts, description='Mission-Control-System reads its own store Operator-Credentials')
f_tape_recorders_write = Dataflow(e_command_data_handling, s_tape_recorders, 'Tape-Recorders.write', protocol='', data=d_science_attitude_and_housekeeping_data, description='Command-Data-Handling writes its own store Tape-Recorders')
f_tape_recorders_read = Dataflow(s_tape_recorders, e_command_data_handling, 'Tape-Recorders.read', protocol='', data=d_science_attitude_and_housekeeping_data, description='Command-Data-Handling reads its own store Tape-Recorders')
f_stored_command_load_write = Dataflow(e_command_data_handling, s_stored_command_load, 'Stored-Command-Load.write', protocol='', data=d_time_tagged_telecommands_for_one_day_about_30_pointing_posi, description='Command-Data-Handling writes its own store Stored-Command-Load')
f_stored_command_load_read = Dataflow(s_stored_command_load, e_command_data_handling, 'Stored-Command-Load.read', protocol='', data=d_time_tagged_telecommands_for_one_day_about_30_pointing_posi, description='Command-Data-Handling reads its own store Stored-Command-Load')
f_slew_targets_write = Dataflow(e_attitude_control_computer, s_slew_targets, 'Slew-Targets.write', protocol='', data=d_targets_of_stored_slews, description='Attitude-Control-Computer writes its own store Slew-Targets')
f_slew_targets_read = Dataflow(s_slew_targets, e_attitude_control_computer, 'Slew-Targets.read', protocol='', data=d_targets_of_stored_slews, description='Attitude-Control-Computer reads its own store Slew-Targets')
f_amcs_parameters_write = Dataflow(e_attitude_control_computer, s_amcs_parameters, 'AMCS-Parameters.write', protocol='', data=d_gyro_scale_factors_alignment_and_control_parameters, description='Attitude-Control-Computer writes its own store AMCS-Parameters')
f_amcs_parameters_read = Dataflow(s_amcs_parameters, e_attitude_control_computer, 'AMCS-Parameters.read', protocol='', data=d_gyro_scale_factors_alignment_and_control_parameters, description='Attitude-Control-Computer reads its own store AMCS-Parameters')

# Relations that pytm normally derives in check()
for _f in (f_internet_party_to_login, f_staff_remote_login, f_observer_proposals, f_login_to_workstation, f_workstation_to_science_center, f_observation_requests, f_operator_console, f_command_load, f_uplink, f_downlink, f_telemetry_to_science, f_onboard_commands, f_pointing_control, f_internet_party_to_archive, f_internet_party_to_mips, f_observer_to_mips, f_archive_to_observer, f_mips_to_science_center, f_science_center_to_archive, f_data_to_observer, f_requests_mpe_to_gsoc, f_data_gsoc_to_mpe, f_us_data_to_goddard, f_sass_releases, f_aspect_solution, f_patch_test, f_contingency_commands, f_contingency_telemetry, f_contingency_coordination, f_ttc_to_cdhs, f_cdhs_to_ttc, f_cdhs_to_amcs, f_amcs_to_cdhs, f_sensors_to_amcs, f_amcs_to_actuators, f_cdhs_to_xrt, f_xrt_to_cdhs, f_cdhs_to_wfc, f_wfc_to_cdhs, f_wfc_star_data, f_power_supply, f_rf_party_to_uplink, f_downlink_to_rf_party, f_staff_passwords_write, f_staff_passwords_read, f_workstation_home_directories_write, f_workstation_home_directories_read, f_us_data_archive_write, f_us_data_archive_read, f_observation_database_write, f_observation_database_read, f_data_tapes_write, f_data_tapes_read, f_proposal_files_write, f_proposal_files_read, f_mission_information_write, f_mission_information_read, f_public_rosat_archive_write, f_public_rosat_archive_read, f_observation_requests_store_write, f_observation_requests_store_read, f_rosat_data_archive_write, f_rosat_data_archive_read, f_mission_timeline_write, f_mission_timeline_read, f_command_load_write, f_command_load_read, f_received_telemetry_write, f_received_telemetry_read, f_operator_credentials_write, f_operator_credentials_read, f_tape_recorders_write, f_tape_recorders_read, f_stored_command_load_write, f_stored_command_load_read, f_slew_targets_write, f_slew_targets_read, f_amcs_parameters_write, f_amcs_parameters_read):
    _f.sink.inputs = [*_f.sink.inputs, _f]
    _f.source.outputs = [*_f.source.outputs, _f]
