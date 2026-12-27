# SPACE-TMT: modeling decisions

## Rules used for all six cases

1. **Roles.** An element gets one system stencil for each role that the description states. `P.computing` is added when the description names an operating system, or a general-purpose program or computer that runs the element's software. `P.access_management` is added when the description states user authentication or a store of user or operator credentials. `P.cryptographic_processing` is added for stated encryption, decryption or image validation.
2. **Radio.** Radio links end at `P.communications`, because transmission, modulation and demodulation exist only below it. `P.ground_station` keeps framing, data handling and tracking.
3. **Flows.** A flow becomes one data flow for each kind of content, or each receiving or sending function, that it states. All parts map to the same ID and appear in both diagrams, so that the tool's refinement check holds. Content "not described" is a generic exchange.
4. **Flow stencils.** Spacecraft status is telemetry. Status of ground devices and terminals is a generic exchange. Software, apps, firmware and patches are software updates. Configuration files and parameter values are parameter files. Changes to a resource or subscription are management requests. Science data are mission data, or data release when they go to an external user.
5. **Properties.** Encrypted and authenticated map to `confidentiality` and `source_authentication`; null stays empty. Medium and protocol map to the closest value of the stencil. CAN, I2C, SPI, SpaceWire and MIL-STD-1553 imply a wired electrical bus. A LAN implies internal exposure, the Internet external exposure. Platform is satellite everywhere.
6. **Stores.** Generic at system level, specific at function level, connected to the function that uses them. The operation follows from the stated functions.
7. **No added elements.** Signal sources that the descriptions do not list (GNSS, laser and radio signals, starlight, X-rays) are not drawn.

## Interpretations

- Flows between two elements that the descriptions state only as a function: rosat `Ground-Station` to `Mission-Control-System` (telemetry), `GSOC-Simulator` to `Mission-Control-System` (test result), `Command-Data-Handling` to `Power-Subsystem` (commands); opssat `Experimental-Processor` to `SDR-and-Optical-Receiver` (driver access); defcon28 `Autonomy-Apps` to `cFE-Core` (housekeeping packets). They map to the sending element.
- defcon28 models the represented system: the UDP space link is RF, the flight software, hardware simulators and NOS Engine (emulated buses) are on the vehicle, and 42 is on the ground.
- `RF-Party` is placed on the ground, which the uplink and downlink paths require.
- Function linking inside an element, and the use of the viasat modem certificates by image validation, are engineering assumptions.
- viasat emergency multicast leaves from the gateway's traffic routing, as the sending component is not documented.

## Facts that no stencil or property expresses

- **Flows:** multicast on a software update; delivery on tape or by mail; electrical power as content; terrestrial VPN as medium; UART; CCSDS, CFDP, TR-069, SNMP, NFS, Telnet and FTP as protocols; radio band and data rate; memory loads as distinct from other commands.
- **Stores:** medium of firmware (NOR flash) and magnetic tape; credentials inside home directories; content type where the description does not document it.
- **Functions:** billing integration of the viasat NOC; onboard frequency conversion; polarisation switching at a user site; safe mode of the rosat attitude computer and solar panel servomotors of the satcom testbed (named in a broader function); instrument carousel and filter wheels.
- **Controls:** chroot and APID filtering only as functions; CRC and signature enforcement as one integrity property; CryptoLib "clear by default" with a null flow value, left open; anonymous FTP and the captive account; failed or non-redundant sensors.

## Element to stencils

System stencil: function stencils. Prefixes `P.`, `E.`, `S.data_storage.` and the system part of a function name are left out.

### viasat

| Element | Stencils | Stores |
|---|---|---|
| Remote Attacker | participant |  |
| Network Operator | participant |  |
| Subscriber | participant |  |
| Internet-Services | service_provider |  |
| Remote-Access-VPN | networking: vpn_termination<br>access_management: access_control, authentication<br>computing: application_execution, operating_system_services | credentials → credential_storage |
| Network-Management-Server | mission_operations_center: patch_management, real_time_commanding_interface, secure_configuration_management, telemetry_ingestion_and_decoding<br>computing: application_execution, operating_system_services, operator_interface | credentials → credential_storage<br>firmware → firmware |
| NOC | mission_operations_center: real_time_commanding_interface, telemetry_ingestion_and_decoding, telemetry_trending_and_visualization |  |
| Provisioning-Network | networking: gateway<br>computing: application_execution |  |
| Command-Module | mission_operations_center: payload_command_and_control, real_time_commanding_interface<br>access_management: authentication<br>computing: application_execution, operating_system_services | credentials → credential_storage |
| Ground-Gateway | ground_station: data_mux_demux<br>communications: demodulation, modulation, transmission_and_reception<br>networking: gateway, network_reporting, routing<br>computing: application_execution, operating_system_services |  |
| Acceleration-Server | networking: proxy_forwarding<br>computing: application_execution |  |
| KA-SAT-Ring | networking: gateway, routing |  |
| KA-SAT-Communication-Module | communications: antenna_coupling, demodulation, transmission_and_reception<br>computing: flight_software_execution, operating_system_services |  |
| KA-SAT-CDH-Module | command_and_data_handling: command_execution, receiving_commands<br>computing: flight_software_execution, operating_system_services |  |
| SurfBeam2-Modem | computing: application_execution, boot_loading, operating_system_services<br>communications: transmission_and_reception<br>networking: gateway, proxy_forwarding<br>cryptographic_processing: integrity_check | bootloader → firmware<br>firmware → firmware<br>certificates → credential_storage<br>config → repository<br>cwmp-defaults → configuration |
| Outdoor-Unit | communications: antenna_coupling, transmission_and_reception |  |

### defcon30

| Element | Stencils | Stores |
|---|---|---|
| Remote Attacker | participant |  |
| Mission Operator | participant |  |
| Mission Data User | participant |  |
| Mission-Portal | computing: application_execution, operating_system_services<br>access_management: authentication | credentials → credential_storage |
| Command-Module | mission_operations_center: access_control, command_sequencing, real_time_commanding_interface<br>access_management: authentication, authorization<br>computing: application_execution, operating_system_services | credentials → credential_storage |
| Ground-Station | ground_station: data_mux_demux<br>communications: demodulation, transmission_and_reception<br>cryptographic_processing: authentication, encryption<br>computing: application_execution, operating_system_services |  |
| Spacecraft-Communication-Module | communications: demodulation, transmission_and_reception<br>cryptographic_processing: authentication, encryption<br>computing: application_execution, operating_system_services |  |
| Spacecraft-CDH-VxWorks | command_and_data_handling: command_execution, receiving_commands, telemetry_collection<br>computing: flight_software_execution, operating_system_services, task_scheduling | Flight-Software-Memory → repository |

### opssat

| Element | Stencils | Stores |
|---|---|---|
| Remote Attacker | participant |  |
| Experimenter | participant |  |
| Flight Control Team | participant |  |
| Experimenter-Portal | computing: application_execution, operating_system_services<br>access_management: authentication | credentials → credential_storage<br>submissions → repository |
| Data-Relay-Server | computing: application_execution, file_share_service<br>access_management: access_control, authentication | experiment-files → repository |
| Ground-MO-Proxy | networking: gateway, proxy_forwarding<br>computing: application_execution, directory_service |  |
| LWMCS | mission_operations_center: real_time_commanding_interface, telemetry_trending_and_visualization<br>computing: application_execution |  |
| Experiment-Validation | computing: application_execution, operating_system_services |  |
| Packaging-Pipeline | computing: application_execution | repositories → repository |
| Engineering-Model-FlatSat | computing: application_execution<br>networking: vpn_termination |  |
| Mission-Control-System | mission_operations_center: command_sequencing, command_telemetry_dictionary_management, real_time_commanding_interface, scheduling, telemetry_ingestion_and_decoding, telemetry_trending_and_visualization<br>access_management: authentication<br>computing: application_execution, operating_system_services | credentials → credential_storage<br>mission-database → configuration<br>telemetry-archive → mission_archive |
| MCS-Data-Proxy | networking: gateway, perimeter_enforcement, routing, security_monitoring, traffic_filtering |  |
| Ground-Station | ground_station: data_mux_demux<br>communications: transmission_and_reception<br>computing: application_execution, operating_system_services |  |
| OPS-SAT-TTC | communications: transmission_and_reception |  |
| CCSDS-Engine | command_and_data_handling: protocol_handling<br>cryptographic_processing: encryption<br>networking: gateway, routing |  |
| UHF-Transceiver | communications: transmission_and_reception |  |
| Platform-OBC | command_and_data_handling: command_execution, data_processing, receiving_commands, telemetry_collection, timekeeping<br>attitude_determination_and_control: attitude_control<br>electrical_power: power_distribution<br>sensors_and_actuators: position_reception<br>computing: flight_software_execution, operating_system_services | parameters → configuration<br>files → repository |
| Experimental-Processor | computing: application_execution, boot_loading, operating_system_services | apps → repository<br>experiment-data → repository<br>system-image → repository |
| Camera-Payload | payload: payload_command_processing, payload_data_handling |  |
| Fine-ADCS | attitude_determination_and_control: attitude_control, attitude_determination<br>sensors_and_actuators: actuation, sensing |  |
| SDR-and-Optical-Receiver | communications: transmission_and_reception |  |

### rosat

| Element | Stencils | Stores |
|---|---|---|
| Remote-Internet-Party | participant |  |
| RF-Party | participant |  |
| Goddard-Staff | participant |  |
| Guest-Observer | participant |  |
| Flight-Operator | participant |  |
| Campus-Login-Host | computing: application_execution, operating_system_services<br>access_management: authentication | Staff-Passwords → credential_storage |
| Staff-Workstation | computing: application_execution, operating_system_services, operator_interface | Workstation-Home-Directories → repository |
| Science-Data-Center | mission_operations_center: data_distribution_services, mission_data_processing, planning<br>computing: application_execution, database_service, operating_system_services | US-Data-Archive → mission_archive<br>Observation-Database → repository<br>Data-Tapes → repository |
| MIPS-Host | computing: application_execution | Proposal-Files → repository<br>Mission-Information → repository |
| HEASARC-Archive-Host | computing: application_execution, database_service, operating_system_services | Public-ROSAT-Archive → mission_archive |
| MPE-Science-Data-Center | mission_operations_center: data_distribution_services, mission_data_processing, planning<br>computing: application_execution | Observation-Requests-Store → repository<br>ROSAT-Data-Archive → mission_archive |
| Mission-Control-System | mission_operations_center: command_sequencing, mission_data_processing, patch_management, planning, real_time_commanding_interface, scheduling, telemetry_ingestion_and_decoding<br>access_management: authentication<br>computing: application_execution, operating_system_services | Mission-Timeline → job_schedule<br>Command-Load → job_schedule<br>Received-Telemetry → mission_archive<br>Operator-Credentials → credential_storage |
| GSOC-Simulator | computing: application_execution |  |
| Ground-Station | ground_station: auto_tracking, data_mux_demux<br>communications: transmission_and_reception |  |
| NASA-Contingency-Stations | ground_station: data_mux_demux<br>communications: transmission_and_reception |  |
| ROSAT-TTC | communications: demodulation, transmission_and_reception |  |
| Command-Data-Handling | command_and_data_handling: autonomous_command_processing, command_execution, data_processing, fault_detection_and_recovery, receiving_commands, secure_over_the_air_update, telemetry_collection<br>computing: flight_software_execution | Tape-Recorders → repository<br>Stored-Command-Load → job_schedule |
| Attitude-Control-Computer | attitude_determination_and_control: attitude_control, attitude_determination<br>computing: flight_software_execution, operating_system_services | Slew-Targets → configuration<br>AMCS-Parameters → configuration |
| Attitude-Sensors-Actuators | sensors_and_actuators: actuation, data_acquisition, sensing |  |
| X-ray-Telescope-Payload | payload: payload_command_processing, payload_data_handling, telemetry_collection |  |
| Wide-Field-Camera | payload: payload_command_processing, payload_data_handling, telemetry_collection<br>sensors_and_actuators: sensing |  |
| Power-Subsystem | electrical_power: power_distribution, power_management |  |

### defcon28

| Element | Stencils | Stores |
|---|---|---|
| Operator | participant |  |
| RF-Party | participant |  |
| COSMOS-Server | mission_operations_center: anomaly_detection_and_trend_analysis, command_history_logging_and_playback, command_telemetry_dictionary_management, real_time_commanding_interface, telemetry_ingestion_and_decoding<br>computing: application_execution, operating_system_services | Command-Telemetry-Logs → event_logs<br>Command-Telemetry-Definitions → configuration |
| COSMOS-Operator-Tools | computing: application_execution, operating_system_services, operator_interface | Procedures → repository |
| CryptoLib-Ground | cryptographic_processing: authentication, encryption |  |
| Radio-Sim | communications: transmission_and_reception |  |
| Command-Ingest | command_and_data_handling: protocol_handling, receiving_commands, telemetry_collection |  |
| Telemetry-Output | command_and_data_handling: command_execution, telemetry_collection | Telemetry-Filter-Table → configuration |
| cFE-Core | computing: flight_software_execution, operating_system_services, timekeeping<br>command_and_data_handling: event_logging | Tables → configuration<br>System-Log → event_logs |
| Autonomy-Apps | command_and_data_handling: autonomous_command_processing, fault_detection_and_recovery, telemetry_collection | Stored-Command-Tables → job_schedule<br>Limit-Tables → configuration |
| Data-File-Apps | command_and_data_handling: command_execution, data_processing, protocol_handling | Onboard-Files → repository<br>Storage-Filter-Tables → configuration |
| Component-Apps | command_and_data_handling: command_execution, data_processing, receiving_commands, telemetry_collection |  |
| ADCS-App | attitude_determination_and_control: attitude_control, attitude_determination |  |
| EPS-Sim | electrical_power: power_distribution, power_monitoring | Switch-States → configuration |
| GPS-Sim | sensors_and_actuators: position_reception |  |
| ADCS-Hardware-Sims | sensors_and_actuators: actuation, data_acquisition, sensing<br>propulsion: thrust_actuation |  |
| Camera-Sim | payload: payload_command_processing, payload_data_handling |  |
| NOS-Engine | networking: switching<br>computing: application_execution, operating_system_services, timekeeping |  |
| Dynamics-42 | computing: application_execution | Simulation-Configuration → configuration |

### satcom_testbed

| Element | Stencils | Stores |
|---|---|---|
| GM.TELEM | mission_operations_center: data_distribution_services, telemetry_ingestion_and_decoding, telemetry_trending_and_visualization<br>computing: application_execution, operating_system_services | Telemetry-Dashboard → repository |
| GM.A&S | mission_operations_center: anomaly_detection_and_trend_analysis, data_distribution_services, planning, secure_configuration_management<br>computing: application_execution | Alert-Thresholds → configuration |
| GM.CMD | mission_operations_center: command_sequencing<br>computing: application_execution, operating_system_services |  |
| GM.PAYPROC | mission_operations_center: mission_data_processing<br>computing: application_execution, operating_system_services | Subscription-Context → repository |
| GM.MA | mission_operations_center: mission_data_processing, planning, secure_configuration_management<br>computing: application_execution | Analysis-Parameters → configuration |
| GM.NET | networking: gateway, vpn_termination |  |
| GM.SOFT | networking: vpn_termination<br>computing: operator_interface |  |
| GM.TX | communications: modulation, transmission_and_reception |  |
| GM.RX | communications: demodulation, transmission_and_reception |  |
| SM.BUSCOM | communications: demodulation, modulation, transmission_and_reception |  |
| SM.C&DH | command_and_data_handling: command_execution, receiving_commands, telemetry_collection<br>computing: flight_software_execution, operating_system_services |  |
| SM.ATCTRL | attitude_determination_and_control: attitude_control, thrust_actuation<br>computing: flight_software_execution |  |
| SM.PROP | propulsion: thrust_actuation |  |
| SM.POWER | electrical_power: power_distribution, power_management, power_monitoring |  |
| SM.THCTRL | thermal_control: sensing |  |
| SM.PAYCOM | communications: transmission_and_reception<br>payload: payload_command_processing | Channel-Configuration → configuration |
| UM.PROC | computing: application_execution, operator_interface |  |
| UM.TX | communications: modulation, transmission_and_reception |  |
| UM.RX | communications: demodulation, transmission_and_reception |  |
| Remote-Operator | participant |  |
| SATCOM-User | participant |  |
| Remote-Internet-Party | participant |  |
| RF-Party | participant |  |
