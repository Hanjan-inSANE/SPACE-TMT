# OWASP pytm 1.4.0: modeling decisions

**Call `tm.resolve()` directly.** In 1.4.0 `tm.check()`, which `tm.process()` also calls, overwrites the protocol and
isEncrypted of every flow with the defaults of its sink, which would delete documented facts. The scripts fill
`inputs` and `outputs` themselves for that reason.

## Rules used in every case

- Every element, store and flow of the system description is in the model. Unknown (null) facts are not set, so the
  tool's own default applies.
- A store is its own element in the boundary of its owner, with two helper flows `<store>.write` and
  `<store>.read`. names.json maps both to the owner.
- One Data object per distinct `carries` or `holds` text, named with that text; none for "not described".
- Data class, by content: commands, software, credentials, sessions of operators = SECRET; user traffic and
  user files = SENSITIVE; telemetry, status, configuration and mission data = RESTRICTED; public requests,
  public archive, radio signals as such = PUBLIC. A text with several contents takes the highest class.
  These classes are the modeller's, the system descriptions give none.
- Notes with remarks on sources stay out of the model text.

## pytm rules

- Persons and generic parties = Actor (isAdmin for operators); Internet-Services = ExternalEntity; ground hosts and
  appliances = Server; on-board units, terminals, radio units, simulators and flight software = Process;
  stores = Datastore (FILE_SYSTEM or SQL only where the medium is documented).
- Flows: encrypted -> controls.isEncrypted; authenticated -> controls.authenticatesSource and
  implementsAuthenticationScheme; VPN -> usesVPN; protocol verbatim; dstPort where one port is documented.
- Controls: user_authentication -> implementsAuthenticationScheme, hasAccessControl; operator_authentication -> implementsAuthenticationScheme, hasAccessControl; remote_user_authentication -> implementsAuthenticationScheme, hasAccessControl; password_login -> implementsAuthenticationScheme, hasAccessControl; strong_authentication -> implementsAuthenticationScheme, hasAccessControl; telecommand_authorisation -> authorizesSource; telecommand_authentication -> authenticatesSource, providesIntegrity; telecommand_encryption -> providesConfidentiality; telecommand_decryption -> providesConfidentiality; chroot_isolation -> implementsPOLP; sandboxed_non_privileged_execution -> implementsPOLP; apid_filtering -> hasAccessControl; command_validation -> validatesInput; redundancy -> isResilient; cold_redundancy -> isResilient.
- maxClassification stays at the default (UNKNOWN), because no system description states a clearance. pytm then reports a
  data leak on every flow that carries classified data.
- credentialsLife = UNKNOWN for credentials (the value pytm itself derives in check()).

## Facts the format could not express

- pytm controls are True or False. An unknown control and an absent one are the same (False).
- No field for the medium (radio, bus, LAN), for boundary trust or for Internet exposure: description only.
- No attack path engine, BOM, asset value or objective.
- No control for CRC check, audit logging, isolation, version control, validation before flight, safe modes,
  Sun angle monitoring, anonymous or captive accounts: description only (table below).
- Protocol fields hold one value: "IP, HTTP" and "FTP, HTTP" are kept as text and do not equal "HTTP".
- rosat has a store and a flow with the same id `Command-Load`; both keep it.

## Element -> class

### viasat

| Element | Type | Documented controls without a field in the tool |
|---|---|---|
| Remote-Access-VPN | Server | internet_facing=True |
| Network-Management-Server | Server | - |
| NOC | Server | - |
| Provisioning-Network | Server | - |
| Command-Module | Server | - |
| Ground-Gateway | Server | - |
| Acceleration-Server | Server | - |
| KA-SAT-Ring | Server | - |
| KA-SAT-Communication-Module | Process | - |
| KA-SAT-CDH-Module | Process | - |
| SurfBeam2-Modem | Process | firmware_crc_check=True |
| Outdoor-Unit | Process | - |

### defcon30

| Element | Type | Documented controls without a field in the tool |
|---|---|---|
| Mission-Portal | Server | internet_facing=True |
| Command-Module | Server | - |
| Ground-Station | Server | - |
| Spacecraft-Communication-Module | Process | - |
| Spacecraft-CDH-VxWorks | Process | - |

### opssat

| Element | Type | Documented controls without a field in the tool |
|---|---|---|
| Experimenter-Portal | Server | internet_facing=True |
| Data-Relay-Server | Server | internet_facing=True, audit_logging=True |
| Ground-MO-Proxy | Server | - |
| LWMCS | Server | - |
| Experiment-Validation | Server | mandatory_validation_before_flight=True |
| Packaging-Pipeline | Server | auditable_packaging=True, version_control=True |
| Engineering-Model-FlatSat | Server | - |
| Mission-Control-System | Server | isolated_from_external_networks=True |
| MCS-Data-Proxy | Server | audit_logging=True |
| Ground-Station | Server | - |
| OPS-SAT-TTC | Process | - |
| CCSDS-Engine | Process | - |
| UHF-Transceiver | Process | - |
| Platform-OBC | Process | - |
| Experimental-Processor | Process | - |
| Camera-Payload | Process | - |
| Fine-ADCS | Process | - |
| SDR-and-Optical-Receiver | Process | - |

### rosat

| Element | Type | Documented controls without a field in the tool |
|---|---|---|
| Campus-Login-Host | Server | encrypted_login=False |
| Staff-Workstation | Server | - |
| Science-Data-Center | Server | - |
| MIPS-Host | Server | anonymous_ftp=True |
| HEASARC-Archive-Host | Server | anonymous_ftp=True, captive_account=True |
| MPE-Science-Data-Center | Server | anonymous_ftp=True |
| Mission-Control-System | Server | - |
| GSOC-Simulator | Server | - |
| Ground-Station | Server | command_encryption=False |
| NASA-Contingency-Stations | Server | - |
| ROSAT-TTC | Process | command_authentication=False |
| Command-Data-Handling | Process | - |
| Attitude-Control-Computer | Process | safe_mode=True, sun_angle_monitoring=True |
| Attitude-Sensors-Actuators | Process | redundancy=False |
| X-ray-Telescope-Payload | Process | detector_safe_mode=True |
| Wide-Field-Camera | Process | - |
| Power-Subsystem | Process | - |

### defcon28

| Element | Type | Documented controls without a field in the tool |
|---|---|---|
| COSMOS-Server | Server | - |
| COSMOS-Operator-Tools | Server | - |
| CryptoLib-Ground | Server | encryption_enabled_by_default=False, authentication_enabled_by_default=False |
| Radio-Sim | Process | - |
| Command-Ingest | Process | sender_authentication=False |
| Telemetry-Output | Process | - |
| cFE-Core | Process | - |
| Autonomy-Apps | Process | - |
| Data-File-Apps | Process | - |
| Component-Apps | Process | - |
| ADCS-App | Process | - |
| EPS-Sim | Process | - |
| GPS-Sim | Process | - |
| ADCS-Hardware-Sims | Process | - |
| Camera-Sim | Process | - |
| NOS-Engine | Server | - |
| Dynamics-42 | Server | - |

### satcom_testbed

| Element | Type | Documented controls without a field in the tool |
|---|---|---|
| GM.TELEM | Server | - |
| GM.A&S | Server | - |
| GM.CMD | Server | - |
| GM.PAYPROC | Server | - |
| GM.MA | Server | - |
| GM.NET | Server | - |
| GM.SOFT | Server | - |
| GM.TX | Server | - |
| GM.RX | Server | - |
| SM.BUSCOM | Process | - |
| SM.C&DH | Process | - |
| SM.ATCTRL | Process | - |
| SM.PROP | Process | - |
| SM.POWER | Process | - |
| SM.THCTRL | Process | - |
| SM.PAYCOM | Process | - |
| UM.PROC | Process | - |
| UM.TX | Process | - |
| UM.RX | Process | - |
