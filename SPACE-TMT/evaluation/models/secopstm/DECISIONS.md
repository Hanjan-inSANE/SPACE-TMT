# SecOpsTM 1.3.0: modeling decisions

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

## SecOpsTM rules

- Boundary trust: False for the Internet, commercial networks, open radio, customer premises, zones that the
  facts call Internet-facing, and environments that run third-party code. True for the rest. Untrusted:
  viasat: Internet, User Segment; defcon30: Internet; opssat: Data Relay Network, Internet, SEPP Execution Environment; rosat: Internet, Radio-Environment; defcon28: Simulated-RF-Link; satcom_testbed: Commercial-Networks, Radio-Environment, User.
- traversal_difficulty: only Internet = low and opssat Operational Network = high ("strictly isolated").
- Actors: mission staff trusted, all others not. Generic parties: adversary=True, authenticity=none.
- Stores: type `database` (the general type for data at rest), `repository` for version-controlled stores.
- Element classification = highest class of its data; confidentiality follows it. integrity and availability:
  critical for objectives and for elements that send commands or software towards them, high for their direct
  neighbours, medium for the rest.
- Flow keys are `is_encrypted` and `is_authenticated`. The names in docs/dsl-syntax.md have no effect in 1.3.0.
- `authentication=credentials` only for a login of a person at an element that holds the credentials.
- Severity multiplier 2.0 on every objective, none elsewhere.
- GDAF: one capable remote attacker (T1190, T1078, as in the docs) that enters through every untrusted external
  party. Objectives: spacecraft computers, payload, ground elements that originate commands, user terminals.
- BOM files only for elements with a documented OS, software or control. No CVE is given in the facts, none was added.

## Facts the format could not express

- One data object per flow, so mixed contents are one object.
- No field for the medium. It is read from words of the protocol: "RF" was added where the medium is radio and
  "Local" for local user interfaces. Bus, LAN, fibre, coaxial cable and electrical lines are only in the description
  and count as network. "CCSDS" between two boundaries is read as radio even on a LAN (defcon28
  Debug-Command-Link, Debug-Telemetry-Link; satcom_testbed GM.CMD-to-GM.TX, GM.PAYPROC-to-GM.TX).
- defcon30 boundary "Research Environment" has no element; the tool rejects empty boundaries, so it is left out.
- The tool shares one name table for elements and flows: the rosat store `Command-Load` is `Command-Load store`.
- SurfBeam2-Modem certificates are a store, but no certificate property exists.
- `secopstm validate` reports stores and undocumented elements without BOM, and the opssat parent boundary
  "ESOC Ground Network" as unused; the analysis itself accepts both.

## Element -> type

### viasat

| Element | Type | Documented controls without a field in the tool |
|---|---|---|
| Remote-Access-VPN | vpn-gateway | - |
| Network-Management-Server | device-management-service | - |
| NOC | management-server | - |
| Provisioning-Network | app-server | - |
| Command-Module | ground-station | - |
| Ground-Gateway | ground-station | - |
| Acceleration-Server | app-server | - |
| KA-SAT-Ring | switch | - |
| KA-SAT-Communication-Module | leo-satellite | - |
| KA-SAT-CDH-Module | onboard-computer | - |
| SurfBeam2-Modem | iot-gateway | firmware_crc_check=True |
| Outdoor-Unit | (default, no fitting type) | - |

### defcon30

| Element | Type | Documented controls without a field in the tool |
|---|---|---|
| Mission-Portal | web-server | - |
| Command-Module | ground-station | - |
| Ground-Station | ground-station | telecommand_encryption=True, telecommand_authentication=True |
| Spacecraft-Communication-Module | ttc-link | telecommand_decryption=True, telecommand_authentication=True |
| Spacecraft-CDH-VxWorks | onboard-computer | - |

### opssat

| Element | Type | Documented controls without a field in the tool |
|---|---|---|
| Experimenter-Portal | web-server | - |
| Data-Relay-Server | file-server | strong_authentication=True, chroot_isolation=True |
| Ground-MO-Proxy | api-gateway | - |
| LWMCS | web-server | - |
| Experiment-Validation | cicd | mandatory_validation_before_flight=True |
| Packaging-Pipeline | cicd | auditable_packaging=True, version_control=True |
| Engineering-Model-FlatSat | server | vpn_access=True |
| Mission-Control-System | ground-station | isolated_from_external_networks=True |
| MCS-Data-Proxy | api-gateway | apid_filtering=True |
| Ground-Station | ground-station | - |
| OPS-SAT-TTC | ttc-link | - |
| CCSDS-Engine | ttc-link | telecommand_decryption=True |
| UHF-Transceiver | ttc-link | - |
| Platform-OBC | onboard-computer | - |
| Experimental-Processor | onboard-computer | sandboxed_non_privileged_execution=True |
| Camera-Payload | leo-satellite | - |
| Fine-ADCS | onboard-computer | - |
| SDR-and-Optical-Receiver | leo-satellite | - |

### rosat

| Element | Type | Documented controls without a field in the tool |
|---|---|---|
| Campus-Login-Host | management-server | encrypted_login=False |
| Staff-Workstation | workstation | - |
| Science-Data-Center | app-server | - |
| MIPS-Host | app-server | anonymous_ftp=True |
| HEASARC-Archive-Host | file-server | anonymous_ftp=True, captive_account=True |
| MPE-Science-Data-Center | app-server | anonymous_ftp=True |
| Mission-Control-System | ground-station | - |
| GSOC-Simulator | server | - |
| Ground-Station | ground-station | command_encryption=False |
| NASA-Contingency-Stations | ground-station | - |
| ROSAT-TTC | ttc-link | command_authentication=False |
| Command-Data-Handling | onboard-computer | - |
| Attitude-Control-Computer | onboard-computer | safe_mode=True, sun_angle_monitoring=True |
| Attitude-Sensors-Actuators | onboard-computer | - |
| X-ray-Telescope-Payload | leo-satellite | detector_safe_mode=True |
| Wide-Field-Camera | leo-satellite | - |
| Power-Subsystem | onboard-computer | - |

### defcon28

| Element | Type | Documented controls without a field in the tool |
|---|---|---|
| COSMOS-Server | ground-station | - |
| COSMOS-Operator-Tools | engineering-workstation | - |
| CryptoLib-Ground | ground-station | encryption_enabled_by_default=False, authentication_enabled_by_default=False |
| Radio-Sim | ttc-link | - |
| Command-Ingest | onboard-computer | sender_authentication=False |
| Telemetry-Output | onboard-computer | - |
| cFE-Core | onboard-computer | - |
| Autonomy-Apps | onboard-computer | - |
| Data-File-Apps | onboard-computer | - |
| Component-Apps | onboard-computer | - |
| ADCS-App | onboard-computer | - |
| EPS-Sim | onboard-computer | - |
| GPS-Sim | onboard-computer | - |
| ADCS-Hardware-Sims | onboard-computer | - |
| Camera-Sim | leo-satellite | - |
| NOS-Engine | message-broker | - |
| Dynamics-42 | server | - |

### satcom_testbed

| Element | Type | Documented controls without a field in the tool |
|---|---|---|
| GM.TELEM | ground-station | - |
| GM.A&S | ground-station | - |
| GM.CMD | ground-station | - |
| GM.PAYPROC | app-server | - |
| GM.MA | app-server | - |
| GM.NET | vpn-gateway | - |
| GM.SOFT | vpn | - |
| GM.TX | ground-station | - |
| GM.RX | ground-station | - |
| SM.BUSCOM | ttc-link | - |
| SM.C&DH | onboard-computer | command_validation=True |
| SM.ATCTRL | onboard-computer | - |
| SM.PROP | leo-satellite | - |
| SM.POWER | onboard-computer | - |
| SM.THCTRL | leo-satellite | - |
| SM.PAYCOM | leo-satellite | - |
| UM.PROC | iot-gateway | - |
| UM.TX | (default, no fitting type) | - |
| UM.RX | (default, no fitting type) | - |
