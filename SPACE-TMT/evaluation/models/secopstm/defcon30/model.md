# System Model: Spacecraft with VxWorks flight computer

## Description
Spacecraft with VxWorks flight computer. Elements, stores and flows as documented in the system description 'defcon30'.

## Context
gdaf_context = context/defcon30_context.yaml
bom_directory = BOM

## Boundaries
- **Internet**: isTrusted=False, traversal_difficulty="low", description="Internet"
- **Mission Ground Network**: isTrusted=True, type="network-on-prem", description="Mission Ground Network"
- **Space Segment**: isTrusted=True, type="execution-environment", description="Space Segment"

## Actors
- **Remote Attacker**: boundary="Internet", isTrusted=False, authenticity="none", adversary=True, description="External untrusted party on the Internet, as contained in the published model"
- **Mission Operator**: boundary="Mission Ground Network", isTrusted=True, authenticity="credentials", description="Operator who commands the spacecraft from the mission ground system. Functions: prepare and release telecommands; review telemetry"
- **Mission Data User**: boundary="Internet", isTrusted=False, authenticity="credentials", description="User of the mission's data. Functions: log in to the portal; request tasking and fetch mission data"

## Servers
- **Mission-Portal**: type="web-server", boundary="Mission Ground Network", internet_facing=True, credentials_stored=True, auth_protocol="credentials", tags=[linux, mission-data-and-tasking-portal], classification="SECRET", confidentiality="high", integrity="high", availability="high", description="Internet-facing web portal for mission data and tasking. Functions: authenticate data users; deliver mission data; accept tasking requests and forward them to the command module. OS: Linux. Software: Mission data and tasking portal. Documented controls: internet_facing=True; user_authentication=True"
- **Mission-Portal.credentials**: type="database", boundary="Mission Ground Network", credentials_stored=True, classification="SECRET", confidentiality="high", integrity="high", availability="high", description="Data store of Mission-Portal. Holds: user credentials"
- **Command-Module**: type="ground-station", boundary="Mission Ground Network", credentials_stored=True, auth_protocol="credentials", tags=[linux, mission-control-software-telecommand-builder], classification="SECRET", confidentiality="high", integrity="critical", availability="critical", description="Mission control server that builds and authorises telecommands. Functions: authenticate operators; build command packets, including memory load and memory dump commands; authorise telecommands; send telecommands to the ground station. OS: Linux. Software: Mission control software (telecommand builder). Documented controls: operator_authentication=True; telecommand_authorisation=True"
- **Command-Module.credentials**: type="database", boundary="Mission Ground Network", credentials_stored=True, classification="SECRET", confidentiality="high", integrity="critical", availability="critical", description="Data store of Command-Module. Holds: operator credentials"
- **Ground-Station**: type="ground-station", boundary="Mission Ground Network", tags=[linux, tt-c-front-end-ccsds-sdls], classification="SECRET", confidentiality="high", integrity="critical", availability="critical", description="Ground station that protects telecommands and exchanges radio frames with the spacecraft. Functions: encrypt and authenticate telecommands before uplink (SDLS); build CCSDS transfer frames with security header and trailer; transmit the uplink; receive the downlink and recover telemetry. OS: Linux. Software: TT&C front end (CCSDS, SDLS). Documented controls: telecommand_encryption=True; telecommand_authentication=True"
- **Spacecraft-Communication-Module**: type="ttc-link", boundary="Space Segment", machine="embedded", tags=[radio-firmware, ccsds-telecommand-decoder-with-sdls], classification="SECRET", confidentiality="high", integrity="critical", availability="critical", description="Spacecraft transceiver that recovers telecommands and forwards them to the C&DH computer. Functions: receive and demodulate the uplink; decode CCSDS telecommand frames; verify and decrypt telecommands (receiving end of SDLS); forward accepted telecommands over the bus; transmit protected telemetry. OS: Radio firmware. Software: CCSDS telecommand decoder with SDLS. Documented controls: telecommand_decryption=True; telecommand_authentication=True"
- **Spacecraft-CDH-VxWorks**: type="onboard-computer", boundary="Space Segment", machine="embedded", tags=[vxworks, flight-software-with-memory-load-dump-services], classification="SECRET", confidentiality="high", integrity="critical", availability="critical", description="Command and data handling computer that runs the flight software. Functions: receive telecommands from the bus; interpret and dispatch command packets; execute memory load and memory dump services; schedule flight software tasks (VxWorks kernel); produce telemetry. OS: VxWorks. Software: Flight software with memory load/dump services. Hardware: PowerPC"
- **Spacecraft-CDH-VxWorks.Flight-Software-Memory**: type="database", boundary="Space Segment", machine="embedded", classification="SECRET", confidentiality="high", integrity="critical", availability="critical", description="Data store of Spacecraft-CDH-VxWorks. Holds: flight software code and data, kernel memory. Medium: RAM"

## Data
- **requests to the public portal**: classification="PUBLIC", description="requests to the public portal"
- **login, tasking and data requests**: classification="SECRET", isCredentials=True, description="login, tasking and data requests"
- **command entry**: classification="SECRET", description="command entry"
- **tasking requests**: classification="RESTRICTED", description="tasking requests"
- **telecommands, including memory loads**: classification="SECRET", description="telecommands, including memory loads"
- **protected telecommands**: classification="SECRET", description="protected telecommands"
- **telemetry, memory dumps**: classification="RESTRICTED", description="telemetry, memory dumps"
- **decrypted telecommands**: classification="SECRET", description="decrypted telecommands"
- **user credentials**: classification="SECRET", isCredentials=True, description="user credentials"
- **operator credentials**: classification="SECRET", isCredentials=True, description="operator credentials"
- **flight software code and data, kernel memory**: classification="SECRET", description="flight software code and data, kernel memory"

## Dataflows
- **Attacker-to-Portal**: from="Remote Attacker", to="Mission-Portal", protocol="HTTPS", data="requests to the public portal", is_encrypted=True, is_authenticated=False, description="Carries: requests to the public portal. Medium: internet"
- **User-to-Portal**: from="Mission Data User", to="Mission-Portal", protocol="HTTPS", data="login, tasking and data requests", is_encrypted=True, is_authenticated=True, authentication="credentials", description="Carries: login, tasking and data requests. Medium: internet"
- **Operator-to-Command**: from="Mission Operator", to="Command-Module", protocol="HTTPS", data="command entry", is_encrypted=True, is_authenticated=True, authentication="credentials", authorization="required", description="Carries: command entry. Medium: LAN"
- **Portal-to-Command**: from="Mission-Portal", to="Command-Module", protocol="HTTPS", data="tasking requests", is_encrypted=True, is_authenticated=True, description="Carries: tasking requests. Medium: LAN"
- **Command-to-Ground-Station**: from="Command-Module", to="Ground-Station", protocol="TCP", data="telecommands, including memory loads", is_encrypted=True, is_authenticated=True, description="Carries: telecommands, including memory loads. Medium: LAN"
- **Uplink**: from="Ground-Station", to="Spacecraft-Communication-Module", protocol="CCSDS TC with SDLS over RF", data="protected telecommands", is_encrypted=True, is_authenticated=True, description="Carries: protected telecommands. Medium: RF"
- **Downlink**: from="Spacecraft-Communication-Module", to="Ground-Station", protocol="CCSDS over RF", data="telemetry, memory dumps", is_encrypted=True, is_authenticated=True, description="Carries: telemetry, memory dumps. Medium: RF"
- **Internal-Bus**: from="Spacecraft-Communication-Module", to="Spacecraft-CDH-VxWorks", protocol="MIL-STD-1553", data="decrypted telecommands", is_encrypted=False, is_authenticated=False, description="Carries: decrypted telecommands. Medium: bus"
- **Mission-Portal.credentials.write**: from="Mission-Portal", to="Mission-Portal.credentials", protocol="Local", data="user credentials", description="Mission-Portal writes its own store Mission-Portal.credentials"
- **Mission-Portal.credentials.read**: from="Mission-Portal.credentials", to="Mission-Portal", protocol="Local", data="user credentials", description="Mission-Portal reads its own store Mission-Portal.credentials"
- **Command-Module.credentials.write**: from="Command-Module", to="Command-Module.credentials", protocol="Local", data="operator credentials", description="Command-Module writes its own store Command-Module.credentials"
- **Command-Module.credentials.read**: from="Command-Module.credentials", to="Command-Module", protocol="Local", data="operator credentials", description="Command-Module reads its own store Command-Module.credentials"
- **Spacecraft-CDH-VxWorks.Flight-Software-Memory.write**: from="Spacecraft-CDH-VxWorks", to="Spacecraft-CDH-VxWorks.Flight-Software-Memory", protocol="Local", data="flight software code and data, kernel memory", description="Spacecraft-CDH-VxWorks writes its own store Spacecraft-CDH-VxWorks.Flight-Software-Memory"
- **Spacecraft-CDH-VxWorks.Flight-Software-Memory.read**: from="Spacecraft-CDH-VxWorks.Flight-Software-Memory", to="Spacecraft-CDH-VxWorks", protocol="Local", data="flight software code and data, kernel memory", description="Spacecraft-CDH-VxWorks reads its own store Spacecraft-CDH-VxWorks.Flight-Software-Memory"

## Severity Multipliers
- **Command-Module**: 2.0
- **Spacecraft-CDH-VxWorks**: 2.0
