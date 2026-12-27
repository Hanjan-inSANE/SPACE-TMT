# Viasat KA-SAT

This example models the satellite broadband network behind the KA-SAT incident of 24 February 2022 at system level and at function level.

[System model](system.space.json) · [Function model](function.space.json) · [User guide](../../docs/USER_GUIDE.md) · [Library and rules](../../docs/LIBRARY.md)

[Viasat reports](https://www.viasat.com/perspectives/corporate/2022/ka-sat-network-cyber-attack-overview/) that an attacker entered through a misconfigured VPN appliance, reached the trusted management segment of the network and sent management commands to many customer modems. The commands overwrote data in the flash memory of the modems, which then lost access to the network. The diagrams follow the attack path of the [earlier MS-TMT model](../../../MS-TMT-Space-Template%28legacy%29/) and use the stencils of this release.

## Open the example

1. In the [SPACE-TMT directory](../../), run `python server.py` and open [the editor](http://127.0.0.1:8765/).
2. Choose **Open model** and select `system.space.json`.
3. Choose **Identified threats → Entire model**. The system diagram has **52 threats and 264 matches**.
4. Choose **Open model** and load `function.space.json`. The function diagram has **78 threats and 410 matches**.

## System diagram

| Trust domain | Systems | Stencil |
|---|---|---|
| VPN appliance zone | 1.0 VPN appliance | Networking |
| Trusted management network | 2.0 Management server, 3.0 Network server, 4.0 File transfer server | Computing |
| Gateway earth station zone | 5.0 Gateway earth station | Ground Station |
| KA-SAT satellite zone | 6.0 KA-SAT communications | Communications |
| | 7.0 KA-SAT C&DH | Command and data handling |
| | 8.0 KA-SAT onboard computer | Computing |
| Customer modem zone | 9.0 Modem satellite link | Communications |
| | 10.0 Modem computing | Computing |

The external entities are the ground operator, the Internet service and the customer. Eight stores hold the VPN configuration, the server files and boot image, the modem records, the management files, the onboard files and boot image, and the modem flash memory.

The attack path runs through the following flows.

1. **Remote access request** enters the VPN appliance from the ground operator.
2. **Management session** leads from the VPN appliance to the management server.
3. **Operation request** and **Transfer request** reach the network server and the file transfer server.
4. **Modem command** and **Modem file** pass the gateway and the satellite to the modem.
5. **Received modem command** reaches the modem computing, and **Flash write** changes the flash memory.

### Modeling assumptions

| Subject | Value in the model | Basis |
|---|---|---|
| Authorization of **Received modem command** | Not enforced | The modems carried out the commands of the attacker. |
| Authorization of **Flash write** | Not enforced | The commands overwrote the flash memory. |
| All other protections | Open | The report leaves them open. |
| Onboard systems and their stores | Generic satellite functions | The report covers the ground network and the modems. |

## Function diagram

| System | Functions |
|---|---|
| 1.0 VPN appliance | 1.1 VPN termination, 1.2 Traffic filtering |
| 2.0 Management server | 2.1 Remote console, 2.2 Management application, 2.3 Operating system services, 2.4 Boot loading |
| 3.0 Network server | 3.1 Modem inventory, 3.2 Command issuing |
| 4.0 File transfer server | 4.1 Transfer request handling, 4.2 File transfer |
| 5.0 Gateway earth station | 5.1 Data mux / demux, 5.2 Uplink frequency conversion, 5.3 Uplink amplification, 5.4 Downlink antenna reception, 5.5 Downlink signal processing |
| 6.0 KA-SAT communications | 6.1 Uplink reception, 6.2 Downlink transmission |
| 7.0 KA-SAT C&DH | 7.1 Command acceptance, 7.2 Command execution, 7.3 Telemetry collection |
| 8.0 KA-SAT onboard computer | 8.1 Onboard operating system, 8.2 Onboard boot loading |
| 9.0 Modem satellite link | 9.1 Modem reception, 9.2 Modem transmission |
| 10.0 Modem computing | 10.1 Management client, 10.2 Modem operating system, 10.3 Modem boot loading |

The function diagram keeps the 51 flows of the system diagram and adds 25 flows between functions of the same system.

| Count | System diagram | Function diagram |
|---|---:|---:|
| Processes | 10 | 27 |
| Data stores | 8 | 8 |
| External entities | 3 | 3 |
| Trust boundaries | 5 | 5 |
| Flows | 51 | 76 |

## Identified threats

| Family | System matches | Function matches |
|---|---:|---:|
| Loss of integrity | 52 | 90 |
| Information disclosure | 55 | 87 |
| Loss of availability | 49 | 61 |
| Deception and impersonation | 54 | 88 |
| Authentication and authorization failures | 54 | 84 |
| **Total** | **264** | **410** |

The two stated gaps mark the findings at the end of the attack path as **Unprotected** in the function diagram.

| Unprotected threat | Element | TTPs |
|---|---|---|
| Disruption of file and volume repository | Modem flash memory | ATTACK:T1561 Disk Wipe |
| Unauthorized modification of file and volume repository | Modem flash memory | CAPEC-458 Flash Memory Attacks, ESTM:EST000058 Modify NVRAM Code and Configuration, ATTACK:T1564.005 Hidden File System |
| Unauthorized use of data exchange | Received modem command | CAPEC-180 Exploiting Incorrectly Configured Access Control Security Levels |

The other findings are marked **Check protection**. To see the effect of a control, set **Authorization** of **Flash write** to **enforced**. The first two rows of the table close.
