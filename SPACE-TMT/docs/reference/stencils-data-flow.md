# Data Flow stencils

[Index](README.md) · [Runtime definitions](../../web/kb/catalog.json)

<a id="f-exchange-actuator-command"></a>

## Actuator command

<code>F.exchange.actuator_command</code> · Function level

Controller set point → Instruction delivered to a physical actuator

A directed exchange. Choose the flow by its content and set the path and medium separately.

Actuator command → Instruction delivered to a physical actuator. Industrial message → Control instruction or process report.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:HW-J/A</code>, <code>A38:HW-S/ADSB-ID</code>, <code>A38:HW-S/ADSB-ID#2</code>, <code>A38:HW/Actuator</code>, <code>CWE:CWE-345</code>, <code>D3FEND:Actuator</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Signal protection · Source classification

<code>signal_protection</code> · Whether shielding protects the signal

| Allowed value | Source records |
|---|---|
| <code>shielded</code> | <code>A38:HW-J/A</code> |
| <code>unshielded</code> | <code>A38:HW-J/A</code> |

### Source authentication · Modeling choice

<code>source_authentication</code> · Whether the recipient verifies the sender

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>A38:HW-S/ADSB-ID</code>, <code>A38:HW-S/ADSB-ID#2</code>, <code>CWE:CWE-345</code> |
| <code>present</code> | <code>A38:HW-S/ADSB-ID</code>, <code>A38:HW-S/ADSB-ID#2</code>, <code>CWE:CWE-345</code> |

<a id="f-exchange-authentication-request"></a>

## Authentication request

<code>F.exchange.authentication_request</code> · Function level

Identity claim and credentials → Request for identity verification

A directed exchange. Choose the flow by its content and set the path and medium separately.

Authentication request → Request for identity verification. Session → Traffic associated with a session.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>ATTACK:C0024</code>, <code>ATTACK:T1110.001</code>, <code>ATTACK:T1110.003</code>, <code>ATTACK:T1550.004</code>, <code>ATTACK:T1586.003</code>, <code>ATTACK:T1606.001</code>, <code>CAPEC:CAPEC-16</code>, <code>CAPEC:CAPEC-565</code>, <code>D3FEND:AuthenticationService</code>, <code>D3FEND:RemoteAuthenticationService</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:WiredLink</code>, <code>ESTM:EST000108</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_1.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code>

### Bus protocol · Source classification

<code>bus_protocol</code> · Protocol used on the local bus

| Allowed value | Source records |
|---|---|
| <code>controller_area_network</code> | <code>SPARTA:SD-0.0_1.0_6.0_5.0</code> |
| <code>ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_7.0</code> |
| <code>inter_integrated_circuit</code> | <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>mil_std_1553</code> | <code>SPARTA:SD-0.0_1.0_6.0_4.0</code> |
| <code>rs_422_rs_485</code> | <code>SPARTA:SD-0.0_1.0_6.0_11.0</code> |
| <code>serial_peripheral_interface</code> | <code>SPARTA:SD-0.0_1.0_6.0_10.0</code> |
| <code>spacefibre</code> | <code>SPARTA:SD-0.0_1.0_6.0_6.0</code> |
| <code>spacewire</code> | <code>SPARTA:SD-0.0_1.0_6.0_3.0</code> |
| <code>time_triggered_ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_8.0</code> |

### Channel allocation · Source classification

<code>channel_allocation</code> · How communication channels are assigned

| Allowed value | Source records |
|---|---|
| <code>dedicated</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Confidentiality · Source classification

<code>confidentiality</code> · How message contents are protected against disclosure

| Allowed value | Source records |
|---|---|
| <code>encrypted</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>SPARTA:EXF-0003</code> |
| <code>plaintext</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>SPARTA:EXF-0003</code> |

### Credential type · Source classification

<code>credential_type</code> · Proof of identity supplied in the request

| Allowed value | Source records |
|---|---|
| <code>password</code> | <code>ATTACK:C0024</code>, <code>ATTACK:T1110.001</code>, <code>ATTACK:T1110.003</code>, <code>ATTACK:T1586.003</code>, <code>CAPEC:CAPEC-16</code>, <code>CAPEC:CAPEC-565</code>, <code>ESTM:EST000108</code> |
| <code>session_cookie</code> | <code>ATTACK:T1550.004</code>, <code>ATTACK:T1606.001</code> |

### Delivery · Source classification

<code>delivery</code> · How traffic reaches the recipient

| Allowed value | Source records |
|---|---|
| <code>ipc</code> | <code>D3FEND:AnonymousPipe</code>, <code>D3FEND:InterprocessCommunication</code>, <code>D3FEND:NamedPipe</code>, <code>D3FEND:Pipe</code> |
| <code>network</code> | <code>A38:4.2.4</code>, <code>D3FEND:AdministrativeNetworkTraffic</code>, <code>D3FEND:ApplicationLayerLink</code>, <code>D3FEND:DHCPNetworkTraffic</code>, <code>D3FEND:DNSNetworkTraffic</code>, <code>D3FEND:DataLinkLink</code>, <code>D3FEND:FileTransferNetworkTraffic</code>, <code>D3FEND:IPCNetworkTraffic</code>, <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InboundNetworkTraffic</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:InternetNetwork</code>, <code>D3FEND:InternetNetworkTraffic</code>, <code>D3FEND:IntranetAdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code>, <code>D3FEND:IntranetMulticastNetworkTraffic</code>, <code>D3FEND:IntranetNetwork</code>, <code>D3FEND:IntranetNetworkTraffic</code>, <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code>, <code>D3FEND:LocalAreaNetwork</code>, <code>D3FEND:LocalAreaNetworkTraffic</code>, <code>D3FEND:LogicalLink</code>, <code>D3FEND:MailNetworkTraffic</code>, <code>D3FEND:Network</code>, <code>D3FEND:NetworkAudioStreamingResource</code>, <code>D3FEND:NetworkAudioVisualStreamingResource</code>, <code>D3FEND:NetworkLink</code>, <code>D3FEND:NetworkMediaStreamingResource</code>, <code>D3FEND:NetworkMultimediaStreamingResource</code>, <code>D3FEND:NetworkTraffic</code>, <code>D3FEND:NetworkVideoStreamingResource</code>, <code>D3FEND:OTNetwork</code>, <code>D3FEND:OTNetworkTraffic</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:OutboundNetworkTraffic</code>, <code>D3FEND:PhysicalLink</code>, <code>D3FEND:RPCNetworkTraffic</code>, <code>D3FEND:TFTPNetworkTraffic</code>, <code>D3FEND:TransportLink</code>, <code>D3FEND:WebNetworkTraffic</code>, <code>D3FEND:WideAreaNetwork</code>, <code>D3FEND:WiredLink</code>, <code>D3FEND:WirelessLink</code> |

### Link medium · Modeling choice

<code>link_medium</code> · Whether a physical link uses a wire or a wireless path

| Allowed value | Source records |
|---|---|
| <code>wired</code> | <code>D3FEND:WiredLink</code> |
| <code>wireless</code> | <code>D3FEND:WirelessLink</code> |

### Management frame protection · Source classification

<code>management_frame_protection</code> · Whether wireless management frames are protected

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-D</code> |
| <code>enabled</code> | <code>A38:NL-D</code> |

### Medium · Modeling choice

<code>medium</code> · Signal medium carrying the information

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>SPARTA:SD-0.0_2.0_8.0_1.0</code> |
| <code>electrical</code> | <code>D3FEND:ElectricalSignal</code> |
| <code>optical</code> | <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code> |

### Message freshness · Modeling choice

<code>message_freshness</code> · How stale or repeated messages are detected

| Allowed value | Source records |
|---|---|
| <code>not_checked</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |
| <code>verified</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |

### Path · Modeling choice

<code>path</code> · Direction or segment of the communication path

| Allowed value | Source records |
|---|---|
| <code>bus_transfer</code> | <code>D3FEND:BusMessage</code>, <code>D3FEND:BusNetwork</code>, <code>D3FEND:BusNetworkFrame</code>, <code>D3FEND:BusNetworkTraffic</code>, <code>SPARTA:SD-0.0_1.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>crosslink</code> | <code>SPARTA:SD-0.0_2.0_8.0</code>, <code>SPARTA:SD-0.0_3.0_9.0</code> |
| <code>downlink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Telemetry Downlink Gateway</code>, <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> |
| <code>uplink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Command Uplink Gateway</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Radio network · Source classification

<code>radio_network</code> · Wireless network technology in use

| Allowed value | Source records |
|---|---|
| <code>cellular</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |
| <code>wifi</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Rate limiting · Source classification

<code>rate_limiting</code> · Whether the request rate is limited

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |
| <code>enabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |

### Source authentication · Modeling choice

<code>source_authentication</code> · Whether the recipient verifies the sender

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |
| <code>present</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |

<a id="f-exchange-command"></a>

## Control command

<code>F.exchange.command</code> · Function level

Requested operation and parameters → Control instruction for the recipient

A directed exchange. Choose the flow by its content and set the path and medium separately.

This message directs an operation. Use Vehicle telemetry for a report of the resulting state.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · <code>D3FEND:Command</code>, <code>D3FEND:RemoteCommand</code>, <code>D3FEND:RemoteShellCommand</code>, <code>D3FEND:ShellCommand</code>, <code>D3FEND:WirelessCommand</code>

**Supporting records** · <code>AEROGND:GF:Command and Telemetry Gateways/Command Uplink Gateway</code>, <code>ATTACK:DC0064</code>, <code>D3FEND:Command</code>, <code>D3FEND:RemoteCommand</code>, <code>D3FEND:RemoteShellCommand</code>, <code>D3FEND:ShellCommand</code>, <code>D3FEND:WirelessCommand</code>, <code>SPARTA:SD-0.0_1.0_1.0_4.0</code>

### Access scope · Source classification

<code>access_scope</code> · Resources reachable through this access

| Allowed value | Source records |
|---|---|
| <code>remote</code> | <code>D3FEND:RemoteCommand</code>, <code>D3FEND:RemoteShellCommand</code> |

### Bus protocol · Source classification

<code>bus_protocol</code> · Protocol used on the local bus

| Allowed value | Source records |
|---|---|
| <code>controller_area_network</code> | <code>SPARTA:SD-0.0_1.0_6.0_5.0</code> |
| <code>ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_7.0</code> |
| <code>inter_integrated_circuit</code> | <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>mil_std_1553</code> | <code>SPARTA:SD-0.0_1.0_6.0_4.0</code> |
| <code>rs_422_rs_485</code> | <code>SPARTA:SD-0.0_1.0_6.0_11.0</code> |
| <code>serial_peripheral_interface</code> | <code>SPARTA:SD-0.0_1.0_6.0_10.0</code> |
| <code>spacefibre</code> | <code>SPARTA:SD-0.0_1.0_6.0_6.0</code> |
| <code>spacewire</code> | <code>SPARTA:SD-0.0_1.0_6.0_3.0</code> |
| <code>time_triggered_ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_8.0</code> |

### Channel allocation · Source classification

<code>channel_allocation</code> · How communication channels are assigned

| Allowed value | Source records |
|---|---|
| <code>dedicated</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Confidentiality · Source classification

<code>confidentiality</code> · How message contents are protected against disclosure

| Allowed value | Source records |
|---|---|
| <code>encrypted</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>SPARTA:EXF-0003</code> |
| <code>plaintext</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>SPARTA:EXF-0003</code> |

### Delivery · Source classification

<code>delivery</code> · How traffic reaches the recipient

| Allowed value | Source records |
|---|---|
| <code>ipc</code> | <code>D3FEND:AnonymousPipe</code>, <code>D3FEND:InterprocessCommunication</code>, <code>D3FEND:NamedPipe</code>, <code>D3FEND:Pipe</code> |
| <code>network</code> | <code>A38:4.2.4</code>, <code>D3FEND:AdministrativeNetworkTraffic</code>, <code>D3FEND:ApplicationLayerLink</code>, <code>D3FEND:DHCPNetworkTraffic</code>, <code>D3FEND:DNSNetworkTraffic</code>, <code>D3FEND:DataLinkLink</code>, <code>D3FEND:FileTransferNetworkTraffic</code>, <code>D3FEND:IPCNetworkTraffic</code>, <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InboundNetworkTraffic</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:InternetNetwork</code>, <code>D3FEND:InternetNetworkTraffic</code>, <code>D3FEND:IntranetAdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code>, <code>D3FEND:IntranetMulticastNetworkTraffic</code>, <code>D3FEND:IntranetNetwork</code>, <code>D3FEND:IntranetNetworkTraffic</code>, <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code>, <code>D3FEND:LocalAreaNetwork</code>, <code>D3FEND:LocalAreaNetworkTraffic</code>, <code>D3FEND:LogicalLink</code>, <code>D3FEND:MailNetworkTraffic</code>, <code>D3FEND:Network</code>, <code>D3FEND:NetworkAudioStreamingResource</code>, <code>D3FEND:NetworkAudioVisualStreamingResource</code>, <code>D3FEND:NetworkLink</code>, <code>D3FEND:NetworkMediaStreamingResource</code>, <code>D3FEND:NetworkMultimediaStreamingResource</code>, <code>D3FEND:NetworkTraffic</code>, <code>D3FEND:NetworkVideoStreamingResource</code>, <code>D3FEND:OTNetwork</code>, <code>D3FEND:OTNetworkTraffic</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:OutboundNetworkTraffic</code>, <code>D3FEND:PhysicalLink</code>, <code>D3FEND:RPCNetworkTraffic</code>, <code>D3FEND:TFTPNetworkTraffic</code>, <code>D3FEND:TransportLink</code>, <code>D3FEND:WebNetworkTraffic</code>, <code>D3FEND:WideAreaNetwork</code>, <code>D3FEND:WiredLink</code>, <code>D3FEND:WirelessLink</code> |

### Interface · Source classification

<code>interface</code> · Connection exposed to another component

| Allowed value | Source records |
|---|---|
| <code>shell</code> | <code>D3FEND:RemoteShellCommand</code>, <code>D3FEND:ShellCommand</code> |

### Link medium · Modeling choice

<code>link_medium</code> · Whether a physical link uses a wire or a wireless path

| Allowed value | Source records |
|---|---|
| <code>wired</code> | <code>D3FEND:WiredLink</code> |
| <code>wireless</code> | <code>D3FEND:WirelessCommand</code>, <code>D3FEND:WirelessLink</code> |

### Management frame protection · Source classification

<code>management_frame_protection</code> · Whether wireless management frames are protected

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-D</code> |
| <code>enabled</code> | <code>A38:NL-D</code> |

### Medium · Modeling choice

<code>medium</code> · Signal medium carrying the information

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>SPARTA:SD-0.0_2.0_8.0_1.0</code> |
| <code>electrical</code> | <code>D3FEND:ElectricalSignal</code> |
| <code>optical</code> | <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code> |

### Message freshness · Modeling choice

<code>message_freshness</code> · How stale or repeated messages are detected

| Allowed value | Source records |
|---|---|
| <code>not_checked</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |
| <code>verified</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |

### Operation · Modeling choice

<code>operation</code> · Action requested by the sender

| Allowed value | Source records |
|---|---|
| <code>other</code> | <code>SPARTA:EX-0012</code> |
| <code>parameter_write</code> | <code>SPARTA:EX-0012</code> |

### Path · Modeling choice

<code>path</code> · Direction or segment of the communication path

| Allowed value | Source records |
|---|---|
| <code>bus_transfer</code> | <code>D3FEND:BusMessage</code>, <code>D3FEND:BusNetwork</code>, <code>D3FEND:BusNetworkFrame</code>, <code>D3FEND:BusNetworkTraffic</code>, <code>SPARTA:SD-0.0_1.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>crosslink</code> | <code>SPARTA:SD-0.0_2.0_8.0</code>, <code>SPARTA:SD-0.0_3.0_9.0</code> |
| <code>uplink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Command Uplink Gateway</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Radio network · Source classification

<code>radio_network</code> · Wireless network technology in use

| Allowed value | Source records |
|---|---|
| <code>cellular</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |
| <code>wifi</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Rate limiting · Source classification

<code>rate_limiting</code> · Whether the request rate is limited

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |
| <code>enabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |

### Source authentication · Modeling choice

<code>source_authentication</code> · Whether the recipient verifies the sender

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |
| <code>present</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |

<a id="f-exchange-data-release"></a>

## Data release

<code>F.exchange.data_release</code> · Function level

Information approved or requested for release → Data sent to a recipient

A directed exchange. Choose the flow by its content and set the path and medium separately.

Data release → Data sent to a recipient. Mission data → Mission information delivered to a consumer.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:4.2.5</code>, <code>A38:GCS-DE</code>, <code>A38:SRV-DL</code>, <code>A38:SRV-LL</code>, <code>A38:SRV-PIL</code>, <code>CWE:CWE-862</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:WiredLink</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_1.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code>

### Channel allocation · Source classification

<code>channel_allocation</code> · How communication channels are assigned

| Allowed value | Source records |
|---|---|
| <code>dedicated</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Confidentiality · Source classification

<code>confidentiality</code> · How message contents are protected against disclosure

| Allowed value | Source records |
|---|---|
| <code>encrypted</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>SPARTA:EXF-0003</code> |
| <code>plaintext</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>SPARTA:EXF-0003</code> |

### Data class · Source classification

<code>data_class</code> · Category of information being handled

| Allowed value | Source records |
|---|---|
| <code>camera_feed</code> | <code>A38:SRV-DL</code> |
| <code>pilot_identity</code> | <code>A38:SRV-PIL</code> |
| <code>vehicle_location</code> | <code>A38:SRV-LL</code> |

### Delivery · Source classification

<code>delivery</code> · How traffic reaches the recipient

| Allowed value | Source records |
|---|---|
| <code>ipc</code> | <code>D3FEND:AnonymousPipe</code>, <code>D3FEND:InterprocessCommunication</code>, <code>D3FEND:NamedPipe</code>, <code>D3FEND:Pipe</code> |
| <code>network</code> | <code>A38:4.2.4</code>, <code>D3FEND:AdministrativeNetworkTraffic</code>, <code>D3FEND:ApplicationLayerLink</code>, <code>D3FEND:DHCPNetworkTraffic</code>, <code>D3FEND:DNSNetworkTraffic</code>, <code>D3FEND:DataLinkLink</code>, <code>D3FEND:FileTransferNetworkTraffic</code>, <code>D3FEND:IPCNetworkTraffic</code>, <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InboundNetworkTraffic</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:InternetNetwork</code>, <code>D3FEND:InternetNetworkTraffic</code>, <code>D3FEND:IntranetAdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code>, <code>D3FEND:IntranetMulticastNetworkTraffic</code>, <code>D3FEND:IntranetNetwork</code>, <code>D3FEND:IntranetNetworkTraffic</code>, <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code>, <code>D3FEND:LocalAreaNetwork</code>, <code>D3FEND:LocalAreaNetworkTraffic</code>, <code>D3FEND:LogicalLink</code>, <code>D3FEND:MailNetworkTraffic</code>, <code>D3FEND:Network</code>, <code>D3FEND:NetworkAudioStreamingResource</code>, <code>D3FEND:NetworkAudioVisualStreamingResource</code>, <code>D3FEND:NetworkLink</code>, <code>D3FEND:NetworkMediaStreamingResource</code>, <code>D3FEND:NetworkMultimediaStreamingResource</code>, <code>D3FEND:NetworkTraffic</code>, <code>D3FEND:NetworkVideoStreamingResource</code>, <code>D3FEND:OTNetwork</code>, <code>D3FEND:OTNetworkTraffic</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:OutboundNetworkTraffic</code>, <code>D3FEND:PhysicalLink</code>, <code>D3FEND:RPCNetworkTraffic</code>, <code>D3FEND:TFTPNetworkTraffic</code>, <code>D3FEND:TransportLink</code>, <code>D3FEND:WebNetworkTraffic</code>, <code>D3FEND:WideAreaNetwork</code>, <code>D3FEND:WiredLink</code>, <code>D3FEND:WirelessLink</code> |

### Link medium · Modeling choice

<code>link_medium</code> · Whether a physical link uses a wire or a wireless path

| Allowed value | Source records |
|---|---|
| <code>wired</code> | <code>D3FEND:WiredLink</code> |
| <code>wireless</code> | <code>D3FEND:WirelessLink</code> |

### Management frame protection · Source classification

<code>management_frame_protection</code> · Whether wireless management frames are protected

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-D</code> |
| <code>enabled</code> | <code>A38:NL-D</code> |

### Medium · Modeling choice

<code>medium</code> · Signal medium carrying the information

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>SPARTA:SD-0.0_2.0_8.0_1.0</code> |
| <code>electrical</code> | <code>D3FEND:ElectricalSignal</code> |
| <code>optical</code> | <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code> |

### Message freshness · Modeling choice

<code>message_freshness</code> · How stale or repeated messages are detected

| Allowed value | Source records |
|---|---|
| <code>not_checked</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |
| <code>verified</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |

### Path · Modeling choice

<code>path</code> · Direction or segment of the communication path

| Allowed value | Source records |
|---|---|
| <code>crosslink</code> | <code>SPARTA:SD-0.0_2.0_8.0</code>, <code>SPARTA:SD-0.0_3.0_9.0</code> |
| <code>downlink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Telemetry Downlink Gateway</code>, <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Radio network · Source classification

<code>radio_network</code> · Wireless network technology in use

| Allowed value | Source records |
|---|---|
| <code>cellular</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |
| <code>wifi</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Rate limiting · Source classification

<code>rate_limiting</code> · Whether the request rate is limited

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |
| <code>enabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |

### Release authorization · Source classification

<code>release_authorization</code> · Whether disclosure to a recipient requires approval

| Allowed value | Source records |
|---|---|
| <code>enforced</code> | <code>A38:GCS-DE</code>, <code>A38:SRV-DL</code>, <code>CWE:CWE-862</code> |
| <code>not_enforced</code> | <code>A38:GCS-DE</code>, <code>A38:SRV-DL</code>, <code>CWE:CWE-862</code> |

### Source authentication · Modeling choice

<code>source_authentication</code> · Whether the recipient verifies the sender

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |
| <code>present</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |

<a id="f-exchange-database-query"></a>

## Database query

<code>F.exchange.database_query</code> · Function level

Query terms and parameters → Request to a database service

A directed exchange. Choose the flow by its content and set the path and medium separately.

This flow expresses a query to a database. Store access describes the movement of data into or out of a store.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · <code>D3FEND:DatabaseQuery</code>, <code>D3FEND:RemoteDatabaseQuery</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:SW-DI</code>, <code>ATTACK:T1190</code>, <code>CWE:CWE-89</code>, <code>D3FEND:DatabaseQuery</code>, <code>D3FEND:RemoteDatabaseQuery</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:WiredLink</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_1.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code>

### Access scope · Source classification

<code>access_scope</code> · Resources reachable through this access

| Allowed value | Source records |
|---|---|
| <code>remote</code> | <code>D3FEND:RemoteDatabaseQuery</code> |

### Channel allocation · Source classification

<code>channel_allocation</code> · How communication channels are assigned

| Allowed value | Source records |
|---|---|
| <code>dedicated</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Confidentiality · Source classification

<code>confidentiality</code> · How message contents are protected against disclosure

| Allowed value | Source records |
|---|---|
| <code>encrypted</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>SPARTA:EXF-0003</code> |
| <code>plaintext</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>SPARTA:EXF-0003</code> |

### Delivery · Source classification

<code>delivery</code> · How traffic reaches the recipient

| Allowed value | Source records |
|---|---|
| <code>ipc</code> | <code>D3FEND:AnonymousPipe</code>, <code>D3FEND:InterprocessCommunication</code>, <code>D3FEND:NamedPipe</code>, <code>D3FEND:Pipe</code> |
| <code>network</code> | <code>A38:4.2.4</code>, <code>D3FEND:AdministrativeNetworkTraffic</code>, <code>D3FEND:ApplicationLayerLink</code>, <code>D3FEND:DHCPNetworkTraffic</code>, <code>D3FEND:DNSNetworkTraffic</code>, <code>D3FEND:DataLinkLink</code>, <code>D3FEND:FileTransferNetworkTraffic</code>, <code>D3FEND:IPCNetworkTraffic</code>, <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InboundNetworkTraffic</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:InternetNetwork</code>, <code>D3FEND:InternetNetworkTraffic</code>, <code>D3FEND:IntranetAdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code>, <code>D3FEND:IntranetMulticastNetworkTraffic</code>, <code>D3FEND:IntranetNetwork</code>, <code>D3FEND:IntranetNetworkTraffic</code>, <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code>, <code>D3FEND:LocalAreaNetwork</code>, <code>D3FEND:LocalAreaNetworkTraffic</code>, <code>D3FEND:LogicalLink</code>, <code>D3FEND:MailNetworkTraffic</code>, <code>D3FEND:Network</code>, <code>D3FEND:NetworkAudioStreamingResource</code>, <code>D3FEND:NetworkAudioVisualStreamingResource</code>, <code>D3FEND:NetworkLink</code>, <code>D3FEND:NetworkMediaStreamingResource</code>, <code>D3FEND:NetworkMultimediaStreamingResource</code>, <code>D3FEND:NetworkTraffic</code>, <code>D3FEND:NetworkVideoStreamingResource</code>, <code>D3FEND:OTNetwork</code>, <code>D3FEND:OTNetworkTraffic</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:OutboundNetworkTraffic</code>, <code>D3FEND:PhysicalLink</code>, <code>D3FEND:RPCNetworkTraffic</code>, <code>D3FEND:TFTPNetworkTraffic</code>, <code>D3FEND:TransportLink</code>, <code>D3FEND:WebNetworkTraffic</code>, <code>D3FEND:WideAreaNetwork</code>, <code>D3FEND:WiredLink</code>, <code>D3FEND:WirelessLink</code> |

### Link medium · Modeling choice

<code>link_medium</code> · Whether a physical link uses a wire or a wireless path

| Allowed value | Source records |
|---|---|
| <code>wired</code> | <code>D3FEND:WiredLink</code> |
| <code>wireless</code> | <code>D3FEND:WirelessLink</code> |

### Management frame protection · Source classification

<code>management_frame_protection</code> · Whether wireless management frames are protected

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-D</code> |
| <code>enabled</code> | <code>A38:NL-D</code> |

### Medium · Modeling choice

<code>medium</code> · Signal medium carrying the information

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>SPARTA:SD-0.0_2.0_8.0_1.0</code> |
| <code>electrical</code> | <code>D3FEND:ElectricalSignal</code> |
| <code>optical</code> | <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code> |

### Message freshness · Modeling choice

<code>message_freshness</code> · How stale or repeated messages are detected

| Allowed value | Source records |
|---|---|
| <code>not_checked</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |
| <code>verified</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Query binding · Source classification

<code>query_binding</code> · Whether query data is bound separately from query structure

| Allowed value | Source records |
|---|---|
| <code>concatenated</code> | <code>A38:SW-DI</code>, <code>ATTACK:T1190</code>, <code>CWE:CWE-89</code> |
| <code>parameterized</code> | <code>A38:SW-DI</code>, <code>ATTACK:T1190</code>, <code>CWE:CWE-89</code> |

### Radio network · Source classification

<code>radio_network</code> · Wireless network technology in use

| Allowed value | Source records |
|---|---|
| <code>cellular</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |
| <code>wifi</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Rate limiting · Source classification

<code>rate_limiting</code> · Whether the request rate is limited

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |
| <code>enabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |

### Source authentication · Modeling choice

<code>source_authentication</code> · Whether the recipient verifies the sender

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |
| <code>present</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |

<a id="f-exchange"></a>

## Generic flow

<code>F.exchange</code> · Generic level

Data sent by a source → Data delivered to its destination

A directed exchange. Choose the flow by its content and set the path and medium separately.

Choose a specific flow when you know the message purpose. A path or signal medium alone does not establish what the message contains.

**Role sources** · <code>A38:4.2.4</code>, <code>D3FEND:AdministrativeNetworkTraffic</code>, <code>D3FEND:AnonymousPipe</code>, <code>D3FEND:ApplicationLayerLink</code>, <code>D3FEND:BusMessage</code>, <code>D3FEND:BusNetwork</code>, <code>D3FEND:BusNetworkFrame</code>, <code>D3FEND:BusNetworkTraffic</code>, <code>D3FEND:DHCPNetworkTraffic</code>, <code>D3FEND:DNSLookup</code>, <code>D3FEND:DNSNetworkTraffic</code>, <code>D3FEND:DataLinkLink</code>, <code>D3FEND:DigitalMessage</code>, <code>D3FEND:ElectricalSignal</code>, <code>D3FEND:ElectromagneticSignal</code>, <code>D3FEND:FileTransferNetworkTraffic</code>, <code>D3FEND:IPCNetworkTraffic</code>, <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InboundNetworkTraffic</code>, <code>D3FEND:InternetDNSLookup</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:InternetNetwork</code>, <code>D3FEND:InternetNetworkTraffic</code>, <code>D3FEND:InterprocessCommunication</code>, <code>D3FEND:IntranetAdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetDNSLookup</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code>, <code>D3FEND:IntranetMulticastNetworkTraffic</code>, <code>D3FEND:IntranetNetwork</code>, <code>D3FEND:IntranetNetworkTraffic</code>, <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code>, <code>D3FEND:LocalAreaNetwork</code>, <code>D3FEND:LocalAreaNetworkTraffic</code>, <code>D3FEND:LogicalLink</code>, <code>D3FEND:MailNetworkTraffic</code>, <code>D3FEND:NamedPipe</code>, <code>D3FEND:Network</code>, <code>D3FEND:NetworkAudioStreamingResource</code>, <code>D3FEND:NetworkAudioVisualStreamingResource</code>, <code>D3FEND:NetworkFlow</code>, <code>D3FEND:NetworkFrame</code>, <code>D3FEND:NetworkLink</code>, <code>D3FEND:NetworkMediaStreamingResource</code>, <code>D3FEND:NetworkMultimediaStreamingResource</code>, <code>D3FEND:NetworkPacket</code>, <code>D3FEND:NetworkTraffic</code>, <code>D3FEND:NetworkVideoStreamingResource</code>, <code>D3FEND:OTNetwork</code>, <code>D3FEND:OTNetworkTraffic</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:OutboundNetworkTraffic</code>, <code>D3FEND:PhysicalLink</code>, <code>D3FEND:Pipe</code>, <code>D3FEND:RPCNetworkTraffic</code>, <code>D3FEND:RemoteProcedureCall</code>, <code>D3FEND:Signal</code>, <code>D3FEND:TFTPNetworkTraffic</code>, <code>D3FEND:TransportLink</code>, <code>D3FEND:UserToUserMessage</code>, <code>D3FEND:WebNetworkTraffic</code>, <code>D3FEND:WideAreaNetwork</code>, <code>D3FEND:WiredLink</code>, <code>D3FEND:WirelessLink</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_9.0</code>, <code>SPARTA:SD-0.0_2.0_7.0_3.0</code>, <code>SPARTA:SD-0.0_2.0_8.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_1.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code>, <code>SPARTA:SD-0.0_3.0_9.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:4.2.4</code>, <code>A38:4.2.5</code>, <code>A38:HW/ADS-B, Remote ID</code>, <code>A38:HW/Actuator</code>, <code>A38:HW/Other Sensors</code>, <code>A38:NL-D</code>, <code>A38:NL-F</code>, <code>A38:NL-M</code>, <code>A38:NL-PBJam</code>, <code>A38:NL-PS/A</code>, <code>A38:NL-ReplayA</code>, <code>AEROGND:GF:Access Scheduling Interface/Scheduling API Access</code>, <code>AEROGND:GF:Command and Telemetry Gateways/Command Uplink Gateway</code>, <code>AEROGND:GF:Command and Telemetry Gateways/Telemetry Downlink Gateway</code>, <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code>, <code>AEROGND:GF:External Connectivity Services/Mission Partner Integration</code>, <code>ATTACK:T0819</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>ATTACK:T1190</code>, <code>ATTACK:T1498.001</code>, <code>ATTACK:T1557</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code>, <code>CWE:CWE-294</code>, <code>CWE:CWE-319</code>, <code>CWE:CWE-345</code>, <code>CWE:CWE-770</code>, <code>D3FEND:AdministrativeNetworkTraffic</code>, <code>D3FEND:AnonymousPipe</code>, <code>D3FEND:ApplicationLayerLink</code>, <code>D3FEND:AuthenticationService</code>, <code>D3FEND:BusMessage</code>, <code>D3FEND:BusNetwork</code>, <code>D3FEND:BusNetworkFrame</code>, <code>D3FEND:BusNetworkTraffic</code>, <code>D3FEND:CloudStorage</code>, <code>D3FEND:Command</code>, <code>D3FEND:ConfigurationResource</code>, <code>D3FEND:CreateFile</code>, <code>D3FEND:Credential</code>, <code>D3FEND:DHCPNetworkTraffic</code>, <code>D3FEND:DNSLookup</code>, <code>D3FEND:DNSNetworkTraffic</code>, <code>D3FEND:DataLinkLink</code>, <code>D3FEND:DatabaseQuery</code>, <code>D3FEND:DeleteFile</code>, <code>D3FEND:DigitalMessage</code>, <code>D3FEND:ElectricalSignal</code>, <code>D3FEND:ElectromagneticSignal</code>, <code>D3FEND:FileTransferNetworkTraffic</code>, <code>D3FEND:Firmware</code>, <code>D3FEND:GNSSSignal</code>, <code>D3FEND:Host</code>, <code>D3FEND:IPCNetworkTraffic</code>, <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InboundNetworkTraffic</code>, <code>D3FEND:InternetDNSLookup</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:InternetNetwork</code>, <code>D3FEND:InternetNetworkTraffic</code>, <code>D3FEND:InterprocessCommunication</code>, <code>D3FEND:IntranetAdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetDNSLookup</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code>, <code>D3FEND:IntranetMulticastNetworkTraffic</code>, <code>D3FEND:IntranetNetwork</code>, <code>D3FEND:IntranetNetworkTraffic</code>, <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code>, <code>D3FEND:LocalAreaNetwork</code>, <code>D3FEND:LocalAreaNetworkTraffic</code>, <code>D3FEND:LogicalLink</code>, <code>D3FEND:LoginSession</code>, <code>D3FEND:MailNetworkTraffic</code>, <code>D3FEND:NamedPipe</code>, <code>D3FEND:Network</code>, <code>D3FEND:NetworkAudioStreamingResource</code>, <code>D3FEND:NetworkAudioVisualStreamingResource</code>, <code>D3FEND:NetworkFlow</code>, <code>D3FEND:NetworkFrame</code>, <code>D3FEND:NetworkLink</code>, <code>D3FEND:NetworkMediaStreamingResource</code>, <code>D3FEND:NetworkMultimediaStreamingResource</code>, <code>D3FEND:NetworkPacket</code>, <code>D3FEND:NetworkSession</code>, <code>D3FEND:NetworkTraffic</code>, <code>D3FEND:NetworkVideoStreamingResource</code>, <code>D3FEND:OTAbortCommand</code>, <code>D3FEND:OTAlarmMessage</code>, <code>D3FEND:OTChangeControlProgramCommand</code>, <code>D3FEND:OTChangeDataCommand</code>, <code>D3FEND:OTConnectionCommand</code>, <code>D3FEND:OTControlCommand</code>, <code>D3FEND:OTControlProgram</code>, <code>D3FEND:OTCreateDataCommand</code>, <code>D3FEND:OTCreateNewControlProgramCommand</code>, <code>D3FEND:OTDebugCommand</code>, <code>D3FEND:OTDeleteControlProgramCommand</code>, <code>D3FEND:OTDeleteDataCommand</code>, <code>D3FEND:OTDeviceConfigurationCommand</code>, <code>D3FEND:OTDeviceDescriptionMessage</code>, <code>D3FEND:OTDeviceFirmwareCommand</code>, <code>D3FEND:OTDeviceIdentificationMessage</code>, <code>D3FEND:OTDeviceManagementMessage</code>, <code>D3FEND:OTDiagnosticsMessage</code>, <code>D3FEND:OTDisconnectRemoteConnectionCommand</code>, <code>D3FEND:OTDownloadControlProgramCommand</code>, <code>D3FEND:OTErrorMessage</code>, <code>D3FEND:OTEstablishRemoteConnectionCommand</code>, <code>D3FEND:OTExceptionMessage</code>, <code>D3FEND:OTModifyControlProgramCommand</code>, <code>D3FEND:OTModifyDeviceConfigurationCommand</code>, <code>D3FEND:OTModifyDeviceOperatingModeCommand</code>, <code>D3FEND:OTNetwork</code>, <code>D3FEND:OTNetworkManagementCommand</code>, <code>D3FEND:OTNetworkTraffic</code>, <code>D3FEND:OTPauseCommand</code>, <code>D3FEND:OTProcessDataCommand</code>, <code>D3FEND:OTProcessDataHistorian</code>, <code>D3FEND:OTProgramModeCommand</code>, <code>D3FEND:OTProprietaryMessage</code>, <code>D3FEND:OTProtocolMessage</code>, <code>D3FEND:OTReadCommand</code>, <code>D3FEND:OTReadDeviceConfigurationCommand</code>, <code>D3FEND:OTReadFileCommand</code>, <code>D3FEND:OTReadTimeCommand</code>, <code>D3FEND:OTReadValueCommand</code>, <code>D3FEND:OTRemoteModeCommand</code>, <code>D3FEND:OTRunCommand</code>, <code>D3FEND:OTSecurityCommand</code>, <code>D3FEND:OTSetTimeCommand</code>, <code>D3FEND:OTStopCommand</code>, <code>D3FEND:OTSynchronizeTimeCommand</code>, <code>D3FEND:OTTestCommand</code>, <code>D3FEND:OTTimeCommand</code>, <code>D3FEND:OTTransportConfigurationCommand</code>, <code>D3FEND:OTWriteCommand</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:OutboundNetworkTraffic</code>, <code>D3FEND:PhysicalLink</code>, <code>D3FEND:Pipe</code>, <code>D3FEND:RDPSession</code>, <code>D3FEND:RPCNetworkTraffic</code>, <code>D3FEND:ReadFile</code>, <code>D3FEND:RemoteAuthenticationService</code>, <code>D3FEND:RemoteCommand</code>, <code>D3FEND:RemoteDatabaseQuery</code>, <code>D3FEND:RemoteLoginSession</code>, <code>D3FEND:RemoteProcedureCall</code>, <code>D3FEND:RemoteSession</code>, <code>D3FEND:RemoteShellCommand</code>, <code>D3FEND:RemoteTerminalSession</code>, <code>D3FEND:SSHSession</code>, <code>D3FEND:Session</code>, <code>D3FEND:ShellCommand</code>, <code>D3FEND:Signal</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:TFTPNetworkTraffic</code>, <code>D3FEND:TimeRecord</code>, <code>D3FEND:TransportLink</code>, <code>D3FEND:UserAccount</code>, <code>D3FEND:UserToUserMessage</code>, <code>D3FEND:WebNetworkTraffic</code>, <code>D3FEND:WideAreaNetwork</code>, <code>D3FEND:WiredLink</code>, <code>D3FEND:WirelessCommand</code>, <code>D3FEND:WirelessLink</code>, <code>D3FEND:WriteFile</code>, <code>EMB3D:PID-4111</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code>, <code>SPARTA:EX-0012</code>, <code>SPARTA:EXF-0003</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_9.0</code>, <code>SPARTA:SD-0.0_2.0_7.0_2.0</code>, <code>SPARTA:SD-0.0_2.0_7.0_3.0</code>, <code>SPARTA:SD-0.0_2.0_8.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_1.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code>, <code>SPARTA:SD-0.0_3.0_9.0</code>

### Audience · Source classification

<code>audience</code> · Intended recipients of the information

| Allowed value | Source records |
|---|---|
| <code>public</code> | <code>ATTACK:T0819</code>, <code>ATTACK:T1190</code>, <code>ATTACK:T1498.001</code> |

### Bus protocol · Source classification

<code>bus_protocol</code> · Protocol used on the local bus

| Allowed value | Source records |
|---|---|
| <code>controller_area_network</code> | <code>SPARTA:SD-0.0_1.0_6.0_5.0</code> |
| <code>ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_7.0</code> |
| <code>inter_integrated_circuit</code> | <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>mil_std_1553</code> | <code>SPARTA:SD-0.0_1.0_6.0_4.0</code> |
| <code>rs_422_rs_485</code> | <code>SPARTA:SD-0.0_1.0_6.0_11.0</code> |
| <code>serial_peripheral_interface</code> | <code>SPARTA:SD-0.0_1.0_6.0_10.0</code> |
| <code>spacefibre</code> | <code>SPARTA:SD-0.0_1.0_6.0_6.0</code> |
| <code>spacewire</code> | <code>SPARTA:SD-0.0_1.0_6.0_3.0</code> |
| <code>time_triggered_ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_8.0</code> |

### Channel allocation · Source classification

<code>channel_allocation</code> · How communication channels are assigned

| Allowed value | Source records |
|---|---|
| <code>dedicated</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Confidentiality · Source classification

<code>confidentiality</code> · How message contents are protected against disclosure

| Allowed value | Source records |
|---|---|
| <code>encrypted</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>SPARTA:EXF-0003</code> |
| <code>plaintext</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>SPARTA:EXF-0003</code> |

### Delivery · Source classification

<code>delivery</code> · How traffic reaches the recipient

| Allowed value | Source records |
|---|---|
| <code>ipc</code> | <code>D3FEND:AnonymousPipe</code>, <code>D3FEND:InterprocessCommunication</code>, <code>D3FEND:NamedPipe</code>, <code>D3FEND:Pipe</code> |
| <code>network</code> | <code>A38:4.2.4</code>, <code>D3FEND:AdministrativeNetworkTraffic</code>, <code>D3FEND:ApplicationLayerLink</code>, <code>D3FEND:DHCPNetworkTraffic</code>, <code>D3FEND:DNSNetworkTraffic</code>, <code>D3FEND:DataLinkLink</code>, <code>D3FEND:FileTransferNetworkTraffic</code>, <code>D3FEND:IPCNetworkTraffic</code>, <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InboundNetworkTraffic</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:InternetNetwork</code>, <code>D3FEND:InternetNetworkTraffic</code>, <code>D3FEND:IntranetAdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code>, <code>D3FEND:IntranetMulticastNetworkTraffic</code>, <code>D3FEND:IntranetNetwork</code>, <code>D3FEND:IntranetNetworkTraffic</code>, <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code>, <code>D3FEND:LocalAreaNetwork</code>, <code>D3FEND:LocalAreaNetworkTraffic</code>, <code>D3FEND:LogicalLink</code>, <code>D3FEND:MailNetworkTraffic</code>, <code>D3FEND:Network</code>, <code>D3FEND:NetworkAudioStreamingResource</code>, <code>D3FEND:NetworkAudioVisualStreamingResource</code>, <code>D3FEND:NetworkLink</code>, <code>D3FEND:NetworkMediaStreamingResource</code>, <code>D3FEND:NetworkMultimediaStreamingResource</code>, <code>D3FEND:NetworkTraffic</code>, <code>D3FEND:NetworkVideoStreamingResource</code>, <code>D3FEND:OTNetwork</code>, <code>D3FEND:OTNetworkTraffic</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:OutboundNetworkTraffic</code>, <code>D3FEND:PhysicalLink</code>, <code>D3FEND:RPCNetworkTraffic</code>, <code>D3FEND:TFTPNetworkTraffic</code>, <code>D3FEND:TransportLink</code>, <code>D3FEND:WebNetworkTraffic</code>, <code>D3FEND:WideAreaNetwork</code>, <code>D3FEND:WiredLink</code>, <code>D3FEND:WirelessLink</code> |

### Distribution · Source classification

<code>distribution</code> · How information or resources are distributed

| Allowed value | Source records |
|---|---|
| <code>multicast</code> | <code>D3FEND:IntranetMulticastNetworkTraffic</code> |

### Dns operation · Source classification

<code>dns_operation</code> · Name service operation being performed

| Allowed value | Source records |
|---|---|
| <code>lookup</code> | <code>D3FEND:DNSLookup</code>, <code>D3FEND:InternetDNSLookup</code>, <code>D3FEND:IntranetDNSLookup</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code> |
| <code>response</code> | <code>D3FEND:InboundInternetDNSResponseTraffic</code> |

### Exposure · Source classification

<code>exposure</code> · Who can reach the interface

| Allowed value | Source records |
|---|---|
| <code>external</code> | <code>ATTACK:T0819</code>, <code>ATTACK:T1190</code>, <code>ATTACK:T1498.001</code> |
| <code>internal</code> | <code>ATTACK:T0819</code>, <code>ATTACK:T1190</code>, <code>ATTACK:T1498.001</code> |

### Ipc mechanism · Source classification

<code>ipc_mechanism</code> · How processes exchange data on the same system

| Allowed value | Source records |
|---|---|
| <code>anonymous_pipe</code> | <code>D3FEND:AnonymousPipe</code> |
| <code>named_pipe</code> | <code>D3FEND:NamedPipe</code> |
| <code>pipe</code> | <code>D3FEND:Pipe</code> |

### Link abstraction · Source classification

<code>link_abstraction</code> · Whether the model represents a logical connection

| Allowed value | Source records |
|---|---|
| <code>logical</code> | <code>D3FEND:LogicalLink</code> |

### Link medium · Modeling choice

<code>link_medium</code> · Whether a physical link uses a wire or a wireless path

| Allowed value | Source records |
|---|---|
| <code>wired</code> | <code>D3FEND:WiredLink</code> |
| <code>wireless</code> | <code>D3FEND:WirelessLink</code> |

### Management frame protection · Source classification

<code>management_frame_protection</code> · Whether wireless management frames are protected

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-D</code> |
| <code>enabled</code> | <code>A38:NL-D</code> |

### Medium · Modeling choice

<code>medium</code> · Signal medium carrying the information

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>SPARTA:SD-0.0_2.0_8.0_1.0</code> |
| <code>electrical</code> | <code>D3FEND:ElectricalSignal</code> |
| <code>optical</code> | <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code> |

### Message freshness · Modeling choice

<code>message_freshness</code> · How stale or repeated messages are detected

| Allowed value | Source records |
|---|---|
| <code>not_checked</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |
| <code>verified</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |

### Message protection · Source classification

<code>message_protection</code> · Safeguards applied to each message

| Allowed value | Source records |
|---|---|
| <code>authenticated</code> | <code>A38:NL-M</code>, <code>ATTACK:T1557</code> |
| <code>unauthenticated</code> | <code>A38:NL-M</code>, <code>ATTACK:T1557</code> |

### Message purpose · Source classification

<code>message_purpose</code> · Purpose of the transmitted message

| Allowed value | Source records |
|---|---|
| <code>digital_message</code> | <code>D3FEND:DigitalMessage</code> |
| <code>position</code> | <code>SPARTA:SD-0.0_2.0_7.0_3.0</code> |
| <code>remote_procedure_call</code> | <code>D3FEND:RemoteProcedureCall</code> |
| <code>user_to_user_message</code> | <code>D3FEND:UserToUserMessage</code> |

### Network domain · Source classification

<code>network_domain</code> · Administrative or operational network domain

| Allowed value | Source records |
|---|---|
| <code>ot</code> | <code>D3FEND:OTNetwork</code>, <code>D3FEND:OTNetworkTraffic</code> |

### Network extent · Source classification

<code>network_extent</code> · Geographic or logical reach of the network

| Allowed value | Source records |
|---|---|
| <code>local_area</code> | <code>D3FEND:LocalAreaNetwork</code>, <code>D3FEND:LocalAreaNetworkTraffic</code> |
| <code>wide_area</code> | <code>D3FEND:WideAreaNetwork</code> |

### Network scope · Source classification

<code>network_scope</code> · Which network carries the exchange

| Allowed value | Source records |
|---|---|
| <code>internet</code> | <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InternetDNSLookup</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:InternetNetwork</code>, <code>D3FEND:InternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code> |
| <code>intranet</code> | <code>D3FEND:IntranetAdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetDNSLookup</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code>, <code>D3FEND:IntranetMulticastNetworkTraffic</code>, <code>D3FEND:IntranetNetwork</code>, <code>D3FEND:IntranetNetworkTraffic</code>, <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code> |

### Operation · Modeling choice

<code>operation</code> · Action requested by the sender

| Allowed value | Source records |
|---|---|
| <code>other</code> | <code>SPARTA:EX-0012</code> |
| <code>parameter_write</code> | <code>SPARTA:EX-0012</code> |

### Path · Modeling choice

<code>path</code> · Direction or segment of the communication path

| Allowed value | Source records |
|---|---|
| <code>bus_transfer</code> | <code>D3FEND:BusMessage</code>, <code>D3FEND:BusNetwork</code>, <code>D3FEND:BusNetworkFrame</code>, <code>D3FEND:BusNetworkTraffic</code>, <code>SPARTA:SD-0.0_1.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>crosslink</code> | <code>SPARTA:SD-0.0_2.0_8.0</code>, <code>SPARTA:SD-0.0_3.0_9.0</code> |
| <code>downlink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Telemetry Downlink Gateway</code>, <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> |
| <code>uplink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Command Uplink Gateway</code> |

### Perimeter direction · Source classification

<code>perimeter_direction</code> · Direction relative to the network perimeter

| Allowed value | Source records |
|---|---|
| <code>inbound</code> | <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InboundNetworkTraffic</code> |
| <code>outbound</code> | <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:OutboundNetworkTraffic</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Protocol · Source classification

<code>protocol</code> · Communication rules used by the endpoints

| Allowed value | Source records |
|---|---|
| <code>tftp</code> | <code>D3FEND:TFTPNetworkTraffic</code> |

### Protocol layer · Source classification

<code>protocol_layer</code> · Layer at which the protocol operates

| Allowed value | Source records |
|---|---|
| <code>application</code> | <code>D3FEND:ApplicationLayerLink</code> |
| <code>data_link</code> | <code>D3FEND:DataLinkLink</code> |
| <code>network</code> | <code>D3FEND:NetworkLink</code> |
| <code>physical</code> | <code>D3FEND:PhysicalLink</code> |
| <code>transport</code> | <code>D3FEND:TransportLink</code> |

### Protocol unit · Source classification

<code>protocol_unit</code> · Unit of data handled by the protocol

| Allowed value | Source records |
|---|---|
| <code>flow</code> | <code>D3FEND:NetworkFlow</code> |
| <code>frame</code> | <code>D3FEND:NetworkFrame</code> |
| <code>packet</code> | <code>D3FEND:NetworkPacket</code> |

### Radio network · Source classification

<code>radio_network</code> · Wireless network technology in use

| Allowed value | Source records |
|---|---|
| <code>cellular</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |
| <code>wifi</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Rate limiting · Source classification

<code>rate_limiting</code> · Whether the request rate is limited

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |
| <code>enabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |

### Service · Source classification

<code>service</code> · Service carried by the exchange

| Allowed value | Source records |
|---|---|
| <code>administrative</code> | <code>D3FEND:AdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetAdministrativeNetworkTraffic</code> |
| <code>dhcp</code> | <code>D3FEND:DHCPNetworkTraffic</code> |
| <code>dns</code> | <code>D3FEND:DNSLookup</code>, <code>D3FEND:DNSNetworkTraffic</code>, <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InternetDNSLookup</code>, <code>D3FEND:IntranetDNSLookup</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code> |
| <code>file_transfer</code> | <code>D3FEND:FileTransferNetworkTraffic</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:TFTPNetworkTraffic</code> |
| <code>ipc</code> | <code>D3FEND:IPCNetworkTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code> |
| <code>mail</code> | <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:MailNetworkTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code> |
| <code>remote_terminal</code> | <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code> |
| <code>rpc</code> | <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:RPCNetworkTraffic</code> |
| <code>streaming</code> | <code>D3FEND:NetworkAudioStreamingResource</code>, <code>D3FEND:NetworkAudioVisualStreamingResource</code>, <code>D3FEND:NetworkMediaStreamingResource</code>, <code>D3FEND:NetworkMultimediaStreamingResource</code>, <code>D3FEND:NetworkVideoStreamingResource</code> |
| <code>web</code> | <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:WebNetworkTraffic</code> |

### Signal family · Source classification

<code>signal_family</code> · Kind of signal being processed

| Allowed value | Source records |
|---|---|
| <code>electromagnetic</code> | <code>D3FEND:ElectromagneticSignal</code> |

### Source authentication · Modeling choice

<code>source_authentication</code> · Whether the recipient verifies the sender

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |
| <code>present</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |

### Stream content · Source classification

<code>stream_content</code> · Information carried by a continuous stream

| Allowed value | Source records |
|---|---|
| <code>audio</code> | <code>D3FEND:NetworkAudioStreamingResource</code> |
| <code>audio_visual</code> | <code>D3FEND:NetworkAudioVisualStreamingResource</code> |
| <code>media</code> | <code>D3FEND:NetworkMediaStreamingResource</code> |
| <code>multimedia</code> | <code>D3FEND:NetworkMultimediaStreamingResource</code> |
| <code>video</code> | <code>D3FEND:NetworkVideoStreamingResource</code> |

<a id="f-exchange-identification-broadcast"></a>

## Identification broadcast

<code>F.exchange.identification_broadcast</code> · Function level

Transmitter identity and reported state → Identification message for nearby receivers

A directed exchange. Choose the flow by its content and set the path and medium separately.

Identification broadcast → Identification message for nearby receivers. Routing advertisement → Route information announced to neighbors.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:HW-S/ADSB-ID</code>, <code>A38:HW-S/ADSB-ID#2</code>, <code>A38:HW/ADS-B, Remote ID</code>, <code>CWE:CWE-345</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_1.0</code>

### Broadcast type · Source classification

<code>broadcast_type</code> · Information announced to nearby receivers

| Allowed value | Source records |
|---|---|
| <code>ads_b</code> | <code>A38:HW-S/ADSB-ID</code> |
| <code>remote_id</code> | <code>A38:HW-S/ADSB-ID</code> |

### Medium · <code>fixed</code>

<code>medium</code> · Signal medium carrying the information

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>SPARTA:SD-0.0_2.0_8.0_1.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Source authentication · Modeling choice

<code>source_authentication</code> · Whether the recipient verifies the sender

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>A38:HW-S/ADSB-ID</code>, <code>A38:HW-S/ADSB-ID#2</code>, <code>CWE:CWE-345</code> |
| <code>present</code> | <code>A38:HW-S/ADSB-ID</code>, <code>A38:HW-S/ADSB-ID#2</code>, <code>CWE:CWE-345</code> |

<a id="f-exchange-industrial-message"></a>

## Industrial message

<code>F.exchange.industrial_message</code> · Function level

Industrial protocol data → Control instruction or process report

A directed exchange. Choose the flow by its content and set the path and medium separately.

Industrial message → Control instruction or process report. Actuator command → Instruction delivered to a physical actuator.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · <code>D3FEND:OTAbortCommand</code>, <code>D3FEND:OTAlarmMessage</code>, <code>D3FEND:OTChangeControlProgramCommand</code>, <code>D3FEND:OTChangeDataCommand</code>, <code>D3FEND:OTConnectionCommand</code>, <code>D3FEND:OTControlCommand</code>, <code>D3FEND:OTCreateDataCommand</code>, <code>D3FEND:OTCreateNewControlProgramCommand</code>, <code>D3FEND:OTDebugCommand</code>, <code>D3FEND:OTDeleteControlProgramCommand</code>, <code>D3FEND:OTDeleteDataCommand</code>, <code>D3FEND:OTDeviceConfigurationCommand</code>, <code>D3FEND:OTDeviceDescriptionMessage</code>, <code>D3FEND:OTDeviceFirmwareCommand</code>, <code>D3FEND:OTDeviceIdentificationMessage</code>, <code>D3FEND:OTDeviceManagementMessage</code>, <code>D3FEND:OTDiagnosticsMessage</code>, <code>D3FEND:OTDisconnectRemoteConnectionCommand</code>, <code>D3FEND:OTDownloadControlProgramCommand</code>, <code>D3FEND:OTErrorMessage</code>, <code>D3FEND:OTEstablishRemoteConnectionCommand</code>, <code>D3FEND:OTExceptionMessage</code>, <code>D3FEND:OTModifyControlProgramCommand</code>, <code>D3FEND:OTModifyDeviceConfigurationCommand</code>, <code>D3FEND:OTModifyDeviceOperatingModeCommand</code>, <code>D3FEND:OTNetworkManagementCommand</code>, <code>D3FEND:OTPauseCommand</code>, <code>D3FEND:OTProcessDataCommand</code>, <code>D3FEND:OTProgramModeCommand</code>, <code>D3FEND:OTProprietaryMessage</code>, <code>D3FEND:OTProtocolMessage</code>, <code>D3FEND:OTReadCommand</code>, <code>D3FEND:OTReadDeviceConfigurationCommand</code>, <code>D3FEND:OTReadFileCommand</code>, <code>D3FEND:OTReadTimeCommand</code>, <code>D3FEND:OTReadValueCommand</code>, <code>D3FEND:OTRemoteModeCommand</code>, <code>D3FEND:OTRunCommand</code>, <code>D3FEND:OTSecurityCommand</code>, <code>D3FEND:OTSetTimeCommand</code>, <code>D3FEND:OTStopCommand</code>, <code>D3FEND:OTSynchronizeTimeCommand</code>, <code>D3FEND:OTTestCommand</code>, <code>D3FEND:OTTimeCommand</code>, <code>D3FEND:OTTransportConfigurationCommand</code>, <code>D3FEND:OTWriteCommand</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>ATTACK:M0801</code>, <code>ATTACK:T0800</code>, <code>ATTACK:T0806</code>, <code>ATTACK:T0814</code>, <code>ATTACK:T0836</code>, <code>ATTACK:T0858</code>, <code>ATTACK:T1692.002</code>, <code>CWE:CWE-345</code>, <code>CWE:CWE-770</code>, <code>CWE:CWE-862</code>, <code>D3FEND:OTAbortCommand</code>, <code>D3FEND:OTAlarmMessage</code>, <code>D3FEND:OTChangeControlProgramCommand</code>, <code>D3FEND:OTChangeDataCommand</code>, <code>D3FEND:OTConnectionCommand</code>, <code>D3FEND:OTControlCommand</code>, <code>D3FEND:OTCreateDataCommand</code>, <code>D3FEND:OTCreateNewControlProgramCommand</code>, <code>D3FEND:OTDebugCommand</code>, <code>D3FEND:OTDeleteControlProgramCommand</code>, <code>D3FEND:OTDeleteDataCommand</code>, <code>D3FEND:OTDeviceConfigurationCommand</code>, <code>D3FEND:OTDeviceDescriptionMessage</code>, <code>D3FEND:OTDeviceFirmwareCommand</code>, <code>D3FEND:OTDeviceIdentificationMessage</code>, <code>D3FEND:OTDeviceManagementMessage</code>, <code>D3FEND:OTDiagnosticsMessage</code>, <code>D3FEND:OTDisconnectRemoteConnectionCommand</code>, <code>D3FEND:OTDownloadControlProgramCommand</code>, <code>D3FEND:OTErrorMessage</code>, <code>D3FEND:OTEstablishRemoteConnectionCommand</code>, <code>D3FEND:OTExceptionMessage</code>, <code>D3FEND:OTModifyControlProgramCommand</code>, <code>D3FEND:OTModifyDeviceConfigurationCommand</code>, <code>D3FEND:OTModifyDeviceOperatingModeCommand</code>, <code>D3FEND:OTNetworkManagementCommand</code>, <code>D3FEND:OTPauseCommand</code>, <code>D3FEND:OTProcessDataCommand</code>, <code>D3FEND:OTProgramModeCommand</code>, <code>D3FEND:OTProprietaryMessage</code>, <code>D3FEND:OTProtocolMessage</code>, <code>D3FEND:OTReadCommand</code>, <code>D3FEND:OTReadDeviceConfigurationCommand</code>, <code>D3FEND:OTReadFileCommand</code>, <code>D3FEND:OTReadTimeCommand</code>, <code>D3FEND:OTReadValueCommand</code>, <code>D3FEND:OTRemoteModeCommand</code>, <code>D3FEND:OTRunCommand</code>, <code>D3FEND:OTSecurityCommand</code>, <code>D3FEND:OTSetTimeCommand</code>, <code>D3FEND:OTStopCommand</code>, <code>D3FEND:OTSynchronizeTimeCommand</code>, <code>D3FEND:OTTestCommand</code>, <code>D3FEND:OTTimeCommand</code>, <code>D3FEND:OTTransportConfigurationCommand</code>, <code>D3FEND:OTWriteCommand</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:WiredLink</code>, <code>ESTM:EST000104</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_1.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code>

### Authorization · Source classification

<code>authorization</code> · Whether permission for this operation is checked

| Allowed value | Source records |
|---|---|
| <code>enforced</code> | <code>ATTACK:M0801</code>, <code>ATTACK:T0800</code>, <code>ATTACK:T0836</code>, <code>ATTACK:T0858</code>, <code>CWE:CWE-862</code> |
| <code>not_enforced</code> | <code>ATTACK:M0801</code>, <code>ATTACK:T0800</code>, <code>ATTACK:T0836</code>, <code>ATTACK:T0858</code>, <code>CWE:CWE-862</code> |

### Bus protocol · Source classification

<code>bus_protocol</code> · Protocol used on the local bus

| Allowed value | Source records |
|---|---|
| <code>controller_area_network</code> | <code>SPARTA:SD-0.0_1.0_6.0_5.0</code> |
| <code>ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_7.0</code> |
| <code>inter_integrated_circuit</code> | <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>mil_std_1553</code> | <code>SPARTA:SD-0.0_1.0_6.0_4.0</code> |
| <code>rs_422_rs_485</code> | <code>SPARTA:SD-0.0_1.0_6.0_11.0</code> |
| <code>serial_peripheral_interface</code> | <code>SPARTA:SD-0.0_1.0_6.0_10.0</code> |
| <code>spacefibre</code> | <code>SPARTA:SD-0.0_1.0_6.0_6.0</code> |
| <code>spacewire</code> | <code>SPARTA:SD-0.0_1.0_6.0_3.0</code> |
| <code>time_triggered_ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_8.0</code> |

### Channel allocation · Source classification

<code>channel_allocation</code> · How communication channels are assigned

| Allowed value | Source records |
|---|---|
| <code>dedicated</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Confidentiality · Source classification

<code>confidentiality</code> · How message contents are protected against disclosure

| Allowed value | Source records |
|---|---|
| <code>encrypted</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>SPARTA:EXF-0003</code> |
| <code>plaintext</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>SPARTA:EXF-0003</code> |

### Delivery · Source classification

<code>delivery</code> · How traffic reaches the recipient

| Allowed value | Source records |
|---|---|
| <code>ipc</code> | <code>D3FEND:AnonymousPipe</code>, <code>D3FEND:InterprocessCommunication</code>, <code>D3FEND:NamedPipe</code>, <code>D3FEND:Pipe</code> |
| <code>network</code> | <code>A38:4.2.4</code>, <code>D3FEND:AdministrativeNetworkTraffic</code>, <code>D3FEND:ApplicationLayerLink</code>, <code>D3FEND:DHCPNetworkTraffic</code>, <code>D3FEND:DNSNetworkTraffic</code>, <code>D3FEND:DataLinkLink</code>, <code>D3FEND:FileTransferNetworkTraffic</code>, <code>D3FEND:IPCNetworkTraffic</code>, <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InboundNetworkTraffic</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:InternetNetwork</code>, <code>D3FEND:InternetNetworkTraffic</code>, <code>D3FEND:IntranetAdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code>, <code>D3FEND:IntranetMulticastNetworkTraffic</code>, <code>D3FEND:IntranetNetwork</code>, <code>D3FEND:IntranetNetworkTraffic</code>, <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code>, <code>D3FEND:LocalAreaNetwork</code>, <code>D3FEND:LocalAreaNetworkTraffic</code>, <code>D3FEND:LogicalLink</code>, <code>D3FEND:MailNetworkTraffic</code>, <code>D3FEND:Network</code>, <code>D3FEND:NetworkAudioStreamingResource</code>, <code>D3FEND:NetworkAudioVisualStreamingResource</code>, <code>D3FEND:NetworkLink</code>, <code>D3FEND:NetworkMediaStreamingResource</code>, <code>D3FEND:NetworkMultimediaStreamingResource</code>, <code>D3FEND:NetworkTraffic</code>, <code>D3FEND:NetworkVideoStreamingResource</code>, <code>D3FEND:OTNetwork</code>, <code>D3FEND:OTNetworkTraffic</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:OutboundNetworkTraffic</code>, <code>D3FEND:PhysicalLink</code>, <code>D3FEND:RPCNetworkTraffic</code>, <code>D3FEND:TFTPNetworkTraffic</code>, <code>D3FEND:TransportLink</code>, <code>D3FEND:WebNetworkTraffic</code>, <code>D3FEND:WideAreaNetwork</code>, <code>D3FEND:WiredLink</code>, <code>D3FEND:WirelessLink</code> |

### Industrial operation · Source classification

<code>industrial_operation</code> · Industrial process operation being requested

| Allowed value | Source records |
|---|---|
| <code>abort</code> | <code>D3FEND:OTAbortCommand</code> |
| <code>alarm</code> | <code>D3FEND:OTAlarmMessage</code> |
| <code>change_control_program</code> | <code>D3FEND:OTChangeControlProgramCommand</code> |
| <code>change_data</code> | <code>D3FEND:OTChangeDataCommand</code> |
| <code>connection</code> | <code>D3FEND:OTConnectionCommand</code> |
| <code>control</code> | <code>D3FEND:OTControlCommand</code> |
| <code>create_data</code> | <code>D3FEND:OTCreateDataCommand</code> |
| <code>create_new_control_program</code> | <code>D3FEND:OTCreateNewControlProgramCommand</code> |
| <code>debug</code> | <code>D3FEND:OTDebugCommand</code> |
| <code>delete_control_program</code> | <code>D3FEND:OTDeleteControlProgramCommand</code> |
| <code>delete_data</code> | <code>D3FEND:OTDeleteDataCommand</code> |
| <code>device_configuration</code> | <code>D3FEND:OTDeviceConfigurationCommand</code> |
| <code>device_description</code> | <code>D3FEND:OTDeviceDescriptionMessage</code> |
| <code>device_firmware</code> | <code>D3FEND:OTDeviceFirmwareCommand</code> |
| <code>device_identification</code> | <code>D3FEND:OTDeviceIdentificationMessage</code> |
| <code>device_management</code> | <code>D3FEND:OTDeviceManagementMessage</code> |
| <code>diagnostics</code> | <code>D3FEND:OTDiagnosticsMessage</code> |
| <code>disconnect_remote_connection</code> | <code>D3FEND:OTDisconnectRemoteConnectionCommand</code> |
| <code>download_control_program</code> | <code>D3FEND:OTDownloadControlProgramCommand</code> |
| <code>error</code> | <code>D3FEND:OTErrorMessage</code> |
| <code>establish_remote_connection</code> | <code>D3FEND:OTEstablishRemoteConnectionCommand</code> |
| <code>exception</code> | <code>D3FEND:OTExceptionMessage</code> |
| <code>modify_control_program</code> | <code>D3FEND:OTModifyControlProgramCommand</code> |
| <code>modify_device_configuration</code> | <code>D3FEND:OTModifyDeviceConfigurationCommand</code> |
| <code>modify_device_operating_mode</code> | <code>D3FEND:OTModifyDeviceOperatingModeCommand</code> |
| <code>network_management</code> | <code>D3FEND:OTNetworkManagementCommand</code> |
| <code>pause</code> | <code>D3FEND:OTPauseCommand</code> |
| <code>process_data</code> | <code>D3FEND:OTProcessDataCommand</code> |
| <code>program_mode</code> | <code>D3FEND:OTProgramModeCommand</code> |
| <code>proprietary</code> | <code>D3FEND:OTProprietaryMessage</code> |
| <code>protocol</code> | <code>D3FEND:OTProtocolMessage</code> |
| <code>read</code> | <code>D3FEND:OTReadCommand</code> |
| <code>read_device_configuration</code> | <code>D3FEND:OTReadDeviceConfigurationCommand</code> |
| <code>read_file</code> | <code>D3FEND:OTReadFileCommand</code> |
| <code>read_time</code> | <code>D3FEND:OTReadTimeCommand</code> |
| <code>read_value</code> | <code>D3FEND:OTReadValueCommand</code> |
| <code>remote_mode</code> | <code>D3FEND:OTRemoteModeCommand</code> |
| <code>run</code> | <code>D3FEND:OTRunCommand</code> |
| <code>security</code> | <code>D3FEND:OTSecurityCommand</code> |
| <code>set_time</code> | <code>D3FEND:OTSetTimeCommand</code> |
| <code>stop</code> | <code>D3FEND:OTStopCommand</code> |
| <code>synchronize_time</code> | <code>D3FEND:OTSynchronizeTimeCommand</code> |
| <code>test</code> | <code>D3FEND:OTTestCommand</code> |
| <code>time</code> | <code>D3FEND:OTTimeCommand</code> |
| <code>transport_configuration</code> | <code>D3FEND:OTTransportConfigurationCommand</code> |
| <code>write</code> | <code>D3FEND:OTWriteCommand</code> |

### Link medium · Modeling choice

<code>link_medium</code> · Whether a physical link uses a wire or a wireless path

| Allowed value | Source records |
|---|---|
| <code>wired</code> | <code>D3FEND:WiredLink</code> |
| <code>wireless</code> | <code>D3FEND:WirelessLink</code> |

### Management frame protection · Source classification

<code>management_frame_protection</code> · Whether wireless management frames are protected

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-D</code> |
| <code>enabled</code> | <code>A38:NL-D</code> |

### Medium · Modeling choice

<code>medium</code> · Signal medium carrying the information

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>SPARTA:SD-0.0_2.0_8.0_1.0</code> |
| <code>electrical</code> | <code>D3FEND:ElectricalSignal</code> |
| <code>optical</code> | <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code> |

### Message freshness · Modeling choice

<code>message_freshness</code> · How stale or repeated messages are detected

| Allowed value | Source records |
|---|---|
| <code>not_checked</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |
| <code>verified</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |

### Path · Modeling choice

<code>path</code> · Direction or segment of the communication path

| Allowed value | Source records |
|---|---|
| <code>bus_transfer</code> | <code>D3FEND:BusMessage</code>, <code>D3FEND:BusNetwork</code>, <code>D3FEND:BusNetworkFrame</code>, <code>D3FEND:BusNetworkTraffic</code>, <code>SPARTA:SD-0.0_1.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>crosslink</code> | <code>SPARTA:SD-0.0_2.0_8.0</code>, <code>SPARTA:SD-0.0_3.0_9.0</code> |
| <code>downlink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Telemetry Downlink Gateway</code>, <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> |
| <code>uplink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Command Uplink Gateway</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Radio network · Source classification

<code>radio_network</code> · Wireless network technology in use

| Allowed value | Source records |
|---|---|
| <code>cellular</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |
| <code>wifi</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Rate limiting · Source classification

<code>rate_limiting</code> · Whether the request rate is limited

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T0806</code>, <code>ATTACK:T0814</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |
| <code>enabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T0806</code>, <code>ATTACK:T0814</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |

### Source authentication · Modeling choice

<code>source_authentication</code> · Whether the recipient verifies the sender

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>ATTACK:T1692.002</code>, <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code>, <code>ESTM:EST000104</code> |
| <code>present</code> | <code>ATTACK:T1692.002</code>, <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code>, <code>ESTM:EST000104</code> |

<a id="f-exchange-maintenance-request"></a>

## Maintenance request

<code>F.exchange.maintenance_request</code> · Function level

Maintenance operation and parameters → Request to service or modify a component

A directed exchange. Choose the flow by its content and set the path and medium separately.

Maintenance request → Request to service or modify a component. Parameter file → Parameter values available to a component.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:WiredLink</code>, <code>SPARTA:EX-0012</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_1.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code>

### Bus protocol · Source classification

<code>bus_protocol</code> · Protocol used on the local bus

| Allowed value | Source records |
|---|---|
| <code>controller_area_network</code> | <code>SPARTA:SD-0.0_1.0_6.0_5.0</code> |
| <code>ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_7.0</code> |
| <code>inter_integrated_circuit</code> | <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>mil_std_1553</code> | <code>SPARTA:SD-0.0_1.0_6.0_4.0</code> |
| <code>rs_422_rs_485</code> | <code>SPARTA:SD-0.0_1.0_6.0_11.0</code> |
| <code>serial_peripheral_interface</code> | <code>SPARTA:SD-0.0_1.0_6.0_10.0</code> |
| <code>spacefibre</code> | <code>SPARTA:SD-0.0_1.0_6.0_6.0</code> |
| <code>spacewire</code> | <code>SPARTA:SD-0.0_1.0_6.0_3.0</code> |
| <code>time_triggered_ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_8.0</code> |

### Channel allocation · Source classification

<code>channel_allocation</code> · How communication channels are assigned

| Allowed value | Source records |
|---|---|
| <code>dedicated</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Confidentiality · Source classification

<code>confidentiality</code> · How message contents are protected against disclosure

| Allowed value | Source records |
|---|---|
| <code>encrypted</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>SPARTA:EXF-0003</code> |
| <code>plaintext</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>SPARTA:EXF-0003</code> |

### Delivery · Source classification

<code>delivery</code> · How traffic reaches the recipient

| Allowed value | Source records |
|---|---|
| <code>ipc</code> | <code>D3FEND:AnonymousPipe</code>, <code>D3FEND:InterprocessCommunication</code>, <code>D3FEND:NamedPipe</code>, <code>D3FEND:Pipe</code> |
| <code>network</code> | <code>A38:4.2.4</code>, <code>D3FEND:AdministrativeNetworkTraffic</code>, <code>D3FEND:ApplicationLayerLink</code>, <code>D3FEND:DHCPNetworkTraffic</code>, <code>D3FEND:DNSNetworkTraffic</code>, <code>D3FEND:DataLinkLink</code>, <code>D3FEND:FileTransferNetworkTraffic</code>, <code>D3FEND:IPCNetworkTraffic</code>, <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InboundNetworkTraffic</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:InternetNetwork</code>, <code>D3FEND:InternetNetworkTraffic</code>, <code>D3FEND:IntranetAdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code>, <code>D3FEND:IntranetMulticastNetworkTraffic</code>, <code>D3FEND:IntranetNetwork</code>, <code>D3FEND:IntranetNetworkTraffic</code>, <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code>, <code>D3FEND:LocalAreaNetwork</code>, <code>D3FEND:LocalAreaNetworkTraffic</code>, <code>D3FEND:LogicalLink</code>, <code>D3FEND:MailNetworkTraffic</code>, <code>D3FEND:Network</code>, <code>D3FEND:NetworkAudioStreamingResource</code>, <code>D3FEND:NetworkAudioVisualStreamingResource</code>, <code>D3FEND:NetworkLink</code>, <code>D3FEND:NetworkMediaStreamingResource</code>, <code>D3FEND:NetworkMultimediaStreamingResource</code>, <code>D3FEND:NetworkTraffic</code>, <code>D3FEND:NetworkVideoStreamingResource</code>, <code>D3FEND:OTNetwork</code>, <code>D3FEND:OTNetworkTraffic</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:OutboundNetworkTraffic</code>, <code>D3FEND:PhysicalLink</code>, <code>D3FEND:RPCNetworkTraffic</code>, <code>D3FEND:TFTPNetworkTraffic</code>, <code>D3FEND:TransportLink</code>, <code>D3FEND:WebNetworkTraffic</code>, <code>D3FEND:WideAreaNetwork</code>, <code>D3FEND:WiredLink</code>, <code>D3FEND:WirelessLink</code> |

### Link medium · Modeling choice

<code>link_medium</code> · Whether a physical link uses a wire or a wireless path

| Allowed value | Source records |
|---|---|
| <code>wired</code> | <code>D3FEND:WiredLink</code> |
| <code>wireless</code> | <code>D3FEND:WirelessLink</code> |

### Management frame protection · Source classification

<code>management_frame_protection</code> · Whether wireless management frames are protected

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-D</code> |
| <code>enabled</code> | <code>A38:NL-D</code> |

### Medium · Modeling choice

<code>medium</code> · Signal medium carrying the information

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>SPARTA:SD-0.0_2.0_8.0_1.0</code> |
| <code>electrical</code> | <code>D3FEND:ElectricalSignal</code> |
| <code>optical</code> | <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code> |

### Message freshness · Modeling choice

<code>message_freshness</code> · How stale or repeated messages are detected

| Allowed value | Source records |
|---|---|
| <code>not_checked</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |
| <code>verified</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |

### Operation · Modeling choice

<code>operation</code> · Action requested by the sender

| Allowed value | Source records |
|---|---|
| <code>other</code> | <code>SPARTA:EX-0012</code> |
| <code>parameter_write</code> | <code>SPARTA:EX-0012</code> |

### Path · Modeling choice

<code>path</code> · Direction or segment of the communication path

| Allowed value | Source records |
|---|---|
| <code>bus_transfer</code> | <code>D3FEND:BusMessage</code>, <code>D3FEND:BusNetwork</code>, <code>D3FEND:BusNetworkFrame</code>, <code>D3FEND:BusNetworkTraffic</code>, <code>SPARTA:SD-0.0_1.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>crosslink</code> | <code>SPARTA:SD-0.0_2.0_8.0</code>, <code>SPARTA:SD-0.0_3.0_9.0</code> |
| <code>uplink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Command Uplink Gateway</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Radio network · Source classification

<code>radio_network</code> · Wireless network technology in use

| Allowed value | Source records |
|---|---|
| <code>cellular</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |
| <code>wifi</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Rate limiting · Source classification

<code>rate_limiting</code> · Whether the request rate is limited

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |
| <code>enabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |

### Source authentication · Modeling choice

<code>source_authentication</code> · Whether the recipient verifies the sender

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |
| <code>present</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |

<a id="f-exchange-management-request"></a>

## Management request

<code>F.exchange.management_request</code> · Function level

Resource identifier and administrative operation → Request to manage a resource

A directed exchange. Choose the flow by its content and set the path and medium separately.

A management request operates on a resource. Use Control command for an instruction to the vehicle.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:SW-BD</code>, <code>ATTACK:M0801</code>, <code>ATTACK:T0816</code>, <code>ATTACK:T0858</code>, <code>ATTACK:T1489</code>, <code>ATTACK:T1578.002</code>, <code>ATTACK:T1578.003</code>, <code>ATTACK:T1578.004</code>, <code>CWE:CWE-862</code>, <code>D3FEND:Host</code>, <code>D3FEND:OTDeviceManagementMessage</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:WiredLink</code>, <code>SPARTA:DE-0003</code>, <code>SPARTA:DE-0003.01</code>, <code>SPARTA:DE-0003.02</code>, <code>SPARTA:DE-0003.03</code>, <code>SPARTA:DE-0003.04</code>, <code>SPARTA:DE-0003.05</code>, <code>SPARTA:DE-0003.06</code>, <code>SPARTA:DE-0003.07</code>, <code>SPARTA:DE-0003.09</code>, <code>SPARTA:DE-0003.11</code>, <code>SPARTA:EX-0012</code>, <code>SPARTA:EX-0012.01</code>, <code>SPARTA:EX-0012.02</code>, <code>SPARTA:EX-0012.03</code>, <code>SPARTA:EX-0012.04</code>, <code>SPARTA:EX-0012.05</code>, <code>SPARTA:EX-0012.06</code>, <code>SPARTA:EX-0012.11</code>, <code>SPARTA:EX-0012.12</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_1.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code>

### Authorization · Source classification

<code>authorization</code> · Whether permission for this operation is checked

| Allowed value | Source records |
|---|---|
| <code>enforced</code> | <code>ATTACK:M0801</code>, <code>ATTACK:T0858</code>, <code>ATTACK:T1578.002</code>, <code>CWE:CWE-862</code>, <code>SPARTA:DE-0003</code>, <code>SPARTA:EX-0012</code> |
| <code>not_enforced</code> | <code>ATTACK:M0801</code>, <code>ATTACK:T0858</code>, <code>ATTACK:T1578.002</code>, <code>CWE:CWE-862</code>, <code>SPARTA:DE-0003</code>, <code>SPARTA:EX-0012</code> |

### Bus protocol · Source classification

<code>bus_protocol</code> · Protocol used on the local bus

| Allowed value | Source records |
|---|---|
| <code>controller_area_network</code> | <code>SPARTA:SD-0.0_1.0_6.0_5.0</code> |
| <code>ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_7.0</code> |
| <code>inter_integrated_circuit</code> | <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>mil_std_1553</code> | <code>SPARTA:SD-0.0_1.0_6.0_4.0</code> |
| <code>rs_422_rs_485</code> | <code>SPARTA:SD-0.0_1.0_6.0_11.0</code> |
| <code>serial_peripheral_interface</code> | <code>SPARTA:SD-0.0_1.0_6.0_10.0</code> |
| <code>spacefibre</code> | <code>SPARTA:SD-0.0_1.0_6.0_6.0</code> |
| <code>spacewire</code> | <code>SPARTA:SD-0.0_1.0_6.0_3.0</code> |
| <code>time_triggered_ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_8.0</code> |

### Channel allocation · Source classification

<code>channel_allocation</code> · How communication channels are assigned

| Allowed value | Source records |
|---|---|
| <code>dedicated</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Confidentiality · Source classification

<code>confidentiality</code> · How message contents are protected against disclosure

| Allowed value | Source records |
|---|---|
| <code>encrypted</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>SPARTA:EXF-0003</code> |
| <code>plaintext</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>SPARTA:EXF-0003</code> |

### Delivery · Source classification

<code>delivery</code> · How traffic reaches the recipient

| Allowed value | Source records |
|---|---|
| <code>ipc</code> | <code>D3FEND:AnonymousPipe</code>, <code>D3FEND:InterprocessCommunication</code>, <code>D3FEND:NamedPipe</code>, <code>D3FEND:Pipe</code> |
| <code>network</code> | <code>A38:4.2.4</code>, <code>D3FEND:AdministrativeNetworkTraffic</code>, <code>D3FEND:ApplicationLayerLink</code>, <code>D3FEND:DHCPNetworkTraffic</code>, <code>D3FEND:DNSNetworkTraffic</code>, <code>D3FEND:DataLinkLink</code>, <code>D3FEND:FileTransferNetworkTraffic</code>, <code>D3FEND:IPCNetworkTraffic</code>, <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InboundNetworkTraffic</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:InternetNetwork</code>, <code>D3FEND:InternetNetworkTraffic</code>, <code>D3FEND:IntranetAdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code>, <code>D3FEND:IntranetMulticastNetworkTraffic</code>, <code>D3FEND:IntranetNetwork</code>, <code>D3FEND:IntranetNetworkTraffic</code>, <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code>, <code>D3FEND:LocalAreaNetwork</code>, <code>D3FEND:LocalAreaNetworkTraffic</code>, <code>D3FEND:LogicalLink</code>, <code>D3FEND:MailNetworkTraffic</code>, <code>D3FEND:Network</code>, <code>D3FEND:NetworkAudioStreamingResource</code>, <code>D3FEND:NetworkAudioVisualStreamingResource</code>, <code>D3FEND:NetworkLink</code>, <code>D3FEND:NetworkMediaStreamingResource</code>, <code>D3FEND:NetworkMultimediaStreamingResource</code>, <code>D3FEND:NetworkTraffic</code>, <code>D3FEND:NetworkVideoStreamingResource</code>, <code>D3FEND:OTNetwork</code>, <code>D3FEND:OTNetworkTraffic</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:OutboundNetworkTraffic</code>, <code>D3FEND:PhysicalLink</code>, <code>D3FEND:RPCNetworkTraffic</code>, <code>D3FEND:TFTPNetworkTraffic</code>, <code>D3FEND:TransportLink</code>, <code>D3FEND:WebNetworkTraffic</code>, <code>D3FEND:WideAreaNetwork</code>, <code>D3FEND:WiredLink</code>, <code>D3FEND:WirelessLink</code> |

### Link medium · Modeling choice

<code>link_medium</code> · Whether a physical link uses a wire or a wireless path

| Allowed value | Source records |
|---|---|
| <code>wired</code> | <code>D3FEND:WiredLink</code> |
| <code>wireless</code> | <code>D3FEND:WirelessLink</code> |

### Managed resource · Source classification

<code>managed_resource</code> · Resource affected by the management operation

| Allowed value | Source records |
|---|---|
| <code>accepted_command_counter</code> | <code>SPARTA:DE-0003.01</code> |
| <code>cloud_instance</code> | <code>ATTACK:T1578.002</code>, <code>ATTACK:T1578.003</code>, <code>ATTACK:T1578.004</code> |
| <code>controller_state</code> | <code>ATTACK:T0816</code>, <code>ATTACK:T1489</code> |
| <code>cryptographic_mode</code> | <code>SPARTA:DE-0003.07</code> |
| <code>downlink_mode</code> | <code>SPARTA:DE-0003.06</code> |
| <code>memory_region</code> | <code>SPARTA:EX-0012.03</code> |
| <code>payload_product</code> | <code>SPARTA:EX-0012.06</code> |
| <code>processor_register</code> | <code>SPARTA:EX-0012.01</code> |
| <code>receiver_enable</code> | <code>SPARTA:DE-0003.03</code> |
| <code>receiver_lock</code> | <code>SPARTA:DE-0003.05</code> |
| <code>receiver_signal_strength</code> | <code>SPARTA:DE-0003.04</code> |
| <code>rejected_command_counter</code> | <code>SPARTA:DE-0003.02</code> |
| <code>routing_table</code> | <code>SPARTA:EX-0012.02</code> |
| <code>scheduled_workload</code> | <code>A38:SW-BD</code> |
| <code>scheduling_policy</code> | <code>SPARTA:EX-0012.05</code> |
| <code>service_state</code> | <code>ATTACK:T0816</code>, <code>ATTACK:T1489</code> |
| <code>subscription_table</code> | <code>SPARTA:EX-0012.04</code> |
| <code>system_clock</code> | <code>SPARTA:DE-0003.09</code>, <code>SPARTA:EX-0012.12</code> |
| <code>watchdog_timeout</code> | <code>SPARTA:DE-0003.11</code>, <code>SPARTA:EX-0012.11</code> |

### Management frame protection · Source classification

<code>management_frame_protection</code> · Whether wireless management frames are protected

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-D</code> |
| <code>enabled</code> | <code>A38:NL-D</code> |

### Medium · Modeling choice

<code>medium</code> · Signal medium carrying the information

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>SPARTA:SD-0.0_2.0_8.0_1.0</code> |
| <code>electrical</code> | <code>D3FEND:ElectricalSignal</code> |
| <code>optical</code> | <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code> |

### Message freshness · Modeling choice

<code>message_freshness</code> · How stale or repeated messages are detected

| Allowed value | Source records |
|---|---|
| <code>not_checked</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |
| <code>verified</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |

### Operation · Modeling choice

<code>operation</code> · Action requested by the sender

| Allowed value | Source records |
|---|---|
| <code>create</code> | <code>ATTACK:T1578.002</code> |
| <code>delete</code> | <code>ATTACK:T1578.003</code> |
| <code>read_value</code> | <code>SPARTA:DE-0003</code>, <code>SPARTA:EX-0012</code> |
| <code>restart</code> | <code>ATTACK:T0816</code>, <code>ATTACK:T1489</code> |
| <code>restore</code> | <code>ATTACK:T1578.004</code> |
| <code>schedule</code> | <code>A38:SW-BD</code> |
| <code>set_value</code> | <code>SPARTA:DE-0003</code>, <code>SPARTA:EX-0012</code> |
| <code>shutdown</code> | <code>ATTACK:T0816</code>, <code>ATTACK:T1489</code> |
| <code>stop</code> | <code>ATTACK:T0816</code>, <code>ATTACK:T1489</code> |

### Path · Modeling choice

<code>path</code> · Direction or segment of the communication path

| Allowed value | Source records |
|---|---|
| <code>bus_transfer</code> | <code>D3FEND:BusMessage</code>, <code>D3FEND:BusNetwork</code>, <code>D3FEND:BusNetworkFrame</code>, <code>D3FEND:BusNetworkTraffic</code>, <code>SPARTA:SD-0.0_1.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>crosslink</code> | <code>SPARTA:SD-0.0_2.0_8.0</code>, <code>SPARTA:SD-0.0_3.0_9.0</code> |
| <code>downlink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Telemetry Downlink Gateway</code>, <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> |
| <code>uplink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Command Uplink Gateway</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Radio network · Source classification

<code>radio_network</code> · Wireless network technology in use

| Allowed value | Source records |
|---|---|
| <code>cellular</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |
| <code>wifi</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Rate limiting · Source classification

<code>rate_limiting</code> · Whether the request rate is limited

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |
| <code>enabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |

### Source authentication · Modeling choice

<code>source_authentication</code> · Whether the recipient verifies the sender

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |
| <code>present</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |

<a id="f-exchange-mission-data"></a>

## Mission data

<code>F.exchange.mission_data</code> · Function level

Mission observations or products → Mission information delivered to a consumer

A directed exchange. Choose the flow by its content and set the path and medium separately.

Mission data → Mission information delivered to a consumer. Data release → Data sent to a recipient.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:External Connectivity Services/Mission Partner Integration</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:WiredLink</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_1.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code>

### Bus protocol · Source classification

<code>bus_protocol</code> · Protocol used on the local bus

| Allowed value | Source records |
|---|---|
| <code>controller_area_network</code> | <code>SPARTA:SD-0.0_1.0_6.0_5.0</code> |
| <code>ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_7.0</code> |
| <code>inter_integrated_circuit</code> | <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>mil_std_1553</code> | <code>SPARTA:SD-0.0_1.0_6.0_4.0</code> |
| <code>rs_422_rs_485</code> | <code>SPARTA:SD-0.0_1.0_6.0_11.0</code> |
| <code>serial_peripheral_interface</code> | <code>SPARTA:SD-0.0_1.0_6.0_10.0</code> |
| <code>spacefibre</code> | <code>SPARTA:SD-0.0_1.0_6.0_6.0</code> |
| <code>spacewire</code> | <code>SPARTA:SD-0.0_1.0_6.0_3.0</code> |
| <code>time_triggered_ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_8.0</code> |

### Channel allocation · Source classification

<code>channel_allocation</code> · How communication channels are assigned

| Allowed value | Source records |
|---|---|
| <code>dedicated</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Confidentiality · Source classification

<code>confidentiality</code> · How message contents are protected against disclosure

| Allowed value | Source records |
|---|---|
| <code>encrypted</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>SPARTA:EXF-0003</code> |
| <code>plaintext</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>SPARTA:EXF-0003</code> |

### Delivery · Source classification

<code>delivery</code> · How traffic reaches the recipient

| Allowed value | Source records |
|---|---|
| <code>ipc</code> | <code>D3FEND:AnonymousPipe</code>, <code>D3FEND:InterprocessCommunication</code>, <code>D3FEND:NamedPipe</code>, <code>D3FEND:Pipe</code> |
| <code>network</code> | <code>A38:4.2.4</code>, <code>D3FEND:AdministrativeNetworkTraffic</code>, <code>D3FEND:ApplicationLayerLink</code>, <code>D3FEND:DHCPNetworkTraffic</code>, <code>D3FEND:DNSNetworkTraffic</code>, <code>D3FEND:DataLinkLink</code>, <code>D3FEND:FileTransferNetworkTraffic</code>, <code>D3FEND:IPCNetworkTraffic</code>, <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InboundNetworkTraffic</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:InternetNetwork</code>, <code>D3FEND:InternetNetworkTraffic</code>, <code>D3FEND:IntranetAdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code>, <code>D3FEND:IntranetMulticastNetworkTraffic</code>, <code>D3FEND:IntranetNetwork</code>, <code>D3FEND:IntranetNetworkTraffic</code>, <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code>, <code>D3FEND:LocalAreaNetwork</code>, <code>D3FEND:LocalAreaNetworkTraffic</code>, <code>D3FEND:LogicalLink</code>, <code>D3FEND:MailNetworkTraffic</code>, <code>D3FEND:Network</code>, <code>D3FEND:NetworkAudioStreamingResource</code>, <code>D3FEND:NetworkAudioVisualStreamingResource</code>, <code>D3FEND:NetworkLink</code>, <code>D3FEND:NetworkMediaStreamingResource</code>, <code>D3FEND:NetworkMultimediaStreamingResource</code>, <code>D3FEND:NetworkTraffic</code>, <code>D3FEND:NetworkVideoStreamingResource</code>, <code>D3FEND:OTNetwork</code>, <code>D3FEND:OTNetworkTraffic</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:OutboundNetworkTraffic</code>, <code>D3FEND:PhysicalLink</code>, <code>D3FEND:RPCNetworkTraffic</code>, <code>D3FEND:TFTPNetworkTraffic</code>, <code>D3FEND:TransportLink</code>, <code>D3FEND:WebNetworkTraffic</code>, <code>D3FEND:WideAreaNetwork</code>, <code>D3FEND:WiredLink</code>, <code>D3FEND:WirelessLink</code> |

### Link medium · Modeling choice

<code>link_medium</code> · Whether a physical link uses a wire or a wireless path

| Allowed value | Source records |
|---|---|
| <code>wired</code> | <code>D3FEND:WiredLink</code> |
| <code>wireless</code> | <code>D3FEND:WirelessLink</code> |

### Management frame protection · Source classification

<code>management_frame_protection</code> · Whether wireless management frames are protected

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-D</code> |
| <code>enabled</code> | <code>A38:NL-D</code> |

### Medium · Modeling choice

<code>medium</code> · Signal medium carrying the information

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>SPARTA:SD-0.0_2.0_8.0_1.0</code> |
| <code>electrical</code> | <code>D3FEND:ElectricalSignal</code> |
| <code>optical</code> | <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code> |

### Message freshness · Modeling choice

<code>message_freshness</code> · How stale or repeated messages are detected

| Allowed value | Source records |
|---|---|
| <code>not_checked</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |
| <code>verified</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |

### Path · Modeling choice

<code>path</code> · Direction or segment of the communication path

| Allowed value | Source records |
|---|---|
| <code>bus_transfer</code> | <code>D3FEND:BusMessage</code>, <code>D3FEND:BusNetwork</code>, <code>D3FEND:BusNetworkFrame</code>, <code>D3FEND:BusNetworkTraffic</code>, <code>SPARTA:SD-0.0_1.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>crosslink</code> | <code>SPARTA:SD-0.0_2.0_8.0</code>, <code>SPARTA:SD-0.0_3.0_9.0</code> |
| <code>downlink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Telemetry Downlink Gateway</code>, <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> |
| <code>uplink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Command Uplink Gateway</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Radio network · Source classification

<code>radio_network</code> · Wireless network technology in use

| Allowed value | Source records |
|---|---|
| <code>cellular</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |
| <code>wifi</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Rate limiting · Source classification

<code>rate_limiting</code> · Whether the request rate is limited

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |
| <code>enabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |

### Source authentication · Modeling choice

<code>source_authentication</code> · Whether the recipient verifies the sender

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |
| <code>present</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |

<a id="f-exchange-navigation-reference"></a>

## Navigation reference

<code>F.exchange.navigation_reference</code> · Function level

Positioning or timing information → Reference signal used for navigation

A directed exchange. Choose the flow by its content and set the path and medium separately.

Navigation reference → Reference signal used for navigation. Time synchronization → Timing data sent to a clock.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · <code>D3FEND:GNSSSignal</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:GNSSSignal</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_1.0</code>

### Medium · <code>fixed</code>

<code>medium</code> · Signal medium carrying the information

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>SPARTA:SD-0.0_2.0_8.0_1.0</code> |

### Navigation source · <code>fixed</code>

<code>navigation_source</code> · Reference used for navigation

| Allowed value | Source records |
|---|---|
| <code>GNSS</code> | <code>D3FEND:GNSSSignal</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="f-exchange-parameter-file"></a>

## Parameter file

<code>F.exchange.parameter_file</code> · Function level

Saved operating parameters → Parameter values available to a component

A directed exchange. Choose the flow by its content and set the path and medium separately.

This flow carries parameter values in a file. Use Configuration to show where those values persist.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:WiredLink</code>, <code>SPARTA:EX-0012</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_4.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_1.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code>

### Bus protocol · Source classification

<code>bus_protocol</code> · Protocol used on the local bus

| Allowed value | Source records |
|---|---|
| <code>controller_area_network</code> | <code>SPARTA:SD-0.0_1.0_6.0_5.0</code> |
| <code>ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_7.0</code> |
| <code>inter_integrated_circuit</code> | <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>mil_std_1553</code> | <code>SPARTA:SD-0.0_1.0_6.0_4.0</code> |
| <code>rs_422_rs_485</code> | <code>SPARTA:SD-0.0_1.0_6.0_11.0</code> |
| <code>serial_peripheral_interface</code> | <code>SPARTA:SD-0.0_1.0_6.0_10.0</code> |
| <code>spacefibre</code> | <code>SPARTA:SD-0.0_1.0_6.0_6.0</code> |
| <code>spacewire</code> | <code>SPARTA:SD-0.0_1.0_6.0_3.0</code> |
| <code>time_triggered_ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_8.0</code> |

### Channel allocation · Source classification

<code>channel_allocation</code> · How communication channels are assigned

| Allowed value | Source records |
|---|---|
| <code>dedicated</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Confidentiality · Source classification

<code>confidentiality</code> · How message contents are protected against disclosure

| Allowed value | Source records |
|---|---|
| <code>encrypted</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>SPARTA:EXF-0003</code> |
| <code>plaintext</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>SPARTA:EXF-0003</code> |

### Delivery · Source classification

<code>delivery</code> · How traffic reaches the recipient

| Allowed value | Source records |
|---|---|
| <code>ipc</code> | <code>D3FEND:AnonymousPipe</code>, <code>D3FEND:InterprocessCommunication</code>, <code>D3FEND:NamedPipe</code>, <code>D3FEND:Pipe</code> |
| <code>network</code> | <code>A38:4.2.4</code>, <code>D3FEND:AdministrativeNetworkTraffic</code>, <code>D3FEND:ApplicationLayerLink</code>, <code>D3FEND:DHCPNetworkTraffic</code>, <code>D3FEND:DNSNetworkTraffic</code>, <code>D3FEND:DataLinkLink</code>, <code>D3FEND:FileTransferNetworkTraffic</code>, <code>D3FEND:IPCNetworkTraffic</code>, <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InboundNetworkTraffic</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:InternetNetwork</code>, <code>D3FEND:InternetNetworkTraffic</code>, <code>D3FEND:IntranetAdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code>, <code>D3FEND:IntranetMulticastNetworkTraffic</code>, <code>D3FEND:IntranetNetwork</code>, <code>D3FEND:IntranetNetworkTraffic</code>, <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code>, <code>D3FEND:LocalAreaNetwork</code>, <code>D3FEND:LocalAreaNetworkTraffic</code>, <code>D3FEND:LogicalLink</code>, <code>D3FEND:MailNetworkTraffic</code>, <code>D3FEND:Network</code>, <code>D3FEND:NetworkAudioStreamingResource</code>, <code>D3FEND:NetworkAudioVisualStreamingResource</code>, <code>D3FEND:NetworkLink</code>, <code>D3FEND:NetworkMediaStreamingResource</code>, <code>D3FEND:NetworkMultimediaStreamingResource</code>, <code>D3FEND:NetworkTraffic</code>, <code>D3FEND:NetworkVideoStreamingResource</code>, <code>D3FEND:OTNetwork</code>, <code>D3FEND:OTNetworkTraffic</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:OutboundNetworkTraffic</code>, <code>D3FEND:PhysicalLink</code>, <code>D3FEND:RPCNetworkTraffic</code>, <code>D3FEND:TFTPNetworkTraffic</code>, <code>D3FEND:TransportLink</code>, <code>D3FEND:WebNetworkTraffic</code>, <code>D3FEND:WideAreaNetwork</code>, <code>D3FEND:WiredLink</code>, <code>D3FEND:WirelessLink</code> |

### Link medium · Modeling choice

<code>link_medium</code> · Whether a physical link uses a wire or a wireless path

| Allowed value | Source records |
|---|---|
| <code>wired</code> | <code>D3FEND:WiredLink</code> |
| <code>wireless</code> | <code>D3FEND:WirelessLink</code> |

### Management frame protection · Source classification

<code>management_frame_protection</code> · Whether wireless management frames are protected

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-D</code> |
| <code>enabled</code> | <code>A38:NL-D</code> |

### Medium · Modeling choice

<code>medium</code> · Signal medium carrying the information

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>SPARTA:SD-0.0_2.0_8.0_1.0</code> |
| <code>electrical</code> | <code>D3FEND:ElectricalSignal</code> |
| <code>optical</code> | <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code> |

### Message freshness · Modeling choice

<code>message_freshness</code> · How stale or repeated messages are detected

| Allowed value | Source records |
|---|---|
| <code>not_checked</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |
| <code>verified</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |

### Operation · Modeling choice

<code>operation</code> · Action requested by the sender

| Allowed value | Source records |
|---|---|
| <code>other</code> | <code>SPARTA:EX-0012</code> |
| <code>parameter_write</code> | <code>SPARTA:EX-0012</code> |

### Path · Modeling choice

<code>path</code> · Direction or segment of the communication path

| Allowed value | Source records |
|---|---|
| <code>bus_transfer</code> | <code>D3FEND:BusMessage</code>, <code>D3FEND:BusNetwork</code>, <code>D3FEND:BusNetworkFrame</code>, <code>D3FEND:BusNetworkTraffic</code>, <code>SPARTA:SD-0.0_1.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>crosslink</code> | <code>SPARTA:SD-0.0_2.0_8.0</code>, <code>SPARTA:SD-0.0_3.0_9.0</code> |
| <code>uplink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Command Uplink Gateway</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Radio network · Source classification

<code>radio_network</code> · Wireless network technology in use

| Allowed value | Source records |
|---|---|
| <code>cellular</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |
| <code>wifi</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Rate limiting · Source classification

<code>rate_limiting</code> · Whether the request rate is limited

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |
| <code>enabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |

### Source authentication · Modeling choice

<code>source_authentication</code> · Whether the recipient verifies the sender

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |
| <code>present</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |

<a id="f-exchange-routing-advertisement"></a>

## Routing advertisement

<code>F.exchange.routing_advertisement</code> · Function level

Network reachability and path attributes → Route information announced to neighbors

A directed exchange. Choose the flow by its content and set the path and medium separately.

Routing advertisement → Route information announced to neighbors. Identification broadcast → Identification message for nearby receivers.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:NL-BH/GH</code>, <code>A38:NL-M</code>, <code>A38:NL-Sink</code>, <code>A38:NL-Syb</code>, <code>A38:NL-W</code>, <code>CWE:CWE-287</code>, <code>D3FEND:NetworkTraffic</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:WiredLink</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_1.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code>

### Channel allocation · Source classification

<code>channel_allocation</code> · How communication channels are assigned

| Allowed value | Source records |
|---|---|
| <code>dedicated</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Confidentiality · Source classification

<code>confidentiality</code> · How message contents are protected against disclosure

| Allowed value | Source records |
|---|---|
| <code>encrypted</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>SPARTA:EXF-0003</code> |
| <code>plaintext</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>SPARTA:EXF-0003</code> |

### Delivery · Source classification

<code>delivery</code> · How traffic reaches the recipient

| Allowed value | Source records |
|---|---|
| <code>ipc</code> | <code>D3FEND:AnonymousPipe</code>, <code>D3FEND:InterprocessCommunication</code>, <code>D3FEND:NamedPipe</code>, <code>D3FEND:Pipe</code> |
| <code>network</code> | <code>A38:4.2.4</code>, <code>D3FEND:AdministrativeNetworkTraffic</code>, <code>D3FEND:ApplicationLayerLink</code>, <code>D3FEND:DHCPNetworkTraffic</code>, <code>D3FEND:DNSNetworkTraffic</code>, <code>D3FEND:DataLinkLink</code>, <code>D3FEND:FileTransferNetworkTraffic</code>, <code>D3FEND:IPCNetworkTraffic</code>, <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InboundNetworkTraffic</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:InternetNetwork</code>, <code>D3FEND:InternetNetworkTraffic</code>, <code>D3FEND:IntranetAdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code>, <code>D3FEND:IntranetMulticastNetworkTraffic</code>, <code>D3FEND:IntranetNetwork</code>, <code>D3FEND:IntranetNetworkTraffic</code>, <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code>, <code>D3FEND:LocalAreaNetwork</code>, <code>D3FEND:LocalAreaNetworkTraffic</code>, <code>D3FEND:LogicalLink</code>, <code>D3FEND:MailNetworkTraffic</code>, <code>D3FEND:Network</code>, <code>D3FEND:NetworkAudioStreamingResource</code>, <code>D3FEND:NetworkAudioVisualStreamingResource</code>, <code>D3FEND:NetworkLink</code>, <code>D3FEND:NetworkMediaStreamingResource</code>, <code>D3FEND:NetworkMultimediaStreamingResource</code>, <code>D3FEND:NetworkTraffic</code>, <code>D3FEND:NetworkVideoStreamingResource</code>, <code>D3FEND:OTNetwork</code>, <code>D3FEND:OTNetworkTraffic</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:OutboundNetworkTraffic</code>, <code>D3FEND:PhysicalLink</code>, <code>D3FEND:RPCNetworkTraffic</code>, <code>D3FEND:TFTPNetworkTraffic</code>, <code>D3FEND:TransportLink</code>, <code>D3FEND:WebNetworkTraffic</code>, <code>D3FEND:WideAreaNetwork</code>, <code>D3FEND:WiredLink</code>, <code>D3FEND:WirelessLink</code> |

### Identity binding · Source classification

<code>identity_binding</code> · Whether a claimed identity is bound to its sender

| Allowed value | Source records |
|---|---|
| <code>enforced</code> | <code>A38:NL-M</code>, <code>A38:NL-Syb</code>, <code>CWE:CWE-287</code> |
| <code>not_enforced</code> | <code>A38:NL-M</code>, <code>A38:NL-Syb</code>, <code>CWE:CWE-287</code> |

### Link medium · Modeling choice

<code>link_medium</code> · Whether a physical link uses a wire or a wireless path

| Allowed value | Source records |
|---|---|
| <code>wired</code> | <code>D3FEND:WiredLink</code> |
| <code>wireless</code> | <code>D3FEND:WirelessLink</code> |

### Management frame protection · Source classification

<code>management_frame_protection</code> · Whether wireless management frames are protected

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-D</code> |
| <code>enabled</code> | <code>A38:NL-D</code> |

### Medium · Modeling choice

<code>medium</code> · Signal medium carrying the information

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>SPARTA:SD-0.0_2.0_8.0_1.0</code> |
| <code>electrical</code> | <code>D3FEND:ElectricalSignal</code> |
| <code>optical</code> | <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code> |

### Message freshness · Modeling choice

<code>message_freshness</code> · How stale or repeated messages are detected

| Allowed value | Source records |
|---|---|
| <code>not_checked</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |
| <code>verified</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |

### Neighbor validation · Source classification

<code>neighbor_validation</code> · Whether the identity of an adjacent node is verified

| Allowed value | Source records |
|---|---|
| <code>enforced</code> | <code>A38:NL-W</code> |
| <code>not_enforced</code> | <code>A38:NL-W</code> |

### Path · Modeling choice

<code>path</code> · Direction or segment of the communication path

| Allowed value | Source records |
|---|---|
| <code>crosslink</code> | <code>SPARTA:SD-0.0_2.0_8.0</code>, <code>SPARTA:SD-0.0_3.0_9.0</code> |
| <code>downlink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Telemetry Downlink Gateway</code>, <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> |
| <code>uplink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Command Uplink Gateway</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Radio network · Source classification

<code>radio_network</code> · Wireless network technology in use

| Allowed value | Source records |
|---|---|
| <code>cellular</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |
| <code>wifi</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Rate limiting · Source classification

<code>rate_limiting</code> · Whether the request rate is limited

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |
| <code>enabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |

### Route validation · Source classification

<code>route_validation</code> · Whether route announcements are checked before use

| Allowed value | Source records |
|---|---|
| <code>enforced</code> | <code>A38:NL-BH/GH</code>, <code>A38:NL-Sink</code> |
| <code>not_enforced</code> | <code>A38:NL-BH/GH</code>, <code>A38:NL-Sink</code> |

### Source authentication · Modeling choice

<code>source_authentication</code> · Whether the recipient verifies the sender

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |
| <code>present</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |

<a id="f-exchange-scheduling-request"></a>

## Scheduling request

<code>F.exchange.scheduling_request</code> · Function level

Activity and requested time window → Request for a schedule or contact slot

A directed exchange. Choose the flow by its content and set the path and medium separately.

Scheduling request → Request for a schedule or contact slot. Management request → Request to manage a resource.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Access Scheduling Interface/Scheduling API Access</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:WiredLink</code>, <code>SPARTA:IA-0009</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_1.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code>

### Channel allocation · Source classification

<code>channel_allocation</code> · How communication channels are assigned

| Allowed value | Source records |
|---|---|
| <code>dedicated</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Confidentiality · Source classification

<code>confidentiality</code> · How message contents are protected against disclosure

| Allowed value | Source records |
|---|---|
| <code>encrypted</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>SPARTA:EXF-0003</code> |
| <code>plaintext</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>SPARTA:EXF-0003</code> |

### Credential scope · Source classification

<code>credential_scope</code> · Where the credential is valid

| Allowed value | Source records |
|---|---|
| <code>per_tenant</code> | <code>SPARTA:IA-0009</code> |
| <code>shared</code> | <code>SPARTA:IA-0009</code> |

### Delivery · Source classification

<code>delivery</code> · How traffic reaches the recipient

| Allowed value | Source records |
|---|---|
| <code>ipc</code> | <code>D3FEND:AnonymousPipe</code>, <code>D3FEND:InterprocessCommunication</code>, <code>D3FEND:NamedPipe</code>, <code>D3FEND:Pipe</code> |
| <code>network</code> | <code>A38:4.2.4</code>, <code>D3FEND:AdministrativeNetworkTraffic</code>, <code>D3FEND:ApplicationLayerLink</code>, <code>D3FEND:DHCPNetworkTraffic</code>, <code>D3FEND:DNSNetworkTraffic</code>, <code>D3FEND:DataLinkLink</code>, <code>D3FEND:FileTransferNetworkTraffic</code>, <code>D3FEND:IPCNetworkTraffic</code>, <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InboundNetworkTraffic</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:InternetNetwork</code>, <code>D3FEND:InternetNetworkTraffic</code>, <code>D3FEND:IntranetAdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code>, <code>D3FEND:IntranetMulticastNetworkTraffic</code>, <code>D3FEND:IntranetNetwork</code>, <code>D3FEND:IntranetNetworkTraffic</code>, <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code>, <code>D3FEND:LocalAreaNetwork</code>, <code>D3FEND:LocalAreaNetworkTraffic</code>, <code>D3FEND:LogicalLink</code>, <code>D3FEND:MailNetworkTraffic</code>, <code>D3FEND:Network</code>, <code>D3FEND:NetworkAudioStreamingResource</code>, <code>D3FEND:NetworkAudioVisualStreamingResource</code>, <code>D3FEND:NetworkLink</code>, <code>D3FEND:NetworkMediaStreamingResource</code>, <code>D3FEND:NetworkMultimediaStreamingResource</code>, <code>D3FEND:NetworkTraffic</code>, <code>D3FEND:NetworkVideoStreamingResource</code>, <code>D3FEND:OTNetwork</code>, <code>D3FEND:OTNetworkTraffic</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:OutboundNetworkTraffic</code>, <code>D3FEND:PhysicalLink</code>, <code>D3FEND:RPCNetworkTraffic</code>, <code>D3FEND:TFTPNetworkTraffic</code>, <code>D3FEND:TransportLink</code>, <code>D3FEND:WebNetworkTraffic</code>, <code>D3FEND:WideAreaNetwork</code>, <code>D3FEND:WiredLink</code>, <code>D3FEND:WirelessLink</code> |

### Link medium · Modeling choice

<code>link_medium</code> · Whether a physical link uses a wire or a wireless path

| Allowed value | Source records |
|---|---|
| <code>wired</code> | <code>D3FEND:WiredLink</code> |
| <code>wireless</code> | <code>D3FEND:WirelessLink</code> |

### Management frame protection · Source classification

<code>management_frame_protection</code> · Whether wireless management frames are protected

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-D</code> |
| <code>enabled</code> | <code>A38:NL-D</code> |

### Medium · Modeling choice

<code>medium</code> · Signal medium carrying the information

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>SPARTA:SD-0.0_2.0_8.0_1.0</code> |
| <code>electrical</code> | <code>D3FEND:ElectricalSignal</code> |
| <code>optical</code> | <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code> |

### Message freshness · Modeling choice

<code>message_freshness</code> · How stale or repeated messages are detected

| Allowed value | Source records |
|---|---|
| <code>not_checked</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |
| <code>verified</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Radio network · Source classification

<code>radio_network</code> · Wireless network technology in use

| Allowed value | Source records |
|---|---|
| <code>cellular</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |
| <code>wifi</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Rate limiting · Source classification

<code>rate_limiting</code> · Whether the request rate is limited

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |
| <code>enabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |

### Source authentication · Modeling choice

<code>source_authentication</code> · Whether the recipient verifies the sender

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |
| <code>present</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |

<a id="f-exchange-sensor-observation"></a>

## Sensor observation

<code>F.exchange.sensor_observation</code> · Function level

Measured quantity and sample metadata → Observation sent to a consumer

A directed exchange. Choose the flow by its content and set the path and medium separately.

Sensor observation → Observation sent to a consumer. Vehicle telemetry → Telemetry sent by a vehicle.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:HW-J/OS</code>, <code>A38:HW-S/OS</code>, <code>A38:HW/Other Sensors</code>, <code>CWE:CWE-20</code>, <code>D3FEND:Sensor</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Plausibility check · Modeling choice

<code>plausibility_check</code> · Whether a measurement is checked against credible limits

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>A38:HW-S/OS</code>, <code>CWE:CWE-20</code> |
| <code>present</code> | <code>A38:HW-S/OS</code>, <code>CWE:CWE-20</code> |

### Stimulus · Source classification

<code>stimulus</code> · External input that produces a sensor response

| Allowed value | Source records |
|---|---|
| <code>acoustic</code> | <code>A38:HW-J/OS</code> |
| <code>electromagnetic</code> | <code>A38:HW-J/OS</code> |
| <code>optical</code> | <code>A38:HW-J/OS</code> |

<a id="f-exchange-session"></a>

## Session

<code>F.exchange.session</code> · Function level

Session setup and exchanged messages → Traffic associated with a session

A directed exchange. Choose the flow by its content and set the path and medium separately.

Choose this for a continuing interaction. Authentication request represents a specific identity check.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · <code>D3FEND:LoginSession</code>, <code>D3FEND:NetworkSession</code>, <code>D3FEND:RDPSession</code>, <code>D3FEND:RemoteLoginSession</code>, <code>D3FEND:RemoteSession</code>, <code>D3FEND:RemoteTerminalSession</code>, <code>D3FEND:SSHSession</code>, <code>D3FEND:Session</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>ATTACK:T0886</code>, <code>ATTACK:T1021</code>, <code>ATTACK:T1078</code>, <code>ATTACK:T1133</code>, <code>ATTACK:T1563</code>, <code>ATTACK:T1563.001</code>, <code>ATTACK:T1563.002</code>, <code>D3FEND:LoginSession</code>, <code>D3FEND:NetworkSession</code>, <code>D3FEND:RDPSession</code>, <code>D3FEND:RemoteLoginSession</code>, <code>D3FEND:RemoteSession</code>, <code>D3FEND:RemoteTerminalSession</code>, <code>D3FEND:SSHSession</code>, <code>D3FEND:Session</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:WiredLink</code>, <code>SPARTA:LM-0007</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_1.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code>

### Access scope · Source classification

<code>access_scope</code> · Resources reachable through this access

| Allowed value | Source records |
|---|---|
| <code>remote</code> | <code>D3FEND:RemoteLoginSession</code>, <code>D3FEND:RemoteSession</code>, <code>D3FEND:RemoteTerminalSession</code> |

### Channel allocation · Source classification

<code>channel_allocation</code> · How communication channels are assigned

| Allowed value | Source records |
|---|---|
| <code>dedicated</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Confidentiality · Source classification

<code>confidentiality</code> · How message contents are protected against disclosure

| Allowed value | Source records |
|---|---|
| <code>encrypted</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>SPARTA:EXF-0003</code> |
| <code>plaintext</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>SPARTA:EXF-0003</code> |

### Credential reuse · Modeling choice

<code>credential_reuse</code> · Whether the same credential is accepted in other trust zones

| Allowed value | Source records |
|---|---|
| <code>per_zone</code> | <code>ATTACK:T1078</code>, <code>SPARTA:LM-0007</code> |
| <code>shared</code> | <code>ATTACK:T1078</code>, <code>SPARTA:LM-0007</code> |

### Delivery · Source classification

<code>delivery</code> · How traffic reaches the recipient

| Allowed value | Source records |
|---|---|
| <code>ipc</code> | <code>D3FEND:AnonymousPipe</code>, <code>D3FEND:InterprocessCommunication</code>, <code>D3FEND:NamedPipe</code>, <code>D3FEND:Pipe</code> |
| <code>network</code> | <code>A38:4.2.4</code>, <code>D3FEND:AdministrativeNetworkTraffic</code>, <code>D3FEND:ApplicationLayerLink</code>, <code>D3FEND:DHCPNetworkTraffic</code>, <code>D3FEND:DNSNetworkTraffic</code>, <code>D3FEND:DataLinkLink</code>, <code>D3FEND:FileTransferNetworkTraffic</code>, <code>D3FEND:IPCNetworkTraffic</code>, <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InboundNetworkTraffic</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:InternetNetwork</code>, <code>D3FEND:InternetNetworkTraffic</code>, <code>D3FEND:IntranetAdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code>, <code>D3FEND:IntranetMulticastNetworkTraffic</code>, <code>D3FEND:IntranetNetwork</code>, <code>D3FEND:IntranetNetworkTraffic</code>, <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code>, <code>D3FEND:LocalAreaNetwork</code>, <code>D3FEND:LocalAreaNetworkTraffic</code>, <code>D3FEND:LogicalLink</code>, <code>D3FEND:MailNetworkTraffic</code>, <code>D3FEND:Network</code>, <code>D3FEND:NetworkAudioStreamingResource</code>, <code>D3FEND:NetworkAudioVisualStreamingResource</code>, <code>D3FEND:NetworkLink</code>, <code>D3FEND:NetworkMediaStreamingResource</code>, <code>D3FEND:NetworkMultimediaStreamingResource</code>, <code>D3FEND:NetworkTraffic</code>, <code>D3FEND:NetworkVideoStreamingResource</code>, <code>D3FEND:OTNetwork</code>, <code>D3FEND:OTNetworkTraffic</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:OutboundNetworkTraffic</code>, <code>D3FEND:PhysicalLink</code>, <code>D3FEND:RPCNetworkTraffic</code>, <code>D3FEND:TFTPNetworkTraffic</code>, <code>D3FEND:TransportLink</code>, <code>D3FEND:WebNetworkTraffic</code>, <code>D3FEND:WideAreaNetwork</code>, <code>D3FEND:WiredLink</code>, <code>D3FEND:WirelessLink</code> |

### Exposure · Source classification

<code>exposure</code> · Who can reach the interface

| Allowed value | Source records |
|---|---|
| <code>external</code> | <code>ATTACK:T0886</code>, <code>ATTACK:T1021</code>, <code>ATTACK:T1133</code> |
| <code>internal</code> | <code>ATTACK:T0886</code>, <code>ATTACK:T1021</code>, <code>ATTACK:T1133</code> |

### Link medium · Modeling choice

<code>link_medium</code> · Whether a physical link uses a wire or a wireless path

| Allowed value | Source records |
|---|---|
| <code>wired</code> | <code>D3FEND:WiredLink</code> |
| <code>wireless</code> | <code>D3FEND:WirelessLink</code> |

### Management frame protection · Source classification

<code>management_frame_protection</code> · Whether wireless management frames are protected

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-D</code> |
| <code>enabled</code> | <code>A38:NL-D</code> |

### Medium · Modeling choice

<code>medium</code> · Signal medium carrying the information

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>SPARTA:SD-0.0_2.0_8.0_1.0</code> |
| <code>electrical</code> | <code>D3FEND:ElectricalSignal</code> |
| <code>optical</code> | <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code> |

### Message freshness · Modeling choice

<code>message_freshness</code> · How stale or repeated messages are detected

| Allowed value | Source records |
|---|---|
| <code>not_checked</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |
| <code>verified</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |

### Path · Modeling choice

<code>path</code> · Direction or segment of the communication path

| Allowed value | Source records |
|---|---|
| <code>crosslink</code> | <code>SPARTA:SD-0.0_2.0_8.0</code>, <code>SPARTA:SD-0.0_3.0_9.0</code> |
| <code>downlink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Telemetry Downlink Gateway</code>, <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> |
| <code>uplink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Command Uplink Gateway</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Protocol · Source classification

<code>protocol</code> · Communication rules used by the endpoints

| Allowed value | Source records |
|---|---|
| <code>rdp</code> | <code>D3FEND:RDPSession</code> |
| <code>ssh</code> | <code>D3FEND:SSHSession</code> |

### Radio network · Source classification

<code>radio_network</code> · Wireless network technology in use

| Allowed value | Source records |
|---|---|
| <code>cellular</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |
| <code>wifi</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Rate limiting · Source classification

<code>rate_limiting</code> · Whether the request rate is limited

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |
| <code>enabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |

### Reauthentication · Source classification

<code>reauthentication</code> · Whether identity is verified again during the session

| Allowed value | Source records |
|---|---|
| <code>not_required</code> | <code>ATTACK:T1563</code>, <code>ATTACK:T1563.001</code>, <code>ATTACK:T1563.002</code>, <code>SPARTA:LM-0007</code> |
| <code>required</code> | <code>ATTACK:T1563</code>, <code>ATTACK:T1563.001</code>, <code>ATTACK:T1563.002</code>, <code>SPARTA:LM-0007</code> |

### Session kind · Source classification

<code>session_kind</code> · Purpose of the session

| Allowed value | Source records |
|---|---|
| <code>login</code> | <code>D3FEND:LoginSession</code>, <code>D3FEND:RemoteLoginSession</code> |
| <code>network</code> | <code>D3FEND:NetworkSession</code> |
| <code>terminal</code> | <code>D3FEND:RemoteTerminalSession</code> |

### Source authentication · Modeling choice

<code>source_authentication</code> · Whether the recipient verifies the sender

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |
| <code>present</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |

<a id="f-exchange-software-update"></a>

## Software update

<code>F.exchange.software_update</code> · Function level

Software image and update metadata → Update delivered to the installer

A directed exchange. Choose the flow by its content and set the path and medium separately.

Software update → Update delivered to the installer. Parameter file → Parameter values available to a component.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code>, <code>CWE:CWE-345</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:WiredLink</code>, <code>EMB3D:PID-4111</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_3.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_1.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code>

### Bus protocol · Source classification

<code>bus_protocol</code> · Protocol used on the local bus

| Allowed value | Source records |
|---|---|
| <code>controller_area_network</code> | <code>SPARTA:SD-0.0_1.0_6.0_5.0</code> |
| <code>ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_7.0</code> |
| <code>inter_integrated_circuit</code> | <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>mil_std_1553</code> | <code>SPARTA:SD-0.0_1.0_6.0_4.0</code> |
| <code>rs_422_rs_485</code> | <code>SPARTA:SD-0.0_1.0_6.0_11.0</code> |
| <code>serial_peripheral_interface</code> | <code>SPARTA:SD-0.0_1.0_6.0_10.0</code> |
| <code>spacefibre</code> | <code>SPARTA:SD-0.0_1.0_6.0_6.0</code> |
| <code>spacewire</code> | <code>SPARTA:SD-0.0_1.0_6.0_3.0</code> |
| <code>time_triggered_ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_8.0</code> |

### Channel allocation · Source classification

<code>channel_allocation</code> · How communication channels are assigned

| Allowed value | Source records |
|---|---|
| <code>dedicated</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Confidentiality · Source classification

<code>confidentiality</code> · How message contents are protected against disclosure

| Allowed value | Source records |
|---|---|
| <code>encrypted</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>SPARTA:EXF-0003</code> |
| <code>plaintext</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>SPARTA:EXF-0003</code> |

### Delivery · Source classification

<code>delivery</code> · How traffic reaches the recipient

| Allowed value | Source records |
|---|---|
| <code>ipc</code> | <code>D3FEND:AnonymousPipe</code>, <code>D3FEND:InterprocessCommunication</code>, <code>D3FEND:NamedPipe</code>, <code>D3FEND:Pipe</code> |
| <code>network</code> | <code>A38:4.2.4</code>, <code>D3FEND:AdministrativeNetworkTraffic</code>, <code>D3FEND:ApplicationLayerLink</code>, <code>D3FEND:DHCPNetworkTraffic</code>, <code>D3FEND:DNSNetworkTraffic</code>, <code>D3FEND:DataLinkLink</code>, <code>D3FEND:FileTransferNetworkTraffic</code>, <code>D3FEND:IPCNetworkTraffic</code>, <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InboundNetworkTraffic</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:InternetNetwork</code>, <code>D3FEND:InternetNetworkTraffic</code>, <code>D3FEND:IntranetAdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code>, <code>D3FEND:IntranetMulticastNetworkTraffic</code>, <code>D3FEND:IntranetNetwork</code>, <code>D3FEND:IntranetNetworkTraffic</code>, <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code>, <code>D3FEND:LocalAreaNetwork</code>, <code>D3FEND:LocalAreaNetworkTraffic</code>, <code>D3FEND:LogicalLink</code>, <code>D3FEND:MailNetworkTraffic</code>, <code>D3FEND:Network</code>, <code>D3FEND:NetworkAudioStreamingResource</code>, <code>D3FEND:NetworkAudioVisualStreamingResource</code>, <code>D3FEND:NetworkLink</code>, <code>D3FEND:NetworkMediaStreamingResource</code>, <code>D3FEND:NetworkMultimediaStreamingResource</code>, <code>D3FEND:NetworkTraffic</code>, <code>D3FEND:NetworkVideoStreamingResource</code>, <code>D3FEND:OTNetwork</code>, <code>D3FEND:OTNetworkTraffic</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:OutboundNetworkTraffic</code>, <code>D3FEND:PhysicalLink</code>, <code>D3FEND:RPCNetworkTraffic</code>, <code>D3FEND:TFTPNetworkTraffic</code>, <code>D3FEND:TransportLink</code>, <code>D3FEND:WebNetworkTraffic</code>, <code>D3FEND:WideAreaNetwork</code>, <code>D3FEND:WiredLink</code>, <code>D3FEND:WirelessLink</code> |

### Link medium · Modeling choice

<code>link_medium</code> · Whether a physical link uses a wire or a wireless path

| Allowed value | Source records |
|---|---|
| <code>wired</code> | <code>D3FEND:WiredLink</code> |
| <code>wireless</code> | <code>D3FEND:WirelessLink</code> |

### Management frame protection · Source classification

<code>management_frame_protection</code> · Whether wireless management frames are protected

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-D</code> |
| <code>enabled</code> | <code>A38:NL-D</code> |

### Medium · Modeling choice

<code>medium</code> · Signal medium carrying the information

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>SPARTA:SD-0.0_2.0_8.0_1.0</code> |
| <code>electrical</code> | <code>D3FEND:ElectricalSignal</code> |
| <code>optical</code> | <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code> |

### Message freshness · Modeling choice

<code>message_freshness</code> · How stale or repeated messages are detected

| Allowed value | Source records |
|---|---|
| <code>not_checked</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |
| <code>verified</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |

### Path · Modeling choice

<code>path</code> · Direction or segment of the communication path

| Allowed value | Source records |
|---|---|
| <code>bus_transfer</code> | <code>D3FEND:BusMessage</code>, <code>D3FEND:BusNetwork</code>, <code>D3FEND:BusNetworkFrame</code>, <code>D3FEND:BusNetworkTraffic</code>, <code>SPARTA:SD-0.0_1.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>crosslink</code> | <code>SPARTA:SD-0.0_2.0_8.0</code>, <code>SPARTA:SD-0.0_3.0_9.0</code> |
| <code>uplink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Command Uplink Gateway</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Radio network · Source classification

<code>radio_network</code> · Wireless network technology in use

| Allowed value | Source records |
|---|---|
| <code>cellular</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |
| <code>wifi</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Rate limiting · Source classification

<code>rate_limiting</code> · Whether the request rate is limited

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |
| <code>enabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |

### Source authentication · Modeling choice

<code>source_authentication</code> · Whether the recipient verifies the sender

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |
| <code>present</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |

<a id="f-exchange-store-access"></a>

## Store access

<code>F.exchange.store_access</code> · Function level

Read or write operation → Data transferred to or from storage

A directed exchange. Choose the flow by its content and set the path and medium separately.

Show the direction in which stored data moves. A read returns data from the store and a write sends data into it.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:GCS-PB</code>, <code>ATTACK:M0801</code>, <code>ATTACK:M1022</code>, <code>ATTACK:T1005</code>, <code>ATTACK:T1070.004</code>, <code>ATTACK:T1552.001</code>, <code>ATTACK:T1565.001</code>, <code>CWE:CWE-256</code>, <code>CWE:CWE-862</code>, <code>D3FEND:CloudStorage</code>, <code>D3FEND:ConfigurationResource</code>, <code>D3FEND:CreateFile</code>, <code>D3FEND:Credential</code>, <code>D3FEND:DeleteFile</code>, <code>D3FEND:Firmware</code>, <code>D3FEND:OTControlProgram</code>, <code>D3FEND:OTProcessDataHistorian</code>, <code>D3FEND:ReadFile</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:UserAccount</code>, <code>D3FEND:WriteFile</code>, <code>SPARTA:SD-0.0</code>

### Authorization · Source classification

<code>authorization</code> · Whether permission for this operation is checked

| Allowed value | Source records |
|---|---|
| <code>enforced</code> | <code>ATTACK:M0801</code>, <code>ATTACK:M1022</code>, <code>ATTACK:T1005</code>, <code>ATTACK:T1070.004</code>, <code>ATTACK:T1565.001</code>, <code>CWE:CWE-862</code> |
| <code>not_enforced</code> | <code>ATTACK:M0801</code>, <code>ATTACK:M1022</code>, <code>ATTACK:T1005</code>, <code>ATTACK:T1070.004</code>, <code>ATTACK:T1565.001</code>, <code>CWE:CWE-862</code> |

### Data protection · Source classification

<code>data_protection</code> · Protection applied to the stored information

| Allowed value | Source records |
|---|---|
| <code>plaintext</code> | <code>A38:GCS-PB</code>, <code>ATTACK:T1552.001</code>, <code>CWE:CWE-256</code> |
| <code>protected</code> | <code>A38:GCS-PB</code>, <code>ATTACK:T1552.001</code>, <code>CWE:CWE-256</code> |

### Operation · Modeling choice

<code>operation</code> · Action requested by the sender

| Allowed value | Source records |
|---|---|
| <code>append</code> | <code>D3FEND:CloudStorage</code>, <code>D3FEND:ConfigurationResource</code>, <code>D3FEND:Credential</code>, <code>D3FEND:Firmware</code>, <code>D3FEND:OTControlProgram</code>, <code>D3FEND:OTProcessDataHistorian</code>, <code>D3FEND:UserAccount</code> |
| <code>create</code> | <code>D3FEND:CreateFile</code> |
| <code>delete</code> | <code>D3FEND:DeleteFile</code> |
| <code>enumerate</code> | <code>D3FEND:CloudStorage</code>, <code>D3FEND:ConfigurationResource</code>, <code>D3FEND:Credential</code>, <code>D3FEND:Firmware</code>, <code>D3FEND:OTControlProgram</code>, <code>D3FEND:OTProcessDataHistorian</code>, <code>D3FEND:UserAccount</code> |
| <code>export</code> | <code>D3FEND:CloudStorage</code>, <code>D3FEND:ConfigurationResource</code>, <code>D3FEND:Credential</code>, <code>D3FEND:Firmware</code>, <code>D3FEND:OTControlProgram</code>, <code>D3FEND:OTProcessDataHistorian</code>, <code>D3FEND:UserAccount</code> |
| <code>read</code> | <code>D3FEND:ReadFile</code> |
| <code>write</code> | <code>D3FEND:WriteFile</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="f-exchange-time-synchronization"></a>

## Time synchronization

<code>F.exchange.time_synchronization</code> · Function level

Clock reference and timing messages → Timing data sent to a clock

A directed exchange. Choose the flow by its content and set the path and medium separately.

This is the timing message on the link. Time synchronization services apply the resulting correction to a clock.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Engineering Operations/Time Synchronization Services</code>, <code>CWE:CWE-345</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:TimeRecord</code>, <code>D3FEND:WiredLink</code>, <code>SPARTA:EX-0014.01</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_1.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code>

### Bus protocol · Source classification

<code>bus_protocol</code> · Protocol used on the local bus

| Allowed value | Source records |
|---|---|
| <code>controller_area_network</code> | <code>SPARTA:SD-0.0_1.0_6.0_5.0</code> |
| <code>ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_7.0</code> |
| <code>inter_integrated_circuit</code> | <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>mil_std_1553</code> | <code>SPARTA:SD-0.0_1.0_6.0_4.0</code> |
| <code>rs_422_rs_485</code> | <code>SPARTA:SD-0.0_1.0_6.0_11.0</code> |
| <code>serial_peripheral_interface</code> | <code>SPARTA:SD-0.0_1.0_6.0_10.0</code> |
| <code>spacefibre</code> | <code>SPARTA:SD-0.0_1.0_6.0_6.0</code> |
| <code>spacewire</code> | <code>SPARTA:SD-0.0_1.0_6.0_3.0</code> |
| <code>time_triggered_ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_8.0</code> |

### Channel allocation · Source classification

<code>channel_allocation</code> · How communication channels are assigned

| Allowed value | Source records |
|---|---|
| <code>dedicated</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Confidentiality · Source classification

<code>confidentiality</code> · How message contents are protected against disclosure

| Allowed value | Source records |
|---|---|
| <code>encrypted</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>SPARTA:EXF-0003</code> |
| <code>plaintext</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>SPARTA:EXF-0003</code> |

### Delivery · Source classification

<code>delivery</code> · How traffic reaches the recipient

| Allowed value | Source records |
|---|---|
| <code>ipc</code> | <code>D3FEND:AnonymousPipe</code>, <code>D3FEND:InterprocessCommunication</code>, <code>D3FEND:NamedPipe</code>, <code>D3FEND:Pipe</code> |
| <code>network</code> | <code>A38:4.2.4</code>, <code>D3FEND:AdministrativeNetworkTraffic</code>, <code>D3FEND:ApplicationLayerLink</code>, <code>D3FEND:DHCPNetworkTraffic</code>, <code>D3FEND:DNSNetworkTraffic</code>, <code>D3FEND:DataLinkLink</code>, <code>D3FEND:FileTransferNetworkTraffic</code>, <code>D3FEND:IPCNetworkTraffic</code>, <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InboundNetworkTraffic</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:InternetNetwork</code>, <code>D3FEND:InternetNetworkTraffic</code>, <code>D3FEND:IntranetAdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code>, <code>D3FEND:IntranetMulticastNetworkTraffic</code>, <code>D3FEND:IntranetNetwork</code>, <code>D3FEND:IntranetNetworkTraffic</code>, <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code>, <code>D3FEND:LocalAreaNetwork</code>, <code>D3FEND:LocalAreaNetworkTraffic</code>, <code>D3FEND:LogicalLink</code>, <code>D3FEND:MailNetworkTraffic</code>, <code>D3FEND:Network</code>, <code>D3FEND:NetworkAudioStreamingResource</code>, <code>D3FEND:NetworkAudioVisualStreamingResource</code>, <code>D3FEND:NetworkLink</code>, <code>D3FEND:NetworkMediaStreamingResource</code>, <code>D3FEND:NetworkMultimediaStreamingResource</code>, <code>D3FEND:NetworkTraffic</code>, <code>D3FEND:NetworkVideoStreamingResource</code>, <code>D3FEND:OTNetwork</code>, <code>D3FEND:OTNetworkTraffic</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:OutboundNetworkTraffic</code>, <code>D3FEND:PhysicalLink</code>, <code>D3FEND:RPCNetworkTraffic</code>, <code>D3FEND:TFTPNetworkTraffic</code>, <code>D3FEND:TransportLink</code>, <code>D3FEND:WebNetworkTraffic</code>, <code>D3FEND:WideAreaNetwork</code>, <code>D3FEND:WiredLink</code>, <code>D3FEND:WirelessLink</code> |

### Link medium · Modeling choice

<code>link_medium</code> · Whether a physical link uses a wire or a wireless path

| Allowed value | Source records |
|---|---|
| <code>wired</code> | <code>D3FEND:WiredLink</code> |
| <code>wireless</code> | <code>D3FEND:WirelessLink</code> |

### Management frame protection · Source classification

<code>management_frame_protection</code> · Whether wireless management frames are protected

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-D</code> |
| <code>enabled</code> | <code>A38:NL-D</code> |

### Medium · Modeling choice

<code>medium</code> · Signal medium carrying the information

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>SPARTA:SD-0.0_2.0_8.0_1.0</code> |
| <code>electrical</code> | <code>D3FEND:ElectricalSignal</code> |
| <code>optical</code> | <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code> |

### Message freshness · Modeling choice

<code>message_freshness</code> · How stale or repeated messages are detected

| Allowed value | Source records |
|---|---|
| <code>not_checked</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |
| <code>verified</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |

### Path · Modeling choice

<code>path</code> · Direction or segment of the communication path

| Allowed value | Source records |
|---|---|
| <code>bus_transfer</code> | <code>D3FEND:BusMessage</code>, <code>D3FEND:BusNetwork</code>, <code>D3FEND:BusNetworkFrame</code>, <code>D3FEND:BusNetworkTraffic</code>, <code>SPARTA:SD-0.0_1.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>crosslink</code> | <code>SPARTA:SD-0.0_2.0_8.0</code>, <code>SPARTA:SD-0.0_3.0_9.0</code> |
| <code>downlink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Telemetry Downlink Gateway</code>, <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> |
| <code>uplink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Command Uplink Gateway</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Radio network · Source classification

<code>radio_network</code> · Wireless network technology in use

| Allowed value | Source records |
|---|---|
| <code>cellular</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |
| <code>wifi</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Rate limiting · Source classification

<code>rate_limiting</code> · Whether the request rate is limited

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |
| <code>enabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |

### Source authentication · Modeling choice

<code>source_authentication</code> · Whether the recipient verifies the sender

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code>, <code>SPARTA:EX-0014.01</code> |
| <code>present</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code>, <code>SPARTA:EX-0014.01</code> |

<a id="f-exchange-telemetry"></a>

## Vehicle telemetry

<code>F.exchange.telemetry</code> · Function level

Onboard measurements and status → Telemetry sent by a vehicle

A directed exchange. Choose the flow by its content and set the path and medium separately.

This message reports vehicle status. A control command requests an action.

**Parents** · [Generic flow](stencils-data-flow.md#f-exchange)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_7.0_8.0</code>, <code>SPARTA:SD-0.0_2.0_7.0_2.0</code>

**Supporting records** · <code>AEROGND:GF:Command and Telemetry Gateways/Telemetry Downlink Gateway</code>, <code>SPARTA:SD-0.0_1.0_1.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_8.0</code>, <code>SPARTA:SD-0.0_2.0_7.0_1.0</code>, <code>SPARTA:SD-0.0_2.0_7.0_2.0</code>

### Bus protocol · Source classification

<code>bus_protocol</code> · Protocol used on the local bus

| Allowed value | Source records |
|---|---|
| <code>controller_area_network</code> | <code>SPARTA:SD-0.0_1.0_6.0_5.0</code> |
| <code>ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_7.0</code> |
| <code>inter_integrated_circuit</code> | <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>mil_std_1553</code> | <code>SPARTA:SD-0.0_1.0_6.0_4.0</code> |
| <code>rs_422_rs_485</code> | <code>SPARTA:SD-0.0_1.0_6.0_11.0</code> |
| <code>serial_peripheral_interface</code> | <code>SPARTA:SD-0.0_1.0_6.0_10.0</code> |
| <code>spacefibre</code> | <code>SPARTA:SD-0.0_1.0_6.0_6.0</code> |
| <code>spacewire</code> | <code>SPARTA:SD-0.0_1.0_6.0_3.0</code> |
| <code>time_triggered_ethernet</code> | <code>SPARTA:SD-0.0_1.0_6.0_8.0</code> |

### Channel allocation · Source classification

<code>channel_allocation</code> · How communication channels are assigned

| Allowed value | Source records |
|---|---|
| <code>dedicated</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Confidentiality · Source classification

<code>confidentiality</code> · How message contents are protected against disclosure

| Allowed value | Source records |
|---|---|
| <code>encrypted</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>SPARTA:EXF-0003</code> |
| <code>plaintext</code> | <code>A38:NL-PS/A</code>, <code>ATTACK:T0887</code>, <code>ATTACK:T1040</code>, <code>CWE:CWE-319</code>, <code>SPARTA:EXF-0003</code> |

### Delivery · Source classification

<code>delivery</code> · How traffic reaches the recipient

| Allowed value | Source records |
|---|---|
| <code>ipc</code> | <code>D3FEND:AnonymousPipe</code>, <code>D3FEND:InterprocessCommunication</code>, <code>D3FEND:NamedPipe</code>, <code>D3FEND:Pipe</code> |
| <code>network</code> | <code>A38:4.2.4</code>, <code>D3FEND:AdministrativeNetworkTraffic</code>, <code>D3FEND:ApplicationLayerLink</code>, <code>D3FEND:DHCPNetworkTraffic</code>, <code>D3FEND:DNSNetworkTraffic</code>, <code>D3FEND:DataLinkLink</code>, <code>D3FEND:FileTransferNetworkTraffic</code>, <code>D3FEND:IPCNetworkTraffic</code>, <code>D3FEND:InboundInternetDNSResponseTraffic</code>, <code>D3FEND:InboundInternetEncryptedTraffic</code>, <code>D3FEND:InboundInternetEncryptedWebTraffic</code>, <code>D3FEND:InboundInternetMailTraffic</code>, <code>D3FEND:InboundInternetNetworkTraffic</code>, <code>D3FEND:InboundInternetWebTraffic</code>, <code>D3FEND:InboundNetworkTraffic</code>, <code>D3FEND:InternetFileTransferTraffic</code>, <code>D3FEND:InternetNetwork</code>, <code>D3FEND:InternetNetworkTraffic</code>, <code>D3FEND:IntranetAdministrativeNetworkTraffic</code>, <code>D3FEND:IntranetFileTransferTraffic</code>, <code>D3FEND:IntranetIPCNetworkTraffic</code>, <code>D3FEND:IntranetMulticastNetworkTraffic</code>, <code>D3FEND:IntranetNetwork</code>, <code>D3FEND:IntranetNetworkTraffic</code>, <code>D3FEND:IntranetRPCNetworkTraffic</code>, <code>D3FEND:IntranetWebNetworkTraffic</code>, <code>D3FEND:LocalAreaNetwork</code>, <code>D3FEND:LocalAreaNetworkTraffic</code>, <code>D3FEND:LogicalLink</code>, <code>D3FEND:MailNetworkTraffic</code>, <code>D3FEND:Network</code>, <code>D3FEND:NetworkAudioStreamingResource</code>, <code>D3FEND:NetworkAudioVisualStreamingResource</code>, <code>D3FEND:NetworkLink</code>, <code>D3FEND:NetworkMediaStreamingResource</code>, <code>D3FEND:NetworkMultimediaStreamingResource</code>, <code>D3FEND:NetworkTraffic</code>, <code>D3FEND:NetworkVideoStreamingResource</code>, <code>D3FEND:OTNetwork</code>, <code>D3FEND:OTNetworkTraffic</code>, <code>D3FEND:OutboundInternetDNSLookupTraffic</code>, <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code>, <code>D3FEND:OutboundInternetEncryptedTraffic</code>, <code>D3FEND:OutboundInternetEncryptedWebTraffic</code>, <code>D3FEND:OutboundInternetFileTransferTraffic</code>, <code>D3FEND:OutboundInternetMailTraffic</code>, <code>D3FEND:OutboundInternetNetworkTraffic</code>, <code>D3FEND:OutboundInternetRPCTraffic</code>, <code>D3FEND:OutboundInternetWebTraffic</code>, <code>D3FEND:OutboundNetworkTraffic</code>, <code>D3FEND:PhysicalLink</code>, <code>D3FEND:RPCNetworkTraffic</code>, <code>D3FEND:TFTPNetworkTraffic</code>, <code>D3FEND:TransportLink</code>, <code>D3FEND:WebNetworkTraffic</code>, <code>D3FEND:WideAreaNetwork</code>, <code>D3FEND:WiredLink</code>, <code>D3FEND:WirelessLink</code> |

### Link medium · Modeling choice

<code>link_medium</code> · Whether a physical link uses a wire or a wireless path

| Allowed value | Source records |
|---|---|
| <code>wired</code> | <code>D3FEND:WiredLink</code> |
| <code>wireless</code> | <code>D3FEND:WirelessLink</code> |

### Management frame protection · Source classification

<code>management_frame_protection</code> · Whether wireless management frames are protected

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-D</code> |
| <code>enabled</code> | <code>A38:NL-D</code> |

### Medium · Modeling choice

<code>medium</code> · Signal medium carrying the information

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>SPARTA:SD-0.0_2.0_8.0_1.0</code> |
| <code>electrical</code> | <code>D3FEND:ElectricalSignal</code> |
| <code>optical</code> | <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0</code>, <code>SPARTA:SD-0.0_2.0_8.0_2.0</code> |

### Message freshness · Modeling choice

<code>message_freshness</code> · How stale or repeated messages are detected

| Allowed value | Source records |
|---|---|
| <code>not_checked</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |
| <code>verified</code> | <code>A38:NL-ReplayA</code>, <code>CWE:CWE-294</code>, <code>SPARTA:EX-0001.01</code>, <code>SPARTA:EX-0001.02</code> |

### Path · Modeling choice

<code>path</code> · Direction or segment of the communication path

| Allowed value | Source records |
|---|---|
| <code>bus_transfer</code> | <code>D3FEND:BusMessage</code>, <code>D3FEND:BusNetwork</code>, <code>D3FEND:BusNetworkFrame</code>, <code>D3FEND:BusNetworkTraffic</code>, <code>SPARTA:SD-0.0_1.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_6.0_9.0</code> |
| <code>crosslink</code> | <code>SPARTA:SD-0.0_2.0_8.0</code>, <code>SPARTA:SD-0.0_3.0_9.0</code> |
| <code>downlink</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Telemetry Downlink Gateway</code>, <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Radio network · Source classification

<code>radio_network</code> · Wireless network technology in use

| Allowed value | Source records |
|---|---|
| <code>cellular</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |
| <code>wifi</code> | <code>A38:NL-D</code>, <code>CAPEC:CAPEC-604</code>, <code>CAPEC:CAPEC-605</code> |

### Rate limiting · Source classification

<code>rate_limiting</code> · Whether the request rate is limited

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |
| <code>enabled</code> | <code>A38:NL-F</code>, <code>A38:NL-PBJam</code>, <code>ATTACK:T1498.001</code>, <code>CWE:CWE-770</code> |

### Source authentication · Modeling choice

<code>source_authentication</code> · Whether the recipient verifies the sender

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |
| <code>present</code> | <code>CWE:CWE-345</code>, <code>EMB3D:PID-4111</code> |

### Telemetry kind · Source classification

<code>telemetry_kind</code> · Information reported by the vehicle

| Allowed value | Source records |
|---|---|
| <code>fault</code> | <code>SPARTA:SD-0.0_1.0_1.0_7.0_8.0</code> |
