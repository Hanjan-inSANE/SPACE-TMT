# Authentication and authorization failures

[Index](README.md) · [Executable rules](../../web/kb/threat_catalog.json) · [Library and rules](../LIBRARY.md)

## Data flow

<a id="unauthorized-use-of-control-command"></a>

### Unauthorized use of control command

An attacker may use the control command for access or traffic that the operator did not permit.

**Stencil** · [Control command](stencils-data-flow.md#f-exchange-command)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>link_medium = wireless</code><br>satellite element | — | <code>SPACESHIELD:T2019</code> → <code>D3FEND:WirelessCommand</code> (source text)<br><code>SPACESHIELD:T2019.006</code> → <code>D3FEND:WirelessCommand</code> (source text)<br><code>SPARTA:DE-0005</code> → <code>D3FEND:WirelessCommand</code> (published relation)<br><code>SPARTA:IA-0007.02</code> → <code>D3FEND:WirelessCommand</code> (source text) |

**Paths from the general flow** · [Unauthorized use of data exchange](threats-authentication-and-authorization-failures.md#unauthorized-use-of-data-exchange)

<a id="unauthorized-use-of-data-exchange"></a>

### Unauthorized use of data exchange

An attacker may use the data exchange for access or traffic that the operator did not permit.

**Stencil** · [Generic flow](stencils-data-flow.md#f-exchange)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>confidentiality = encrypted</code><br><code>delivery = network</code><br><code>network_scope = internet</code><br><code>perimeter_direction = outbound</code><br><code>service = web</code> | — | <code>ATTACK:T1090.004</code> → <code>D3FEND:OutboundInternetEncryptedWebTraffic</code> (source text) |
| flow | <code>confidentiality = encrypted</code><br><code>delivery = network</code><br><code>network_scope = internet</code><br><code>perimeter_direction = outbound</code> | — | <code>ATTACK:T1573</code> → <code>D3FEND:OutboundInternetEncryptedTraffic</code> (source text)<br><code>ATTACK:T1573.001</code> → <code>D3FEND:OutboundInternetEncryptedTraffic</code> (published relation)<br><code>ATTACK:T1573.002</code> → <code>D3FEND:OutboundInternetEncryptedTraffic</code> (published relation) |
| flow | <code>delivery = ipc</code> | — | <code>ATTACK:T1559</code> → <code>D3FEND:InterprocessCommunication</code> (published relation)<br><code>ATTACK:T1559.001</code> → <code>D3FEND:InterprocessCommunication</code> (common object)<br><code>ATTACK:T1559.002</code> → <code>D3FEND:InterprocessCommunication</code> (common object)<br><code>ATTACK:T1559.003</code> → <code>D3FEND:InterprocessCommunication</code> (common object) |
| flow | <code>delivery = network</code><br><code>dns_operation = lookup</code><br><code>network_scope = internet</code><br><code>perimeter_direction = outbound</code><br><code>service = dns</code> | — | <code>ATTACK:T1071.004</code> → <code>D3FEND:OutboundInternetDNSLookupTraffic</code> (source text)<br><code>ATTACK:T1568</code> → <code>D3FEND:OutboundInternetDNSLookupTraffic</code> (source text)<br><code>ATTACK:T1568.001</code> → <code>D3FEND:OutboundInternetDNSLookupTraffic</code> (common object)<br><code>ATTACK:T1568.002</code> → <code>D3FEND:OutboundInternetDNSLookupTraffic</code> (common object)<br><code>ATTACK:T1568.003</code> → <code>D3FEND:OutboundInternetDNSLookupTraffic</code> (common object) |
| flow | <code>delivery = network</code><br><code>network_scope = internet</code><br><code>perimeter_direction = outbound</code><br><code>service = file_transfer</code> | — | <code>ATTACK:T1071.002</code> → <code>D3FEND:OutboundInternetFileTransferTraffic</code> (source text) |
| flow | <code>delivery = network</code><br><code>network_scope = internet</code><br><code>perimeter_direction = outbound</code><br><code>service = mail</code> | — | <code>ATTACK:T1071.003</code> → <code>D3FEND:OutboundInternetMailTraffic</code> (source text) |
| flow | <code>delivery = network</code><br><code>network_scope = internet</code><br><code>perimeter_direction = outbound</code><br><code>service = web</code> | — | <code>ATTACK:T1071.001</code> → <code>D3FEND:OutboundInternetWebTraffic</code> (source text)<br><code>ATTACK:T1102</code> → <code>D3FEND:OutboundInternetWebTraffic</code> (source text)<br><code>ATTACK:T1102.001</code> → <code>D3FEND:OutboundInternetWebTraffic</code> (common object)<br><code>ATTACK:T1102.002</code> → <code>D3FEND:OutboundInternetWebTraffic</code> (common object)<br><code>ATTACK:T1102.003</code> → <code>D3FEND:OutboundInternetWebTraffic</code> (common object)<br><code>ATTACK:T1197</code> → <code>D3FEND:OutboundInternetWebTraffic</code> (source text) |
| flow | <code>delivery = network</code><br><code>network_scope = internet</code><br><code>perimeter_direction = outbound</code> | — | <code>ATTACK:T1001</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (source text)<br><code>ATTACK:T1001.001</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (common object)<br><code>ATTACK:T1001.002</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (common object)<br><code>ATTACK:T1001.003</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (common object)<br><code>ATTACK:T1008</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (source text)<br><code>ATTACK:T1071</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (source text)<br><code>ATTACK:T1071.005</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (common object)<br><code>ATTACK:T1090</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (source text)<br><code>ATTACK:T1090.002</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (source text)<br><code>ATTACK:T1090.003</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (source text)<br><code>ATTACK:T1095</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (source text)<br><code>ATTACK:T1104</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (source text)<br><code>ATTACK:T1105</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (source text)<br><code>ATTACK:T1132</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (source text)<br><code>ATTACK:T1132.001</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (common object)<br><code>ATTACK:T1132.002</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (common object)<br><code>ATTACK:T1219</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (source text)<br><code>ATTACK:T1219.001</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (common object)<br><code>ATTACK:T1219.002</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (common object)<br><code>ATTACK:T1219.003</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (common object)<br><code>ATTACK:T1571</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (source text)<br><code>ATTACK:T1572</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (source text)<br><code>ESTM:EST000170</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (source text)<br><code>ESTM:EST000171</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code><br><code>network_scope = intranet</code><br><code>service = administrative</code> | — | <code>ATTACK:T1047</code> → <code>D3FEND:IntranetAdministrativeNetworkTraffic</code> (published relation)<br><code>ATTACK:T1110.003</code> → <code>D3FEND:IntranetAdministrativeNetworkTraffic</code> (published relation)<br><code>ATTACK:T1546.008</code> → <code>D3FEND:IntranetAdministrativeNetworkTraffic</code> (published relation) |
| flow | <code>delivery = network</code><br><code>network_scope = intranet</code><br><code>service = file_transfer</code> | — | <code>ATTACK:T1570</code> → <code>D3FEND:IntranetFileTransferTraffic</code> (source text) |
| flow | <code>delivery = network</code><br><code>network_scope = intranet</code> | — | <code>ATTACK:T1021</code> → <code>D3FEND:IntranetNetworkTraffic</code> (source text)<br><code>ATTACK:T1021.003</code> → <code>D3FEND:IntranetNetworkTraffic</code> (common object)<br><code>ATTACK:T1021.005</code> → <code>D3FEND:IntranetNetworkTraffic</code> (common object)<br><code>ATTACK:T1021.006</code> → <code>D3FEND:IntranetNetworkTraffic</code> (common object)<br><code>ATTACK:T1021.007</code> → <code>D3FEND:IntranetNetworkTraffic</code> (common object)<br><code>ATTACK:T1021.008</code> → <code>D3FEND:IntranetNetworkTraffic</code> (common object)<br><code>ATTACK:T1090.001</code> → <code>D3FEND:IntranetNetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code><br><code>protocol = tftp</code><br><code>service = file_transfer</code> | — | <code>ATTACK:T1542.005</code> → <code>D3FEND:TFTPNetworkTraffic</code> (published relation) |
| flow | <code>delivery = network</code><br><code>service = dns</code> | — | <code>ATTACK:T1637</code> → <code>D3FEND:DNSNetworkTraffic</code> (source text)<br><code>ATTACK:T1637.001</code> → <code>D3FEND:DNSNetworkTraffic</code> (common object) |
| flow | <code>delivery = network</code><br><code>service = web</code> | — | <code>ATTACK:T1481</code> → <code>D3FEND:WebNetworkTraffic</code> (source text)<br><code>ATTACK:T1481.001</code> → <code>D3FEND:WebNetworkTraffic</code> (common object)<br><code>ATTACK:T1481.002</code> → <code>D3FEND:WebNetworkTraffic</code> (common object)<br><code>ATTACK:T1481.003</code> → <code>D3FEND:WebNetworkTraffic</code> (common object) |
| flow | <code>delivery = network</code><br>satellite element | — | <code>SPACESHIELD:T2047</code> → <code>D3FEND:NetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code> | — | <code>ATTACK:T0869</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ATTACK:T0869.001</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>ATTACK:T0869.002</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>ATTACK:T0885</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ATTACK:T1205</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ATTACK:T1205.001</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ATTACK:T1205.002</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>ATTACK:T1437</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ATTACK:T1437.001</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>ATTACK:T1496.002</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ATTACK:T1509</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ATTACK:T1521</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ATTACK:T1521.001</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>ATTACK:T1521.002</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>ATTACK:T1521.003</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>ATTACK:T1643</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ESTM:EST000087</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ESTM:EST000168</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ESTM:EST000169</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ESTM:EST000172</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ESTM:EST000176</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>NISTMTC:APP-16</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>NISTMTC:APP-29</code> → <code>D3FEND:NetworkTraffic</code> (common object) |
| flow | <code>link_medium = wireless</code><br>satellite element | — | <code>SPACESHIELD:T2008</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPACESHIELD:T2048</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPARTA:IA-0003</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPARTA:IA-0004</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPARTA:LM-0003</code> → <code>D3FEND:WirelessLink</code> (source text) |
| flow | <code>link_medium = wireless</code> | — | <code>ATTACK:T0860</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>ATTACK:T1644</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>ESTM:EST000007</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>ESTM:EST000141</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>ESTM:EST000173</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>ESTM:EST000174</code> → <code>D3FEND:WirelessLink</code> (source text) |
| flow | <code>path = bus_transfer</code><br>satellite element | — | <code>SPACESHIELD:T2016</code> → <code>D3FEND:BusNetworkTraffic</code> (source text) |
| flow | <code>path = bus_transfer</code> | — | <code>ESTM:EST000048</code> → <code>D3FEND:BusNetworkTraffic</code> (source text)<br><code>ESTM:EST000049</code> → <code>D3FEND:BusNetworkTraffic</code> (source text)<br><code>ESTM:EST000140</code> → <code>D3FEND:BusNetworkTraffic</code> (source text)<br><code>ESTM:EST000143</code> → <code>D3FEND:BusNetworkTraffic</code> (source text)<br><code>ESTM:EST000175</code> → <code>D3FEND:BusNetworkTraffic</code> (source text) |
| flow | <code>path = crosslink</code><br>satellite element | — | <code>SPACESHIELD:T2039.003</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (source text)<br><code>SPARTA:IA-0003</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (published relation)<br><code>SPARTA:IA-0003</code> → <code>SPARTA:SD-0.0_3.0_9.0</code> (published relation)<br><code>SPARTA:LM-0003</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (published relation)<br><code>SPARTA:LM-0003</code> → <code>SPARTA:SD-0.0_3.0_9.0</code> (published relation)<br><code>SPARTA:LM-0007</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (published list) |
| flow | Any instance | — | <code>CAPEC:CAPEC-180</code> → <code>D3FEND:DigitalMessage</code> (published relation) |

**Also applies to** · [Actuator command](stencils-data-flow.md#f-exchange-actuator-command), [Authentication request](stencils-data-flow.md#f-exchange-authentication-request), [Data release](stencils-data-flow.md#f-exchange-data-release), [Database query](stencils-data-flow.md#f-exchange-database-query), [Identification broadcast](stencils-data-flow.md#f-exchange-identification-broadcast), [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request), [Management request](stencils-data-flow.md#f-exchange-management-request), [Mission data](stencils-data-flow.md#f-exchange-mission-data), [Navigation reference](stencils-data-flow.md#f-exchange-navigation-reference), [Parameter file](stencils-data-flow.md#f-exchange-parameter-file), [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement), [Scheduling request](stencils-data-flow.md#f-exchange-scheduling-request), [Sensor observation](stencils-data-flow.md#f-exchange-sensor-observation), [Software update](stencils-data-flow.md#f-exchange-software-update), [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization), [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry)

<a id="unauthorized-use-of-industrial-message"></a>

### Unauthorized use of industrial message

An attacker may use the industrial message for access or traffic that the operator did not permit.

**Stencil** · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>industrial_operation = protocol</code><br>satellite element | <code>authorization</code> | <code>SPARTA:EX-0005.02</code> → <code>D3FEND:OTProtocolMessage</code> (source text) |

**Paths from the general flow** · [Unauthorized use of data exchange](threats-authentication-and-authorization-failures.md#unauthorized-use-of-data-exchange)

<a id="unauthorized-use-of-session"></a>

### Unauthorized use of session

An attacker may use the session for access or traffic that the operator did not permit.

**Stencil** · [Session](stencils-data-flow.md#f-exchange-session)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>access_scope = remote</code><br><code>session_kind = login</code><br><code>boundary = True</code><br><code>crossing = in</code> | <code>credential_reuse</code><br><code>reauthentication</code> | <code>SPARTA:LM-0007</code> → <code>D3FEND:RemoteLoginSession</code> (source text) |
| flow | <code>access_scope = remote</code><br><code>session_kind = login</code><br><code>boundary = True</code><br><code>crossing = in</code><br><code>exposure = external</code> if stated | <code>credential_reuse</code> | <code>ATTACK:T1199</code> → <code>D3FEND:RemoteLoginSession</code> (published relation) |
| flow | <code>access_scope = remote</code><br><code>session_kind = login</code><br><code>boundary = True</code><br><code>crossing = in</code><br><code>exposure = external</code> if stated | <code>reauthentication</code> | <code>ATTACK:T0886</code> → <code>D3FEND:RemoteLoginSession</code> (published relation)<br><code>ATTACK:T1133</code> → <code>D3FEND:RemoteLoginSession</code> (published relation)<br><code>ESTM:EST000038</code> → <code>D3FEND:RemoteLoginSession</code> (source text) |
| flow | <code>access_scope = remote</code><br><code>session_kind = login</code> | — | <code>ATTACK:T0822</code> → <code>D3FEND:RemoteLoginSession</code> (common object)<br><code>ATTACK:T1021</code> → <code>D3FEND:RemoteLoginSession</code> (source text)<br><code>ATTACK:T1021.003</code> → <code>D3FEND:RemoteLoginSession</code> (common object)<br><code>ATTACK:T1021.005</code> → <code>D3FEND:RemoteLoginSession</code> (common object)<br><code>ATTACK:T1021.006</code> → <code>D3FEND:RemoteLoginSession</code> (common object)<br><code>ATTACK:T1021.007</code> → <code>D3FEND:RemoteLoginSession</code> (common object)<br><code>ATTACK:T1021.008</code> → <code>D3FEND:RemoteLoginSession</code> (common object)<br><code>CAPEC:CAPEC-555</code> → <code>D3FEND:RemoteLoginSession</code> (source text)<br><code>ESTM:EST000135</code> → <code>D3FEND:RemoteLoginSession</code> (source text) |
| flow | <code>access_scope = remote</code><br><code>session_kind = terminal</code> | — | <code>SPARTA:EX-0009.02</code> → <code>D3FEND:RemoteTerminalSession</code> (published relation) |
| flow | <code>access_scope = remote</code> | <code>reauthentication</code> | <code>ATTACK:T1563</code> → <code>D3FEND:RemoteSession</code> (published relation) |
| flow | <code>access_scope = remote</code> | — | <code>ESTM:EST000050</code> → <code>D3FEND:RemoteSession</code> (source text)<br><code>ESTM:EST000090</code> → <code>D3FEND:RemoteSession</code> (source text) |
| flow | <code>protocol = rdp</code><br><code>boundary = True</code><br><code>crossing = in</code> | <code>credential_reuse</code><br><code>reauthentication</code> | <code>ATTACK:T1021.001</code> → <code>D3FEND:RDPSession</code> (published relation)<br><code>SPARTA:LM-0007</code> → <code>D3FEND:RDPSession</code> (source text) |
| flow | <code>protocol = rdp</code><br><code>boundary = True</code><br><code>crossing = in</code><br><code>exposure = external</code> if stated | <code>credential_reuse</code> | <code>ATTACK:T1199</code> → <code>D3FEND:RDPSession</code> (published relation) |
| flow | <code>protocol = rdp</code><br><code>boundary = True</code><br><code>crossing = in</code><br><code>exposure = external</code> if stated | <code>reauthentication</code> | <code>ATTACK:T0886</code> → <code>D3FEND:RDPSession</code> (published relation)<br><code>ATTACK:T1133</code> → <code>D3FEND:RDPSession</code> (published relation)<br><code>ESTM:EST000038</code> → <code>D3FEND:RDPSession</code> (source text) |
| flow | <code>protocol = rdp</code> | <code>reauthentication</code> | <code>ATTACK:T1563.002</code> → <code>D3FEND:RDPSession</code> (published relation) |
| flow | <code>protocol = rdp</code> | — | <code>ATTACK:T0822</code> → <code>D3FEND:RDPSession</code> (common object)<br><code>ATTACK:T1021</code> → <code>D3FEND:RDPSession</code> (source text)<br><code>ATTACK:T1021.003</code> → <code>D3FEND:RDPSession</code> (common object)<br><code>ATTACK:T1021.005</code> → <code>D3FEND:RDPSession</code> (common object)<br><code>ATTACK:T1021.006</code> → <code>D3FEND:RDPSession</code> (common object)<br><code>ATTACK:T1021.007</code> → <code>D3FEND:RDPSession</code> (common object)<br><code>ATTACK:T1021.008</code> → <code>D3FEND:RDPSession</code> (common object)<br><code>CAPEC:CAPEC-555</code> → <code>D3FEND:RDPSession</code> (source text)<br><code>ESTM:EST000135</code> → <code>D3FEND:RDPSession</code> (source text) |
| flow | <code>protocol = ssh</code><br><code>boundary = True</code><br><code>crossing = in</code> | <code>credential_reuse</code><br><code>reauthentication</code> | <code>ATTACK:T1021.004</code> → <code>D3FEND:SSHSession</code> (published relation)<br><code>SPARTA:LM-0007</code> → <code>D3FEND:SSHSession</code> (source text) |
| flow | <code>protocol = ssh</code><br><code>boundary = True</code><br><code>crossing = in</code><br><code>exposure = external</code> if stated | <code>credential_reuse</code> | <code>ATTACK:T1199</code> → <code>D3FEND:SSHSession</code> (published relation) |
| flow | <code>protocol = ssh</code><br><code>boundary = True</code><br><code>crossing = in</code><br><code>exposure = external</code> if stated | <code>reauthentication</code> | <code>ATTACK:T0886</code> → <code>D3FEND:SSHSession</code> (published relation)<br><code>ATTACK:T1133</code> → <code>D3FEND:SSHSession</code> (published relation)<br><code>ESTM:EST000038</code> → <code>D3FEND:SSHSession</code> (source text) |
| flow | <code>protocol = ssh</code> | <code>reauthentication</code> | <code>ATTACK:T1563.001</code> → <code>D3FEND:SSHSession</code> (published relation) |
| flow | <code>protocol = ssh</code> | — | <code>ATTACK:T0822</code> → <code>D3FEND:SSHSession</code> (common object)<br><code>ATTACK:T1021</code> → <code>D3FEND:SSHSession</code> (source text)<br><code>ATTACK:T1021.003</code> → <code>D3FEND:SSHSession</code> (common object)<br><code>ATTACK:T1021.005</code> → <code>D3FEND:SSHSession</code> (common object)<br><code>ATTACK:T1021.006</code> → <code>D3FEND:SSHSession</code> (common object)<br><code>ATTACK:T1021.007</code> → <code>D3FEND:SSHSession</code> (common object)<br><code>ATTACK:T1021.008</code> → <code>D3FEND:SSHSession</code> (common object)<br><code>CAPEC:CAPEC-555</code> → <code>D3FEND:SSHSession</code> (source text)<br><code>ESTM:EST000135</code> → <code>D3FEND:SSHSession</code> (source text) |
| flow | <code>session_kind = login</code><br><code>boundary = True</code><br><code>crossing = in</code><br><code>exposure = external</code> if stated | <code>credential_reuse</code> | <code>ATTACK:T1199</code> → <code>D3FEND:LoginSession</code> (published relation) |
| flow | <code>session_kind = login</code> | — | <code>ATTACK:T1134.003</code> → <code>D3FEND:LoginSession</code> (published relation)<br><code>ESTM:EST000005</code> → <code>D3FEND:LoginSession</code> (source text) |
| flow | <code>session_kind = network</code><br><code>boundary = True</code><br><code>crossing = in</code><br><code>exposure = external</code> if stated | <code>reauthentication</code> | <code>ATTACK:T1133</code> → <code>D3FEND:NetworkSession</code> (source text) |
| flow | Any instance | <code>reauthentication</code> | <code>CAPEC:CAPEC-593</code> → <code>D3FEND:Session</code> (source text) |
| flow | Any instance | — | <code>CAPEC:CAPEC-510</code> → <code>D3FEND:Session</code> (source text) |

**Paths from the general flow** · [Unauthorized use of data exchange](threats-authentication-and-authorization-failures.md#unauthorized-use-of-data-exchange)

## Data store

<a id="unauthorized-use-of-configuration"></a>

### Unauthorized use of configuration

An attacker may use the content of the configuration in a way that the operator did not permit.

**Stencil** · [Configuration](stencils-data-store.md#s-data-storage-configuration)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>configuration_kind = system_configuration</code><br><code>representation = database</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read']</code> | — | <code>ATTACK:T1218.014</code> → <code>D3FEND:SystemConfigurationDatabase</code> (published relation) |
| source | <code>configuration_kind = system_configuration</code><br><code>representation = database_record</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read']</code> | — | <code>ATTACK:T1218.002</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (published relation) |

<a id="unauthorized-use-of-file-and-volume-repository"></a>

### Unauthorized use of file and volume repository

An attacker may use the content of the file and volume repository in a way that the operator did not permit.

**Stencil** · [File and volume repository](stencils-data-store.md#s-data-storage-repository)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>representation = file</code><br><code>script_context = web</code><br><code>stored_content = script</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read']</code> | — | <code>CAPEC:CAPEC-87</code> → <code>D3FEND:WebScriptFile</code> (source text) |
| source | <code>representation = file</code><br><code>stored_content = executable</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read']</code> | — | <code>ATTACK:T1218</code> → <code>D3FEND:ExecutableFile</code> (source text)<br><code>ATTACK:T1218.002</code> → <code>D3FEND:ExecutableFile</code> (source text)<br><code>ATTACK:T1218.004</code> → <code>D3FEND:ExecutableFile</code> (common object)<br><code>ATTACK:T1218.007</code> → <code>D3FEND:ExecutableFile</code> (common object)<br><code>ATTACK:T1218.008</code> → <code>D3FEND:ExecutableFile</code> (common object)<br><code>ATTACK:T1218.009</code> → <code>D3FEND:ExecutableFile</code> (common object)<br><code>ATTACK:T1218.010</code> → <code>D3FEND:ExecutableFile</code> (common object)<br><code>ATTACK:T1218.011</code> → <code>D3FEND:ExecutableFile</code> (source text)<br><code>ATTACK:T1218.012</code> → <code>D3FEND:ExecutableFile</code> (common object)<br><code>ATTACK:T1218.014</code> → <code>D3FEND:ExecutableFile</code> (source text)<br><code>ATTACK:T1218.015</code> → <code>D3FEND:ExecutableFile</code> (common object) |
| source | <code>representation = file</code><br><code>stored_content = shared_library</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read']</code> | — | <code>ATTACK:T0894</code> → <code>D3FEND:SharedLibraryFile</code> (published relation)<br><code>ATTACK:T1129</code> → <code>D3FEND:SharedLibraryFile</code> (source text)<br><code>ATTACK:T1218.011</code> → <code>D3FEND:SharedLibraryFile</code> (published relation)<br><code>ATTACK:T1546.009</code> → <code>D3FEND:SharedLibraryFile</code> (published relation)<br><code>ATTACK:T1546.010</code> → <code>D3FEND:SharedLibraryFile</code> (published relation) |
| source | <code>storage_medium = removable_media_device</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read']</code> | <code>flow.authorization</code> | <code>ATTACK:T1092</code> → <code>D3FEND:RemovableMediaDevice</code> (published relation) |
| source | <code>storage_medium = removable_media_device</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read']</code> | — | <code>ATTACK:T1458</code> → <code>D3FEND:RemovableMediaDevice</code> (source text)<br><code>ESTM:EST000003</code> → <code>D3FEND:RemovableMediaDevice</code> (source text)<br><code>ESTM:EST000136</code> → <code>D3FEND:RemovableMediaDevice</code> (source text)<br><code>ESTM:EST000166</code> → <code>D3FEND:RemovableMediaDevice</code> (source text)<br><code>NISTMTC:PHY-1</code> → <code>D3FEND:RemovableMediaDevice</code> (common object)<br><code>NISTMTC:PHY-2</code> → <code>D3FEND:RemovableMediaDevice</code> (common object)<br><code>NISTMTC:STA-6</code> → <code>D3FEND:RemovableMediaDevice</code> (common object) |
| source | <code>storage_tier = secondary</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read']</code> | — | <code>CAPEC:CAPEC-402</code> → <code>D3FEND:SecondaryStorage</code> (source text) |
| source | <code>stored_content = executable_binary</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read']</code> | — | <code>ATTACK:T0894</code> → <code>D3FEND:ExecutableBinary</code> (source text)<br><code>ATTACK:T1546.015</code> → <code>D3FEND:ExecutableBinary</code> (published relation) |

<a id="unauthorized-use-of-data-store"></a>

### Unauthorized use of data store

An attacker may use the content of the data store in a way that the operator did not permit.

**Stencil** · [Generic store](stencils-data-store.md#s-data-storage)


**Paths from its functions or kinds** · [Unauthorized use of configuration](threats-authentication-and-authorization-failures.md#unauthorized-use-of-configuration), [Unauthorized use of mission archive](threats-authentication-and-authorization-failures.md#unauthorized-use-of-mission-archive), [Unauthorized use of file and volume repository](threats-authentication-and-authorization-failures.md#unauthorized-use-of-file-and-volume-repository)

<a id="unauthorized-use-of-mission-archive"></a>

### Unauthorized use of mission archive

An attacker may use the content of the mission archive in a way that the operator did not permit.

**Stencil** · [Mission archive](stencils-data-store.md#s-data-storage-mission-archive)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>deployment = ground</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read']</code> | — | <code>ATTACK:T1021.002</code> → <code>AEROGND:GF:Network Storage Services/Mission Storage Services (e.g., NAS/SAN)</code> (published list) |

## External entity

<a id="abuse-of-trust-in-external-requester"></a>

### Abuse of trust in external requester

An attacker may abuse the trust placed in external requester.

**Stencil** · [External requester](stencils-external-entity.md#e-participant)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>participant_role = user</code> | — | <code>ATTACK:T1657</code> → <code>D3FEND:User</code> (source text)<br><code>SPARTA:IA-0009.03</code> → <code>D3FEND:User</code> (source text) |

## Process

<a id="unauthorized-use-of-api-credential-and-token-management"></a>

### Unauthorized use of API credential and token management

An attacker may use the functions of API credential and token management without the required permission.

**Stencil** · [API Credential and Token Management](stencils-process.md#p-ground-station-as-a-service-api-credential-and-token-management)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1550</code> → <code>AEROGND:GF:Access &amp; Credential Management/API Credential and Token Management</code> (published list)<br><code>ATTACK:T1550.002</code> → <code>AEROGND:GF:Access &amp; Credential Management/API Credential and Token Management</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of ground station service](threats-authentication-and-authorization-failures.md#unauthorized-use-of-ground-station-service)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-access-enforcement"></a>

### Unauthorized use of access enforcement

An attacker may use the functions of access enforcement without the required permission.

**Stencil** · [Access enforcement](stencils-process.md#p-shared-access-control)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1078</code> → <code>AEROGND:GF:Launch Security Services/Access Control</code> (published list)<br><code>ATTACK:T1078</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (published list)<br><code>ATTACK:T1110</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (published list)<br><code>ATTACK:T1548</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (published list)<br><code>ATTACK:T1548.005</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (common object)<br><code>ATTACK:T1548.006</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (common object)<br><code>ATTACK:T1550</code> → <code>AEROGND:GF:Launch Security Services/Access Control</code> (published list)<br><code>ATTACK:T1550</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (published list)<br><code>ATTACK:T1550.002</code> → <code>AEROGND:GF:Launch Security Services/Access Control</code> (common object)<br><code>ATTACK:T1550.002</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (common object) |
| target | satellite element | — | <code>AERO:SV-AC-1</code> → <code>D3FEND:AccessMediator</code> (source text) |
| target | Any instance | <code>input_validation</code> | <code>CAPEC:CAPEC-180</code> → <code>D3FEND:AccessMediator</code> (source text) |
| target | Any instance | — | <code>CAPEC:CAPEC-1</code> → <code>D3FEND:AccessMediator</code> (source text)<br><code>CAPEC:CAPEC-122</code> → <code>D3FEND:AccessMediator</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of launch integration &amp; operations](threats-authentication-and-authorization-failures.md#unauthorized-use-of-launch-integration-operations), [Unauthorized use of mission operations center](threats-authentication-and-authorization-failures.md#unauthorized-use-of-mission-operations-center)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-access-management"></a>

### Unauthorized use of access management

An attacker may use the functions of access management without the required permission.

**Stencil** · [Access management](stencils-process.md#p-access-management)


**Paths from its functions or kinds** · [Unauthorized use of authorization](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authorization), [Unauthorized use of privilege management](threats-authentication-and-authorization-failures.md#unauthorized-use-of-privilege-management), [Unauthorized use of access enforcement](threats-authentication-and-authorization-failures.md#unauthorized-use-of-access-enforcement), [Unauthorized use of authentication](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authentication)

**Paths from the parts that it contains** · [Unauthorized use of computing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-computing), [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution), [Unauthorized use of operating system services](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operating-system-services), [Unauthorized use of operator interface](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operator-interface), [Unauthorized use of timekeeping](threats-authentication-and-authorization-failures.md#unauthorized-use-of-timekeeping), [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking)

<a id="unauthorized-use-of-antenna-coupling"></a>

### Unauthorized use of antenna coupling

An attacker may use the functions of antenna coupling without the required permission.

**Stencil** · [Antenna coupling](stencils-process.md#p-communications-antenna-coupling)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPARTA:IA-0004.02</code> → <code>SPARTA:SD-0.0_1.0_1.0_15.0_1.0</code> (published list) |

<a id="unauthorized-use-of-application-execution"></a>

### Unauthorized use of application execution

An attacker may use the functions of application execution without the required permission.

**Stencil** · [Application execution](stencils-process.md#p-computing-application-execution)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>application_kind = browser</code> | — | <code>ATTACK:T1185</code> → <code>D3FEND:Browser</code> (source text)<br><code>ATTACK:T1456</code> → <code>D3FEND:Browser</code> (source text)<br><code>CAPEC:CAPEC-48</code> → <code>D3FEND:Browser</code> (source text)<br><code>NISTMTC:CEL-22</code> → <code>D3FEND:Browser</code> (common object) |
| target | <code>application_kind = build_tool</code> | — | <code>ESTM:EST000021</code> → <code>D3FEND:BuildTool</code> (source text)<br><code>ESTM:EST000094</code> → <code>D3FEND:BuildTool</code> (source text) |
| target | <code>application_kind = compiler</code> | — | <code>ATTACK:T1127.001</code> → <code>D3FEND:Compiler</code> (published relation) |
| target | <code>application_kind = credential_management_system</code><br>satellite element | — | <code>SPACESHIELD:T2015.001</code> → <code>D3FEND:CredentialManagementSystem</code> (source text) |
| target | <code>application_kind = software_deployment_tool</code> | — | <code>ATTACK:T1072</code> → <code>D3FEND:SoftwareDeploymentTool</code> (source text) |
| target | <code>application_kind = virtualization_software</code> | — | <code>ATTACK:T1564.006</code> → <code>D3FEND:VirtualizationSoftware</code> (source text)<br><code>ATTACK:T1675</code> → <code>D3FEND:VirtualizationSoftware</code> (source text) |
| target | <code>application_kind = web_server_application</code> | — | <code>CAPEC:CAPEC-58</code> → <code>D3FEND:WebServerApplication</code> (source text) |
| target | <code>intended_user = developer</code> | — | <code>ATTACK:T1127</code> → <code>D3FEND:DeveloperApplication</code> (source text) |
| target | <code>isolation = container</code> | — | <code>ATTACK:T1609</code> → <code>D3FEND:ContainerProcess</code> (source text)<br><code>ESTM:EST000101</code> → <code>D3FEND:ContainerProcess</code> (source text) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPARTA:EX-0002</code> → <code>D3FEND:Process</code> (published relation) |
| target | <code>boundary = True</code><br><code>crossing = in</code> | <code>input_validation</code> | <code>CAPEC:CAPEC-201</code> → <code>D3FEND:Application</code> (source text) |
| target | <code>boundary = True</code><br><code>crossing = in</code> | — | <code>ESTM:EST000138</code> → <code>D3FEND:Application</code> (source text) |
| target | Any instance | — | <code>ATTACK:T0863</code> → <code>D3FEND:Application</code> (source text)<br><code>ATTACK:T0871</code> → <code>D3FEND:Application</code> (common object)<br><code>ATTACK:T1127.002</code> → <code>D3FEND:Application</code> (source text)<br><code>ATTACK:T1127.003</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1204</code> → <code>D3FEND:Application</code> (source text)<br><code>ATTACK:T1204.001</code> → <code>D3FEND:Application</code> (common object)<br><code>ATTACK:T1204.002</code> → <code>D3FEND:Application</code> (source text)<br><code>ATTACK:T1204.003</code> → <code>D3FEND:Application</code> (common object)<br><code>ATTACK:T1204.004</code> → <code>D3FEND:Application</code> (common object)<br><code>ATTACK:T1204.005</code> → <code>D3FEND:Application</code> (common object)<br><code>ATTACK:T1218.014</code> → <code>D3FEND:Software</code> (published relation)<br><code>ATTACK:T1407</code> → <code>D3FEND:Application</code> (source text)<br><code>ATTACK:T1541</code> → <code>D3FEND:Application</code> (source text)<br><code>ATTACK:T1622</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1627</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1648</code> → <code>D3FEND:Application</code> (source text)<br><code>ATTACK:T1658</code> → <code>D3FEND:Application</code> (source text)<br><code>ATTACK:T1664</code> → <code>D3FEND:Application</code> (source text)<br><code>ATTACK:T1678</code> → <code>D3FEND:Process</code> (source text)<br><code>CAPEC:CAPEC-113</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-121</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-133</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-160</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-179</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-212</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-234</code> → <code>D3FEND:Process</code> (source text)<br><code>CAPEC:CAPEC-237</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-36</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-503</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-554</code> → <code>D3FEND:Application</code> (source text)<br><code>ESTM:EST000023</code> → <code>D3FEND:Application</code> (source text)<br><code>ESTM:EST000029</code> → <code>D3FEND:Process</code> (source text)<br><code>ESTM:EST000064</code> → <code>D3FEND:Application</code> (source text)<br><code>ESTM:EST000076</code> → <code>D3FEND:Process</code> (source text)<br><code>ESTM:EST000096</code> → <code>D3FEND:Process</code> (source text)<br><code>NISTMTC:APP-19</code> → <code>D3FEND:Application</code> (common object)<br><code>NISTMTC:APP-20</code> → <code>D3FEND:Application</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of computing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-computing)

**Also applies to** · [Active Defense Execution](stencils-process.md#p-ground-security-operations-center-active-defense-execution), [Adversary Deception Techniques](stencils-process.md#p-ground-security-operations-center-adversary-deception-techniques), [Anomaly Detection and Trend Analysis](stencils-process.md#p-mission-operations-center-anomaly-detection-and-trend-analysis), [Approach guidance](stencils-process.md#p-docking-approach-guidance), [Asset Resource Modeling](stencils-process.md#p-mission-operations-center-asset-resource-modeling), [Asset and Threat Telemetry Aggregation](stencils-process.md#p-ground-security-operations-center-asset-and-threat-telemetry-aggregation), [Asset inventory](stencils-process.md#p-computing-asset-inventory), [Attitude control](stencils-process.md#p-attitude-determination-and-control-attitude-control), [Attitude determination](stencils-process.md#p-attitude-determination-and-control-attitude-determination), [Audit Logging &amp; Centralized Log Management](stencils-process.md#p-mission-operations-center-audit-logging-centralized-log-management), [Auto-tracking](stencils-process.md#p-ground-station-auto-tracking), [Autonomous Recovery](stencils-process.md#p-command-and-data-handling-autonomous-recovery), [Boot loading](stencils-process.md#p-computing-boot-loading), [Bootstrapping protocols](stencils-process.md#p-networking-bootstrapping-protocols), [Command &amp; Telemetry Dictionary Management](stencils-process.md#p-mission-operations-center-command-telemetry-dictionary-management), [Command Execution](stencils-process.md#p-command-and-data-handling-command-execution), [Command History Logging and Playback](stencils-process.md#p-mission-operations-center-command-history-logging-and-playback), [Command Sequencing](stencils-process.md#p-mission-operations-center-command-sequencing), [Command Uplink Gateway](stencils-process.md#p-ground-station-as-a-service-command-uplink-gateway), [Control law execution](stencils-process.md#p-industrial-control-control-logic), [Cybersecurity Operations](stencils-process.md#p-launch-integration-operations-cybersecurity-operations), [DHCP Service](stencils-process.md#p-computing-dhcp-service), [Data Analysis](stencils-process.md#p-launch-integration-operations-data-analysis), [Data Distribution Services](stencils-process.md#p-mission-operations-center-data-distribution-services), [Data Mux / Demux](stencils-process.md#p-ground-station-data-mux-demux), [Data acquisition](stencils-process.md#p-sensors-and-actuators-data-acquisition), [Database Service](stencils-process.md#p-computing-database-service), [Diagnostic Algorithms](stencils-process.md#p-command-and-data-handling-diagnostic-algorithms), [Directory Service](stencils-process.md#p-computing-directory-service), [Encryption and decryption](stencils-process.md#p-cryptographic-processing-encryption), [Ephemeris Management](stencils-process.md#p-mission-operations-center-ephemeris-management), [Error Handling](stencils-process.md#p-command-and-data-handling-error-handling), [Event Logging](stencils-process.md#p-command-and-data-handling-event-logging), [File Share Service](stencils-process.md#p-computing-file-share-service), [Flight System Safety](stencils-process.md#p-launch-integration-operations-flight-system-safety), [Flight software execution](stencils-process.md#p-computing-flight-software-execution), [Ground payload commanding](stencils-process.md#p-mission-operations-center-payload-command-and-control), [Infrastructure as Code / Platform as Code](stencils-process.md#p-mission-operations-center-infrastructure-as-code-platform-as-code), [Integrity Check](stencils-process.md#p-cryptographic-processing-integrity-check), [Interactive commanding](stencils-process.md#p-mission-operations-center-real-time-commanding-interface), [Intrusion detection](stencils-process.md#p-shared-intrusion-detection), [Launch Visualization](stencils-process.md#p-launch-integration-operations-launch-visualization), [Launch control](stencils-process.md#p-launch-integration-operations-launch-control), [Mail Service](stencils-process.md#p-computing-mail-service), [Mail relay](stencils-process.md#p-networking-mail-relay), [Malware and Artifact Analysis](stencils-process.md#p-ground-security-operations-center-malware-and-artifact-analysis), [Maneuver execution](stencils-process.md#p-propulsion-maneuver-execution), [Mission Data Processing](stencils-process.md#p-mission-operations-center-mission-data-processing), [Network reporting](stencils-process.md#p-networking-network-reporting), [Onboard data processing](stencils-process.md#p-command-and-data-handling-data-processing), [One-way forwarding](stencils-process.md#p-networking-one-way-forwarding), [Operator Console Management](stencils-process.md#p-mission-operations-center-operator-console-management), [Orbit Determination](stencils-process.md#p-mission-operations-center-orbit-determination), [Orbit Propagation/Pass Predictions](stencils-process.md#p-mission-operations-center-orbit-propagation-pass-predictions), [Payload data handling](stencils-process.md#p-payload-payload-data-handling), [Payload telemetry and command link](stencils-process.md#p-payload-payload-telemetry-tracking-and-command), [Perimeter enforcement](stencils-process.md#p-networking-perimeter-enforcement), [Planning](stencils-process.md#p-mission-operations-center-planning), [Position Determination](stencils-process.md#p-attitude-determination-and-control-position-determination), [Power management](stencils-process.md#p-electrical-power-power-management), [Power monitoring](stencils-process.md#p-electrical-power-power-monitoring), [Protocol handling](stencils-process.md#p-command-and-data-handling-protocol-handling), [Protocol stack management](stencils-process.md#p-networking-protocol-stack-management), [Ranging / Doppler Measure](stencils-process.md#p-ground-station-ranging-doppler-measure), [Rate Checkers](stencils-process.md#p-mission-operations-center-rate-checkers), [Redundancy Analysis](stencils-process.md#p-command-and-data-handling-redundancy-analysis), [Resource Estimation/Modeling and Allocation](stencils-process.md#p-mission-operations-center-resource-estimation-modeling-and-allocation), [Routing and traffic integrity](stencils-process.md#p-networking-routing-and-traffic-integrity), [Scheduling](stencils-process.md#p-mission-operations-center-scheduling), [Secure Boot and Firmware Verification](stencils-process.md#p-cryptographic-processing-secure-boot-and-firmware-verification), [Secure Configuration Management](stencils-process.md#p-mission-operations-center-secure-configuration-management), [Secure Key Exchange/Key Management](stencils-process.md#p-cryptographic-processing-secure-key-exchange-key-management), [Security event collection](stencils-process.md#p-computing-security-monitoring), [Sensor Data Analytics](stencils-process.md#p-command-and-data-handling-sensor-data-analytics), [Sensor Fusion](stencils-process.md#p-attitude-determination-and-control-sensor-fusion), [Software Monitoring](stencils-process.md#p-command-and-data-handling-software-monitoring), [Spacecraft Performance Monitoring](stencils-process.md#p-mission-operations-center-spacecraft-performance-monitoring), [Task scheduling](stencils-process.md#p-computing-task-scheduling), [Telemetry Downlink Gateway](stencils-process.md#p-ground-station-as-a-service-telemetry-downlink-gateway), [Telemetry Ingestion and Decoding](stencils-process.md#p-mission-operations-center-telemetry-ingestion-and-decoding), [Telemetry Trending and Visualization](stencils-process.md#p-mission-operations-center-telemetry-trending-and-visualization), [Telemetry and Commanding Relay](stencils-process.md#p-launch-integration-operations-telemetry-and-commanding-relay), [Telemetry collection](stencils-process.md#p-shared-telemetry-collection), [Test Management](stencils-process.md#p-launch-integration-operations-test-management), [Threat Intelligence Correlation](stencils-process.md#p-ground-security-operations-center-threat-intelligence-correlation), [Time Synchronization Services](stencils-process.md#p-mission-operations-center-time-synchronization-services), [Time distribution management](stencils-process.md#p-networking-time-distribution-management), [Vehicle health monitoring](stencils-process.md#p-command-and-data-handling-health-monitoring-health-and-safety), [Vulnerability Risk Management](stencils-process.md#p-ground-security-operations-center-vulnerability-risk-management)

<a id="unauthorized-use-of-authentication"></a>

### Unauthorized use of authentication

An attacker may use the functions of authentication without the required permission.

**Stencil** · [Authentication](stencils-process.md#p-shared-authentication)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>access_scope = remote</code> | — | <code>ATTACK:T1621</code> → <code>D3FEND:RemoteAuthenticationService</code> (published relation) |
| target | <code>account_count = multiple</code> if stated<br><code>flow.credential_type = password</code> if stated<br>flow = [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) if stated | <code>attempt_limiting</code> | <code>ATTACK:T1110.003</code> → <code>D3FEND:AuthenticationService</code> (source text) |
| target | <code>account_count = single</code> if stated<br><code>flow.credential_type = password</code> if stated<br>flow = [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) if stated | <code>attempt_limiting</code> | <code>ATTACK:T1110.001</code> → <code>D3FEND:AuthenticationService</code> (source text) |
| target | Any instance | <code>attempt_limiting</code> | <code>ATTACK:T1110</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ATTACK:T1110.004</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-112</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-21</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-49</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-560</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-561</code> → <code>D3FEND:AuthenticationService</code> (common object)<br><code>CAPEC:CAPEC-565</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-600</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-653</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-70</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ESTM:EST000108</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>SPACESHIELD:T2038.001</code> → <code>D3FEND:AuthenticationService</code> (source text) |
| target | Any instance | — | <code>AERO:SV-AC-1</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ATTACK:T0859</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ATTACK:T1078</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ATTACK:T1078.001</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ATTACK:T1078.002</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ATTACK:T1078.003</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ATTACK:T1078.004</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ATTACK:T1461</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ATTACK:T1550</code> → <code>D3FEND:AuthenticationService</code> (published relation)<br><code>ATTACK:T1550.001</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ATTACK:T1550.002</code> → <code>D3FEND:AuthenticationService</code> (common object)<br><code>ATTACK:T1550.003</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ATTACK:T1550.004</code> → <code>D3FEND:AuthenticationService</code> (published relation)<br><code>ATTACK:T1676</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ATTACK:T1694.002</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ATTACK:T1696</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ATTACK:T1696.001</code> → <code>D3FEND:AuthenticationService</code> (common object)<br><code>ATTACK:T1696.002</code> → <code>D3FEND:AuthenticationService</code> (common object)<br><code>CAPEC:CAPEC-114</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-115</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-16</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-390</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-391</code> → <code>D3FEND:AuthenticationService</code> (common object)<br><code>CAPEC:CAPEC-395</code> → <code>D3FEND:AuthenticationService</code> (common object)<br><code>CAPEC:CAPEC-50</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-555</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-60</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-644</code> → <code>D3FEND:AuthenticationService</code> (common object)<br><code>CAPEC:CAPEC-652</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-90</code> → <code>D3FEND:AuthenticationService</code> (common object)<br><code>ESTM:EST000006</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ESTM:EST000054</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ESTM:EST000139</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>SPACESHIELD:T2009</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>SPACESHIELD:T2038</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>SPARTA:DE-0011</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>SPARTA:LM-0007</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>SPARTA:PER-0005</code> → <code>D3FEND:AuthenticationService</code> (source text) |

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-authorization"></a>

### Unauthorized use of authorization

An attacker may use the functions of authorization without the required permission.

**Stencil** · [Authorization](stencils-process.md#p-access-management-authorization)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | — | <code>ATTACK:T1671</code> → <code>D3FEND:AuthorizationService</code> (source text) |

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-autonomous-command-processing"></a>

### Unauthorized use of autonomous command processing

An attacker may use the functions of autonomous command processing without the required permission.

**Stencil** · [Autonomous command processing](stencils-process.md#p-shared-autonomous-command-processing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | satellite element | — | <code>AERO:SV-IT-5</code> → <code>SPARTA:SD-0.0_1.0_1.0_10.0</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of command and data handling](threats-authentication-and-authorization-failures.md#unauthorized-use-of-command-and-data-handling)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-capture-and-latching"></a>

### Unauthorized use of capture and latching

An attacker may use the functions of capture and latching without the required permission.

**Stencil** · [Capture and latching](stencils-process.md#p-docking-capture-and-latching)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | satellite element | — | <code>SPARTA:IA-0005.03</code> → <code>SPARTA:SD-0.0_3.0_3.0</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of docking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-docking)

<a id="unauthorized-use-of-command-acceptance"></a>

### Unauthorized use of command acceptance

An attacker may use the functions of command acceptance without the required permission.

**Stencil** · [Command acceptance](stencils-process.md#p-command-and-data-handling-receiving-commands)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>flow.path = uplink</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) if stated<br>satellite element | <code>command_authorization</code> | <code>SPARTA:IA-0007.02</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text) |
| target | satellite element | <code>command_authorization</code> | <code>AERO:SV-AC-8</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text)<br><code>SPACESHIELD:T2009.003</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text)<br><code>SPACESHIELD:T2019</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text)<br><code>SPACESHIELD:T2019.006</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text)<br><code>SPACESHIELD:T2038.001</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text)<br><code>SPACESHIELD:T2043</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text)<br><code>SPACESHIELD:T2043.001</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text)<br><code>SPARTA:IA-0010</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text) |
| target | satellite element | — | <code>SPACESHIELD:T1562.001</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text)<br><code>SPACESHIELD:T2008.004</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text)<br><code>SPARTA:EX-0011</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of command and data handling](threats-authentication-and-authorization-failures.md#unauthorized-use-of-command-and-data-handling), [Unauthorized use of payload](threats-authentication-and-authorization-failures.md#unauthorized-use-of-payload)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-command-and-data-handling"></a>

### Unauthorized use of command and data handling

An attacker may use the functions of command and data handling without the required permission.

**Stencil** · [Command and data handling](stencils-process.md#p-command-and-data-handling)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>flow.path = uplink</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) if stated<br>satellite element | <code>command_authorization</code> | <code>SPARTA:IA-0007.02</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (published relation) |
| target | satellite element | <code>command_authorization</code> | <code>AERO:SV-AC-8</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (source text)<br><code>SPARTA:EX-0005.02</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (source text) |

**Paths from its functions or kinds** · [Unauthorized use of command acceptance](threats-authentication-and-authorization-failures.md#unauthorized-use-of-command-acceptance), [Unauthorized use of safe mode](threats-authentication-and-authorization-failures.md#unauthorized-use-of-safe-mode), [Unauthorized use of secure Over-the-Air update](threats-authentication-and-authorization-failures.md#unauthorized-use-of-secure-over-the-air-update), [Unauthorized use of autonomous command processing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-autonomous-command-processing), [Unauthorized use of fault detection and recovery](threats-authentication-and-authorization-failures.md#unauthorized-use-of-fault-detection-and-recovery), [Unauthorized use of timekeeping](threats-authentication-and-authorization-failures.md#unauthorized-use-of-timekeeping)

**Paths from the parts that it contains** · [Unauthorized use of computing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-computing), [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution), [Unauthorized use of operating system services](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operating-system-services), [Unauthorized use of operator interface](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operator-interface), [Unauthorized use of antenna coupling](threats-authentication-and-authorization-failures.md#unauthorized-use-of-antenna-coupling), [Unauthorized use of transmission and reception](threats-authentication-and-authorization-failures.md#unauthorized-use-of-transmission-and-reception), [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking), [Unauthorized use of authorization](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authorization), [Unauthorized use of privilege management](threats-authentication-and-authorization-failures.md#unauthorized-use-of-privilege-management), [Unauthorized use of access enforcement](threats-authentication-and-authorization-failures.md#unauthorized-use-of-access-enforcement), [Unauthorized use of authentication](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authentication)

**Also applies to** · [Autonomous Recovery](stencils-process.md#p-command-and-data-handling-autonomous-recovery), [Command Execution](stencils-process.md#p-command-and-data-handling-command-execution), [Diagnostic Algorithms](stencils-process.md#p-command-and-data-handling-diagnostic-algorithms), [Error Handling](stencils-process.md#p-command-and-data-handling-error-handling), [Event Logging](stencils-process.md#p-command-and-data-handling-event-logging), [Intrusion detection](stencils-process.md#p-shared-intrusion-detection), [Onboard data processing](stencils-process.md#p-command-and-data-handling-data-processing), [Protocol handling](stencils-process.md#p-command-and-data-handling-protocol-handling), [Redundancy Analysis](stencils-process.md#p-command-and-data-handling-redundancy-analysis), [Sensor Data Analytics](stencils-process.md#p-command-and-data-handling-sensor-data-analytics), [Software Monitoring](stencils-process.md#p-command-and-data-handling-software-monitoring), [Telemetry collection](stencils-process.md#p-shared-telemetry-collection), [Vehicle health monitoring](stencils-process.md#p-command-and-data-handling-health-monitoring-health-and-safety)

<a id="unauthorized-use-of-communications"></a>

### Unauthorized use of communications

An attacker may use the functions of communications without the required permission.

**Stencil** · [Communications](stencils-process.md#p-communications)


**Paths from its functions or kinds** · [Unauthorized use of antenna coupling](threats-authentication-and-authorization-failures.md#unauthorized-use-of-antenna-coupling), [Unauthorized use of transmission and reception](threats-authentication-and-authorization-failures.md#unauthorized-use-of-transmission-and-reception)

**Paths from the parts that it contains** · [Unauthorized use of computing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-computing), [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution), [Unauthorized use of operating system services](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operating-system-services), [Unauthorized use of operator interface](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operator-interface), [Unauthorized use of timekeeping](threats-authentication-and-authorization-failures.md#unauthorized-use-of-timekeeping), [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking), [Unauthorized use of authentication](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authentication), [Unauthorized use of command acceptance](threats-authentication-and-authorization-failures.md#unauthorized-use-of-command-acceptance)

<a id="unauthorized-use-of-computing"></a>

### Unauthorized use of computing

An attacker may use the functions of computing without the required permission.

**Stencil** · [Computing](stencils-process.md#p-computing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>compute_role = host</code><br><code>workload = jump</code> | <code>privilege_enforcement</code> | <code>ATTACK:T1701</code> → <code>ATTACK:A0012</code> (published relation)<br><code>ATTACK:T1701.001</code> → <code>ATTACK:A0012</code> (published relation)<br><code>ATTACK:T1701.002</code> → <code>ATTACK:A0012</code> (published relation)<br><code>ATTACK:T1701.003</code> → <code>ATTACK:A0012</code> (published relation)<br><code>ATTACK:T1701.005</code> → <code>ATTACK:A0012</code> (published relation) |
| target | <code>compute_role = host</code><br><code>workload = jump</code> | — | <code>ATTACK:T0884</code> → <code>ATTACK:A0012</code> (published relation)<br><code>ATTACK:T1694</code> → <code>ATTACK:A0012</code> (published relation)<br><code>ATTACK:T1694.001</code> → <code>ATTACK:A0012</code> (published relation)<br><code>ATTACK:T1701.004</code> → <code>ATTACK:A0012</code> (published relation)<br><code>ATTACK:T1701.006</code> → <code>ATTACK:A0012</code> (published relation) |
| target | <code>compute_role = server</code><br><code>server_role = application</code><br><code>boundary = True</code><br><code>crossing = in</code> | — | <code>ATTACK:T0883</code> → <code>ATTACK:A0008</code> (published relation) |
| target | <code>compute_role = server</code><br><code>server_role = application</code> | <code>privilege_enforcement</code> | <code>ATTACK:T1701</code> → <code>ATTACK:A0008</code> (published relation)<br><code>ATTACK:T1701.001</code> → <code>ATTACK:A0008</code> (published relation)<br><code>ATTACK:T1701.002</code> → <code>ATTACK:A0008</code> (published relation)<br><code>ATTACK:T1701.003</code> → <code>ATTACK:A0008</code> (published relation)<br><code>ATTACK:T1701.005</code> → <code>ATTACK:A0008</code> (published relation) |
| target | <code>compute_role = server</code><br><code>server_role = application</code> | — | <code>ATTACK:T0884</code> → <code>ATTACK:A0008</code> (published relation)<br><code>ATTACK:T1694</code> → <code>ATTACK:A0008</code> (published relation)<br><code>ATTACK:T1694.001</code> → <code>ATTACK:A0008</code> (published relation)<br><code>ATTACK:T1701.004</code> → <code>ATTACK:A0008</code> (published relation)<br><code>ATTACK:T1701.006</code> → <code>ATTACK:A0008</code> (published relation) |
| target | <code>compute_role = server</code><br><code>server_role = control</code> | <code>privilege_enforcement</code> | <code>ATTACK:T1701</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T1701.001</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T1701.002</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T1701.003</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T1701.005</code> → <code>ATTACK:A0007</code> (published relation) |
| target | <code>compute_role = server</code><br><code>server_role = control</code> | — | <code>ATTACK:T0884</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T1694</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T1694.001</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T1701.004</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T1701.006</code> → <code>ATTACK:A0007</code> (published relation) |
| target | <code>compute_role = server</code> | <code>privilege_enforcement</code> | <code>ATTACK:T1428</code> → <code>D3FEND:Server</code> (source text)<br><code>ATTACK:T1651</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-664</code> → <code>D3FEND:Server</code> (source text) |
| target | <code>compute_role = server</code> | — | <code>ATTACK:T1496</code> → <code>D3FEND:Server</code> (source text)<br><code>ATTACK:T1496.001</code> → <code>D3FEND:Server</code> (common object)<br><code>ATTACK:T1496.003</code> → <code>D3FEND:Server</code> (common object)<br><code>ATTACK:T1496.004</code> → <code>D3FEND:Server</code> (common object)<br><code>NISTMTC:APP-32</code> → <code>D3FEND:Server</code> (common object) |
| target | <code>compute_role = workstation</code><br><code>boundary = True</code><br><code>crossing = in</code> | — | <code>ATTACK:T0883</code> → <code>ATTACK:A0001</code> (published relation) |
| target | <code>compute_role = workstation</code> | <code>privilege_enforcement</code> | <code>ATTACK:T0860</code> → <code>ATTACK:A0001</code> (published relation)<br><code>ATTACK:T1701</code> → <code>ATTACK:A0001</code> (published relation)<br><code>ATTACK:T1701.001</code> → <code>ATTACK:A0001</code> (published relation)<br><code>ATTACK:T1701.002</code> → <code>ATTACK:A0001</code> (published relation)<br><code>ATTACK:T1701.003</code> → <code>ATTACK:A0001</code> (published relation)<br><code>ATTACK:T1701.005</code> → <code>ATTACK:A0001</code> (published relation) |
| target | <code>compute_role = workstation</code> | — | <code>ATTACK:T0884</code> → <code>ATTACK:A0001</code> (published relation)<br><code>ATTACK:T1694</code> → <code>ATTACK:A0001</code> (published relation)<br><code>ATTACK:T1694.001</code> → <code>ATTACK:A0001</code> (published relation)<br><code>ATTACK:T1701.004</code> → <code>ATTACK:A0001</code> (published relation)<br><code>ATTACK:T1701.006</code> → <code>ATTACK:A0001</code> (published relation)<br><code>ESTM:EST000012</code> → <code>ATTACK:A0001</code> (source text) |
| target | <code>deployment = vehicle</code><br>satellite element | <code>privilege_enforcement</code> | <code>SPARTA:IA-0006</code> → <code>SPARTA:SD-0.0_1.0_1.0_1.0</code> (source text) |
| target | <code>form_factor = mobile_phone</code> | — | <code>ATTACK:T1616</code> → <code>D3FEND:MobilePhone</code> (source text)<br><code>NISTMTC:APP-41</code> → <code>D3FEND:MobilePhone</code> (common object)<br><code>NISTMTC:CEL-18</code> → <code>D3FEND:MobilePhone</code> (common object)<br><code>NISTMTC:CEL-36</code> → <code>D3FEND:MobilePhone</code> (common object)<br><code>NISTMTC:CEL-42</code> → <code>D3FEND:MobilePhone</code> (common object) |
| target | <code>boundary = True</code><br><code>crossing = in</code> | — | <code>ESTM:EST000013</code> → <code>D3FEND:ComputerPlatform</code> (source text) |
| target | Any instance | <code>privilege_enforcement</code> | <code>CAPEC:CAPEC-681</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-702</code> → <code>D3FEND:HardwareDevice</code> (source text) |
| target | Any instance | — | <code>ATTACK:T1604</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>ATTACK:T1633</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>ATTACK:T1633.001</code> → <code>D3FEND:ComputerPlatform</code> (common object)<br><code>ATTACK:T1670</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>CAPEC:CAPEC-392</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-393</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-394</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-507</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>ESTM:EST000009</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>ESTM:EST000014</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>ESTM:EST000027</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>ESTM:EST000132</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>ESTM:EST000142</code> → <code>D3FEND:ComputerPlatform</code> (source text) |

**Paths from its functions or kinds** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution), [Unauthorized use of operating system services](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operating-system-services), [Unauthorized use of operator interface](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operator-interface), [Unauthorized use of timekeeping](threats-authentication-and-authorization-failures.md#unauthorized-use-of-timekeeping)

**Paths from the parts that it contains** · [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking), [Unauthorized use of authorization](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authorization), [Unauthorized use of privilege management](threats-authentication-and-authorization-failures.md#unauthorized-use-of-privilege-management), [Unauthorized use of access enforcement](threats-authentication-and-authorization-failures.md#unauthorized-use-of-access-enforcement), [Unauthorized use of authentication](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authentication)

**Also applies to** · [Asset inventory](stencils-process.md#p-computing-asset-inventory), [Boot loading](stencils-process.md#p-computing-boot-loading), [DHCP Service](stencils-process.md#p-computing-dhcp-service), [Database Service](stencils-process.md#p-computing-database-service), [Directory Service](stencils-process.md#p-computing-directory-service), [File Share Service](stencils-process.md#p-computing-file-share-service), [Flight software execution](stencils-process.md#p-computing-flight-software-execution), [Intrusion detection](stencils-process.md#p-shared-intrusion-detection), [Mail Service](stencils-process.md#p-computing-mail-service), [Security event collection](stencils-process.md#p-computing-security-monitoring), [Task scheduling](stencils-process.md#p-computing-task-scheduling)

<a id="unauthorized-use-of-cryptographic-processing"></a>

### Unauthorized use of cryptographic processing

An attacker may use the functions of cryptographic processing without the required permission.

**Stencil** · [Cryptographic processing](stencils-process.md#p-cryptographic-processing)


**Paths from its functions or kinds** · [Unauthorized use of authentication](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authentication)

**Paths from the parts that it contains** · [Unauthorized use of computing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-computing), [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution), [Unauthorized use of operating system services](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operating-system-services), [Unauthorized use of operator interface](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operator-interface), [Unauthorized use of timekeeping](threats-authentication-and-authorization-failures.md#unauthorized-use-of-timekeeping)

<a id="unauthorized-use-of-docking"></a>

### Unauthorized use of docking

An attacker may use the functions of docking without the required permission.

**Stencil** · [Docking](stencils-process.md#p-docking)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | satellite element | — | <code>SPARTA:IA-0005</code> → <code>SPARTA:SD-0.0_3.0</code> (published list)<br><code>SPARTA:IA-0005.02</code> → <code>SPARTA:SD-0.0_3.0</code> (published list)<br><code>SPARTA:LM-0004</code> → <code>SPARTA:SD-0.0_3.0</code> (published list) |

**Paths from its functions or kinds** · [Unauthorized use of capture and latching](threats-authentication-and-authorization-failures.md#unauthorized-use-of-capture-and-latching)

**Also applies to** · [Approach guidance](stencils-process.md#p-docking-approach-guidance), [Proximity sensing](stencils-process.md#p-docking-proximity-sensing)

<a id="unauthorized-use-of-enterprise-it-integration"></a>

### Unauthorized use of enterprise it integration

An attacker may use the functions of enterprise it integration without the required permission.

**Stencil** · [Enterprise it integration](stencils-process.md#p-networking-enterprise-it-integration)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1021.002</code> → <code>AEROGND:GF:External Connectivity Services/Enterprise IT Integration</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-fault-detection-and-recovery"></a>

### Unauthorized use of fault detection and recovery

An attacker may use the functions of fault detection and recovery without the required permission.

**Stencil** · [Fault detection and recovery](stencils-process.md#p-shared-fault-detection-and-recovery)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>AERO:SV-AV-5</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of command and data handling](threats-authentication-and-authorization-failures.md#unauthorized-use-of-command-and-data-handling)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

**Also applies to** · [Electrical power](stencils-process.md#p-electrical-power)

<a id="unauthorized-use-of-field-input-and-output"></a>

### Unauthorized use of field input and output

An attacker may use the functions of field input and output without the required permission.

**Stencil** · [Field input and output](stencils-process.md#p-industrial-control-field-input-and-output)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | — | <code>ATTACK:T0860</code> → <code>ATTACK:A0013</code> (published relation)<br><code>ATTACK:T0860</code> → <code>D3FEND:IOModule</code> (published relation)<br><code>ATTACK:T0884</code> → <code>ATTACK:A0013</code> (published relation)<br><code>ATTACK:T1694</code> → <code>ATTACK:A0013</code> (published relation)<br><code>ATTACK:T1694.001</code> → <code>ATTACK:A0013</code> (published relation)<br><code>ATTACK:T1694.002</code> → <code>ATTACK:A0013</code> (published relation) |

<a id="unauthorized-use-of-gateway"></a>

### Unauthorized use of gateway

An attacker may use the functions of gateway without the required permission.

**Stencil** · [Gateway](stencils-process.md#p-networking-gateway)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | — | <code>ATTACK:T0884</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T1694</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T1694.001</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T1701</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T1701.001</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T1701.002</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T1701.003</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T1701.004</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T1701.005</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T1701.006</code> → <code>ATTACK:A0009</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-ground-security-operations-center"></a>

### Unauthorized use of ground security operations center

An attacker may use the functions of ground security operations center without the required permission.

**Stencil** · [Ground Security Operations Center](stencils-process.md#p-ground-security-operations-center)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1078</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (published list)<br><code>ATTACK:T1204</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (published list)<br><code>ATTACK:T1204.001</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1204.003</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1204.004</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1204.005</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1205</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (published list)<br><code>ATTACK:T1205.002</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1219</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (published list)<br><code>ATTACK:T1219.001</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1219.002</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1219.003</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1550</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (published list)<br><code>ATTACK:T1550.002</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object) |

**Paths from its functions or kinds** · [Unauthorized use of SOC automation &amp; orchestration](threats-authentication-and-authorization-failures.md#unauthorized-use-of-soc-automation-orchestration)

**Paths from the parts that it contains** · [Unauthorized use of computing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-computing), [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution), [Unauthorized use of operating system services](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operating-system-services), [Unauthorized use of operator interface](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operator-interface), [Unauthorized use of timekeeping](threats-authentication-and-authorization-failures.md#unauthorized-use-of-timekeeping), [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking), [Unauthorized use of authentication](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authentication), [Unauthorized use of authorization](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authorization), [Unauthorized use of access enforcement](threats-authentication-and-authorization-failures.md#unauthorized-use-of-access-enforcement)

**Also applies to** · [Active Defense Execution](stencils-process.md#p-ground-security-operations-center-active-defense-execution), [Adversary Deception Techniques](stencils-process.md#p-ground-security-operations-center-adversary-deception-techniques), [Asset and Threat Telemetry Aggregation](stencils-process.md#p-ground-security-operations-center-asset-and-threat-telemetry-aggregation), [Cyber Incident Coordination](stencils-process.md#p-ground-security-operations-center-cyber-incident-coordination), [Intrusion detection](stencils-process.md#p-shared-intrusion-detection), [Malware and Artifact Analysis](stencils-process.md#p-ground-security-operations-center-malware-and-artifact-analysis), [Red Team Integration &amp; Adversary Emulation](stencils-process.md#p-ground-security-operations-center-red-team-integration-adversary-emulation), [Threat Intelligence Correlation](stencils-process.md#p-ground-security-operations-center-threat-intelligence-correlation), [Vulnerability Risk Management](stencils-process.md#p-ground-security-operations-center-vulnerability-risk-management)

<a id="unauthorized-use-of-ground-station"></a>

### Unauthorized use of ground station

An attacker may use the functions of ground station without the required permission.

**Stencil** · [Ground Station](stencils-process.md#p-ground-station)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br><code>boundary = True</code><br><code>crossing = in</code> | — | <code>SPARTA:RD-0002.02</code> → <code>AEROGND:GA:Ground Station</code> (source text) |
| target | <code>deployment = ground</code> | — | <code>AERO:SV-MA-7</code> → <code>AEROGND:GA:Ground Station</code> (source text)<br><code>ATTACK:T1059</code> → <code>AEROGND:GA:Ground Station</code> (published list)<br><code>ATTACK:T1059.001</code> → <code>AEROGND:GA:Ground Station</code> (common object)<br><code>ATTACK:T1059.002</code> → <code>AEROGND:GA:Ground Station</code> (common object)<br><code>ATTACK:T1059.003</code> → <code>AEROGND:GA:Ground Station</code> (common object)<br><code>ATTACK:T1059.004</code> → <code>AEROGND:GA:Ground Station</code> (common object)<br><code>ATTACK:T1059.005</code> → <code>AEROGND:GA:Ground Station</code> (common object)<br><code>ATTACK:T1059.006</code> → <code>AEROGND:GA:Ground Station</code> (common object)<br><code>ATTACK:T1059.007</code> → <code>AEROGND:GA:Ground Station</code> (common object)<br><code>ATTACK:T1059.008</code> → <code>AEROGND:GA:Ground Station</code> (common object)<br><code>ATTACK:T1059.009</code> → <code>AEROGND:GA:Ground Station</code> (common object)<br><code>ATTACK:T1059.010</code> → <code>AEROGND:GA:Ground Station</code> (common object)<br><code>ATTACK:T1059.011</code> → <code>AEROGND:GA:Ground Station</code> (common object)<br><code>ATTACK:T1059.012</code> → <code>AEROGND:GA:Ground Station</code> (common object)<br><code>ATTACK:T1059.013</code> → <code>AEROGND:GA:Ground Station</code> (common object)<br><code>SPACESHIELD:T1584</code> → <code>AEROGND:GA:Ground Station</code> (source text)<br><code>SPACESHIELD:T1584.001</code> → <code>AEROGND:GA:Ground Station</code> (source text)<br><code>SPACESHIELD:T2030</code> → <code>AEROGND:GA:Ground Station</code> (source text)<br><code>SPACESHIELD:T2030.001</code> → <code>AEROGND:GA:Ground Station</code> (source text)<br><code>SPACESHIELD:T2030.002</code> → <code>AEROGND:GA:Ground Station</code> (source text)<br><code>SPARTA:IA-0004.01</code> → <code>AEROGND:GA:Ground Station</code> (source text)<br><code>SPARTA:IA-0007</code> → <code>AEROGND:GA:Ground Station</code> (source text)<br><code>SPARTA:IA-0007.02</code> → <code>AEROGND:GA:Ground Station</code> (source text)<br><code>SPARTA:PER-0003</code> → <code>AEROGND:GA:Ground Station</code> (source text)<br><code>SPARTA:RD-0002</code> → <code>AEROGND:GA:Ground Station</code> (source text)<br><code>SPARTA:RD-0002.01</code> → <code>AEROGND:GA:Ground Station</code> (source text) |

**Paths from the parts that it contains** · [Unauthorized use of computing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-computing), [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution), [Unauthorized use of operating system services](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operating-system-services), [Unauthorized use of operator interface](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operator-interface), [Unauthorized use of timekeeping](threats-authentication-and-authorization-failures.md#unauthorized-use-of-timekeeping), [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking), [Unauthorized use of authentication](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authentication), [Unauthorized use of authorization](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authorization), [Unauthorized use of access enforcement](threats-authentication-and-authorization-failures.md#unauthorized-use-of-access-enforcement)

**Also applies to** · [Air to Cable](stencils-process.md#p-ground-station-air-to-cable), [Amplification](stencils-process.md#p-ground-station-amplification), [Antenna position feedback](stencils-process.md#p-ground-station-antenna-position-feedback), [Anti-jamming Systems](stencils-process.md#p-ground-station-anti-jamming-systems), [Auto-tracking](stencils-process.md#p-ground-station-auto-tracking), [Beam Pattern Calibration](stencils-process.md#p-ground-station-beam-pattern-calibration), [Data Mux / Demux](stencils-process.md#p-ground-station-data-mux-demux), [Frequency Conversion](stencils-process.md#p-ground-station-frequency-conversion), [Polarization Handling](stencils-process.md#p-ground-station-polarization-handling), [Ranging / Doppler Measure](stencils-process.md#p-ground-station-ranging-doppler-measure), [Servo-driving](stencils-process.md#p-ground-station-servo-driving), [Signal Processing &amp; Analog to Digital Conversion](stencils-process.md#p-ground-station-signal-processing-analog-to-digital-conversion)

<a id="unauthorized-use-of-ground-control"></a>

### Unauthorized use of ground control

An attacker may use the functions of ground control without the required permission.

**Stencil** · [Ground control](stencils-process.md#p-ground-control)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | — | <code>A38:GCS-RA</code> → <code>A38:4.2.3</code> (published relation) |

**Paths from the parts that it contains** · [Unauthorized use of computing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-computing), [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution), [Unauthorized use of operating system services](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operating-system-services), [Unauthorized use of operator interface](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operator-interface), [Unauthorized use of timekeeping](threats-authentication-and-authorization-failures.md#unauthorized-use-of-timekeeping), [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking), [Unauthorized use of authentication](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authentication), [Unauthorized use of authorization](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authorization), [Unauthorized use of access enforcement](threats-authentication-and-authorization-failures.md#unauthorized-use-of-access-enforcement)

**Also applies to** · [Interactive commanding](stencils-process.md#p-mission-operations-center-real-time-commanding-interface)

<a id="unauthorized-use-of-ground-station-service"></a>

### Unauthorized use of ground station service

An attacker may use the functions of ground station service without the required permission.

**Stencil** · [Ground station service](stencils-process.md#p-ground-station-as-a-service)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1071.001</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (published list)<br><code>ATTACK:T1078</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (published list)<br><code>ATTACK:T1090</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (published list)<br><code>ATTACK:T1110</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (published list)<br><code>ATTACK:T1550</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (published list)<br><code>ATTACK:T1550.002</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (common object) |

**Paths from its functions or kinds** · [Unauthorized use of API credential and token management](threats-authentication-and-authorization-failures.md#unauthorized-use-of-api-credential-and-token-management), [Unauthorized use of scheduling API access](threats-authentication-and-authorization-failures.md#unauthorized-use-of-scheduling-api-access)

**Paths from the parts that it contains** · [Unauthorized use of computing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-computing), [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution), [Unauthorized use of operating system services](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operating-system-services), [Unauthorized use of operator interface](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operator-interface), [Unauthorized use of timekeeping](threats-authentication-and-authorization-failures.md#unauthorized-use-of-timekeeping), [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking), [Unauthorized use of authentication](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authentication), [Unauthorized use of authorization](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authorization), [Unauthorized use of access enforcement](threats-authentication-and-authorization-failures.md#unauthorized-use-of-access-enforcement)

**Also applies to** · [Command Uplink Gateway](stencils-process.md#p-ground-station-as-a-service-command-uplink-gateway), [Encryption and decryption](stencils-process.md#p-cryptographic-processing-encryption), [Telemetry Downlink Gateway](stencils-process.md#p-ground-station-as-a-service-telemetry-downlink-gateway)

<a id="unauthorized-use-of-human-machine-interface"></a>

### Unauthorized use of human machine interface

An attacker may use the functions of human machine interface without the required permission.

**Stencil** · [Human machine interface](stencils-process.md#p-industrial-control-human-machine-interface)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | — | <code>ATTACK:T0884</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1694</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1694.001</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1701</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1701.001</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1701.002</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1701.003</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1701.004</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1701.005</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1701.006</code> → <code>ATTACK:A0002</code> (published relation) |

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-ip-address-and-dns-management"></a>

### Unauthorized use of IP address and DNS management

An attacker may use the functions of IP address and DNS management without the required permission.

**Stencil** · [IP address and DNS management](stencils-process.md#p-networking-ips-and-dns)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1071.004</code> → <code>AEROGND:GF:IP Address &amp; Name Services/IPs and DNS</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-industrial-control"></a>

### Unauthorized use of industrial control

An attacker may use the functions of industrial control without the required permission.

**Stencil** · [Industrial control](stencils-process.md#p-industrial-control)


**Paths from its functions or kinds** · [Unauthorized use of field input and output](threats-authentication-and-authorization-failures.md#unauthorized-use-of-field-input-and-output), [Unauthorized use of human machine interface](threats-authentication-and-authorization-failures.md#unauthorized-use-of-human-machine-interface), [Unauthorized use of industrial controller operation](threats-authentication-and-authorization-failures.md#unauthorized-use-of-industrial-controller-operation)

**Paths from the parts that it contains** · [Unauthorized use of computing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-computing), [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution), [Unauthorized use of operating system services](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operating-system-services), [Unauthorized use of operator interface](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operator-interface), [Unauthorized use of timekeeping](threats-authentication-and-authorization-failures.md#unauthorized-use-of-timekeeping), [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking)

<a id="unauthorized-use-of-industrial-controller-operation"></a>

### Unauthorized use of industrial controller operation

An attacker may use the functions of industrial controller operation without the required permission.

**Stencil** · [Industrial controller operation](stencils-process.md#p-industrial-control-process-control)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>controller_type = distributed_control_system_controller</code> | — | <code>ATTACK:T0884</code> → <code>ATTACK:A0017</code> (published relation)<br><code>ATTACK:T1694</code> → <code>ATTACK:A0017</code> (published relation)<br><code>ATTACK:T1694.001</code> → <code>ATTACK:A0017</code> (published relation) |
| target | <code>controller_type = intelligent_electronic_device</code> | — | <code>ATTACK:T0884</code> → <code>ATTACK:A0005</code> (published relation)<br><code>ATTACK:T1694</code> → <code>ATTACK:A0005</code> (published relation)<br><code>ATTACK:T1694.001</code> → <code>ATTACK:A0005</code> (published relation)<br><code>ATTACK:T1701.003</code> → <code>ATTACK:A0005</code> (published relation) |
| target | <code>controller_type = programmable_automation_controller</code> | — | <code>ATTACK:T0884</code> → <code>ATTACK:A0018</code> (published relation)<br><code>ATTACK:T1694</code> → <code>ATTACK:A0018</code> (published relation)<br><code>ATTACK:T1694.001</code> → <code>ATTACK:A0018</code> (published relation)<br><code>ATTACK:T1701.003</code> → <code>ATTACK:A0018</code> (published relation) |
| target | <code>controller_type = programmable_logic_controller</code> | — | <code>ATTACK:T0884</code> → <code>ATTACK:A0003</code> (published relation)<br><code>ATTACK:T1694</code> → <code>ATTACK:A0003</code> (published relation)<br><code>ATTACK:T1694.001</code> → <code>ATTACK:A0003</code> (published relation) |
| target | <code>controller_type = remote_terminal_unit</code> | — | <code>ATTACK:T0884</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T1694</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T1694.001</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T1701.001</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T1701.002</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T1701.003</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T1701.004</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T1701.005</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T1701.006</code> → <code>ATTACK:A0004</code> (published relation) |
| target | <code>controller_type = safety_controller</code> | — | <code>ATTACK:T0884</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T1694</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T1694.001</code> → <code>ATTACK:A0010</code> (published relation) |

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-launch-integration-operations"></a>

### Unauthorized use of launch integration &amp; operations

An attacker may use the functions of launch integration &amp; operations without the required permission.

**Stencil** · [Launch Integration &amp; Operations](stencils-process.md#p-launch-integration-operations)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1071</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T1071.005</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (common object)<br><code>ATTACK:T1078</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T1105</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list) |

**Paths from its functions or kinds** · [Unauthorized use of access enforcement](threats-authentication-and-authorization-failures.md#unauthorized-use-of-access-enforcement)

**Paths from the parts that it contains** · [Unauthorized use of computing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-computing), [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution), [Unauthorized use of operating system services](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operating-system-services), [Unauthorized use of operator interface](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operator-interface), [Unauthorized use of timekeeping](threats-authentication-and-authorization-failures.md#unauthorized-use-of-timekeeping), [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking), [Unauthorized use of authentication](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authentication), [Unauthorized use of authorization](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authorization)

**Also applies to** · [Cybersecurity Operations](stencils-process.md#p-launch-integration-operations-cybersecurity-operations), [Data Analysis](stencils-process.md#p-launch-integration-operations-data-analysis), [Encryption and decryption](stencils-process.md#p-cryptographic-processing-encryption), [Flight System Safety](stencils-process.md#p-launch-integration-operations-flight-system-safety), [Launch Visualization](stencils-process.md#p-launch-integration-operations-launch-visualization), [Launch control](stencils-process.md#p-launch-integration-operations-launch-control), [Launch equipment control](stencils-process.md#p-launch-integration-operations-launch-equipment-control), [Telemetry and Commanding Relay](stencils-process.md#p-launch-integration-operations-telemetry-and-commanding-relay), [Telemetry collection](stencils-process.md#p-shared-telemetry-collection), [Test Management](stencils-process.md#p-launch-integration-operations-test-management)

<a id="unauthorized-use-of-mission-operations-center"></a>

### Unauthorized use of mission operations center

An attacker may use the functions of mission operations center without the required permission.

**Stencil** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1059</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1059.001</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1059.002</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1059.003</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1059.004</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1059.005</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1059.006</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1059.007</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1059.008</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1059.009</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1059.010</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1059.011</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1059.012</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1059.013</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1071</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1071.005</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1078</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1134</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1202</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1204</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1204.001</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1204.003</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1204.004</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1204.005</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1216</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1216.001</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1216.002</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1548</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1548.005</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1548.006</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1550</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1550.002</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>SPARTA:IA-0007</code> → <code>AEROGND:GA:Mission Operations Center</code> (source text)<br><code>SPARTA:RD-0002.01</code> → <code>AEROGND:GA:Mission Operations Center</code> (source text) |

**Paths from its functions or kinds** · [Unauthorized use of remote access security &amp; session management](threats-authentication-and-authorization-failures.md#unauthorized-use-of-remote-access-security-session-management), [Unauthorized use of access enforcement](threats-authentication-and-authorization-failures.md#unauthorized-use-of-access-enforcement), [Unauthorized use of patch management](threats-authentication-and-authorization-failures.md#unauthorized-use-of-patch-management)

**Paths from the parts that it contains** · [Unauthorized use of computing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-computing), [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution), [Unauthorized use of operating system services](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operating-system-services), [Unauthorized use of operator interface](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operator-interface), [Unauthorized use of timekeeping](threats-authentication-and-authorization-failures.md#unauthorized-use-of-timekeeping), [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking), [Unauthorized use of authentication](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authentication), [Unauthorized use of authorization](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authorization)

**Also applies to** · [Anomaly Detection and Trend Analysis](stencils-process.md#p-mission-operations-center-anomaly-detection-and-trend-analysis), [Asset Resource Modeling](stencils-process.md#p-mission-operations-center-asset-resource-modeling), [Audit Logging &amp; Centralized Log Management](stencils-process.md#p-mission-operations-center-audit-logging-centralized-log-management), [Command &amp; Telemetry Dictionary Management](stencils-process.md#p-mission-operations-center-command-telemetry-dictionary-management), [Command History Logging and Playback](stencils-process.md#p-mission-operations-center-command-history-logging-and-playback), [Command Sequencing](stencils-process.md#p-mission-operations-center-command-sequencing), [Data Distribution Services](stencils-process.md#p-mission-operations-center-data-distribution-services), [Encryption and decryption](stencils-process.md#p-cryptographic-processing-encryption), [Ephemeris Management](stencils-process.md#p-mission-operations-center-ephemeris-management), [Ground payload commanding](stencils-process.md#p-mission-operations-center-payload-command-and-control), [Infrastructure as Code / Platform as Code](stencils-process.md#p-mission-operations-center-infrastructure-as-code-platform-as-code), [Interactive commanding](stencils-process.md#p-mission-operations-center-real-time-commanding-interface), [Mission Data Processing](stencils-process.md#p-mission-operations-center-mission-data-processing), [Operator Console Management](stencils-process.md#p-mission-operations-center-operator-console-management), [Orbit Determination](stencils-process.md#p-mission-operations-center-orbit-determination), [Orbit Propagation/Pass Predictions](stencils-process.md#p-mission-operations-center-orbit-propagation-pass-predictions), [Planning](stencils-process.md#p-mission-operations-center-planning), [Rate Checkers](stencils-process.md#p-mission-operations-center-rate-checkers), [Resource Estimation/Modeling and Allocation](stencils-process.md#p-mission-operations-center-resource-estimation-modeling-and-allocation), [Scheduling](stencils-process.md#p-mission-operations-center-scheduling), [Secure Configuration Management](stencils-process.md#p-mission-operations-center-secure-configuration-management), [Security event collection](stencils-process.md#p-computing-security-monitoring), [Spacecraft Performance Monitoring](stencils-process.md#p-mission-operations-center-spacecraft-performance-monitoring), [Telemetry Ingestion and Decoding](stencils-process.md#p-mission-operations-center-telemetry-ingestion-and-decoding), [Telemetry Trending and Visualization](stencils-process.md#p-mission-operations-center-telemetry-trending-and-visualization), [Time Synchronization Services](stencils-process.md#p-mission-operations-center-time-synchronization-services)

<a id="unauthorized-use-of-mission-partner-integration"></a>

### Unauthorized use of mission partner integration

An attacker may use the functions of mission partner integration without the required permission.

**Stencil** · [Mission partner integration](stencils-process.md#p-networking-mission-partner-integration)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br><code>boundary = True</code><br><code>crossing = in</code> | — | <code>ATTACK:T1199</code> → <code>AEROGND:GF:External Connectivity Services/Mission Partner Integration</code> (published list)<br><code>SPACESHIELD:T2039</code> → <code>AEROGND:GF:External Connectivity Services/Mission Partner Integration</code> (source text)<br><code>SPACESHIELD:T2039.001</code> → <code>AEROGND:GF:External Connectivity Services/Mission Partner Integration</code> (source text)<br><code>SPARTA:IA-0009</code> → <code>AEROGND:GF:External Connectivity Services/Mission Partner Integration</code> (source text)<br><code>SPARTA:IA-0009.01</code> → <code>AEROGND:GF:External Connectivity Services/Mission Partner Integration</code> (source text)<br><code>SPARTA:IA-0009.02</code> → <code>AEROGND:GF:External Connectivity Services/Mission Partner Integration</code> (source text) |
| target | <code>deployment = ground</code> | — | <code>SPACESHIELD:T2039.002</code> → <code>AEROGND:GF:External Connectivity Services/Mission Partner Integration</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-networking"></a>

### Unauthorized use of networking

An attacker may use the functions of networking without the required permission.

**Stencil** · [Networking](stencils-process.md#p-networking)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br><code>boundary = True</code><br><code>crossing = in</code> | — | <code>ATTACK:T1133</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1199</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>SPARTA:IA-0009</code> → <code>AEROGND:GA:Ground Networking Services</code> (source text) |
| target | <code>deployment = ground</code> | — | <code>ATTACK:T0859</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1021.004</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1071.001</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1071.004</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1078</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1090</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1110</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list) |
| target | Any instance | — | <code>CAPEC:CAPEC-161</code> → <code>D3FEND:NetworkNode</code> (source text) |

**Paths from its functions or kinds** · [Unauthorized use of enterprise it integration](threats-authentication-and-authorization-failures.md#unauthorized-use-of-enterprise-it-integration), [Unauthorized use of gateway](threats-authentication-and-authorization-failures.md#unauthorized-use-of-gateway), [Unauthorized use of IP address and DNS management](threats-authentication-and-authorization-failures.md#unauthorized-use-of-ip-address-and-dns-management), [Unauthorized use of mission partner integration](threats-authentication-and-authorization-failures.md#unauthorized-use-of-mission-partner-integration), [Unauthorized use of out of band access control](threats-authentication-and-authorization-failures.md#unauthorized-use-of-out-of-band-access-control), [Unauthorized use of proxy forwarding](threats-authentication-and-authorization-failures.md#unauthorized-use-of-proxy-forwarding), [Unauthorized use of routing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-routing), [Unauthorized use of switching](threats-authentication-and-authorization-failures.md#unauthorized-use-of-switching), [Unauthorized use of traffic filtering](threats-authentication-and-authorization-failures.md#unauthorized-use-of-traffic-filtering), [Unauthorized use of VPN termination](threats-authentication-and-authorization-failures.md#unauthorized-use-of-vpn-termination), [Unauthorized use of wireless access](threats-authentication-and-authorization-failures.md#unauthorized-use-of-wireless-access)

**Paths from the parts that it contains** · [Unauthorized use of computing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-computing), [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution), [Unauthorized use of operating system services](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operating-system-services), [Unauthorized use of operator interface](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operator-interface), [Unauthorized use of timekeeping](threats-authentication-and-authorization-failures.md#unauthorized-use-of-timekeeping)

**Also applies to** · [Bootstrapping protocols](stencils-process.md#p-networking-bootstrapping-protocols), [Encryption and decryption](stencils-process.md#p-cryptographic-processing-encryption), [Mail relay](stencils-process.md#p-networking-mail-relay), [Network reporting](stencils-process.md#p-networking-network-reporting), [One-way forwarding](stencils-process.md#p-networking-one-way-forwarding), [Perimeter enforcement](stencils-process.md#p-networking-perimeter-enforcement), [Protocol stack management](stencils-process.md#p-networking-protocol-stack-management), [Routing and traffic integrity](stencils-process.md#p-networking-routing-and-traffic-integrity), [Security event collection](stencils-process.md#p-computing-security-monitoring), [Time distribution management](stencils-process.md#p-networking-time-distribution-management)

<a id="unauthorized-use-of-onboard-payload-command-processing"></a>

### Unauthorized use of onboard payload command processing

An attacker may use the functions of onboard payload command processing without the required permission.

**Stencil** · [Onboard payload command processing](stencils-process.md#p-payload-payload-command-processing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | satellite element | — | <code>SPARTA:IA-0006</code> → <code>SPARTA:SD-0.0_2.0_6.0</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of payload](threats-authentication-and-authorization-failures.md#unauthorized-use-of-payload)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-operating-system-services"></a>

### Unauthorized use of operating system services

An attacker may use the functions of operating system services without the required permission.

**Stencil** · [Operating system services](stencils-process.md#p-computing-operating-system-services)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>os_component = system_service_software</code> | <code>privilege_enforcement</code> | <code>ATTACK:T1047</code> → <code>D3FEND:SystemServiceSoftware</code> (source text)<br><code>ATTACK:T1569</code> → <code>D3FEND:SystemServiceSoftware</code> (source text)<br><code>ATTACK:T1569.001</code> → <code>D3FEND:SystemServiceSoftware</code> (common object)<br><code>ATTACK:T1569.002</code> → <code>D3FEND:SystemServiceSoftware</code> (source text)<br><code>ATTACK:T1569.003</code> → <code>D3FEND:SystemServiceSoftware</code> (common object)<br><code>ESTM:EST000020</code> → <code>D3FEND:SystemServiceSoftware</code> (source text) |
| target | <code>boundary = True</code><br><code>crossing = in</code><br><code>deployment = vehicle</code> if stated<br><code>flow.access_scope = remote</code> if stated<br><code>flow.session_kind = terminal</code> if stated<br>flow = [Session](stencils-data-flow.md#f-exchange-session) if stated<br>satellite element | <code>privilege_enforcement</code> | <code>SPARTA:EX-0009.02</code> → <code>D3FEND:OperatingSystem</code> (published relation)<br><code>SPARTA:EX-0009.02</code> → <code>SPARTA:SD-0.0_1.0_1.0_14.0</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPARTA:LM-0005</code> → <code>D3FEND:OperatingSystem</code> (source text) |
| target | satellite element | — | <code>SPACESHIELD:T1106</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>SPACESHIELD:T1611</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>SPACESHIELD:T1611.001</code> → <code>D3FEND:OperatingSystem</code> (source text) |
| target | Any instance | <code>privilege_enforcement</code> | <code>ATTACK:T1059</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1059.001</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1059.003</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1059.004</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1059.006</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1059.008</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1059.009</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1059.010</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1059.011</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1059.012</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1059.013</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1134</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1134.001</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1134.002</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1134.003</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1202</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1216.002</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1218.003</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1404</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1548</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1548.004</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1626</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1663</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-233</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-480</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-69</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ESTM:EST000062</code> → <code>D3FEND:OperatingSystem</code> (source text) |
| target | Any instance | — | <code>ATTACK:T0834</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T0895</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1059.002</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1059.005</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1059.007</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1106</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1197</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1216</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1216.001</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1218.001</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1218.005</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1548.005</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1548.006</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1575</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1611</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1626.001</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1664</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-470</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-542</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>CAPEC:CAPEC-549</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ESTM:EST000102</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>NISTMTC:APP-22</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>NISTMTC:APP-26</code> → <code>D3FEND:OperatingSystem</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of computing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-computing)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-operator-interface"></a>

### Unauthorized use of operator interface

An attacker may use the functions of operator interface without the required permission.

**Stencil** · [Operator interface](stencils-process.md#p-computing-operator-interface)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>interface_type = command_line_interface</code> | — | <code>ATTACK:T1059</code> → <code>D3FEND:CommandLineInterface</code> (source text)<br><code>ATTACK:T1059.001</code> → <code>D3FEND:CommandLineInterface</code> (common object)<br><code>ATTACK:T1059.002</code> → <code>D3FEND:CommandLineInterface</code> (common object)<br><code>ATTACK:T1059.003</code> → <code>D3FEND:CommandLineInterface</code> (common object)<br><code>ATTACK:T1059.004</code> → <code>D3FEND:CommandLineInterface</code> (common object)<br><code>ATTACK:T1059.005</code> → <code>D3FEND:CommandLineInterface</code> (common object)<br><code>ATTACK:T1059.006</code> → <code>D3FEND:CommandLineInterface</code> (common object)<br><code>ATTACK:T1059.007</code> → <code>D3FEND:CommandLineInterface</code> (common object)<br><code>ATTACK:T1059.008</code> → <code>D3FEND:CommandLineInterface</code> (common object)<br><code>ATTACK:T1059.009</code> → <code>D3FEND:CommandLineInterface</code> (common object)<br><code>ATTACK:T1059.010</code> → <code>D3FEND:CommandLineInterface</code> (common object)<br><code>ATTACK:T1059.011</code> → <code>D3FEND:CommandLineInterface</code> (common object)<br><code>ATTACK:T1059.012</code> → <code>D3FEND:CommandLineInterface</code> (common object)<br><code>ATTACK:T1059.013</code> → <code>D3FEND:CommandLineInterface</code> (common object)<br><code>ATTACK:T1623</code> → <code>D3FEND:CommandLineInterface</code> (source text)<br><code>ATTACK:T1623.001</code> → <code>D3FEND:CommandLineInterface</code> (common object)<br><code>ESTM:EST000016</code> → <code>D3FEND:CommandLineInterface</code> (source text)<br><code>ESTM:EST000092</code> → <code>D3FEND:CommandLineInterface</code> (source text) |
| target | <code>interface_type = graphical_user_interface</code> | — | <code>ATTACK:T0823</code> → <code>D3FEND:GraphicalUserInterface</code> (source text)<br><code>ATTACK:T1516</code> → <code>D3FEND:GraphicalUserInterface</code> (source text)<br><code>ATTACK:T1674</code> → <code>D3FEND:GraphicalUserInterface</code> (source text)<br><code>ESTM:EST000018</code> → <code>D3FEND:GraphicalUserInterface</code> (source text)<br><code>ESTM:EST000063</code> → <code>D3FEND:GraphicalUserInterface</code> (source text)<br><code>ESTM:EST000097</code> → <code>D3FEND:GraphicalUserInterface</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of computing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-computing)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-out-of-band-access-control"></a>

### Unauthorized use of out of band access control

An attacker may use the functions of out of band access control without the required permission.

**Stencil** · [Out of band access control](stencils-process.md#p-networking-out-of-band-access-control)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1021.001</code> → <code>AEROGND:GF:Management Network/Out-of-Band Access Control</code> (published list)<br><code>ATTACK:T1021.004</code> → <code>AEROGND:GF:Management Network/Out-of-Band Access Control</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-patch-management"></a>

### Unauthorized use of patch management

An attacker may use the functions of patch management without the required permission.

**Stencil** · [Patch management](stencils-process.md#p-shared-patch-management)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br><code>boundary = True</code><br><code>crossing = in</code> | — | <code>SPARTA:IA-0009.02</code> → <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of mission operations center](threats-authentication-and-authorization-failures.md#unauthorized-use-of-mission-operations-center)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-payload"></a>

### Unauthorized use of payload

An attacker may use the functions of payload without the required permission.

**Stencil** · [Payload](stencils-process.md#p-payload)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>boundary = True</code><br><code>crossing = in</code><br>satellite element | — | <code>SPARTA:IA-0009.01</code> → <code>SPARTA:SD-0.0_2.0</code> (published list) |
| target | satellite element | — | <code>SPACESHIELD:T2012</code> → <code>SPARTA:SD-0.0_2.0</code> (source text)<br><code>SPACESHIELD:T2045</code> → <code>SPARTA:SD-0.0_2.0</code> (source text)<br><code>SPARTA:IA-0003</code> → <code>SPARTA:SD-0.0_2.0</code> (published list)<br><code>SPARTA:IA-0006</code> → <code>SPARTA:SD-0.0_2.0</code> (source text)<br><code>SPARTA:IA-0009.03</code> → <code>SPARTA:SD-0.0_2.0</code> (source text)<br><code>SPARTA:LM-0001</code> → <code>SPARTA:SD-0.0_2.0</code> (source text)<br><code>SPARTA:LM-0006</code> → <code>SPARTA:SD-0.0_2.0</code> (published list)<br><code>SPARTA:LM-0006.01</code> → <code>SPARTA:SD-0.0_2.0</code> (source text) |

**Paths from its functions or kinds** · [Unauthorized use of command acceptance](threats-authentication-and-authorization-failures.md#unauthorized-use-of-command-acceptance), [Unauthorized use of onboard payload command processing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-onboard-payload-command-processing)

**Paths from the parts that it contains** · [Unauthorized use of computing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-computing), [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution), [Unauthorized use of operating system services](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operating-system-services), [Unauthorized use of operator interface](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operator-interface), [Unauthorized use of timekeeping](threats-authentication-and-authorization-failures.md#unauthorized-use-of-timekeeping), [Unauthorized use of antenna coupling](threats-authentication-and-authorization-failures.md#unauthorized-use-of-antenna-coupling), [Unauthorized use of transmission and reception](threats-authentication-and-authorization-failures.md#unauthorized-use-of-transmission-and-reception)

**Also applies to** · [Mechanism deployment](stencils-process.md#p-vehicle-mechanism-deployment), [Payload data handling](stencils-process.md#p-payload-payload-data-handling), [Payload telemetry and command link](stencils-process.md#p-payload-payload-telemetry-tracking-and-command), [Telemetry collection](stencils-process.md#p-shared-telemetry-collection)

<a id="unauthorized-use-of-privilege-management"></a>

### Unauthorized use of privilege management

An attacker may use the functions of privilege management without the required permission.

**Stencil** · [Privilege Management](stencils-process.md#p-access-management-privilege-management)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPARTA:EX-0009.02</code> → <code>SPARTA:SD-0.0_1.0_1.0_14.0_12.0</code> (published list) |

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-proxy-forwarding"></a>

### Unauthorized use of proxy forwarding

An attacker may use the functions of proxy forwarding without the required permission.

**Stencil** · [Proxy forwarding](stencils-process.md#p-networking-proxy-forwarding)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>proxy_type = proxy_server</code> | — | <code>CAPEC:CAPEC-465</code> → <code>D3FEND:ProxyServer</code> (source text)<br><code>ESTM:EST000073</code> → <code>D3FEND:ProxyServer</code> (source text)<br><code>ESTM:EST000167</code> → <code>D3FEND:ProxyServer</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-remote-access-security-session-management"></a>

### Unauthorized use of remote access security &amp; session management

An attacker may use the functions of remote access security &amp; session management without the required permission.

**Stencil** · [Remote Access Security &amp; Session Management](stencils-process.md#p-mission-operations-center-remote-access-security-session-management)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1078</code> → <code>AEROGND:GF:MOC Security Services/Remote Access Security &amp; Session Management</code> (published list)<br><code>ATTACK:T1563</code> → <code>AEROGND:GF:MOC Security Services/Remote Access Security &amp; Session Management</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of mission operations center](threats-authentication-and-authorization-failures.md#unauthorized-use-of-mission-operations-center)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-routing"></a>

### Unauthorized use of routing

An attacker may use the functions of routing without the required permission.

**Stencil** · [Routing](stencils-process.md#p-networking-routing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | — | <code>ATTACK:T0884</code> → <code>ATTACK:A0014</code> (published relation)<br><code>ATTACK:T1694</code> → <code>ATTACK:A0014</code> (published relation)<br><code>ATTACK:T1694.001</code> → <code>ATTACK:A0014</code> (published relation)<br><code>ATTACK:T1701</code> → <code>ATTACK:A0014</code> (published relation)<br><code>ATTACK:T1701.003</code> → <code>ATTACK:A0014</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-soc-automation-orchestration"></a>

### Unauthorized use of SOC automation &amp; orchestration

An attacker may use the functions of SOC automation &amp; orchestration without the required permission.

**Stencil** · [SOC Automation &amp; Orchestration](stencils-process.md#p-ground-security-operations-center-soc-automation-orchestration)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1648</code> → <code>AEROGND:GF:Defensive Cyber Ops (DCO)/SOC Automation &amp; Orchestration (SOAR)</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of ground security operations center](threats-authentication-and-authorization-failures.md#unauthorized-use-of-ground-security-operations-center)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-safe-mode"></a>

### Unauthorized use of safe mode

An attacker may use the functions of safe mode without the required permission.

**Stencil** · [Safe Mode](stencils-process.md#p-command-and-data-handling-safe-mode)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>flow.path = uplink</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) if stated<br>satellite element | <code>contingency_checks</code> | <code>SPARTA:DE-0005</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0_6.0</code> (published relation) |
| target | satellite element | — | <code>AERO:SV-AV-5</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0_6.0</code> (source text)<br><code>SPACESHIELD:T2008.004</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0_6.0</code> (source text)<br><code>SPARTA:EX-0011</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0_6.0</code> (source text)<br><code>SPARTA:IA-0010</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0_6.0</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of command and data handling](threats-authentication-and-authorization-failures.md#unauthorized-use-of-command-and-data-handling)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-scheduling-api-access"></a>

### Unauthorized use of scheduling API access

An attacker may use the functions of scheduling API access without the required permission.

**Stencil** · [Scheduling API Access](stencils-process.md#p-ground-station-as-a-service-scheduling-api-access)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br><code>boundary = True</code><br><code>crossing = in</code><br>flow = [Scheduling request](stencils-data-flow.md#f-exchange-scheduling-request) if stated | <code>tenant_authorization</code><br><code>flow.credential_scope</code> | <code>SPARTA:IA-0009</code> → <code>AEROGND:GF:Access Scheduling Interface/Scheduling API Access</code> (source text) |
| target | <code>deployment = ground</code> | <code>tenant_authorization</code> | <code>ATTACK:T1078</code> → <code>AEROGND:GF:Access Scheduling Interface/Scheduling API Access</code> (published list) |
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1110</code> → <code>AEROGND:GF:Access Scheduling Interface/Scheduling API Access</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of ground station service](threats-authentication-and-authorization-failures.md#unauthorized-use-of-ground-station-service)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-secure-over-the-air-update"></a>

### Unauthorized use of secure Over-the-Air update

An attacker may use the functions of secure Over-the-Air update without the required permission.

**Stencil** · [Secure Over-the-Air Update](stencils-process.md#p-command-and-data-handling-secure-over-the-air-update)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>boundary = True</code><br><code>crossing = in</code><br>satellite element | — | <code>SPARTA:IA-0009</code> → <code>SPARTA:SD-0.0_1.0_1.0_3.0</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of command and data handling](threats-authentication-and-authorization-failures.md#unauthorized-use-of-command-and-data-handling)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-sensing"></a>

### Unauthorized use of sensing

An attacker may use the functions of sensing without the required permission.

**Stencil** · [Sensing](stencils-process.md#p-sensors-and-actuators-sensing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>sector = ot</code> | — | <code>ATTACK:T0860</code> → <code>D3FEND:OTSensor</code> (published relation) |
| target | Any instance | — | <code>ESTM:EST000030</code> → <code>D3FEND:Sensor</code> (source text)<br><code>ESTM:EST000031</code> → <code>D3FEND:Sensor</code> (source text) |

**Also applies to** · [Sensors and actuators](stencils-process.md#p-sensors-and-actuators), [Thermal control](stencils-process.md#p-thermal-control)

<a id="unauthorized-use-of-switching"></a>

### Unauthorized use of switching

An attacker may use the functions of switching without the required permission.

**Stencil** · [Switching](stencils-process.md#p-networking-switching)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>boundary = True</code><br><code>crossing = in</code> | — | <code>ATTACK:T0883</code> → <code>ATTACK:A0015</code> (published relation) |
| target | Any instance | — | <code>ATTACK:T0884</code> → <code>ATTACK:A0015</code> (published relation)<br><code>ATTACK:T1694</code> → <code>ATTACK:A0015</code> (published relation)<br><code>ATTACK:T1694.001</code> → <code>ATTACK:A0015</code> (published relation)<br><code>ATTACK:T1701</code> → <code>ATTACK:A0015</code> (published relation)<br><code>ATTACK:T1701.003</code> → <code>ATTACK:A0015</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-timekeeping"></a>

### Unauthorized use of timekeeping

An attacker may use the functions of timekeeping without the required permission.

**Stencil** · [Timekeeping](stencils-process.md#p-shared-timekeeping)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPARTA:EX-0002</code> → <code>SPARTA:SD-0.0_1.0_1.0_12.0</code> (published list) |
| target | Any instance | — | <code>ATTACK:T1497.003</code> → <code>D3FEND:SystemTimeApplication</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of command and data handling](threats-authentication-and-authorization-failures.md#unauthorized-use-of-command-and-data-handling), [Unauthorized use of computing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-computing)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

**Also applies to** · [Attitude determination and control](stencils-process.md#p-attitude-determination-and-control)

<a id="unauthorized-use-of-traffic-filtering"></a>

### Unauthorized use of traffic filtering

An attacker may use the functions of traffic filtering without the required permission.

**Stencil** · [Traffic filtering](stencils-process.md#p-networking-traffic-filtering)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>boundary = True</code><br><code>crossing = in</code> | — | <code>ATTACK:T0883</code> → <code>ATTACK:A0016</code> (published relation) |
| target | Any instance | — | <code>ATTACK:T0884</code> → <code>ATTACK:A0016</code> (published relation)<br><code>ATTACK:T1694</code> → <code>ATTACK:A0016</code> (published relation)<br><code>ATTACK:T1694.001</code> → <code>ATTACK:A0016</code> (published relation)<br><code>ATTACK:T1701</code> → <code>ATTACK:A0016</code> (published relation)<br><code>ATTACK:T1701.001</code> → <code>ATTACK:A0016</code> (published relation)<br><code>ATTACK:T1701.002</code> → <code>ATTACK:A0016</code> (published relation)<br><code>ATTACK:T1701.003</code> → <code>ATTACK:A0016</code> (published relation)<br><code>ATTACK:T1701.004</code> → <code>ATTACK:A0016</code> (published relation)<br><code>ATTACK:T1701.005</code> → <code>ATTACK:A0016</code> (published relation)<br><code>ATTACK:T1701.006</code> → <code>ATTACK:A0016</code> (published relation)<br><code>CAPEC:CAPEC-494</code> → <code>D3FEND:Firewall</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-transmission-and-reception"></a>

### Unauthorized use of transmission and reception

An attacker may use the functions of transmission and reception without the required permission.

**Stencil** · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>transceiver_role = receive</code><br><code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPARTA:IA-0004.02</code> → <code>SPARTA:SD-0.0_1.0_1.0_15.0_5.0</code> (published list) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPARTA:IA-0004.02</code> → <code>D3FEND:Transceiver</code> (source text) |

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-vpn-termination"></a>

### Unauthorized use of VPN termination

An attacker may use the functions of VPN termination without the required permission.

**Stencil** · [VPN termination](stencils-process.md#p-networking-vpn-termination)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>boundary = True</code><br><code>crossing = in</code> | — | <code>ATTACK:T0883</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T1133</code> → <code>ATTACK:A0011</code> (source text) |
| target | Any instance | — | <code>ATTACK:T0884</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T1694</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T1694.001</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T1701</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T1701.001</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T1701.002</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T1701.003</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T1701.004</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T1701.005</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T1701.006</code> → <code>ATTACK:A0011</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)

<a id="unauthorized-use-of-vehicle"></a>

### Unauthorized use of vehicle

An attacker may use the functions of vehicle without the required permission.

**Stencil** · [Vehicle](stencils-process.md#p-vehicle)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>boundary = True</code><br><code>crossing = in</code><br>satellite element | — | <code>SPARTA:RD-0002.03</code> → <code>D3FEND:Spacecraft</code> (source text) |
| target | satellite element | — | <code>AERO:SV-AC-5</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPACESHIELD:T1496</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPACESHIELD:T1584.002</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPACESHIELD:T2046</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:IA-0005</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:IA-0005.02</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:IA-0005.03</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:IA-0013</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:IMP-0007</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:LM-0004</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:LM-0006</code> → <code>D3FEND:Spacecraft</code> (source text) |

**Paths from the parts that it contains** · [Unauthorized use of command and data handling](threats-authentication-and-authorization-failures.md#unauthorized-use-of-command-and-data-handling), [Unauthorized use of command acceptance](threats-authentication-and-authorization-failures.md#unauthorized-use-of-command-acceptance), [Unauthorized use of safe mode](threats-authentication-and-authorization-failures.md#unauthorized-use-of-safe-mode), [Unauthorized use of secure Over-the-Air update](threats-authentication-and-authorization-failures.md#unauthorized-use-of-secure-over-the-air-update), [Unauthorized use of autonomous command processing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-autonomous-command-processing), [Unauthorized use of fault detection and recovery](threats-authentication-and-authorization-failures.md#unauthorized-use-of-fault-detection-and-recovery), [Unauthorized use of timekeeping](threats-authentication-and-authorization-failures.md#unauthorized-use-of-timekeeping), [Unauthorized use of antenna coupling](threats-authentication-and-authorization-failures.md#unauthorized-use-of-antenna-coupling), [Unauthorized use of transmission and reception](threats-authentication-and-authorization-failures.md#unauthorized-use-of-transmission-and-reception), [Unauthorized use of computing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-computing), [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution), [Unauthorized use of operating system services](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operating-system-services), [Unauthorized use of operator interface](threats-authentication-and-authorization-failures.md#unauthorized-use-of-operator-interface), [Unauthorized use of authentication](threats-authentication-and-authorization-failures.md#unauthorized-use-of-authentication), [Unauthorized use of sensing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-sensing), [Unauthorized use of payload](threats-authentication-and-authorization-failures.md#unauthorized-use-of-payload), [Unauthorized use of onboard payload command processing](threats-authentication-and-authorization-failures.md#unauthorized-use-of-onboard-payload-command-processing), [Unauthorized use of docking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-docking), [Unauthorized use of capture and latching](threats-authentication-and-authorization-failures.md#unauthorized-use-of-capture-and-latching)

**Also applies to** · [Flight termination](stencils-process.md#p-vehicle-flight-termination), [Mechanism deployment](stencils-process.md#p-vehicle-mechanism-deployment)

<a id="unauthorized-use-of-wireless-access"></a>

### Unauthorized use of wireless access

An attacker may use the functions of wireless access without the required permission.

**Stencil** · [Wireless access](stencils-process.md#p-networking-wireless-access)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | — | <code>ATTACK:T1669</code> → <code>D3FEND:WirelessAccessPoint</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized use of networking](threats-authentication-and-authorization-failures.md#unauthorized-use-of-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Unauthorized use of application execution](threats-authentication-and-authorization-failures.md#unauthorized-use-of-application-execution)
