# Information disclosure

[Index](README.md) · [Executable rules](../../web/kb/threat_catalog.json) · [Library and rules](../LIBRARY.md)

## Data flow

<a id="information-disclosure-through-control-command"></a>

### Information disclosure through control command

An attacker may capture the content of the control command in transit, or use it to carry data out.

**Stencil** · [Control command](stencils-data-flow.md#f-exchange-command)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>link_medium = wireless</code><br><code>medium = RF or optical</code> if stated<br><code>path = crosslink or uplink</code> if stated<br>satellite element | <code>confidentiality</code> | <code>AERO:SV-CF-2</code> → <code>D3FEND:WirelessCommand</code> (source text)<br><code>SPARTA:EXF-0003</code> → <code>D3FEND:WirelessCommand</code> (published relation) |
| flow | <code>link_medium = wireless</code><br>satellite element | <code>confidentiality</code> | <code>SPACESHIELD:T2001.001</code> → <code>D3FEND:WirelessCommand</code> (source text)<br><code>SPACESHIELD:T2018.003</code> → <code>D3FEND:WirelessCommand</code> (source text)<br><code>SPARTA:EXF-0003.01</code> → <code>D3FEND:WirelessCommand</code> (source text)<br><code>SPARTA:REC-0005.01</code> → <code>D3FEND:WirelessCommand</code> (source text) |
| flow | satellite element | <code>confidentiality</code> | <code>SPARTA:REC-0003.02</code> → <code>D3FEND:Command</code> (source text) |

**Paths from the general flow** · [Information disclosure through data exchange](threats-information-disclosure.md#information-disclosure-through-data-exchange)

<a id="information-disclosure-through-data-exchange"></a>

### Information disclosure through data exchange

An attacker may capture the content of the data exchange in transit, or use it to carry data out.

**Stencil** · [Generic flow](stencils-data-flow.md#f-exchange)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>confidentiality = encrypted</code><br><code>delivery = network</code><br><code>network_scope = internet</code><br><code>perimeter_direction = outbound</code><br><code>service = remote_terminal</code> | — | <code>ATTACK:T1567.001</code> → <code>D3FEND:OutboundInternetEncryptedRemoteTerminalTraffic</code> (source text) |
| flow | <code>confidentiality = encrypted</code><br><code>delivery = network</code><br><code>network_scope = internet</code><br><code>perimeter_direction = outbound</code><br><code>service = web</code> | — | <code>ATTACK:T1567.001</code> → <code>D3FEND:OutboundInternetEncryptedWebTraffic</code> (source text)<br><code>ATTACK:T1567.002</code> → <code>D3FEND:OutboundInternetEncryptedWebTraffic</code> (source text) |
| flow | <code>confidentiality = encrypted</code><br><code>delivery = network</code><br><code>network_scope = internet</code><br><code>perimeter_direction = outbound</code> | — | <code>ATTACK:T1048.001</code> → <code>D3FEND:OutboundInternetEncryptedTraffic</code> (source text)<br><code>ATTACK:T1048.002</code> → <code>D3FEND:OutboundInternetEncryptedTraffic</code> (source text) |
| flow | <code>delivery = ipc</code> | <code>confidentiality</code> | <code>CAPEC:CAPEC-499</code> → <code>D3FEND:InterprocessCommunication</code> (source text)<br><code>CAPEC:CAPEC-501</code> → <code>D3FEND:InterprocessCommunication</code> (common object) |
| flow | <code>delivery = network</code><br><code>network_scope = internet</code><br><code>perimeter_direction = outbound</code><br><code>service = web</code> | — | <code>ATTACK:T1567</code> → <code>D3FEND:OutboundInternetWebTraffic</code> (source text)<br><code>ATTACK:T1567.003</code> → <code>D3FEND:OutboundInternetWebTraffic</code> (common object)<br><code>ATTACK:T1567.004</code> → <code>D3FEND:OutboundInternetWebTraffic</code> (common object) |
| flow | <code>delivery = network</code><br><code>network_scope = internet</code><br><code>perimeter_direction = outbound</code> | — | <code>ATTACK:T1048.003</code> → <code>D3FEND:OutboundInternetNetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code><br><code>network_scope = internet</code> | <code>confidentiality</code> | <code>ATTACK:T1029</code> → <code>D3FEND:InternetNetworkTraffic</code> (source text)<br><code>ESTM:EST000184</code> → <code>D3FEND:InternetNetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code><br><code>network_scope = internet</code> | — | <code>ATTACK:T1011</code> → <code>D3FEND:InternetNetworkTraffic</code> (source text)<br><code>ATTACK:T1020</code> → <code>D3FEND:InternetNetworkTraffic</code> (source text)<br><code>ATTACK:T1030</code> → <code>D3FEND:InternetNetworkTraffic</code> (source text)<br><code>ATTACK:T1041</code> → <code>D3FEND:InternetNetworkTraffic</code> (source text)<br><code>ATTACK:T1048</code> → <code>D3FEND:InternetNetworkTraffic</code> (source text)<br><code>ESTM:EST000179</code> → <code>D3FEND:InternetNetworkTraffic</code> (source text)<br><code>ESTM:EST000180</code> → <code>D3FEND:InternetNetworkTraffic</code> (source text)<br><code>ESTM:EST000182</code> → <code>D3FEND:InternetNetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code><br><code>service = web</code> | <code>confidentiality</code> | <code>ATTACK:T1185</code> → <code>D3FEND:WebNetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-111</code> → <code>D3FEND:WebNetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code><br>UAV element | <code>confidentiality</code> | <code>A38:NL-PB</code> → <code>A38:4.2.4</code> (published relation)<br><code>A38:NL-PS/A</code> → <code>D3FEND:NetworkTraffic</code> (published relation)<br><code>NASA-UAM:III.A</code> → <code>D3FEND:NetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code><br>UAV element | <code>source_authentication</code> | <code>A38:NL-PitM</code> → <code>A38:4.2.4</code> (published relation) |
| flow | <code>delivery = network</code><br>satellite element | <code>confidentiality</code> | <code>AERO:SV-AC-7</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>SPACESHIELD:T2015.003</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>SPACESHIELD:T2044</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>SPARTA:REC-0005</code> → <code>D3FEND:NetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code> | <code>confidentiality</code> | <code>ATTACK:T0840</code> → <code>D3FEND:NetworkTraffic</code> (published relation)<br><code>ATTACK:T0842</code> → <code>D3FEND:NetworkTraffic</code> (published relation)<br><code>ATTACK:T0846</code> → <code>D3FEND:NetworkTraffic</code> (published relation)<br><code>ATTACK:T0846.001</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>ATTACK:T0846.002</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>ATTACK:T0846.003</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>ATTACK:T1020.001</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ATTACK:T1040</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ATTACK:T1421</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ATTACK:T1557</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ATTACK:T1557.004</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>CAPEC:CAPEC-102</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-117</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-12</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-157</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>CAPEC:CAPEC-158</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-192</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-217</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-57</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-621</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-65</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-651</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-94</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-97</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>ESTM:EST000114</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ESTM:EST000121</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ESTM:EST000157</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>NISTMTC:APP-29</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>NISTMTC:APP-30</code> → <code>D3FEND:NetworkTraffic</code> (common object) |
| flow | <code>delivery = network</code> | — | <code>ATTACK:T1639</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ATTACK:T1639.001</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>ATTACK:T1646</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ESTM:EST000181</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ESTM:EST000185</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ESTM:EST000186</code> → <code>D3FEND:NetworkTraffic</code> (source text) |
| flow | <code>link_medium = wireless</code><br><code>network_scope = internet</code> | — | <code>ATTACK:T1011.001</code> → <code>D3FEND:InternetNetworkTraffic</code> (common object) |
| flow | <code>link_medium = wireless</code><br><code>medium = RF or optical</code> if stated<br><code>path = crosslink or downlink or uplink</code> if stated<br>satellite element | <code>confidentiality</code> | <code>AERO:SV-CF-2</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPARTA:EXF-0003</code> → <code>D3FEND:WirelessLink</code> (source text) |
| flow | <code>link_medium = wireless</code><br>satellite element | <code>confidentiality</code> | <code>AERO:SV-AC-7</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>AERO:SV-CF-1</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>AERO:SV-CF-1</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPACESHIELD:T2001</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPACESHIELD:T2001.003</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPACESHIELD:T2004</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPACESHIELD:T2004.001</code> → <code>D3FEND:WirelessLink</code> (common object)<br><code>SPACESHIELD:T2004.002</code> → <code>D3FEND:WirelessLink</code> (common object)<br><code>SPACESHIELD:T2004.003</code> → <code>D3FEND:WirelessLink</code> (common object)<br><code>SPACESHIELD:T2004.005</code> → <code>D3FEND:WirelessLink</code> (common object)<br><code>SPACESHIELD:T2018</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPACESHIELD:T2018.001</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPACESHIELD:T2018.002</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPACESHIELD:T2029.005</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPACESHIELD:T2042.001</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPACESHIELD:T2044.001</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>SPARTA:EXF-0004</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPARTA:EXF-0010</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPARTA:REC-0003</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPARTA:REC-0003.03</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPARTA:REC-0005</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPARTA:REC-0005.03</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPARTA:REC-0005.04</code> → <code>D3FEND:WirelessLink</code> (source text) |
| flow | <code>link_medium = wireless</code><br>satellite element | — | <code>SPACESHIELD:T2021</code> → <code>D3FEND:WirelessLink</code> (source text) |
| flow | <code>link_medium = wireless</code><br><code>medium = RF</code> if stated | <code>confidentiality</code> | <code>ATTACK:T0887</code> → <code>D3FEND:WirelessLink</code> (published relation) |
| flow | <code>link_medium = wireless</code> | <code>confidentiality</code> | <code>CAPEC:CAPEC-608</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-609</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>CAPEC:CAPEC-612</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>CAPEC:CAPEC-613</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>CAPEC:CAPEC-618</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>CAPEC:CAPEC-619</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>CAPEC:CAPEC-651</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>CAPEC:CAPEC-668</code> → <code>D3FEND:WirelessLink</code> (source text) |
| flow | <code>path = bus_transfer</code><br>satellite element | <code>confidentiality</code> | <code>AERO:SV-CF-1</code> → <code>D3FEND:BusNetworkTraffic</code> (source text)<br><code>SPARTA:REC-0001.04</code> → <code>D3FEND:BusNetworkTraffic</code> (source text)<br><code>SPARTA:REC-0005.03</code> → <code>D3FEND:BusNetworkTraffic</code> (source text) |
| flow | <code>path = bus_transfer</code> | <code>confidentiality</code> | <code>ESTM:EST000164</code> → <code>D3FEND:BusNetworkTraffic</code> (source text) |
| flow | <code>path = crosslink</code><br><code>medium = RF or optical</code> if stated<br>satellite element | <code>confidentiality</code> | <code>AERO:SV-CF-2</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (source text)<br><code>SPARTA:EXF-0003</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (published relation)<br><code>SPARTA:EXF-0003</code> → <code>SPARTA:SD-0.0_3.0_9.0</code> (published relation) |
| flow | <code>protocol_unit = flow</code><br>satellite element | <code>confidentiality</code> | <code>SPACESHIELD:T2029.006</code> → <code>D3FEND:NetworkFlow</code> (source text)<br><code>SPARTA:EXF-0002.03</code> → <code>D3FEND:NetworkFlow</code> (source text) |
| flow | Any instance | <code>confidentiality</code> | <code>ATTACK:T1517</code> → <code>D3FEND:DigitalMessage</code> (source text) |

**Also applies to** · [Actuator command](stencils-data-flow.md#f-exchange-actuator-command), [Authentication request](stencils-data-flow.md#f-exchange-authentication-request), [Data release](stencils-data-flow.md#f-exchange-data-release), [Database query](stencils-data-flow.md#f-exchange-database-query), [Identification broadcast](stencils-data-flow.md#f-exchange-identification-broadcast), [Industrial message](stencils-data-flow.md#f-exchange-industrial-message), [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request), [Management request](stencils-data-flow.md#f-exchange-management-request), [Mission data](stencils-data-flow.md#f-exchange-mission-data), [Parameter file](stencils-data-flow.md#f-exchange-parameter-file), [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement), [Scheduling request](stencils-data-flow.md#f-exchange-scheduling-request), [Sensor observation](stencils-data-flow.md#f-exchange-sensor-observation), [Software update](stencils-data-flow.md#f-exchange-software-update), [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization)

<a id="information-disclosure-through-navigation-reference"></a>

### Information disclosure through navigation reference

An attacker may capture the content of the navigation reference in transit, or use it to carry data out.

**Stencil** · [Navigation reference](stencils-data-flow.md#f-exchange-navigation-reference)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>navigation_source = GNSS</code> | — | <code>ESTM:EST000028</code> → <code>D3FEND:GNSSSignal</code> (source text) |

**Paths from the general flow** · [Information disclosure through data exchange](threats-information-disclosure.md#information-disclosure-through-data-exchange)

<a id="information-disclosure-through-session"></a>

### Information disclosure through session

An attacker may capture the content of the session in transit, or use it to carry data out.

**Stencil** · [Session](stencils-data-flow.md#f-exchange-session)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | Any instance | <code>confidentiality</code> | <code>CAPEC:CAPEC-107</code> → <code>D3FEND:Session</code> (source text) |

**Paths from the general flow** · [Information disclosure through data exchange](threats-information-disclosure.md#information-disclosure-through-data-exchange)

<a id="information-disclosure-through-vehicle-telemetry"></a>

### Information disclosure through vehicle telemetry

An attacker may capture the content of the vehicle telemetry in transit, or use it to carry data out.

**Stencil** · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>path = downlink</code><br><code>medium = RF or optical</code> if stated<br>satellite element | <code>confidentiality</code> | <code>AERO:SV-CF-2</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (source text)<br><code>SPARTA:EXF-0003</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (published relation) |
| flow | <code>path = downlink</code><br>satellite element | <code>confidentiality</code> | <code>SPACESHIELD:T2001.002</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (source text)<br><code>SPACESHIELD:T2018.003</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (source text)<br><code>SPARTA:EXF-0001</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (source text)<br><code>SPARTA:EXF-0003.02</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (source text)<br><code>SPARTA:REC-0005.02</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (source text) |
| flow | <code>telemetry_kind = fault</code><br>satellite element | <code>confidentiality</code> | <code>SPACESHIELD:T2029.003</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0_8.0</code> (source text) |
| flow | <code>telemetry_kind = fault</code><br>satellite element | — | <code>SPACESHIELD:T2022</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0_8.0</code> (source text) |

**Paths from the general flow** · [Information disclosure through data exchange](threats-information-disclosure.md#information-disclosure-through-data-exchange)

## Data store

<a id="information-disclosure-from-configuration"></a>

### Information disclosure from configuration

An attacker may read the records in the configuration.

**Stencil** · [Configuration](stencils-data-store.md#s-data-storage-configuration)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>configuration_kind = access_control_group</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1069</code> → <code>D3FEND:AccessControlGroup</code> (source text)<br><code>ATTACK:T1069.001</code> → <code>D3FEND:AccessControlGroup</code> (common object)<br><code>ATTACK:T1069.002</code> → <code>D3FEND:AccessControlGroup</code> (common object)<br><code>ATTACK:T1069.003</code> → <code>D3FEND:AccessControlGroup</code> (common object)<br><code>CAPEC:CAPEC-576</code> → <code>D3FEND:AccessControlGroup</code> (source text) |
| source | <code>configuration_kind = application_configuration</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1201</code> → <code>D3FEND:ApplicationConfiguration</code> (source text)<br><code>ATTACK:T1422</code> → <code>D3FEND:ApplicationConfiguration</code> (source text)<br><code>ATTACK:T1422.001</code> → <code>D3FEND:ApplicationConfiguration</code> (common object)<br><code>ATTACK:T1422.002</code> → <code>D3FEND:ApplicationConfiguration</code> (common object)<br><code>ATTACK:T1482</code> → <code>D3FEND:ApplicationConfiguration</code> (source text) |
| source | <code>configuration_kind = cloud_configuration</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1526</code> → <code>D3FEND:CloudConfiguration</code> (published relation)<br><code>ATTACK:T1538</code> → <code>D3FEND:CloudConfiguration</code> (published relation)<br><code>ATTACK:T1580</code> → <code>D3FEND:CloudConfiguration</code> (source text) |
| source | <code>configuration_kind = cloud_metadata</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1552.005</code> → <code>D3FEND:CloudInstanceMetadata</code> (published relation) |
| source | <code>configuration_kind = configuration_resource</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1602</code> → <code>D3FEND:ConfigurationResource</code> (source text)<br><code>ATTACK:T1602.001</code> → <code>D3FEND:ConfigurationResource</code> (common object)<br><code>ATTACK:T1602.002</code> → <code>D3FEND:ConfigurationResource</code> (common object)<br><code>ATTACK:T1614</code> → <code>D3FEND:ConfigurationResource</code> (published relation)<br><code>CAPEC:CAPEC-694</code> → <code>D3FEND:ConfigurationResource</code> (source text) |
| source | <code>configuration_kind = group_policy</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1552.006</code> → <code>D3FEND:GroupPolicy</code> (published relation)<br><code>ATTACK:T1615</code> → <code>D3FEND:GroupPolicy</code> (published relation) |
| source | <code>configuration_kind = operating_system_configuration</code><br><code>representation = file</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T0888</code> → <code>D3FEND:OperatingSystemConfigurationFile</code> (published relation)<br><code>ATTACK:T1018</code> → <code>D3FEND:OperatingSystemConfigurationFile</code> (published relation) |
| source | <code>configuration_kind = operating_system_configuration</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1016</code> → <code>D3FEND:OperatingSystemConfiguration</code> (source text)<br><code>ATTACK:T1016.001</code> → <code>D3FEND:OperatingSystemConfiguration</code> (common object)<br><code>ATTACK:T1016.002</code> → <code>D3FEND:OperatingSystemConfiguration</code> (common object)<br><code>CAPEC:CAPEC-581</code> → <code>D3FEND:OperatingSystemConfiguration</code> (source text) |
| source | <code>configuration_kind = system_configuration</code><br><code>representation = database</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1012</code> → <code>D3FEND:SystemConfigurationDatabase</code> (published relation)<br><code>ATTACK:T1552.002</code> → <code>D3FEND:SystemConfigurationDatabase</code> (published relation)<br><code>ATTACK:T1614.001</code> → <code>D3FEND:SystemConfigurationDatabase</code> (published relation)<br><code>CAPEC:CAPEC-647</code> → <code>D3FEND:SystemConfigurationDatabase</code> (source text) |
| source | <code>configuration_kind = system_configuration</code><br><code>representation = database_record</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1518.001</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (published relation) |
| source | <code>configuration_kind = system_firewall_configuration</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1518.001</code> → <code>D3FEND:SystemFirewallConfiguration</code> (published relation) |
| source | <code>configuration_kind = user_group</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1069</code> → <code>D3FEND:UserGroup</code> (source text)<br><code>ATTACK:T1069.001</code> → <code>D3FEND:UserGroup</code> (common object)<br><code>ATTACK:T1069.002</code> → <code>D3FEND:UserGroup</code> (common object)<br><code>ATTACK:T1069.003</code> → <code>D3FEND:UserGroup</code> (common object)<br><code>CAPEC:CAPEC-576</code> → <code>D3FEND:UserGroup</code> (source text) |
| source | <code>representation = file</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T0893</code> → <code>D3FEND:ConfigurationFile</code> (published relation) |

<a id="information-disclosure-from-control-program"></a>

### Information disclosure from control program

An attacker may read the records in the control program.

**Stencil** · [Control program](stencils-data-store.md#s-data-storage-control-program)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T0845</code> → <code>D3FEND:OTControlProgram</code> (published relation)<br><code>ESTM:EST000160</code> → <code>D3FEND:OTControlProgram</code> (source text) |

<a id="information-disclosure-from-credential-storage"></a>

### Information disclosure from credential storage

An attacker may read the records in the credential storage.

**Stencil** · [Credential storage](stencils-data-store.md#s-data-storage-credential-storage)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>backend = macos_keychain</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1555.001</code> → <code>D3FEND:MacOSKeychain</code> (published relation) |
| source | <code>backend = password_database</code><br><code>credential_kind = password</code><br><code>owner_scope = system</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1003.002</code> → <code>D3FEND:SystemPasswordDatabase</code> (published relation)<br><code>ATTACK:T1003.004</code> → <code>D3FEND:SystemPasswordDatabase</code> (published relation) |
| source | <code>backend = password_store</code><br><code>credential_kind = password</code><br><code>storage_medium = ram</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1555.002</code> → <code>D3FEND:In-memoryPasswordStore</code> (published relation)<br><code>ATTACK:T1555.003</code> → <code>D3FEND:In-memoryPasswordStore</code> (published relation) |
| source | <code>backend = password_store</code><br><code>credential_kind = password</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1555</code> → <code>D3FEND:PasswordStore</code> (published relation)<br><code>ATTACK:T1555.004</code> → <code>D3FEND:PasswordStore</code> (common object)<br><code>ATTACK:T1555.005</code> → <code>D3FEND:PasswordStore</code> (common object)<br><code>ATTACK:T1555.006</code> → <code>D3FEND:PasswordStore</code> (common object) |
| source | <code>backend = trust_store</code><br><code>credential_kind = certificate</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1649</code> → <code>D3FEND:CertificateTrustStore</code> (published relation) |
| source | <code>credential_kind = access_token</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1528</code> → <code>D3FEND:AccessToken</code> (published relation)<br><code>ATTACK:T1635</code> → <code>D3FEND:AccessToken</code> (source text)<br><code>ATTACK:T1635.001</code> → <code>D3FEND:AccessToken</code> (common object) |
| source | <code>credential_kind = certificate</code><br><code>representation = file</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1649</code> → <code>D3FEND:CertificateFile</code> (published relation) |
| source | <code>credential_kind = cryptographic_key</code><br><code>key_family = asymmetric</code><br><code>key_role = private</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1552.004</code> → <code>D3FEND:PrivateKey</code> (published relation)<br><code>CAPEC:CAPEC-474</code> → <code>D3FEND:PrivateKey</code> (source text)<br><code>CAPEC:CAPEC-485</code> → <code>D3FEND:PrivateKey</code> (source text)<br><code>ESTM:EST000115</code> → <code>D3FEND:PrivateKey</code> (source text) |
| source | <code>credential_kind = cryptographic_key</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>AERO:SV-AC-3</code> → <code>D3FEND:CryptographicKey</code> (source text)<br><code>CAPEC:CAPEC-20</code> → <code>D3FEND:CryptographicKey</code> (source text)<br><code>SPACESHIELD:T2007.011</code> → <code>D3FEND:CryptographicKey</code> (source text)<br><code>SPACESHIELD:T2009.001</code> → <code>D3FEND:CryptographicKey</code> (source text)<br><code>SPACESHIELD:T2015</code> → <code>D3FEND:CryptographicKey</code> (source text)<br><code>SPACESHIELD:T2015.002</code> → <code>D3FEND:CryptographicKey</code> (source text)<br><code>SPACESHIELD:T2015.003</code> → <code>D3FEND:CryptographicKey</code> (source text)<br><code>SPARTA:RD-0003.02</code> → <code>D3FEND:CryptographicKey</code> (source text) |
| source | <code>credential_kind = password</code><br><code>representation = file</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1003.008</code> → <code>D3FEND:PasswordFile</code> (published relation)<br><code>ATTACK:T1033</code> → <code>D3FEND:PasswordFile</code> (published relation) |
| source | <code>credential_kind = password</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code><br><code>flow.data_protection</code> | <code>A38:GCS-PB</code> → <code>D3FEND:Password</code> (published relation) |
| source | <code>credential_kind = password</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>A38:NL-PB</code> → <code>D3FEND:Password</code> (published relation)<br><code>ATTACK:T1110.002</code> → <code>D3FEND:Password</code> (published relation)<br><code>CAPEC:CAPEC-55</code> → <code>D3FEND:Password</code> (source text) |
| source | <code>credential_kind = security_token</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1111</code> → <code>D3FEND:SecurityToken</code> (published relation) |
| source | <code>credential_kind = session_cookie</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1539</code> → <code>D3FEND:SessionCookie</code> (published relation)<br><code>CAPEC:CAPEC-31</code> → <code>D3FEND:SessionCookie</code> (source text) |
| source | <code>credential_kind = ticket</code><br><code>protocol = kerberos</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1558</code> → <code>D3FEND:KerberosTicket</code> (published relation)<br><code>ATTACK:T1558.003</code> → <code>D3FEND:KerberosTicket</code> (source text)<br><code>ATTACK:T1558.004</code> → <code>D3FEND:KerberosTicket</code> (common object)<br><code>ATTACK:T1558.005</code> → <code>D3FEND:KerberosTicket</code> (common object)<br><code>CAPEC:CAPEC-509</code> → <code>D3FEND:KerberosTicket</code> (source text) |
| source | <code>data_protection = encrypted</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1003.003</code> → <code>D3FEND:EncryptedCredential</code> (published relation)<br><code>ATTACK:T1003.005</code> → <code>D3FEND:EncryptedCredential</code> (published relation)<br><code>ATTACK:T1003.008</code> → <code>D3FEND:EncryptedCredential</code> (published relation) |
| source | flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1003</code> → <code>D3FEND:Credential</code> (source text)<br><code>ATTACK:T1003.006</code> → <code>D3FEND:Credential</code> (common object)<br><code>ATTACK:T1056</code> → <code>D3FEND:Credential</code> (source text)<br><code>ATTACK:T1056.002</code> → <code>D3FEND:Credential</code> (source text)<br><code>ATTACK:T1187</code> → <code>D3FEND:Credential</code> (source text)<br><code>ATTACK:T1417</code> → <code>D3FEND:Credential</code> (source text)<br><code>ATTACK:T1417.001</code> → <code>D3FEND:Credential</code> (common object)<br><code>ATTACK:T1417.002</code> → <code>D3FEND:Credential</code> (common object)<br><code>ATTACK:T1552</code> → <code>D3FEND:Credential</code> (published relation)<br><code>ATTACK:T1552.007</code> → <code>D3FEND:Credential</code> (common object)<br><code>ATTACK:T1552.008</code> → <code>D3FEND:Credential</code> (common object)<br><code>ATTACK:T1589.001</code> → <code>D3FEND:Credential</code> (source text)<br><code>ATTACK:T1634</code> → <code>D3FEND:Credential</code> (source text)<br><code>ATTACK:T1634.001</code> → <code>D3FEND:Credential</code> (common object)<br><code>ATTACK:T1697</code> → <code>D3FEND:Credential</code> (source text)<br><code>ESTM:EST000109</code> → <code>D3FEND:Credential</code> (source text)<br><code>ESTM:EST000111</code> → <code>D3FEND:Credential</code> (source text)<br><code>ESTM:EST000112</code> → <code>D3FEND:Credential</code> (source text)<br><code>ESTM:EST000113</code> → <code>D3FEND:Credential</code> (source text)<br><code>ESTM:EST000114</code> → <code>D3FEND:Credential</code> (source text)<br><code>ESTM:EST000116</code> → <code>D3FEND:Credential</code> (source text)<br><code>ESTM:EST000117</code> → <code>D3FEND:Credential</code> (source text)<br><code>ESTM:EST000151</code> → <code>D3FEND:Credential</code> (source text)<br><code>NISTMTC:APP-31</code> → <code>D3FEND:Credential</code> (common object)<br><code>NISTMTC:AUT-11</code> → <code>D3FEND:Credential</code> (common object)<br><code>NISTMTC:AUT-13</code> → <code>D3FEND:Credential</code> (common object)<br><code>SPARTA:REC-0003.04</code> → <code>D3FEND:Credential</code> (source text) |

<a id="information-disclosure-from-event-logs"></a>

### Information disclosure from event logs

An attacker may read the records in the event logs.

**Stencil** · [Event logs](stencils-data-store.md#s-data-storage-event-logs)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>log_kind = command_history_log</code><br><code>representation = file</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1552.003</code> → <code>D3FEND:CommandHistoryLogFile</code> (published relation) |
| source | <code>log_kind = event_log</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1654</code> → <code>D3FEND:EventLog</code> (source text) |

<a id="information-disclosure-from-file-and-volume-repository"></a>

### Information disclosure from file and volume repository

An attacker may read the records in the file and volume repository.

**Stencil** · [File and volume repository](stencils-data-store.md#s-data-storage-repository)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>access_scope = network</code><br><code>storage_model = file_share</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1039</code> → <code>D3FEND:NetworkFileShareResource</code> (published relation)<br><code>ATTACK:T1135</code> → <code>D3FEND:NetworkFileShareResource</code> (source text)<br><code>CAPEC:CAPEC-643</code> → <code>D3FEND:NetworkFileShareResource</code> (source text) |
| source | <code>access_scope = web</code><br><code>representation = file</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1213.001</code> → <code>D3FEND:WebFileResource</code> (published relation)<br><code>ATTACK:T1213.002</code> → <code>D3FEND:WebFileResource</code> (published relation) |
| source | <code>deployment = cloud</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1530</code> → <code>D3FEND:CloudStorage</code> (source text)<br><code>ATTACK:T1537</code> → <code>D3FEND:CloudStorage</code> (source text)<br><code>ATTACK:T1619</code> → <code>D3FEND:CloudStorage</code> (published relation)<br><code>CAPEC:CAPEC-546</code> → <code>D3FEND:CloudStorage</code> (source text) |
| source | <code>representation = directory</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1083</code> → <code>D3FEND:Directory</code> (published relation)<br><code>CAPEC:CAPEC-127</code> → <code>D3FEND:Directory</code> (source text)<br><code>CAPEC:CAPEC-497</code> → <code>D3FEND:Directory</code> (source text)<br><code>ESTM:EST000119</code> → <code>D3FEND:Directory</code> (source text) |
| source | <code>representation = file</code><br><code>script_context = web</code><br><code>stored_content = script</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1594</code> → <code>D3FEND:WebScriptFile</code> (source text)<br><code>CAPEC:CAPEC-143</code> → <code>D3FEND:WebScriptFile</code> (source text) |
| source | <code>representation = file</code><br><code>stored_content = archive</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1532</code> → <code>D3FEND:ArchiveFile</code> (source text)<br><code>ESTM:EST000177</code> → <code>D3FEND:ArchiveFile</code> (source text)<br><code>ESTM:EST000178</code> → <code>D3FEND:ArchiveFile</code> (source text) |
| source | <code>representation = file</code><br><code>stored_content = database</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T0893</code> → <code>D3FEND:DatabaseFile</code> (published relation)<br><code>ATTACK:T1555</code> → <code>D3FEND:DatabaseFile</code> (published relation)<br><code>ATTACK:T1555.003</code> → <code>D3FEND:DatabaseFile</code> (published relation)<br><code>ATTACK:T1555.004</code> → <code>D3FEND:DatabaseFile</code> (common object)<br><code>ATTACK:T1555.005</code> → <code>D3FEND:DatabaseFile</code> (common object)<br><code>ATTACK:T1555.006</code> → <code>D3FEND:DatabaseFile</code> (common object) |
| source | <code>representation = file</code><br><code>stored_content = document</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code><br>satellite element | <code>flow.authorization</code> | <code>AERO:SV-CF-3</code> → <code>D3FEND:DocumentFile</code> (source text) |
| source | <code>representation = file</code><br><code>stored_content = document</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1213</code> → <code>D3FEND:DocumentFile</code> (source text) |
| source | <code>representation = file</code><br><code>stored_content = executable</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>CAPEC:CAPEC-190</code> → <code>D3FEND:ExecutableFile</code> (source text)<br><code>CAPEC:CAPEC-191</code> → <code>D3FEND:ExecutableFile</code> (source text) |
| source | <code>representation = file</code><br><code>stored_content = operating_system</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1003.007</code> → <code>D3FEND:OperatingSystemFile</code> (published relation) |
| source | <code>representation = file</code><br><code>stored_content = windows_shortcut</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1187</code> → <code>D3FEND:WindowsShortcutFile</code> (published relation) |
| source | <code>representation = file</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T0802</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1005</code> → <code>D3FEND:File</code> (published relation)<br><code>ATTACK:T1074</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1082</code> → <code>D3FEND:File</code> (published relation)<br><code>ATTACK:T1083</code> → <code>D3FEND:File</code> (published relation)<br><code>ATTACK:T1119</code> → <code>D3FEND:File</code> (published relation)<br><code>ATTACK:T1409</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1533</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1552.001</code> → <code>D3FEND:File</code> (published relation)<br><code>ATTACK:T1636</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1636.001</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1636.002</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1636.003</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1636.004</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1636.005</code> → <code>D3FEND:File</code> (common object)<br><code>CAPEC:CAPEC-126</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-139</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-149</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-150</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-155</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-204</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-37</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-48</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-497</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-545</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-597</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-639</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-76</code> → <code>D3FEND:File</code> (common object)<br><code>ESTM:EST000110</code> → <code>D3FEND:File</code> (source text)<br><code>ESTM:EST000146</code> → <code>D3FEND:File</code> (source text)<br><code>ESTM:EST000150</code> → <code>D3FEND:File</code> (source text)<br><code>ESTM:EST000154</code> → <code>D3FEND:File</code> (source text)<br><code>NISTMTC:APP-13</code> → <code>D3FEND:File</code> (common object)<br><code>NISTMTC:AUT-0</code> → <code>D3FEND:File</code> (common object)<br><code>NISTMTC:STA-41</code> → <code>D3FEND:File</code> (common object) |
| source | <code>representation = record</code><br><code>stored_content = dns</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>CAPEC:CAPEC-290</code> → <code>D3FEND:DNSRecord</code> (source text)<br><code>CAPEC:CAPEC-291</code> → <code>D3FEND:DNSRecord</code> (source text) |
| source | <code>storage_medium = processor_register</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>CAPEC:CAPEC-680</code> → <code>D3FEND:ProcessorRegister</code> (source text) |
| source | <code>storage_medium = ram</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>CAPEC:CAPEC-679</code> → <code>D3FEND:RAM</code> (source text) |
| source | <code>storage_medium = removable_media_device</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1025</code> → <code>D3FEND:RemovableMediaDevice</code> (published relation)<br><code>ATTACK:T1052</code> → <code>D3FEND:RemovableMediaDevice</code> (source text)<br><code>ATTACK:T1052.001</code> → <code>D3FEND:RemovableMediaDevice</code> (published relation)<br><code>ESTM:EST000149</code> → <code>D3FEND:RemovableMediaDevice</code> (source text)<br><code>ESTM:EST000183</code> → <code>D3FEND:RemovableMediaDevice</code> (source text) |
| source | <code>storage_model = database</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1213.006</code> → <code>D3FEND:Database</code> (source text)<br><code>ATTACK:T1533</code> → <code>D3FEND:Database</code> (source text)<br><code>NISTMTC:STA-41</code> → <code>D3FEND:Database</code> (common object) |
| source | <code>storage_model = file_system</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1420</code> → <code>D3FEND:FileSystem</code> (source text)<br><code>ESTM:EST000147</code> → <code>D3FEND:FileSystem</code> (source text)<br><code>NISTMTC:STA-41</code> → <code>D3FEND:FileSystem</code> (common object) |
| source | <code>storage_model = volume</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1006</code> → <code>D3FEND:Volume</code> (published relation)<br><code>ATTACK:T1680</code> → <code>D3FEND:Volume</code> (source text) |
| source | <code>storage_tier = secondary</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>CAPEC:CAPEC-675</code> → <code>D3FEND:SecondaryStorage</code> (source text) |
| source | <code>stored_content = clipboard</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1115</code> → <code>D3FEND:Clipboard</code> (published relation)<br><code>ATTACK:T1414</code> → <code>D3FEND:Clipboard</code> (source text)<br><code>CAPEC:CAPEC-637</code> → <code>D3FEND:Clipboard</code> (source text)<br><code>NISTMTC:APP-35</code> → <code>D3FEND:Clipboard</code> (common object) |
| source | <code>stored_content = code</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code><br>satellite element | <code>flow.authorization</code> | <code>SPARTA:EXF-0008</code> → <code>D3FEND:CodeRepository</code> (source text)<br><code>SPARTA:REC-0006</code> → <code>D3FEND:CodeRepository</code> (source text)<br><code>SPARTA:REC-0008.02</code> → <code>D3FEND:CodeRepository</code> (source text) |
| source | <code>stored_content = code</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1213.003</code> → <code>D3FEND:CodeRepository</code> (published relation) |
| source | <code>stored_content = digital_text</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1213.005</code> → <code>D3FEND:DigitalText</code> (source text) |
| source | <code>stored_content = email</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1114</code> → <code>D3FEND:Email</code> (source text)<br><code>ATTACK:T1114.001</code> → <code>D3FEND:Email</code> (published relation) |
| source | <code>stored_content = file_system_metadata</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1518.001</code> → <code>D3FEND:FileSystemMetadata</code> (published relation) |
| source | <code>stored_content = image</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>CAPEC:CAPEC-498</code> → <code>D3FEND:DigitalImage</code> (source text) |
| source | <code>stored_content = kernel_process_table</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1518.001</code> → <code>D3FEND:KernelProcessTable</code> (published relation) |
| source | <code>stored_content = process_image</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1003.007</code> → <code>D3FEND:ProcessImage</code> (published relation) |

**Also applies to** · [Active Defense Execution](stencils-process.md#p-ground-security-operations-center-active-defense-execution), [Adversary Deception Techniques](stencils-process.md#p-ground-security-operations-center-adversary-deception-techniques), [Anomaly Detection and Trend Analysis](stencils-process.md#p-mission-operations-center-anomaly-detection-and-trend-analysis), [Approach guidance](stencils-process.md#p-docking-approach-guidance), [Asset Resource Modeling](stencils-process.md#p-mission-operations-center-asset-resource-modeling), [Asset and Threat Telemetry Aggregation](stencils-process.md#p-ground-security-operations-center-asset-and-threat-telemetry-aggregation), [Asset inventory](stencils-process.md#p-computing-asset-inventory), [Attitude control](stencils-process.md#p-attitude-determination-and-control-attitude-control), [Attitude determination](stencils-process.md#p-attitude-determination-and-control-attitude-determination), [Audit Logging &amp; Centralized Log Management](stencils-process.md#p-mission-operations-center-audit-logging-centralized-log-management), [Authorization](stencils-process.md#p-access-management-authorization), [Auto-tracking](stencils-process.md#p-ground-station-auto-tracking), [Autonomous Recovery](stencils-process.md#p-command-and-data-handling-autonomous-recovery), [Autonomous command processing](stencils-process.md#p-shared-autonomous-command-processing), [Boot loading](stencils-process.md#p-computing-boot-loading), [Bootstrapping protocols](stencils-process.md#p-networking-bootstrapping-protocols), [Command Execution](stencils-process.md#p-command-and-data-handling-command-execution), [Command History Logging and Playback](stencils-process.md#p-mission-operations-center-command-history-logging-and-playback), [Command Sequencing](stencils-process.md#p-mission-operations-center-command-sequencing), [Command Uplink Gateway](stencils-process.md#p-ground-station-as-a-service-command-uplink-gateway), [Control law execution](stencils-process.md#p-industrial-control-control-logic), [Cybersecurity Operations](stencils-process.md#p-launch-integration-operations-cybersecurity-operations), [DHCP Service](stencils-process.md#p-computing-dhcp-service), [Data Analysis](stencils-process.md#p-launch-integration-operations-data-analysis), [Data Mux / Demux](stencils-process.md#p-ground-station-data-mux-demux), [Data acquisition](stencils-process.md#p-sensors-and-actuators-data-acquisition), [Database Service](stencils-process.md#p-computing-database-service), [Diagnostic Algorithms](stencils-process.md#p-command-and-data-handling-diagnostic-algorithms), [Enterprise it integration](stencils-process.md#p-networking-enterprise-it-integration), [Ephemeris Management](stencils-process.md#p-mission-operations-center-ephemeris-management), [Error Handling](stencils-process.md#p-command-and-data-handling-error-handling), [Event Logging](stencils-process.md#p-command-and-data-handling-event-logging), [File Share Service](stencils-process.md#p-computing-file-share-service), [Flight System Safety](stencils-process.md#p-launch-integration-operations-flight-system-safety), [Gateway](stencils-process.md#p-networking-gateway), [Ground payload commanding](stencils-process.md#p-mission-operations-center-payload-command-and-control), [IP address and DNS management](stencils-process.md#p-networking-ips-and-dns), [Infrastructure as Code / Platform as Code](stencils-process.md#p-mission-operations-center-infrastructure-as-code-platform-as-code), [Integrity Check](stencils-process.md#p-cryptographic-processing-integrity-check), [Interactive commanding](stencils-process.md#p-mission-operations-center-real-time-commanding-interface), [Intrusion detection](stencils-process.md#p-shared-intrusion-detection), [Launch Visualization](stencils-process.md#p-launch-integration-operations-launch-visualization), [Launch control](stencils-process.md#p-launch-integration-operations-launch-control), [Mail Service](stencils-process.md#p-computing-mail-service), [Mail relay](stencils-process.md#p-networking-mail-relay), [Maneuver execution](stencils-process.md#p-propulsion-maneuver-execution), [Mission Data Processing](stencils-process.md#p-mission-operations-center-mission-data-processing), [Network reporting](stencils-process.md#p-networking-network-reporting), [Onboard data processing](stencils-process.md#p-command-and-data-handling-data-processing), [Onboard payload command processing](stencils-process.md#p-payload-payload-command-processing), [One-way forwarding](stencils-process.md#p-networking-one-way-forwarding), [Operator Console Management](stencils-process.md#p-mission-operations-center-operator-console-management), [Orbit Determination](stencils-process.md#p-mission-operations-center-orbit-determination), [Orbit Propagation/Pass Predictions](stencils-process.md#p-mission-operations-center-orbit-propagation-pass-predictions), [Out of band access control](stencils-process.md#p-networking-out-of-band-access-control), [Patch management](stencils-process.md#p-shared-patch-management), [Payload telemetry and command link](stencils-process.md#p-payload-payload-telemetry-tracking-and-command), [Perimeter enforcement](stencils-process.md#p-networking-perimeter-enforcement), [Planning](stencils-process.md#p-mission-operations-center-planning), [Position Determination](stencils-process.md#p-attitude-determination-and-control-position-determination), [Power management](stencils-process.md#p-electrical-power-power-management), [Power monitoring](stencils-process.md#p-electrical-power-power-monitoring), [Privilege Management](stencils-process.md#p-access-management-privilege-management), [Protocol handling](stencils-process.md#p-command-and-data-handling-protocol-handling), [Protocol stack management](stencils-process.md#p-networking-protocol-stack-management), [Proxy forwarding](stencils-process.md#p-networking-proxy-forwarding), [Ranging / Doppler Measure](stencils-process.md#p-ground-station-ranging-doppler-measure), [Rate Checkers](stencils-process.md#p-mission-operations-center-rate-checkers), [Redundancy Analysis](stencils-process.md#p-command-and-data-handling-redundancy-analysis), [Remote Access Security &amp; Session Management](stencils-process.md#p-mission-operations-center-remote-access-security-session-management), [Resource Estimation/Modeling and Allocation](stencils-process.md#p-mission-operations-center-resource-estimation-modeling-and-allocation), [Routing](stencils-process.md#p-networking-routing), [Routing and traffic integrity](stencils-process.md#p-networking-routing-and-traffic-integrity), [SOC Automation &amp; Orchestration](stencils-process.md#p-ground-security-operations-center-soc-automation-orchestration), [Scheduling](stencils-process.md#p-mission-operations-center-scheduling), [Scheduling API Access](stencils-process.md#p-ground-station-as-a-service-scheduling-api-access), [Secure Boot and Firmware Verification](stencils-process.md#p-cryptographic-processing-secure-boot-and-firmware-verification), [Secure Over-the-Air Update](stencils-process.md#p-command-and-data-handling-secure-over-the-air-update), [Security event collection](stencils-process.md#p-computing-security-monitoring), [Sensor Data Analytics](stencils-process.md#p-command-and-data-handling-sensor-data-analytics), [Sensor Fusion](stencils-process.md#p-attitude-determination-and-control-sensor-fusion), [Software Monitoring](stencils-process.md#p-command-and-data-handling-software-monitoring), [Spacecraft Performance Monitoring](stencils-process.md#p-mission-operations-center-spacecraft-performance-monitoring), [Task scheduling](stencils-process.md#p-computing-task-scheduling), [Telemetry Ingestion and Decoding](stencils-process.md#p-mission-operations-center-telemetry-ingestion-and-decoding), [Telemetry Trending and Visualization](stencils-process.md#p-mission-operations-center-telemetry-trending-and-visualization), [Telemetry and Commanding Relay](stencils-process.md#p-launch-integration-operations-telemetry-and-commanding-relay), [Test Management](stencils-process.md#p-launch-integration-operations-test-management), [Threat Intelligence Correlation](stencils-process.md#p-ground-security-operations-center-threat-intelligence-correlation), [Time Synchronization Services](stencils-process.md#p-mission-operations-center-time-synchronization-services), [Time distribution management](stencils-process.md#p-networking-time-distribution-management), [VPN termination](stencils-process.md#p-networking-vpn-termination), [Vehicle health monitoring](stencils-process.md#p-command-and-data-handling-health-monitoring-health-and-safety), [Vulnerability Risk Management](stencils-process.md#p-ground-security-operations-center-vulnerability-risk-management), [Wireless access](stencils-process.md#p-networking-wireless-access)

<a id="information-disclosure-from-firmware"></a>

### Information disclosure from firmware

An attacker may read the records in the firmware.

**Stencil** · [Firmware](stencils-data-store.md#s-data-storage-firmware)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>firmware_target = system</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code><br>satellite element | <code>flow.authorization</code> | <code>SPARTA:REC-0001.02</code> → <code>D3FEND:SystemFirmware</code> (source text) |
| source | flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1592.003</code> → <code>D3FEND:Firmware</code> (source text) |

<a id="information-disclosure-from-data-store"></a>

### Information disclosure from data store

An attacker may read the records in the data store.

**Stencil** · [Generic store](stencils-data-store.md#s-data-storage)


**Paths from its functions or kinds** · [Information disclosure from configuration](threats-information-disclosure.md#information-disclosure-from-configuration), [Information disclosure from control program](threats-information-disclosure.md#information-disclosure-from-control-program), [Information disclosure from credential storage](threats-information-disclosure.md#information-disclosure-from-credential-storage), [Information disclosure from event logs](threats-information-disclosure.md#information-disclosure-from-event-logs), [Information disclosure from firmware](threats-information-disclosure.md#information-disclosure-from-firmware), [Information disclosure from identity records](threats-information-disclosure.md#information-disclosure-from-identity-records), [Information disclosure from mission archive](threats-information-disclosure.md#information-disclosure-from-mission-archive), [Information disclosure from process history](threats-information-disclosure.md#information-disclosure-from-process-history), [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-identity-records"></a>

### Information disclosure from identity records

An attacker may read the records in the identity records.

**Stencil** · [Identity records](stencils-data-store.md#s-data-storage-identity-records)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>account_type = user</code><br><code>identity_scope = cloud</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1087.004</code> → <code>D3FEND:CloudUserAccount</code> (published relation) |
| source | <code>account_type = user</code><br><code>identity_scope = domain</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1087.002</code> → <code>D3FEND:DomainUserAccount</code> (published relation) |
| source | <code>account_type = user</code><br><code>identity_scope = local</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1087.001</code> → <code>D3FEND:LocalUserAccount</code> (published relation) |
| source | <code>account_type = user</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1087</code> → <code>D3FEND:UserAccount</code> (source text)<br><code>ATTACK:T1087.003</code> → <code>D3FEND:UserAccount</code> (common object)<br><code>CAPEC:CAPEC-575</code> → <code>D3FEND:UserAccount</code> (source text)<br><code>CAPEC:CAPEC-577</code> → <code>D3FEND:UserAccount</code> (source text)<br><code>ESTM:EST000118</code> → <code>D3FEND:UserAccount</code> (source text)<br><code>ESTM:EST000128</code> → <code>D3FEND:UserAccount</code> (source text) |

<a id="information-disclosure-from-mission-archive"></a>

### Information disclosure from mission archive

An attacker may read the records in the mission archive.

**Stencil** · [Mission archive](stencils-data-store.md#s-data-storage-mission-archive)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>deployment = ground</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T1005</code> → <code>AEROGND:GF:Data Processing/Telemetry &amp; Mission Data Archival</code> (published list)<br><code>ATTACK:T1005</code> → <code>AEROGND:GF:Network Storage Services/Mission Storage Services (e.g., NAS/SAN)</code> (published list)<br><code>ATTACK:T1213</code> → <code>AEROGND:GF:Data Processing/Telemetry &amp; Mission Data Archival</code> (published list) |

<a id="information-disclosure-from-process-history"></a>

### Information disclosure from process history

An attacker may read the records in the process history.

**Stencil** · [Process history](stencils-data-store.md#s-data-storage-process-history)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['read', 'enumerate', 'export']</code> | <code>flow.authorization</code> | <code>ATTACK:T0811</code> → <code>D3FEND:OTProcessDataHistorian</code> (published relation)<br><code>ATTACK:T0882</code> → <code>ATTACK:A0006</code> (source text)<br><code>ATTACK:T0893</code> → <code>ATTACK:A0006</code> (published relation) |

## External entity

<a id="information-disclosure-from-external-requester"></a>

### Information disclosure from external requester

An attacker may obtain information from external requester.

**Stencil** · [External requester](stencils-external-entity.md#e-participant)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>participant_role = user</code> | — | <code>ATTACK:T1056</code> → <code>D3FEND:User</code> (source text)<br><code>ATTACK:T1056.002</code> → <code>D3FEND:User</code> (source text)<br><code>ATTACK:T1417</code> → <code>D3FEND:User</code> (source text)<br><code>ATTACK:T1417.001</code> → <code>D3FEND:User</code> (common object)<br><code>ATTACK:T1417.002</code> → <code>D3FEND:User</code> (common object)<br><code>ATTACK:T1589</code> → <code>D3FEND:User</code> (source text)<br><code>ATTACK:T1589.002</code> → <code>D3FEND:User</code> (common object)<br><code>ATTACK:T1589.003</code> → <code>D3FEND:User</code> (common object)<br><code>ATTACK:T1598</code> → <code>D3FEND:User</code> (source text)<br><code>ATTACK:T1598.001</code> → <code>D3FEND:User</code> (common object)<br><code>ATTACK:T1598.002</code> → <code>D3FEND:User</code> (common object)<br><code>ATTACK:T1598.003</code> → <code>D3FEND:User</code> (common object)<br><code>ATTACK:T1598.004</code> → <code>D3FEND:User</code> (common object)<br><code>CAPEC:CAPEC-407</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-410</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-429</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-508</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-569</code> → <code>D3FEND:User</code> (source text)<br><code>ESTM:EST000113</code> → <code>D3FEND:User</code> (source text)<br><code>ESTM:EST000151</code> → <code>D3FEND:User</code> (source text)<br><code>NISTMTC:APP-31</code> → <code>D3FEND:User</code> (common object)<br><code>NISTMTC:AUT-13</code> → <code>D3FEND:User</code> (common object)<br><code>SPACESHIELD:T1591.007</code> → <code>D3FEND:User</code> (source text)<br><code>SPACESHIELD:T2002.010</code> → <code>D3FEND:User</code> (source text) |
| source | <code>participant_type = organization</code> | — | <code>ATTACK:T1591</code> → <code>D3FEND:Organization</code> (source text)<br><code>ATTACK:T1591.001</code> → <code>D3FEND:Organization</code> (common object)<br><code>ATTACK:T1591.002</code> → <code>D3FEND:Organization</code> (source text)<br><code>ATTACK:T1591.003</code> → <code>D3FEND:Organization</code> (common object)<br><code>ATTACK:T1591.004</code> → <code>D3FEND:Organization</code> (common object)<br><code>CAPEC:CAPEC-406</code> → <code>D3FEND:Organization</code> (source text)<br><code>SPACESHIELD:T1591</code> → <code>D3FEND:Organization</code> (source text)<br><code>SPACESHIELD:T2002</code> → <code>D3FEND:Organization</code> (source text)<br><code>SPACESHIELD:T2033</code> → <code>D3FEND:Organization</code> (source text)<br><code>SPARTA:REC-0001</code> → <code>D3FEND:Organization</code> (source text)<br><code>SPARTA:REC-0001.03</code> → <code>D3FEND:Organization</code> (source text)<br><code>SPARTA:REC-0002.01</code> → <code>D3FEND:Organization</code> (source text)<br><code>SPARTA:REC-0002.02</code> → <code>D3FEND:Organization</code> (source text)<br><code>SPARTA:REC-0002.03</code> → <code>D3FEND:Organization</code> (source text)<br><code>SPARTA:REC-0003</code> → <code>D3FEND:Organization</code> (source text)<br><code>SPARTA:REC-0004</code> → <code>D3FEND:Organization</code> (source text)<br><code>SPARTA:REC-0006</code> → <code>D3FEND:Organization</code> (source text)<br><code>SPARTA:REC-0006.02</code> → <code>D3FEND:Organization</code> (source text)<br><code>SPARTA:REC-0008</code> → <code>D3FEND:Organization</code> (source text)<br><code>SPARTA:REC-0008.04</code> → <code>D3FEND:Organization</code> (source text) |

## Process

<a id="information-disclosure-from-api-credential-and-token-management"></a>

### Information disclosure from API credential and token management

An attacker may obtain information that API credential and token management holds or produces.

**Stencil** · [API Credential and Token Management](stencils-process.md#p-ground-station-as-a-service-api-credential-and-token-management)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>deployment = ground</code> | — | <code>ATTACK:T1539</code> → <code>AEROGND:GF:Access &amp; Credential Management/API Credential and Token Management</code> (published list)<br><code>ATTACK:T1552</code> → <code>AEROGND:GF:Access &amp; Credential Management/API Credential and Token Management</code> (published list)<br><code>ATTACK:T1552.007</code> → <code>AEROGND:GF:Access &amp; Credential Management/API Credential and Token Management</code> (common object)<br><code>ATTACK:T1552.008</code> → <code>AEROGND:GF:Access &amp; Credential Management/API Credential and Token Management</code> (common object)<br><code>ATTACK:T1555</code> → <code>AEROGND:GF:Access &amp; Credential Management/API Credential and Token Management</code> (published list)<br><code>ATTACK:T1555.004</code> → <code>AEROGND:GF:Access &amp; Credential Management/API Credential and Token Management</code> (common object)<br><code>ATTACK:T1555.005</code> → <code>AEROGND:GF:Access &amp; Credential Management/API Credential and Token Management</code> (common object)<br><code>ATTACK:T1555.006</code> → <code>AEROGND:GF:Access &amp; Credential Management/API Credential and Token Management</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from ground station service](threats-information-disclosure.md#information-disclosure-from-ground-station-service)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-access-enforcement"></a>

### Information disclosure from access enforcement

An attacker may obtain information that access enforcement holds or produces.

**Stencil** · [Access enforcement](stencils-process.md#p-shared-access-control)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>deployment = ground</code> | — | <code>ATTACK:T1003</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (published list)<br><code>ATTACK:T1003.006</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (common object)<br><code>ATTACK:T1552</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (published list)<br><code>ATTACK:T1552.007</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (common object)<br><code>ATTACK:T1552.008</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from launch integration &amp; operations](threats-information-disclosure.md#information-disclosure-from-launch-integration-operations), [Information disclosure from mission operations center](threats-information-disclosure.md#information-disclosure-from-mission-operations-center)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-access-management"></a>

### Information disclosure from access management

An attacker may obtain information that access management holds or produces.

**Stencil** · [Access management](stencils-process.md#p-access-management)


**Paths from its functions or kinds** · [Information disclosure from access enforcement](threats-information-disclosure.md#information-disclosure-from-access-enforcement), [Information disclosure from authentication](threats-information-disclosure.md#information-disclosure-from-authentication)

**Paths from the parts that it contains** · [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing), [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution), [Information disclosure from directory service](threats-information-disclosure.md#information-disclosure-from-directory-service), [Information disclosure from flight software execution](threats-information-disclosure.md#information-disclosure-from-flight-software-execution), [Information disclosure from operating system services](threats-information-disclosure.md#information-disclosure-from-operating-system-services), [Information disclosure from operator interface](threats-information-disclosure.md#information-disclosure-from-operator-interface), [Information disclosure from timekeeping](threats-information-disclosure.md#information-disclosure-from-timekeeping), [Information disclosure from networking](threats-information-disclosure.md#information-disclosure-from-networking)

<a id="information-disclosure-from-application-execution"></a>

### Information disclosure from application execution

An attacker may obtain information that application execution holds or produces.

**Stencil** · [Application execution](stencils-process.md#p-computing-application-execution)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>application_kind = browser</code> | <code>input_validation</code> | <code>CAPEC:CAPEC-468</code> → <code>D3FEND:Browser</code> (source text) |
| source | <code>application_kind = browser</code> | — | <code>ATTACK:T1217</code> → <code>D3FEND:Browser</code> (source text)<br><code>CAPEC:CAPEC-467</code> → <code>D3FEND:Browser</code> (source text)<br><code>CAPEC:CAPEC-472</code> → <code>D3FEND:Browser</code> (source text) |
| source | <code>application_kind = credential_management_system</code> | — | <code>ATTACK:T1212</code> → <code>D3FEND:CredentialManagementSystem</code> (published relation)<br><code>ATTACK:T1649</code> → <code>D3FEND:CredentialManagementSystem</code> (published relation) |
| source | <code>intended_user = developer</code><br>satellite element | — | <code>SPARTA:REC-0006.01</code> → <code>D3FEND:DeveloperApplication</code> (source text) |
| source | <code>isolation = container</code> | — | <code>ATTACK:T1613</code> → <code>D3FEND:ContainerProcess</code> (source text) |
| source | Any instance | <code>input_validation</code> | <code>CAPEC:CAPEC-261</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-28</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-540</code> → <code>D3FEND:Application</code> (source text) |
| source | Any instance | <code>flow.confidentiality</code> | <code>CAPEC:CAPEC-383</code> → <code>D3FEND:Application</code> (source text) |
| source | Any instance | — | <code>ATTACK:T1003.001</code> → <code>D3FEND:Process</code> (published relation)<br><code>ATTACK:T1003.002</code> → <code>D3FEND:Process</code> (published relation)<br><code>ATTACK:T1003.004</code> → <code>D3FEND:Process</code> (published relation)<br><code>ATTACK:T1033</code> → <code>D3FEND:Process</code> (published relation)<br><code>ATTACK:T1057</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1212</code> → <code>D3FEND:Process</code> (published relation)<br><code>ATTACK:T1213.004</code> → <code>D3FEND:Application</code> (source text)<br><code>ATTACK:T1418</code> → <code>D3FEND:Application</code> (source text)<br><code>ATTACK:T1418.001</code> → <code>D3FEND:Application</code> (common object)<br><code>ATTACK:T1424</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1518</code> → <code>D3FEND:Application</code> (source text)<br><code>ATTACK:T1518.002</code> → <code>D3FEND:Application</code> (common object)<br><code>ATTACK:T1592.002</code> → <code>D3FEND:Software</code> (source text)<br><code>ATTACK:T1700</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-116</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-167</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-188</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-189</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-215</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-463</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-54</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-573</code> → <code>D3FEND:Process</code> (source text)<br><code>CAPEC:CAPEC-85</code> → <code>D3FEND:Application</code> (source text)<br><code>ESTM:EST000123</code> → <code>D3FEND:Process</code> (source text)<br><code>ESTM:EST000125</code> → <code>D3FEND:Software</code> (source text)<br><code>ESTM:EST000126</code> → <code>D3FEND:Application</code> (source text)<br><code>ESTM:EST000159</code> → <code>D3FEND:Process</code> (source text)<br><code>NISTMTC:APP-12</code> → <code>D3FEND:Application</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

**Also applies to** · [Active Defense Execution](stencils-process.md#p-ground-security-operations-center-active-defense-execution), [Adversary Deception Techniques](stencils-process.md#p-ground-security-operations-center-adversary-deception-techniques), [Anomaly Detection and Trend Analysis](stencils-process.md#p-mission-operations-center-anomaly-detection-and-trend-analysis), [Approach guidance](stencils-process.md#p-docking-approach-guidance), [Asset Resource Modeling](stencils-process.md#p-mission-operations-center-asset-resource-modeling), [Asset and Threat Telemetry Aggregation](stencils-process.md#p-ground-security-operations-center-asset-and-threat-telemetry-aggregation), [Asset inventory](stencils-process.md#p-computing-asset-inventory), [Attitude control](stencils-process.md#p-attitude-determination-and-control-attitude-control), [Attitude determination](stencils-process.md#p-attitude-determination-and-control-attitude-determination), [Audit Logging &amp; Centralized Log Management](stencils-process.md#p-mission-operations-center-audit-logging-centralized-log-management), [Authorization](stencils-process.md#p-access-management-authorization), [Auto-tracking](stencils-process.md#p-ground-station-auto-tracking), [Autonomous Recovery](stencils-process.md#p-command-and-data-handling-autonomous-recovery), [Autonomous command processing](stencils-process.md#p-shared-autonomous-command-processing), [Boot loading](stencils-process.md#p-computing-boot-loading), [Bootstrapping protocols](stencils-process.md#p-networking-bootstrapping-protocols), [Command Execution](stencils-process.md#p-command-and-data-handling-command-execution), [Command History Logging and Playback](stencils-process.md#p-mission-operations-center-command-history-logging-and-playback), [Command Sequencing](stencils-process.md#p-mission-operations-center-command-sequencing), [Command Uplink Gateway](stencils-process.md#p-ground-station-as-a-service-command-uplink-gateway), [Control law execution](stencils-process.md#p-industrial-control-control-logic), [Cybersecurity Operations](stencils-process.md#p-launch-integration-operations-cybersecurity-operations), [DHCP Service](stencils-process.md#p-computing-dhcp-service), [Data Analysis](stencils-process.md#p-launch-integration-operations-data-analysis), [Data Mux / Demux](stencils-process.md#p-ground-station-data-mux-demux), [Data acquisition](stencils-process.md#p-sensors-and-actuators-data-acquisition), [Database Service](stencils-process.md#p-computing-database-service), [Diagnostic Algorithms](stencils-process.md#p-command-and-data-handling-diagnostic-algorithms), [Enterprise it integration](stencils-process.md#p-networking-enterprise-it-integration), [Ephemeris Management](stencils-process.md#p-mission-operations-center-ephemeris-management), [Error Handling](stencils-process.md#p-command-and-data-handling-error-handling), [Event Logging](stencils-process.md#p-command-and-data-handling-event-logging), [File Share Service](stencils-process.md#p-computing-file-share-service), [Flight System Safety](stencils-process.md#p-launch-integration-operations-flight-system-safety), [Gateway](stencils-process.md#p-networking-gateway), [Ground payload commanding](stencils-process.md#p-mission-operations-center-payload-command-and-control), [IP address and DNS management](stencils-process.md#p-networking-ips-and-dns), [Infrastructure as Code / Platform as Code](stencils-process.md#p-mission-operations-center-infrastructure-as-code-platform-as-code), [Integrity Check](stencils-process.md#p-cryptographic-processing-integrity-check), [Interactive commanding](stencils-process.md#p-mission-operations-center-real-time-commanding-interface), [Intrusion detection](stencils-process.md#p-shared-intrusion-detection), [Launch Visualization](stencils-process.md#p-launch-integration-operations-launch-visualization), [Launch control](stencils-process.md#p-launch-integration-operations-launch-control), [Mail Service](stencils-process.md#p-computing-mail-service), [Mail relay](stencils-process.md#p-networking-mail-relay), [Maneuver execution](stencils-process.md#p-propulsion-maneuver-execution), [Mission Data Processing](stencils-process.md#p-mission-operations-center-mission-data-processing), [Network reporting](stencils-process.md#p-networking-network-reporting), [Onboard data processing](stencils-process.md#p-command-and-data-handling-data-processing), [Onboard payload command processing](stencils-process.md#p-payload-payload-command-processing), [One-way forwarding](stencils-process.md#p-networking-one-way-forwarding), [Operator Console Management](stencils-process.md#p-mission-operations-center-operator-console-management), [Orbit Determination](stencils-process.md#p-mission-operations-center-orbit-determination), [Orbit Propagation/Pass Predictions](stencils-process.md#p-mission-operations-center-orbit-propagation-pass-predictions), [Out of band access control](stencils-process.md#p-networking-out-of-band-access-control), [Patch management](stencils-process.md#p-shared-patch-management), [Payload telemetry and command link](stencils-process.md#p-payload-payload-telemetry-tracking-and-command), [Perimeter enforcement](stencils-process.md#p-networking-perimeter-enforcement), [Planning](stencils-process.md#p-mission-operations-center-planning), [Position Determination](stencils-process.md#p-attitude-determination-and-control-position-determination), [Power management](stencils-process.md#p-electrical-power-power-management), [Power monitoring](stencils-process.md#p-electrical-power-power-monitoring), [Privilege Management](stencils-process.md#p-access-management-privilege-management), [Protocol handling](stencils-process.md#p-command-and-data-handling-protocol-handling), [Protocol stack management](stencils-process.md#p-networking-protocol-stack-management), [Proxy forwarding](stencils-process.md#p-networking-proxy-forwarding), [Ranging / Doppler Measure](stencils-process.md#p-ground-station-ranging-doppler-measure), [Rate Checkers](stencils-process.md#p-mission-operations-center-rate-checkers), [Redundancy Analysis](stencils-process.md#p-command-and-data-handling-redundancy-analysis), [Remote Access Security &amp; Session Management](stencils-process.md#p-mission-operations-center-remote-access-security-session-management), [Resource Estimation/Modeling and Allocation](stencils-process.md#p-mission-operations-center-resource-estimation-modeling-and-allocation), [Routing](stencils-process.md#p-networking-routing), [Routing and traffic integrity](stencils-process.md#p-networking-routing-and-traffic-integrity), [SOC Automation &amp; Orchestration](stencils-process.md#p-ground-security-operations-center-soc-automation-orchestration), [Scheduling](stencils-process.md#p-mission-operations-center-scheduling), [Scheduling API Access](stencils-process.md#p-ground-station-as-a-service-scheduling-api-access), [Secure Boot and Firmware Verification](stencils-process.md#p-cryptographic-processing-secure-boot-and-firmware-verification), [Secure Over-the-Air Update](stencils-process.md#p-command-and-data-handling-secure-over-the-air-update), [Security event collection](stencils-process.md#p-computing-security-monitoring), [Sensor Data Analytics](stencils-process.md#p-command-and-data-handling-sensor-data-analytics), [Sensor Fusion](stencils-process.md#p-attitude-determination-and-control-sensor-fusion), [Software Monitoring](stencils-process.md#p-command-and-data-handling-software-monitoring), [Spacecraft Performance Monitoring](stencils-process.md#p-mission-operations-center-spacecraft-performance-monitoring), [Task scheduling](stencils-process.md#p-computing-task-scheduling), [Telemetry Ingestion and Decoding](stencils-process.md#p-mission-operations-center-telemetry-ingestion-and-decoding), [Telemetry Trending and Visualization](stencils-process.md#p-mission-operations-center-telemetry-trending-and-visualization), [Telemetry and Commanding Relay](stencils-process.md#p-launch-integration-operations-telemetry-and-commanding-relay), [Test Management](stencils-process.md#p-launch-integration-operations-test-management), [Threat Intelligence Correlation](stencils-process.md#p-ground-security-operations-center-threat-intelligence-correlation), [Time Synchronization Services](stencils-process.md#p-mission-operations-center-time-synchronization-services), [Time distribution management](stencils-process.md#p-networking-time-distribution-management), [VPN termination](stencils-process.md#p-networking-vpn-termination), [Vehicle health monitoring](stencils-process.md#p-command-and-data-handling-health-monitoring-health-and-safety), [Vulnerability Risk Management](stencils-process.md#p-ground-security-operations-center-vulnerability-risk-management), [Wireless access](stencils-process.md#p-networking-wireless-access)

<a id="information-disclosure-from-attitude-determination-and-control"></a>

### Information disclosure from attitude determination and control

An attacker may obtain information that attitude determination and control holds or produces.

**Stencil** · [Attitude determination and control](stencils-process.md#p-attitude-determination-and-control)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | satellite element | — | <code>SPARTA:REC-0001.06</code> → <code>SPARTA:SD-0.0_1.0_9.0</code> (source text) |

**Paths from its functions or kinds** · [Information disclosure from timekeeping](threats-information-disclosure.md#information-disclosure-from-timekeeping)

**Also applies to** · [Actuator drive](stencils-process.md#p-sensors-and-actuators-actuation), [Attitude control](stencils-process.md#p-attitude-determination-and-control-attitude-control), [Attitude determination](stencils-process.md#p-attitude-determination-and-control-attitude-determination), [Position Determination](stencils-process.md#p-attitude-determination-and-control-position-determination), [Sensor Fusion](stencils-process.md#p-attitude-determination-and-control-sensor-fusion), [Thrust actuation](stencils-process.md#p-propulsion-thrust-actuation)

<a id="information-disclosure-from-authentication"></a>

### Information disclosure from authentication

An attacker may obtain information that authentication holds or produces.

**Stencil** · [Authentication](stencils-process.md#p-shared-authentication)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | Any instance | — | <code>ATTACK:T1003.001</code> → <code>D3FEND:AuthenticationService</code> (published relation)<br><code>ATTACK:T1003.002</code> → <code>D3FEND:AuthenticationService</code> (published relation)<br><code>ATTACK:T1212</code> → <code>D3FEND:AuthenticationService</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from cryptographic processing](threats-information-disclosure.md#information-disclosure-from-cryptographic-processing)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-command-telemetry-dictionary-management"></a>

### Information disclosure from command &amp; telemetry dictionary management

An attacker may obtain information that command &amp; telemetry dictionary management holds or produces.

**Stencil** · [Command &amp; Telemetry Dictionary Management](stencils-process.md#p-mission-operations-center-command-telemetry-dictionary-management)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>deployment = ground</code> | — | <code>ATTACK:T1213</code> → <code>AEROGND:GF:Command and Control/Command &amp; Telemetry Dictionary Management</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from mission operations center](threats-information-disclosure.md#information-disclosure-from-mission-operations-center)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-command-acceptance"></a>

### Information disclosure from command acceptance

An attacker may obtain information that command acceptance holds or produces.

**Stencil** · [Command acceptance](stencils-process.md#p-command-and-data-handling-receiving-commands)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | satellite element | <code>flow.confidentiality</code> | <code>SPACESHIELD:T2029.004</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text)<br><code>SPARTA:EXF-0003.01</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from payload](threats-information-disclosure.md#information-disclosure-from-payload)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-command-and-data-handling"></a>

### Information disclosure from command and data handling

An attacker may obtain information that command and data handling holds or produces.

**Stencil** · [Command and data handling](stencils-process.md#p-command-and-data-handling)


**Paths from its functions or kinds** · [Information disclosure from command acceptance](threats-information-disclosure.md#information-disclosure-from-command-acceptance), [Information disclosure from safe mode](threats-information-disclosure.md#information-disclosure-from-safe-mode), [Information disclosure from fault detection and recovery](threats-information-disclosure.md#information-disclosure-from-fault-detection-and-recovery), [Information disclosure from telemetry collection](threats-information-disclosure.md#information-disclosure-from-telemetry-collection), [Information disclosure from timekeeping](threats-information-disclosure.md#information-disclosure-from-timekeeping)

**Paths from the parts that it contains** · [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing), [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution), [Information disclosure from directory service](threats-information-disclosure.md#information-disclosure-from-directory-service), [Information disclosure from flight software execution](threats-information-disclosure.md#information-disclosure-from-flight-software-execution), [Information disclosure from operating system services](threats-information-disclosure.md#information-disclosure-from-operating-system-services), [Information disclosure from operator interface](threats-information-disclosure.md#information-disclosure-from-operator-interface), [Information disclosure from transmission and reception](threats-information-disclosure.md#information-disclosure-from-transmission-and-reception), [Information disclosure from networking](threats-information-disclosure.md#information-disclosure-from-networking), [Information disclosure from authentication](threats-information-disclosure.md#information-disclosure-from-authentication)

<a id="information-disclosure-from-communications"></a>

### Information disclosure from communications

An attacker may obtain information that communications holds or produces.

**Stencil** · [Communications](stencils-process.md#p-communications)


**Paths from its functions or kinds** · [Information disclosure from transmission and reception](threats-information-disclosure.md#information-disclosure-from-transmission-and-reception)

**Paths from the parts that it contains** · [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing), [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution), [Information disclosure from directory service](threats-information-disclosure.md#information-disclosure-from-directory-service), [Information disclosure from flight software execution](threats-information-disclosure.md#information-disclosure-from-flight-software-execution), [Information disclosure from operating system services](threats-information-disclosure.md#information-disclosure-from-operating-system-services), [Information disclosure from operator interface](threats-information-disclosure.md#information-disclosure-from-operator-interface), [Information disclosure from timekeeping](threats-information-disclosure.md#information-disclosure-from-timekeeping), [Information disclosure from networking](threats-information-disclosure.md#information-disclosure-from-networking), [Information disclosure from cryptographic processing](threats-information-disclosure.md#information-disclosure-from-cryptographic-processing), [Information disclosure from encryption and decryption](threats-information-disclosure.md#information-disclosure-from-encryption-and-decryption), [Information disclosure from secure key Exchange/Key management](threats-information-disclosure.md#information-disclosure-from-secure-key-exchange-key-management), [Information disclosure from authentication](threats-information-disclosure.md#information-disclosure-from-authentication), [Information disclosure from command acceptance](threats-information-disclosure.md#information-disclosure-from-command-acceptance)

<a id="information-disclosure-from-computing"></a>

### Information disclosure from computing

An attacker may obtain information that computing holds or produces.

**Stencil** · [Computing](stencils-process.md#p-computing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>compute_role = host</code><br><code>workload = jump</code> | <code>flow.confidentiality</code> | <code>ATTACK:T0852</code> → <code>ATTACK:A0012</code> (published relation) |
| source | <code>compute_role = host</code><br><code>workload = jump</code> | — | <code>ATTACK:T0893</code> → <code>ATTACK:A0012</code> (published relation) |
| source | <code>compute_role = host</code> | — | <code>ATTACK:T0846</code> → <code>D3FEND:Host</code> (source text)<br><code>ATTACK:T0846.001</code> → <code>D3FEND:Host</code> (common object)<br><code>ATTACK:T0846.002</code> → <code>D3FEND:Host</code> (common object)<br><code>ATTACK:T0846.003</code> → <code>D3FEND:Host</code> (common object)<br><code>ATTACK:T0888</code> → <code>D3FEND:Host</code> (source text)<br><code>ATTACK:T1018</code> → <code>D3FEND:Host</code> (source text) |
| source | <code>compute_role = server</code><br><code>server_role = application</code> | — | <code>ATTACK:T0893</code> → <code>ATTACK:A0008</code> (published relation) |
| source | <code>compute_role = server</code><br><code>server_role = control</code> | — | <code>ATTACK:T0893</code> → <code>ATTACK:A0007</code> (published relation) |
| source | <code>compute_role = server</code><br><code>server_role = mail</code> | — | <code>ATTACK:T1114.002</code> → <code>D3FEND:MailServer</code> (published relation) |
| source | <code>compute_role = server</code> | — | <code>ATTACK:T1046</code> → <code>D3FEND:Server</code> (source text)<br><code>ATTACK:T1423</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-144</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-170</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-224</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-287</code> → <code>D3FEND:Server</code> (common object)<br><code>CAPEC:CAPEC-300</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-301</code> → <code>D3FEND:Server</code> (common object)<br><code>CAPEC:CAPEC-302</code> → <code>D3FEND:Server</code> (common object)<br><code>CAPEC:CAPEC-303</code> → <code>D3FEND:Server</code> (common object)<br><code>CAPEC:CAPEC-304</code> → <code>D3FEND:Server</code> (common object)<br><code>CAPEC:CAPEC-305</code> → <code>D3FEND:Server</code> (common object)<br><code>CAPEC:CAPEC-306</code> → <code>D3FEND:Server</code> (common object)<br><code>CAPEC:CAPEC-307</code> → <code>D3FEND:Server</code> (common object)<br><code>CAPEC:CAPEC-308</code> → <code>D3FEND:Server</code> (common object)<br><code>CAPEC:CAPEC-310</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-462</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-541</code> → <code>D3FEND:Server</code> (common object)<br><code>CAPEC:CAPEC-95</code> → <code>D3FEND:Server</code> (source text)<br><code>ESTM:EST000120</code> → <code>D3FEND:Server</code> (source text) |
| source | <code>compute_role = workstation</code> | <code>flow.confidentiality</code> | <code>ATTACK:T0852</code> → <code>ATTACK:A0001</code> (published relation) |
| source | <code>compute_role = workstation</code> | — | <code>ATTACK:T0893</code> → <code>ATTACK:A0001</code> (published relation) |
| source | <code>deployment = cloud</code><br><code>boundary = True</code><br><code>crossing = out</code><br><code>flow.data_class = camera_feed</code> if stated<br>flow = [Data release](stencils-data-flow.md#f-exchange-data-release) if stated<br>UAV element | <code>flow.release_authorization</code> | <code>A38:SRV-DL</code> → <code>A38:4.2.5</code> (published relation) |
| source | <code>deployment = cloud</code><br><code>boundary = True</code><br><code>crossing = out</code><br><code>flow.data_class = pilot_identity</code> if stated<br>flow = [Data release](stencils-data-flow.md#f-exchange-data-release) if stated<br>UAV element | <code>flow.release_authorization</code> | <code>A38:SRV-PIL</code> → <code>A38:4.2.5</code> (published relation) |
| source | <code>deployment = cloud</code><br><code>boundary = True</code><br><code>crossing = out</code><br><code>flow.data_class = vehicle_location</code> if stated<br>flow = [Data release](stencils-data-flow.md#f-exchange-data-release) if stated<br>UAV element | <code>flow.release_authorization</code> | <code>A38:SRV-LL</code> → <code>A38:4.2.5</code> (published relation) |
| source | <code>deployment = cloud</code><br>UAV element | — | <code>A38:GCS-DE</code> → <code>A38:4.2.5</code> (published relation) |
| source | <code>form_factor = embedded</code> | — | <code>ESTM:EST000187</code> → <code>D3FEND:EmbeddedComputer</code> (source text) |
| source | <code>input_device = audio</code> | <code>flow.confidentiality</code> | <code>ATTACK:T1123</code> → <code>D3FEND:AudioInputDevice</code> (published relation)<br><code>ATTACK:T1429</code> → <code>D3FEND:AudioInputDevice</code> (source text)<br><code>CAPEC:CAPEC-634</code> → <code>D3FEND:AudioInputDevice</code> (source text)<br><code>ESTM:EST000145</code> → <code>D3FEND:AudioInputDevice</code> (source text) |
| source | <code>input_device = audio</code> | — | <code>NISTMTC:APP-19</code> → <code>D3FEND:AudioInputDevice</code> (common object) |
| source | <code>input_device = keyboard</code> | <code>flow.confidentiality</code> | <code>ATTACK:T1056.001</code> → <code>D3FEND:KeyboardInputDevice</code> (published relation)<br><code>CAPEC:CAPEC-568</code> → <code>D3FEND:KeyboardInputDevice</code> (source text) |
| source | <code>input_device = video</code> | <code>flow.confidentiality</code> | <code>ATTACK:T1125</code> → <code>D3FEND:VideoInputDevice</code> (published relation) |
| source | satellite element | — | <code>SPARTA:REC-0008.01</code> → <code>D3FEND:HardwareDevice</code> (source text) |
| source | Any instance | <code>flow.confidentiality</code> | <code>CAPEC:CAPEC-622</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-623</code> → <code>D3FEND:HardwareDevice</code> (source text) |
| source | Any instance | — | <code>ATTACK:T1120</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>ATTACK:T1430</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>ATTACK:T1430.001</code> → <code>D3FEND:ComputerPlatform</code> (common object)<br><code>ATTACK:T1430.002</code> → <code>D3FEND:ComputerPlatform</code> (common object)<br><code>ATTACK:T1592</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>ATTACK:T1592.001</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>ATTACK:T1592.004</code> → <code>D3FEND:ComputerPlatform</code> (common object)<br><code>ATTACK:T1673</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>CAPEC:CAPEC-285</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>CAPEC:CAPEC-296</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>CAPEC:CAPEC-297</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>CAPEC:CAPEC-298</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>CAPEC:CAPEC-299</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>CAPEC:CAPEC-580</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>CAPEC:CAPEC-646</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-663</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-696</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>ESTM:EST000067</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>ESTM:EST000122</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>ESTM:EST000130</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>ESTM:EST000163</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>NISTMTC:APP-24</code> → <code>D3FEND:ComputerPlatform</code> (common object)<br><code>NISTMTC:CEL-38</code> → <code>D3FEND:ComputerPlatform</code> (common object)<br><code>NISTMTC:ECO-5</code> → <code>D3FEND:ComputerPlatform</code> (common object)<br><code>NISTMTC:EMM-7</code> → <code>D3FEND:ComputerPlatform</code> (common object) |

**Paths from its functions or kinds** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution), [Information disclosure from directory service](threats-information-disclosure.md#information-disclosure-from-directory-service), [Information disclosure from flight software execution](threats-information-disclosure.md#information-disclosure-from-flight-software-execution), [Information disclosure from operating system services](threats-information-disclosure.md#information-disclosure-from-operating-system-services), [Information disclosure from operator interface](threats-information-disclosure.md#information-disclosure-from-operator-interface), [Information disclosure from timekeeping](threats-information-disclosure.md#information-disclosure-from-timekeeping)

**Paths from the parts that it contains** · [Information disclosure from networking](threats-information-disclosure.md#information-disclosure-from-networking), [Information disclosure from access enforcement](threats-information-disclosure.md#information-disclosure-from-access-enforcement), [Information disclosure from authentication](threats-information-disclosure.md#information-disclosure-from-authentication)

**Also applies to** · [Asset inventory](stencils-process.md#p-computing-asset-inventory), [Boot loading](stencils-process.md#p-computing-boot-loading), [DHCP Service](stencils-process.md#p-computing-dhcp-service), [Database Service](stencils-process.md#p-computing-database-service), [File Share Service](stencils-process.md#p-computing-file-share-service), [Intrusion detection](stencils-process.md#p-shared-intrusion-detection), [Mail Service](stencils-process.md#p-computing-mail-service), [Security event collection](stencils-process.md#p-computing-security-monitoring), [Task scheduling](stencils-process.md#p-computing-task-scheduling)

<a id="information-disclosure-from-cryptographic-processing"></a>

### Information disclosure from cryptographic processing

An attacker may obtain information that cryptographic processing holds or produces.

**Stencil** · [Cryptographic processing](stencils-process.md#p-cryptographic-processing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | satellite element | — | <code>SPARTA:REC-0001.03</code> → <code>SPARTA:SD-0.0_1.0_2.0</code> (source text) |

**Paths from its functions or kinds** · [Information disclosure from encryption and decryption](threats-information-disclosure.md#information-disclosure-from-encryption-and-decryption), [Information disclosure from secure key Exchange/Key management](threats-information-disclosure.md#information-disclosure-from-secure-key-exchange-key-management), [Information disclosure from authentication](threats-information-disclosure.md#information-disclosure-from-authentication)

**Paths from the parts that it contains** · [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing), [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution), [Information disclosure from directory service](threats-information-disclosure.md#information-disclosure-from-directory-service), [Information disclosure from flight software execution](threats-information-disclosure.md#information-disclosure-from-flight-software-execution), [Information disclosure from operating system services](threats-information-disclosure.md#information-disclosure-from-operating-system-services), [Information disclosure from operator interface](threats-information-disclosure.md#information-disclosure-from-operator-interface), [Information disclosure from timekeeping](threats-information-disclosure.md#information-disclosure-from-timekeeping)

**Also applies to** · [Integrity Check](stencils-process.md#p-cryptographic-processing-integrity-check), [Secure Boot and Firmware Verification](stencils-process.md#p-cryptographic-processing-secure-boot-and-firmware-verification)

<a id="information-disclosure-from-data-distribution-services"></a>

### Information disclosure from data distribution services

An attacker may obtain information that data distribution services holds or produces.

**Stencil** · [Data Distribution Services](stencils-process.md#p-mission-operations-center-data-distribution-services)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>deployment = ground</code> | — | <code>ATTACK:T1213</code> → <code>AEROGND:GF:Data Processing/Data Distribution Services</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from mission operations center](threats-information-disclosure.md#information-disclosure-from-mission-operations-center)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-directory-service"></a>

### Information disclosure from directory service

An attacker may obtain information that directory service holds or produces.

**Stencil** · [Directory Service](stencils-process.md#p-computing-directory-service)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | Any instance | — | <code>ATTACK:T1033</code> → <code>D3FEND:DirectoryService</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-electrical-power"></a>

### Information disclosure from electrical power

An attacker may obtain information that electrical power holds or produces.

**Stencil** · [Electrical power](stencils-process.md#p-electrical-power)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | satellite element | — | <code>SPARTA:REC-0001.08</code> → <code>SPARTA:SD-0.0_1.0_4.0</code> (source text) |

**Paths from its functions or kinds** · [Information disclosure from fault detection and recovery](threats-information-disclosure.md#information-disclosure-from-fault-detection-and-recovery)

**Also applies to** · [Power distribution](stencils-process.md#p-electrical-power-power-distribution), [Power management](stencils-process.md#p-electrical-power-power-management), [Power monitoring](stencils-process.md#p-electrical-power-power-monitoring), [Power regulation](stencils-process.md#p-electrical-power-power-regulation)

<a id="information-disclosure-from-encryption-and-decryption"></a>

### Information disclosure from encryption and decryption

An attacker may obtain information that encryption and decryption holds or produces.

**Stencil** · [Encryption and decryption](stencils-process.md#p-cryptographic-processing-encryption)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>deployment = ground</code><br><code>protection_scope = command_telemetry</code> | — | <code>ATTACK:T1552.004</code> → <code>AEROGND:GF:Launch Security Services/Cryptographic Services</code> (published list) |
| source | <code>deployment = ground</code><br><code>protection_scope = customer_link</code> | — | <code>ATTACK:T1552.004</code> → <code>AEROGND:GF:Encryption &amp; Network Security/GaaS Link Encryption</code> (published list) |
| source | <code>deployment = ground</code><br><code>protection_scope = network_transport</code> | — | <code>ATTACK:T1552.004</code> → <code>AEROGND:GF:Network Access Control Services/Transport/Network-Layer Encryption</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from cryptographic processing](threats-information-disclosure.md#information-disclosure-from-cryptographic-processing), [Information disclosure from ground station service](threats-information-disclosure.md#information-disclosure-from-ground-station-service), [Information disclosure from launch integration &amp; operations](threats-information-disclosure.md#information-disclosure-from-launch-integration-operations), [Information disclosure from mission operations center](threats-information-disclosure.md#information-disclosure-from-mission-operations-center), [Information disclosure from networking](threats-information-disclosure.md#information-disclosure-from-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-fault-detection-and-recovery"></a>

### Information disclosure from fault detection and recovery

An attacker may obtain information that fault detection and recovery holds or produces.

**Stencil** · [Fault detection and recovery](stencils-process.md#p-shared-fault-detection-and-recovery)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | satellite element | — | <code>SPARTA:REC-0001.09</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from electrical power](threats-information-disclosure.md#information-disclosure-from-electrical-power)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-flight-software-execution"></a>

### Information disclosure from flight software execution

An attacker may obtain information that flight software execution holds or produces.

**Stencil** · [Flight software execution](stencils-process.md#p-computing-flight-software-execution)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | satellite element | — | <code>SPACESHIELD:T2001.004</code> → <code>D3FEND:FlightSoftware</code> (source text)<br><code>SPARTA:REC-0001.01</code> → <code>D3FEND:FlightSoftware</code> (source text)<br><code>SPARTA:REC-0008.02</code> → <code>D3FEND:FlightSoftware</code> (source text)<br><code>SPARTA:REC-0008.03</code> → <code>D3FEND:FlightSoftware</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-flight-termination"></a>

### Information disclosure from flight termination

An attacker may obtain information that flight termination holds or produces.

**Stencil** · [Flight termination](stencils-process.md#p-vehicle-flight-termination)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | satellite element | — | <code>SPARTA:REC-0004.01</code> → <code>SPARTA:SD-0.0_1.0_3.0</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from vehicle](threats-information-disclosure.md#information-disclosure-from-vehicle)

<a id="information-disclosure-from-ground-security-operations-center"></a>

### Information disclosure from ground security operations center

An attacker may obtain information that ground security operations center holds or produces.

**Stencil** · [Ground Security Operations Center](stencils-process.md#p-ground-security-operations-center)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>deployment = ground</code> | — | <code>ATTACK:T1557</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (published list)<br><code>ATTACK:T1557.004</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object) |

**Paths from its functions or kinds** · [Information disclosure from malware and artifact analysis](threats-information-disclosure.md#information-disclosure-from-malware-and-artifact-analysis)

**Paths from the parts that it contains** · [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing), [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution), [Information disclosure from directory service](threats-information-disclosure.md#information-disclosure-from-directory-service), [Information disclosure from flight software execution](threats-information-disclosure.md#information-disclosure-from-flight-software-execution), [Information disclosure from operating system services](threats-information-disclosure.md#information-disclosure-from-operating-system-services), [Information disclosure from operator interface](threats-information-disclosure.md#information-disclosure-from-operator-interface), [Information disclosure from timekeeping](threats-information-disclosure.md#information-disclosure-from-timekeeping), [Information disclosure from networking](threats-information-disclosure.md#information-disclosure-from-networking), [Information disclosure from cryptographic processing](threats-information-disclosure.md#information-disclosure-from-cryptographic-processing), [Information disclosure from encryption and decryption](threats-information-disclosure.md#information-disclosure-from-encryption-and-decryption), [Information disclosure from secure key Exchange/Key management](threats-information-disclosure.md#information-disclosure-from-secure-key-exchange-key-management), [Information disclosure from authentication](threats-information-disclosure.md#information-disclosure-from-authentication), [Information disclosure from access enforcement](threats-information-disclosure.md#information-disclosure-from-access-enforcement)

**Also applies to** · [Active Defense Execution](stencils-process.md#p-ground-security-operations-center-active-defense-execution), [Adversary Deception Techniques](stencils-process.md#p-ground-security-operations-center-adversary-deception-techniques), [Asset and Threat Telemetry Aggregation](stencils-process.md#p-ground-security-operations-center-asset-and-threat-telemetry-aggregation), [Cyber Incident Coordination](stencils-process.md#p-ground-security-operations-center-cyber-incident-coordination), [Intrusion detection](stencils-process.md#p-shared-intrusion-detection), [Red Team Integration &amp; Adversary Emulation](stencils-process.md#p-ground-security-operations-center-red-team-integration-adversary-emulation), [SOC Automation &amp; Orchestration](stencils-process.md#p-ground-security-operations-center-soc-automation-orchestration), [Threat Intelligence Correlation](stencils-process.md#p-ground-security-operations-center-threat-intelligence-correlation), [Vulnerability Risk Management](stencils-process.md#p-ground-security-operations-center-vulnerability-risk-management)

<a id="information-disclosure-from-ground-station"></a>

### Information disclosure from ground station

An attacker may obtain information that ground station holds or produces.

**Stencil** · [Ground Station](stencils-process.md#p-ground-station)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>deployment = ground</code> | <code>flow.confidentiality</code> | <code>ATTACK:T1040</code> → <code>AEROGND:GA:Ground Station</code> (published list) |
| source | <code>deployment = ground</code> | — | <code>ATTACK:T1557</code> → <code>AEROGND:GA:Ground Station</code> (published list)<br><code>ATTACK:T1557.004</code> → <code>AEROGND:GA:Ground Station</code> (common object)<br><code>SPARTA:EXF-0007</code> → <code>AEROGND:GA:Ground Station</code> (source text) |

**Paths from the parts that it contains** · [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing), [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution), [Information disclosure from directory service](threats-information-disclosure.md#information-disclosure-from-directory-service), [Information disclosure from flight software execution](threats-information-disclosure.md#information-disclosure-from-flight-software-execution), [Information disclosure from operating system services](threats-information-disclosure.md#information-disclosure-from-operating-system-services), [Information disclosure from operator interface](threats-information-disclosure.md#information-disclosure-from-operator-interface), [Information disclosure from timekeeping](threats-information-disclosure.md#information-disclosure-from-timekeeping), [Information disclosure from networking](threats-information-disclosure.md#information-disclosure-from-networking), [Information disclosure from cryptographic processing](threats-information-disclosure.md#information-disclosure-from-cryptographic-processing), [Information disclosure from encryption and decryption](threats-information-disclosure.md#information-disclosure-from-encryption-and-decryption), [Information disclosure from secure key Exchange/Key management](threats-information-disclosure.md#information-disclosure-from-secure-key-exchange-key-management), [Information disclosure from authentication](threats-information-disclosure.md#information-disclosure-from-authentication), [Information disclosure from access enforcement](threats-information-disclosure.md#information-disclosure-from-access-enforcement), [Information disclosure from transmission and reception](threats-information-disclosure.md#information-disclosure-from-transmission-and-reception)

**Also applies to** · [Air to Cable](stencils-process.md#p-ground-station-air-to-cable), [Amplification](stencils-process.md#p-ground-station-amplification), [Antenna position feedback](stencils-process.md#p-ground-station-antenna-position-feedback), [Anti-jamming Systems](stencils-process.md#p-ground-station-anti-jamming-systems), [Auto-tracking](stencils-process.md#p-ground-station-auto-tracking), [Beam Pattern Calibration](stencils-process.md#p-ground-station-beam-pattern-calibration), [Data Mux / Demux](stencils-process.md#p-ground-station-data-mux-demux), [Frequency Conversion](stencils-process.md#p-ground-station-frequency-conversion), [Polarization Handling](stencils-process.md#p-ground-station-polarization-handling), [Ranging / Doppler Measure](stencils-process.md#p-ground-station-ranging-doppler-measure), [Servo-driving](stencils-process.md#p-ground-station-servo-driving), [Signal Processing &amp; Analog to Digital Conversion](stencils-process.md#p-ground-station-signal-processing-analog-to-digital-conversion)

<a id="information-disclosure-from-ground-control"></a>

### Information disclosure from ground control

An attacker may obtain information that ground control holds or produces.

**Stencil** · [Ground control](stencils-process.md#p-ground-control)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>deployment = ground</code><br><code>boundary = True</code><br><code>crossing = out</code><br><code>flow.data_class = camera_feed or pilot_identity or vehicle_location</code> if stated<br>flow = [Data release](stencils-data-flow.md#f-exchange-data-release) if stated | <code>flow.release_authorization</code> | <code>A38:GCS-DE</code> → <code>A38:4.2.3</code> (published relation) |
| source | <code>deployment = ground</code> | — | <code>A38:GCS-PB</code> → <code>A38:4.2.3</code> (published relation)<br><code>A38:GCS-RE</code> → <code>A38:4.2.3</code> (published relation) |

**Paths from the parts that it contains** · [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing), [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution), [Information disclosure from directory service](threats-information-disclosure.md#information-disclosure-from-directory-service), [Information disclosure from flight software execution](threats-information-disclosure.md#information-disclosure-from-flight-software-execution), [Information disclosure from operating system services](threats-information-disclosure.md#information-disclosure-from-operating-system-services), [Information disclosure from operator interface](threats-information-disclosure.md#information-disclosure-from-operator-interface), [Information disclosure from timekeeping](threats-information-disclosure.md#information-disclosure-from-timekeeping), [Information disclosure from networking](threats-information-disclosure.md#information-disclosure-from-networking), [Information disclosure from cryptographic processing](threats-information-disclosure.md#information-disclosure-from-cryptographic-processing), [Information disclosure from encryption and decryption](threats-information-disclosure.md#information-disclosure-from-encryption-and-decryption), [Information disclosure from secure key Exchange/Key management](threats-information-disclosure.md#information-disclosure-from-secure-key-exchange-key-management), [Information disclosure from authentication](threats-information-disclosure.md#information-disclosure-from-authentication), [Information disclosure from access enforcement](threats-information-disclosure.md#information-disclosure-from-access-enforcement), [Information disclosure from transmission and reception](threats-information-disclosure.md#information-disclosure-from-transmission-and-reception)

**Also applies to** · [Interactive commanding](stencils-process.md#p-mission-operations-center-real-time-commanding-interface)

<a id="information-disclosure-from-ground-station-service"></a>

### Information disclosure from ground station service

An attacker may obtain information that ground station service holds or produces.

**Stencil** · [Ground station service](stencils-process.md#p-ground-station-as-a-service)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>deployment = ground</code> | <code>flow.confidentiality</code> | <code>ATTACK:T1040</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (published list) |
| source | <code>deployment = ground</code> | — | <code>ATTACK:T1041</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (published list)<br><code>ATTACK:T1539</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (published list)<br><code>ATTACK:T1552</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (published list)<br><code>ATTACK:T1552.007</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (common object)<br><code>ATTACK:T1552.008</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (common object)<br><code>ATTACK:T1555</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (published list)<br><code>ATTACK:T1555.004</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (common object)<br><code>ATTACK:T1555.005</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (common object)<br><code>ATTACK:T1555.006</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (common object)<br><code>ATTACK:T1557</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (published list)<br><code>ATTACK:T1557.004</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (common object) |

**Paths from its functions or kinds** · [Information disclosure from encryption and decryption](threats-information-disclosure.md#information-disclosure-from-encryption-and-decryption), [Information disclosure from API credential and token management](threats-information-disclosure.md#information-disclosure-from-api-credential-and-token-management), [Information disclosure from telemetry downlink gateway](threats-information-disclosure.md#information-disclosure-from-telemetry-downlink-gateway)

**Paths from the parts that it contains** · [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing), [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution), [Information disclosure from directory service](threats-information-disclosure.md#information-disclosure-from-directory-service), [Information disclosure from flight software execution](threats-information-disclosure.md#information-disclosure-from-flight-software-execution), [Information disclosure from operating system services](threats-information-disclosure.md#information-disclosure-from-operating-system-services), [Information disclosure from operator interface](threats-information-disclosure.md#information-disclosure-from-operator-interface), [Information disclosure from timekeeping](threats-information-disclosure.md#information-disclosure-from-timekeeping), [Information disclosure from networking](threats-information-disclosure.md#information-disclosure-from-networking), [Information disclosure from cryptographic processing](threats-information-disclosure.md#information-disclosure-from-cryptographic-processing), [Information disclosure from secure key Exchange/Key management](threats-information-disclosure.md#information-disclosure-from-secure-key-exchange-key-management), [Information disclosure from authentication](threats-information-disclosure.md#information-disclosure-from-authentication), [Information disclosure from access enforcement](threats-information-disclosure.md#information-disclosure-from-access-enforcement), [Information disclosure from transmission and reception](threats-information-disclosure.md#information-disclosure-from-transmission-and-reception)

**Also applies to** · [Command Uplink Gateway](stencils-process.md#p-ground-station-as-a-service-command-uplink-gateway), [Scheduling API Access](stencils-process.md#p-ground-station-as-a-service-scheduling-api-access)

<a id="information-disclosure-from-human-machine-interface"></a>

### Information disclosure from human machine interface

An attacker may obtain information that human machine interface holds or produces.

**Stencil** · [Human machine interface](stencils-process.md#p-industrial-control-human-machine-interface)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | Any instance | <code>flow.confidentiality</code> | <code>ATTACK:T0852</code> → <code>ATTACK:A0002</code> (published relation) |
| source | Any instance | — | <code>ATTACK:T0893</code> → <code>ATTACK:A0002</code> (published relation) |

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-industrial-control"></a>

### Information disclosure from industrial control

An attacker may obtain information that industrial control holds or produces.

**Stencil** · [Industrial control](stencils-process.md#p-industrial-control)


**Paths from its functions or kinds** · [Information disclosure from human machine interface](threats-information-disclosure.md#information-disclosure-from-human-machine-interface), [Information disclosure from industrial controller operation](threats-information-disclosure.md#information-disclosure-from-industrial-controller-operation)

**Paths from the parts that it contains** · [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing), [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution), [Information disclosure from directory service](threats-information-disclosure.md#information-disclosure-from-directory-service), [Information disclosure from flight software execution](threats-information-disclosure.md#information-disclosure-from-flight-software-execution), [Information disclosure from operating system services](threats-information-disclosure.md#information-disclosure-from-operating-system-services), [Information disclosure from operator interface](threats-information-disclosure.md#information-disclosure-from-operator-interface), [Information disclosure from timekeeping](threats-information-disclosure.md#information-disclosure-from-timekeeping), [Information disclosure from networking](threats-information-disclosure.md#information-disclosure-from-networking)

<a id="information-disclosure-from-industrial-controller-operation"></a>

### Information disclosure from industrial controller operation

An attacker may obtain information that industrial controller operation holds or produces.

**Stencil** · [Industrial controller operation](stencils-process.md#p-industrial-control-process-control)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>controller_type = distributed_control_system_controller</code> | — | <code>ATTACK:T0868</code> → <code>ATTACK:A0017</code> (published relation) |
| source | <code>controller_type = ot_controller</code> | <code>flow.confidentiality</code> | <code>ATTACK:T0801</code> → <code>D3FEND:OTController</code> (published relation)<br><code>ATTACK:T0877</code> → <code>D3FEND:OTController</code> (published relation)<br><code>ESTM:EST000161</code> → <code>D3FEND:OTController</code> (source text)<br><code>ESTM:EST000162</code> → <code>D3FEND:OTController</code> (source text) |
| source | <code>controller_type = ot_controller</code> | — | <code>ATTACK:T0861</code> → <code>D3FEND:OTController</code> (published relation)<br><code>ESTM:EST000148</code> → <code>D3FEND:OTController</code> (source text)<br><code>ESTM:EST000158</code> → <code>D3FEND:OTController</code> (source text) |
| source | <code>controller_type = programmable_automation_controller</code> | — | <code>ATTACK:T0868</code> → <code>ATTACK:A0018</code> (published relation) |
| source | <code>controller_type = programmable_logic_controller</code> | — | <code>ATTACK:T0868</code> → <code>ATTACK:A0003</code> (published relation) |
| source | <code>controller_type = safety_controller</code> | — | <code>ATTACK:T0868</code> → <code>ATTACK:A0010</code> (published relation) |

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-launch-integration-operations"></a>

### Information disclosure from launch integration &amp; operations

An attacker may obtain information that launch integration &amp; operations holds or produces.

**Stencil** · [Launch Integration &amp; Operations](stencils-process.md#p-launch-integration-operations)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>deployment = ground</code> | <code>flow.confidentiality</code> | <code>ATTACK:T1040</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list) |
| source | <code>deployment = ground</code> | — | <code>ATTACK:T1005</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T1041</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T1555</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T1555.004</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (common object)<br><code>ATTACK:T1555.005</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (common object)<br><code>ATTACK:T1555.006</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (common object)<br><code>ATTACK:T1557</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T1557.004</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (common object) |

**Paths from its functions or kinds** · [Information disclosure from encryption and decryption](threats-information-disclosure.md#information-disclosure-from-encryption-and-decryption), [Information disclosure from launch equipment control](threats-information-disclosure.md#information-disclosure-from-launch-equipment-control), [Information disclosure from access enforcement](threats-information-disclosure.md#information-disclosure-from-access-enforcement), [Information disclosure from telemetry collection](threats-information-disclosure.md#information-disclosure-from-telemetry-collection)

**Paths from the parts that it contains** · [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing), [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution), [Information disclosure from directory service](threats-information-disclosure.md#information-disclosure-from-directory-service), [Information disclosure from flight software execution](threats-information-disclosure.md#information-disclosure-from-flight-software-execution), [Information disclosure from operating system services](threats-information-disclosure.md#information-disclosure-from-operating-system-services), [Information disclosure from operator interface](threats-information-disclosure.md#information-disclosure-from-operator-interface), [Information disclosure from timekeeping](threats-information-disclosure.md#information-disclosure-from-timekeeping), [Information disclosure from networking](threats-information-disclosure.md#information-disclosure-from-networking), [Information disclosure from cryptographic processing](threats-information-disclosure.md#information-disclosure-from-cryptographic-processing), [Information disclosure from secure key Exchange/Key management](threats-information-disclosure.md#information-disclosure-from-secure-key-exchange-key-management), [Information disclosure from authentication](threats-information-disclosure.md#information-disclosure-from-authentication)

**Also applies to** · [Cybersecurity Operations](stencils-process.md#p-launch-integration-operations-cybersecurity-operations), [Data Analysis](stencils-process.md#p-launch-integration-operations-data-analysis), [Flight System Safety](stencils-process.md#p-launch-integration-operations-flight-system-safety), [Launch Visualization](stencils-process.md#p-launch-integration-operations-launch-visualization), [Launch control](stencils-process.md#p-launch-integration-operations-launch-control), [Telemetry and Commanding Relay](stencils-process.md#p-launch-integration-operations-telemetry-and-commanding-relay), [Test Management](stencils-process.md#p-launch-integration-operations-test-management)

<a id="information-disclosure-from-launch-equipment-control"></a>

### Information disclosure from launch equipment control

An attacker may obtain information that launch equipment control holds or produces.

**Stencil** · [Launch equipment control](stencils-process.md#p-launch-integration-operations-launch-equipment-control)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>deployment = ground</code> | — | <code>ATTACK:T0868</code> → <code>AEROGND:GF:Facility Management/Industrial Control Systems (ICS) / Operational Technology (OT)</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from launch integration &amp; operations](threats-information-disclosure.md#information-disclosure-from-launch-integration-operations)

<a id="information-disclosure-from-malware-and-artifact-analysis"></a>

### Information disclosure from malware and artifact analysis

An attacker may obtain information that malware and artifact analysis holds or produces.

**Stencil** · [Malware and Artifact Analysis](stencils-process.md#p-ground-security-operations-center-malware-and-artifact-analysis)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>deployment = ground</code> | — | <code>ATTACK:T1497</code> → <code>AEROGND:GF:Incident Response &amp; Management/Malware and Artifact Analysis</code> (published list)<br><code>ATTACK:T1497.001</code> → <code>AEROGND:GF:Incident Response &amp; Management/Malware and Artifact Analysis</code> (common object)<br><code>ATTACK:T1497.002</code> → <code>AEROGND:GF:Incident Response &amp; Management/Malware and Artifact Analysis</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from ground security operations center](threats-information-disclosure.md#information-disclosure-from-ground-security-operations-center)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-mission-operations-center"></a>

### Information disclosure from mission operations center

An attacker may obtain information that mission operations center holds or produces.

**Stencil** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>deployment = ground</code> | <code>flow.confidentiality</code> | <code>ATTACK:T1040</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list) |
| source | <code>deployment = ground</code> | — | <code>ATTACK:T1005</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1041</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1557</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1557.004</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>SPARTA:EXF-0007</code> → <code>AEROGND:GA:Mission Operations Center</code> (source text) |

**Paths from its functions or kinds** · [Information disclosure from encryption and decryption](threats-information-disclosure.md#information-disclosure-from-encryption-and-decryption), [Information disclosure from command &amp; telemetry dictionary management](threats-information-disclosure.md#information-disclosure-from-command-telemetry-dictionary-management), [Information disclosure from data distribution services](threats-information-disclosure.md#information-disclosure-from-data-distribution-services), [Information disclosure from secure configuration management](threats-information-disclosure.md#information-disclosure-from-secure-configuration-management), [Information disclosure from access enforcement](threats-information-disclosure.md#information-disclosure-from-access-enforcement)

**Paths from the parts that it contains** · [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing), [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution), [Information disclosure from directory service](threats-information-disclosure.md#information-disclosure-from-directory-service), [Information disclosure from flight software execution](threats-information-disclosure.md#information-disclosure-from-flight-software-execution), [Information disclosure from operating system services](threats-information-disclosure.md#information-disclosure-from-operating-system-services), [Information disclosure from operator interface](threats-information-disclosure.md#information-disclosure-from-operator-interface), [Information disclosure from timekeeping](threats-information-disclosure.md#information-disclosure-from-timekeeping), [Information disclosure from networking](threats-information-disclosure.md#information-disclosure-from-networking), [Information disclosure from cryptographic processing](threats-information-disclosure.md#information-disclosure-from-cryptographic-processing), [Information disclosure from secure key Exchange/Key management](threats-information-disclosure.md#information-disclosure-from-secure-key-exchange-key-management), [Information disclosure from authentication](threats-information-disclosure.md#information-disclosure-from-authentication)

**Also applies to** · [Anomaly Detection and Trend Analysis](stencils-process.md#p-mission-operations-center-anomaly-detection-and-trend-analysis), [Asset Resource Modeling](stencils-process.md#p-mission-operations-center-asset-resource-modeling), [Audit Logging &amp; Centralized Log Management](stencils-process.md#p-mission-operations-center-audit-logging-centralized-log-management), [Command History Logging and Playback](stencils-process.md#p-mission-operations-center-command-history-logging-and-playback), [Command Sequencing](stencils-process.md#p-mission-operations-center-command-sequencing), [Ephemeris Management](stencils-process.md#p-mission-operations-center-ephemeris-management), [Ground payload commanding](stencils-process.md#p-mission-operations-center-payload-command-and-control), [Infrastructure as Code / Platform as Code](stencils-process.md#p-mission-operations-center-infrastructure-as-code-platform-as-code), [Interactive commanding](stencils-process.md#p-mission-operations-center-real-time-commanding-interface), [Mission Data Processing](stencils-process.md#p-mission-operations-center-mission-data-processing), [Operator Console Management](stencils-process.md#p-mission-operations-center-operator-console-management), [Orbit Determination](stencils-process.md#p-mission-operations-center-orbit-determination), [Orbit Propagation/Pass Predictions](stencils-process.md#p-mission-operations-center-orbit-propagation-pass-predictions), [Patch management](stencils-process.md#p-shared-patch-management), [Planning](stencils-process.md#p-mission-operations-center-planning), [Rate Checkers](stencils-process.md#p-mission-operations-center-rate-checkers), [Remote Access Security &amp; Session Management](stencils-process.md#p-mission-operations-center-remote-access-security-session-management), [Resource Estimation/Modeling and Allocation](stencils-process.md#p-mission-operations-center-resource-estimation-modeling-and-allocation), [Scheduling](stencils-process.md#p-mission-operations-center-scheduling), [Security event collection](stencils-process.md#p-computing-security-monitoring), [Spacecraft Performance Monitoring](stencils-process.md#p-mission-operations-center-spacecraft-performance-monitoring), [Telemetry Ingestion and Decoding](stencils-process.md#p-mission-operations-center-telemetry-ingestion-and-decoding), [Telemetry Trending and Visualization](stencils-process.md#p-mission-operations-center-telemetry-trending-and-visualization), [Time Synchronization Services](stencils-process.md#p-mission-operations-center-time-synchronization-services)

<a id="information-disclosure-from-mission-partner-integration"></a>

### Information disclosure from mission partner integration

An attacker may obtain information that mission partner integration holds or produces.

**Stencil** · [Mission partner integration](stencils-process.md#p-networking-mission-partner-integration)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>deployment = ground</code> | — | <code>SPARTA:EXF-0009</code> → <code>AEROGND:GF:External Connectivity Services/Mission Partner Integration</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from networking](threats-information-disclosure.md#information-disclosure-from-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-networking"></a>

### Information disclosure from networking

An attacker may obtain information that networking holds or produces.

**Stencil** · [Networking](stencils-process.md#p-networking)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>deployment = ground</code><br><code>forwarding_service = routing_and_switching</code> | <code>flow.confidentiality</code> | <code>ATTACK:T1040</code> → <code>AEROGND:GF:Network Access Control Services/Routing and Switching Operations</code> (published list) |
| source | <code>deployment = ground</code> | <code>flow.confidentiality</code> | <code>ATTACK:T1040</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list) |
| source | <code>deployment = ground</code> | — | <code>ATTACK:T1041</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1048</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1537</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1552</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1552.007</code> → <code>AEROGND:GA:Ground Networking Services</code> (common object)<br><code>ATTACK:T1552.008</code> → <code>AEROGND:GA:Ground Networking Services</code> (common object)<br><code>ATTACK:T1557</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1557.004</code> → <code>AEROGND:GA:Ground Networking Services</code> (common object)<br><code>ATTACK:T1592</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1592.004</code> → <code>AEROGND:GA:Ground Networking Services</code> (common object) |
| source | Any instance | — | <code>ATTACK:T1590</code> → <code>D3FEND:NetworkNode</code> (source text)<br><code>ATTACK:T1590.001</code> → <code>D3FEND:NetworkNode</code> (common object)<br><code>ATTACK:T1590.002</code> → <code>D3FEND:NetworkNode</code> (common object)<br><code>ATTACK:T1590.003</code> → <code>D3FEND:NetworkNode</code> (common object)<br><code>ATTACK:T1590.004</code> → <code>D3FEND:NetworkNode</code> (common object)<br><code>ATTACK:T1590.005</code> → <code>D3FEND:NetworkNode</code> (common object)<br><code>ATTACK:T1590.006</code> → <code>D3FEND:NetworkNode</code> (common object)<br><code>ATTACK:T1595</code> → <code>D3FEND:NetworkNode</code> (source text)<br><code>ATTACK:T1595.001</code> → <code>D3FEND:NetworkNode</code> (common object)<br><code>ATTACK:T1595.002</code> → <code>D3FEND:NetworkNode</code> (common object)<br><code>ATTACK:T1595.003</code> → <code>D3FEND:NetworkNode</code> (common object)<br><code>CAPEC:CAPEC-169</code> → <code>D3FEND:NetworkNode</code> (source text)<br><code>CAPEC:CAPEC-292</code> → <code>D3FEND:NetworkNode</code> (source text)<br><code>CAPEC:CAPEC-293</code> → <code>D3FEND:NetworkNode</code> (source text)<br><code>CAPEC:CAPEC-294</code> → <code>D3FEND:NetworkNode</code> (source text)<br><code>CAPEC:CAPEC-309</code> → <code>D3FEND:NetworkNode</code> (source text)<br><code>CAPEC:CAPEC-529</code> → <code>D3FEND:NetworkNode</code> (source text)<br><code>ESTM:EST000124</code> → <code>D3FEND:NetworkNode</code> (source text)<br><code>ESTM:EST000156</code> → <code>D3FEND:NetworkNode</code> (source text)<br><code>ESTM:EST000189</code> → <code>D3FEND:NetworkNode</code> (source text) |

**Paths from its functions or kinds** · [Information disclosure from encryption and decryption](threats-information-disclosure.md#information-disclosure-from-encryption-and-decryption), [Information disclosure from mission partner integration](threats-information-disclosure.md#information-disclosure-from-mission-partner-integration), [Information disclosure from switching](threats-information-disclosure.md#information-disclosure-from-switching), [Information disclosure from traffic filtering](threats-information-disclosure.md#information-disclosure-from-traffic-filtering)

**Paths from the parts that it contains** · [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing), [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution), [Information disclosure from directory service](threats-information-disclosure.md#information-disclosure-from-directory-service), [Information disclosure from flight software execution](threats-information-disclosure.md#information-disclosure-from-flight-software-execution), [Information disclosure from operating system services](threats-information-disclosure.md#information-disclosure-from-operating-system-services), [Information disclosure from operator interface](threats-information-disclosure.md#information-disclosure-from-operator-interface), [Information disclosure from timekeeping](threats-information-disclosure.md#information-disclosure-from-timekeeping)

**Also applies to** · [Bootstrapping protocols](stencils-process.md#p-networking-bootstrapping-protocols), [Enterprise it integration](stencils-process.md#p-networking-enterprise-it-integration), [Gateway](stencils-process.md#p-networking-gateway), [IP address and DNS management](stencils-process.md#p-networking-ips-and-dns), [Mail relay](stencils-process.md#p-networking-mail-relay), [Network reporting](stencils-process.md#p-networking-network-reporting), [One-way forwarding](stencils-process.md#p-networking-one-way-forwarding), [Out of band access control](stencils-process.md#p-networking-out-of-band-access-control), [Perimeter enforcement](stencils-process.md#p-networking-perimeter-enforcement), [Protocol stack management](stencils-process.md#p-networking-protocol-stack-management), [Proxy forwarding](stencils-process.md#p-networking-proxy-forwarding), [Routing](stencils-process.md#p-networking-routing), [Routing and traffic integrity](stencils-process.md#p-networking-routing-and-traffic-integrity), [Security event collection](stencils-process.md#p-computing-security-monitoring), [Time distribution management](stencils-process.md#p-networking-time-distribution-management), [VPN termination](stencils-process.md#p-networking-vpn-termination), [Wireless access](stencils-process.md#p-networking-wireless-access)

<a id="information-disclosure-from-operating-system-services"></a>

### Information disclosure from operating system services

An attacker may obtain information that operating system services holds or produces.

**Stencil** · [Operating system services](stencils-process.md#p-computing-operating-system-services)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>os_component = hardware_driver</code> | — | <code>ATTACK:T1652</code> → <code>D3FEND:HardwareDriver</code> (source text) |
| source | <code>os_component = system_service_software</code> | — | <code>ATTACK:T1007</code> → <code>D3FEND:SystemServiceSoftware</code> (source text)<br><code>CAPEC:CAPEC-574</code> → <code>D3FEND:SystemServiceSoftware</code> (source text) |
| source | satellite element | — | <code>SPACESHIELD:T1007</code> → <code>D3FEND:OperatingSystem</code> (source text) |
| source | Any instance | <code>flow.confidentiality</code> | <code>CAPEC:CAPEC-313</code> → <code>D3FEND:OperatingSystem</code> (source text) |
| source | Any instance | — | <code>ATTACK:T1049</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1082</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1426</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1480</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1480.001</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1480.002</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1497</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1497.001</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1497.002</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1627.001</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-312</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-317</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-318</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-319</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-320</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-321</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-322</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-323</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-324</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-325</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-326</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-327</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-328</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-329</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-330</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-331</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>CAPEC:CAPEC-332</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ESTM:EST000127</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>NISTMTC:APP-12</code> → <code>D3FEND:OperatingSystem</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-operator-interface"></a>

### Information disclosure from operator interface

An attacker may obtain information that operator interface holds or produces.

**Stencil** · [Operator interface](stencils-process.md#p-computing-operator-interface)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>interface_type = display_server</code> | <code>flow.confidentiality</code> | <code>ATTACK:T0852</code> → <code>D3FEND:DisplayServer</code> (published relation)<br><code>ATTACK:T1113</code> → <code>D3FEND:DisplayServer</code> (published relation) |
| source | <code>interface_type = graphical_user_interface</code> | <code>flow.confidentiality</code> | <code>ATTACK:T1056.002</code> → <code>D3FEND:GraphicalUserInterface</code> (published relation)<br><code>ATTACK:T1513</code> → <code>D3FEND:GraphicalUserInterface</code> (source text)<br><code>CAPEC:CAPEC-648</code> → <code>D3FEND:GraphicalUserInterface</code> (source text)<br><code>CAPEC:CAPEC-699</code> → <code>D3FEND:GraphicalUserInterface</code> (source text)<br><code>ESTM:EST000152</code> → <code>D3FEND:GraphicalUserInterface</code> (source text) |
| source | <code>interface_type = graphical_user_interface</code> | — | <code>ATTACK:T1010</code> → <code>D3FEND:GraphicalUserInterface</code> (source text)<br><code>ATTACK:T1453</code> → <code>D3FEND:GraphicalUserInterface</code> (source text)<br><code>CAPEC:CAPEC-626</code> → <code>D3FEND:GraphicalUserInterface</code> (source text)<br><code>NISTMTC:APP-40</code> → <code>D3FEND:GraphicalUserInterface</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-payload"></a>

### Information disclosure from payload

An attacker may obtain information that payload holds or produces.

**Stencil** · [Payload](stencils-process.md#p-payload)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | satellite element | — | <code>SPARTA:REC-0001.07</code> → <code>SPARTA:SD-0.0_2.0</code> (source text) |

**Paths from its functions or kinds** · [Information disclosure from command acceptance](threats-information-disclosure.md#information-disclosure-from-command-acceptance), [Information disclosure from payload data handling](threats-information-disclosure.md#information-disclosure-from-payload-data-handling), [Information disclosure from telemetry collection](threats-information-disclosure.md#information-disclosure-from-telemetry-collection)

**Paths from the parts that it contains** · [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing), [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution), [Information disclosure from directory service](threats-information-disclosure.md#information-disclosure-from-directory-service), [Information disclosure from flight software execution](threats-information-disclosure.md#information-disclosure-from-flight-software-execution), [Information disclosure from operating system services](threats-information-disclosure.md#information-disclosure-from-operating-system-services), [Information disclosure from operator interface](threats-information-disclosure.md#information-disclosure-from-operator-interface), [Information disclosure from timekeeping](threats-information-disclosure.md#information-disclosure-from-timekeeping), [Information disclosure from transmission and reception](threats-information-disclosure.md#information-disclosure-from-transmission-and-reception)

**Also applies to** · [Mechanism deployment](stencils-process.md#p-vehicle-mechanism-deployment), [Onboard payload command processing](stencils-process.md#p-payload-payload-command-processing), [Payload telemetry and command link](stencils-process.md#p-payload-payload-telemetry-tracking-and-command)

<a id="information-disclosure-from-payload-data-handling"></a>

### Information disclosure from payload data handling

An attacker may obtain information that payload data handling holds or produces.

**Stencil** · [Payload data handling](stencils-process.md#p-payload-payload-data-handling)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | satellite element | <code>flow.confidentiality</code> | <code>SPARTA:EXF-0003.02</code> → <code>SPARTA:SD-0.0_2.0_2.0</code> (published list) |
| source | satellite element | — | <code>SPARTA:EXF-0010</code> → <code>SPARTA:SD-0.0_2.0_2.0</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from payload](threats-information-disclosure.md#information-disclosure-from-payload)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-propulsion"></a>

### Information disclosure from propulsion

An attacker may obtain information that propulsion holds or produces.

**Stencil** · [Propulsion](stencils-process.md#p-propulsion)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | satellite element | — | <code>SPARTA:REC-0001.06</code> → <code>SPARTA:SD-0.0_1.0_5.0</code> (source text) |

**Also applies to** · [Maneuver execution](stencils-process.md#p-propulsion-maneuver-execution), [Thrust actuation](stencils-process.md#p-propulsion-thrust-actuation)

<a id="information-disclosure-from-safe-mode"></a>

### Information disclosure from safe mode

An attacker may obtain information that safe mode holds or produces.

**Stencil** · [Safe Mode](stencils-process.md#p-command-and-data-handling-safe-mode)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | satellite element | <code>flow.confidentiality</code> | <code>AERO:SV-CF-4</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0_6.0</code> (source text)<br><code>SPARTA:REC-0007</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0_6.0</code> (source text) |

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-secure-configuration-management"></a>

### Information disclosure from secure configuration management

An attacker may obtain information that secure configuration management holds or produces.

**Stencil** · [Secure Configuration Management](stencils-process.md#p-mission-operations-center-secure-configuration-management)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>deployment = ground</code> | — | <code>ATTACK:T1602</code> → <code>AEROGND:GF:MOC Security Services/Secure Configuration Management</code> (published list)<br><code>ATTACK:T1602.001</code> → <code>AEROGND:GF:MOC Security Services/Secure Configuration Management</code> (common object)<br><code>ATTACK:T1602.002</code> → <code>AEROGND:GF:MOC Security Services/Secure Configuration Management</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from mission operations center](threats-information-disclosure.md#information-disclosure-from-mission-operations-center)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-secure-key-exchange-key-management"></a>

### Information disclosure from secure key Exchange/Key management

An attacker may obtain information that secure key Exchange/Key management holds or produces.

**Stencil** · [Secure Key Exchange/Key Management](stencils-process.md#p-cryptographic-processing-secure-key-exchange-key-management)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | satellite element | — | <code>AERO:SV-AC-3</code> → <code>SPARTA:SD-0.0_1.0_2.0_4.0</code> (source text)<br><code>SPACESHIELD:T2015</code> → <code>SPARTA:SD-0.0_1.0_2.0_4.0</code> (source text)<br><code>SPACESHIELD:T2032</code> → <code>SPARTA:SD-0.0_1.0_2.0_4.0</code> (source text)<br><code>SPARTA:RD-0003.02</code> → <code>SPARTA:SD-0.0_1.0_2.0_4.0</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from cryptographic processing](threats-information-disclosure.md#information-disclosure-from-cryptographic-processing)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-sensing"></a>

### Information disclosure from sensing

An attacker may obtain information that sensing holds or produces.

**Stencil** · [Sensing](stencils-process.md#p-sensors-and-actuators-sensing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>sensor_device = digital_camera</code> | <code>flow.confidentiality</code> | <code>ATTACK:T1125</code> → <code>D3FEND:DigitalCamera</code> (published relation)<br><code>ATTACK:T1512</code> → <code>D3FEND:DigitalCamera</code> (source text)<br><code>CAPEC:CAPEC-634</code> → <code>D3FEND:DigitalCamera</code> (source text)<br><code>ESTM:EST000153</code> → <code>D3FEND:DigitalCamera</code> (source text)<br><code>ESTM:EST000155</code> → <code>D3FEND:DigitalCamera</code> (source text) |
| source | <code>sensor_device = digital_camera</code> | — | <code>NISTMTC:APP-19</code> → <code>D3FEND:DigitalCamera</code> (common object) |
| source | Any instance | <code>flow.confidentiality</code> | <code>ESTM:EST000165</code> → <code>D3FEND:Sensor</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from thermal control](threats-information-disclosure.md#information-disclosure-from-thermal-control)

**Also applies to** · [Sensors and actuators](stencils-process.md#p-sensors-and-actuators)

<a id="information-disclosure-from-switching"></a>

### Information disclosure from switching

An attacker may obtain information that switching holds or produces.

**Stencil** · [Switching](stencils-process.md#p-networking-switching)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | Any instance | — | <code>ATTACK:T0893</code> → <code>ATTACK:A0015</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from networking](threats-information-disclosure.md#information-disclosure-from-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-telemetry-downlink-gateway"></a>

### Information disclosure from telemetry downlink gateway

An attacker may obtain information that telemetry downlink gateway holds or produces.

**Stencil** · [Telemetry Downlink Gateway](stencils-process.md#p-ground-station-as-a-service-telemetry-downlink-gateway)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | <code>deployment = ground</code> | — | <code>ATTACK:T1530</code> → <code>AEROGND:GF:Command and Telemetry Gateways/Telemetry Downlink Gateway</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from ground station service](threats-information-disclosure.md#information-disclosure-from-ground-station-service)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-telemetry-collection"></a>

### Information disclosure from telemetry collection

An attacker may obtain information that telemetry collection holds or produces.

**Stencil** · [Telemetry collection](stencils-process.md#p-shared-telemetry-collection)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | satellite element | <code>flow.confidentiality</code> | <code>AERO:SV-CF-4</code> → <code>SPARTA:SD-0.0_2.0_7.0_1.0</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from launch integration &amp; operations](threats-information-disclosure.md#information-disclosure-from-launch-integration-operations), [Information disclosure from payload](threats-information-disclosure.md#information-disclosure-from-payload)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-thermal-control"></a>

### Information disclosure from thermal control

An attacker may obtain information that thermal control holds or produces.

**Stencil** · [Thermal control](stencils-process.md#p-thermal-control)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | satellite element | — | <code>SPARTA:EXF-0002</code> → <code>SPARTA:SD-0.0_1.0_8.0</code> (published list)<br><code>SPARTA:EXF-0002.05</code> → <code>SPARTA:SD-0.0_1.0_8.0</code> (published list)<br><code>SPARTA:REC-0001.05</code> → <code>SPARTA:SD-0.0_1.0_8.0</code> (source text) |

**Paths from its functions or kinds** · [Information disclosure from sensing](threats-information-disclosure.md#information-disclosure-from-sensing)

**Also applies to** · [Temperature regulation](stencils-process.md#p-thermal-control-temperature-regulation)

<a id="information-disclosure-from-timekeeping"></a>

### Information disclosure from timekeeping

An attacker may obtain information that timekeeping holds or produces.

**Stencil** · [Timekeeping](stencils-process.md#p-shared-timekeeping)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | Any instance | — | <code>ATTACK:T1124</code> → <code>D3FEND:Clock</code> (source text)<br><code>CAPEC:CAPEC-295</code> → <code>D3FEND:Clock</code> (source text)<br><code>ESTM:EST000129</code> → <code>D3FEND:Clock</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from attitude determination and control](threats-information-disclosure.md#information-disclosure-from-attitude-determination-and-control), [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-traffic-filtering"></a>

### Information disclosure from traffic filtering

An attacker may obtain information that traffic filtering holds or produces.

**Stencil** · [Traffic filtering](stencils-process.md#p-networking-traffic-filtering)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | Any instance | — | <code>ATTACK:T0893</code> → <code>ATTACK:A0016</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Information disclosure from networking](threats-information-disclosure.md#information-disclosure-from-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-transmission-and-reception"></a>

### Information disclosure from transmission and reception

An attacker may obtain information that transmission and reception holds or produces.

**Stencil** · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | satellite element | — | <code>SPARTA:REC-0003</code> → <code>D3FEND:Transceiver</code> (source text)<br><code>SPARTA:REC-0003.01</code> → <code>D3FEND:Transceiver</code> (source text) |

**Paths from the software that it runs, for attacks that arrive in the input** · [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution)

**Paths from the stores that it opens, for a path or a command in the input** · [Information disclosure from file and volume repository](threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository)

<a id="information-disclosure-from-vehicle"></a>

### Information disclosure from vehicle

An attacker may obtain information that vehicle holds or produces.

**Stencil** · [Vehicle](stencils-process.md#p-vehicle)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| source | satellite element | <code>flow.confidentiality</code> | <code>SPACESHIELD:T2029.002</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPACESHIELD:T2034</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:EXF-0002.02</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:EXF-0002.03</code> → <code>D3FEND:Spacecraft</code> (source text) |
| source | satellite element | — | <code>SPACESHIELD:T2029</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPACESHIELD:T2029.001</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPACESHIELD:T2035</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:EX-0015</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:EXF-0002</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:EXF-0002.01</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:EXF-0002.04</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:EXF-0002.05</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:EXF-0005</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:IA-0005.01</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:REC-0001</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:REC-0002</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:REC-0002.01</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:REC-0009</code> → <code>D3FEND:Spacecraft</code> (source text) |

**Paths from its functions or kinds** · [Information disclosure from flight termination](threats-information-disclosure.md#information-disclosure-from-flight-termination)

**Paths from the parts that it contains** · [Information disclosure from command acceptance](threats-information-disclosure.md#information-disclosure-from-command-acceptance), [Information disclosure from safe mode](threats-information-disclosure.md#information-disclosure-from-safe-mode), [Information disclosure from fault detection and recovery](threats-information-disclosure.md#information-disclosure-from-fault-detection-and-recovery), [Information disclosure from telemetry collection](threats-information-disclosure.md#information-disclosure-from-telemetry-collection), [Information disclosure from timekeeping](threats-information-disclosure.md#information-disclosure-from-timekeeping), [Information disclosure from transmission and reception](threats-information-disclosure.md#information-disclosure-from-transmission-and-reception), [Information disclosure from computing](threats-information-disclosure.md#information-disclosure-from-computing), [Information disclosure from application execution](threats-information-disclosure.md#information-disclosure-from-application-execution), [Information disclosure from directory service](threats-information-disclosure.md#information-disclosure-from-directory-service), [Information disclosure from flight software execution](threats-information-disclosure.md#information-disclosure-from-flight-software-execution), [Information disclosure from operating system services](threats-information-disclosure.md#information-disclosure-from-operating-system-services), [Information disclosure from operator interface](threats-information-disclosure.md#information-disclosure-from-operator-interface), [Information disclosure from cryptographic processing](threats-information-disclosure.md#information-disclosure-from-cryptographic-processing), [Information disclosure from secure key Exchange/Key management](threats-information-disclosure.md#information-disclosure-from-secure-key-exchange-key-management), [Information disclosure from authentication](threats-information-disclosure.md#information-disclosure-from-authentication), [Information disclosure from electrical power](threats-information-disclosure.md#information-disclosure-from-electrical-power), [Information disclosure from propulsion](threats-information-disclosure.md#information-disclosure-from-propulsion), [Information disclosure from thermal control](threats-information-disclosure.md#information-disclosure-from-thermal-control), [Information disclosure from sensing](threats-information-disclosure.md#information-disclosure-from-sensing), [Information disclosure from attitude determination and control](threats-information-disclosure.md#information-disclosure-from-attitude-determination-and-control), [Information disclosure from payload](threats-information-disclosure.md#information-disclosure-from-payload), [Information disclosure from payload data handling](threats-information-disclosure.md#information-disclosure-from-payload-data-handling)

**Also applies to** · [Mechanism deployment](stencils-process.md#p-vehicle-mechanism-deployment)
