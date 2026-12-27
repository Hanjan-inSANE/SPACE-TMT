# Deception and impersonation

[Index](README.md) · [Executable rules](../../web/kb/threat_catalog.json) · [Library and rules](../LIBRARY.md)

## Data flow

<a id="forged-control-command"></a>

### Forged control command

An attacker may send false or repeated control command as if it came from the legitimate sender.

**Stencil** · [Control command](stencils-data-flow.md#f-exchange-command)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>link_medium = wireless</code><br><code>path = crosslink or uplink</code> if stated<br>UAV element | <code>source_authentication</code> | <code>A38:NL-M</code> → <code>D3FEND:WirelessCommand</code> (published relation) |
| flow | <code>link_medium = wireless</code><br>UAV element | <code>source_authentication</code> | <code>A38:HW-S</code> → <code>D3FEND:WirelessCommand</code> (source text) |
| flow | <code>link_medium = wireless</code><br><code>path = uplink</code> if stated<br>satellite element | <code>message_freshness</code> | <code>SPARTA:EX-0001.01</code> → <code>D3FEND:WirelessCommand</code> (source text) |
| flow | <code>link_medium = wireless</code><br>satellite element | <code>message_freshness</code> | <code>AERO:SV-AC-2</code> → <code>D3FEND:WirelessCommand</code> (source text)<br><code>SPACESHIELD:T2008.006</code> → <code>D3FEND:WirelessCommand</code> (source text)<br><code>SPACESHIELD:T2019.005</code> → <code>D3FEND:WirelessCommand</code> (source text)<br><code>SPARTA:EXF-0001</code> → <code>D3FEND:WirelessCommand</code> (source text) |
| flow | <code>link_medium = wireless</code><br>satellite element | <code>source_authentication</code> | <code>AERO:SV-IT-1</code> → <code>D3FEND:WirelessCommand</code> (source text)<br><code>SPARTA:DE-0004</code> → <code>D3FEND:WirelessCommand</code> (source text)<br><code>SPARTA:IA-0008</code> → <code>D3FEND:WirelessCommand</code> (source text)<br><code>SPARTA:IA-0008.01</code> → <code>D3FEND:WirelessCommand</code> (source text)<br><code>SPARTA:IA-0008.02</code> → <code>D3FEND:WirelessCommand</code> (source text) |
| flow | satellite element | <code>message_freshness</code> | <code>SPARTA:EX-0001</code> → <code>D3FEND:Command</code> (source text) |
| flow | satellite element | <code>source_authentication</code> | <code>SPACESHIELD:T2019.004</code> → <code>D3FEND:Command</code> (source text)<br><code>SPARTA:EX-0014</code> → <code>D3FEND:Command</code> (source text) |
| flow | Any instance | <code>source_authentication</code> | <code>ESTM:EST000215</code> → <code>D3FEND:Command</code> (source text) |

**Paths from the general flow** · [Forged data exchange](threats-deception-and-impersonation.md#forged-data-exchange)

<a id="forged-data-exchange"></a>

### Forged data exchange

An attacker may send false or repeated data exchange as if it came from the legitimate sender.

**Stencil** · [Generic flow](stencils-data-flow.md#f-exchange)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>delivery = ipc</code> | <code>source_authentication</code> | <code>CAPEC:CAPEC-502</code> → <code>D3FEND:InterprocessCommunication</code> (source text) |
| flow | <code>delivery = network</code><br><code>distribution = multicast</code><br><code>network_scope = intranet</code> | <code>source_authentication</code> | <code>ATTACK:T1557.001</code> → <code>D3FEND:IntranetMulticastNetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code><br><code>network_scope = internet</code><br><code>perimeter_direction = outbound</code><br><code>service = web</code> | <code>source_authentication</code> | <code>ATTACK:T1036.012</code> → <code>D3FEND:OutboundInternetWebTraffic</code> (source text) |
| flow | <code>delivery = network</code><br><code>service = dhcp</code> | <code>source_authentication</code> | <code>ATTACK:T1557.003</code> → <code>D3FEND:DHCPNetworkTraffic</code> (published relation)<br><code>CAPEC:CAPEC-697</code> → <code>D3FEND:DHCPNetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code><br><code>service = dns</code> | <code>source_authentication</code> | <code>CAPEC:CAPEC-275</code> → <code>D3FEND:DNSNetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-598</code> → <code>D3FEND:DNSNetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code><br><code>service = web</code> | <code>source_authentication</code> | <code>CAPEC:CAPEC-461</code> → <code>D3FEND:WebNetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-481</code> → <code>D3FEND:WebNetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code><br>UAV element | <code>message_freshness</code> | <code>A38:NL-ReplayA</code> → <code>A38:4.2.4</code> (published relation) |
| flow | <code>delivery = network</code><br><code>path = crosslink or downlink or uplink</code> if stated<br>UAV element | <code>source_authentication</code> | <code>A38:NL-M</code> → <code>A38:4.2.4</code> (published relation) |
| flow | <code>delivery = network</code><br>UAV element | <code>source_authentication</code> | <code>A38:HW-S</code> → <code>A38:4.2.4</code> (source text)<br><code>A38:NL-CJ</code> → <code>A38:4.2.4</code> (published relation)<br><code>A38:NL-PitM</code> → <code>A38:4.2.4</code> (published relation)<br><code>A38:NL-Sink</code> → <code>A38:4.2.4</code> (published relation)<br><code>A38:NL-Sink</code> → <code>D3FEND:NetworkTraffic</code> (published relation)<br><code>A38:NL-Syb</code> → <code>A38:4.2.4</code> (published relation)<br><code>A38:NL-Syb</code> → <code>D3FEND:NetworkTraffic</code> (published relation)<br><code>A38:NL-W</code> → <code>A38:4.2.4</code> (published relation)<br><code>A38:NL-W</code> → <code>D3FEND:NetworkTraffic</code> (published relation)<br><code>NASA-UAM:III.B</code> → <code>D3FEND:NetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code><br>UAV element | — | <code>A38:NL-RelayA</code> → <code>A38:4.2.4</code> (published relation) |
| flow | <code>delivery = network</code><br>satellite element | <code>source_authentication</code> | <code>SPACESHIELD:T1557</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>SPACESHIELD:T2042</code> → <code>D3FEND:NetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code> | <code>source_authentication</code> | <code>ATTACK:T0848</code> → <code>D3FEND:NetworkTraffic</code> (published relation)<br><code>ATTACK:T1557</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ATTACK:T1557.004</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>ATTACK:T1638</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ATTACK:T1665</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-94</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ESTM:EST000024</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>NISTMTC:APP-0</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>NISTMTC:APP-1</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>NISTMTC:APP-8</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>NISTMTC:CEL-3</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>NISTMTC:ECO-12</code> → <code>D3FEND:NetworkTraffic</code> (common object) |
| flow | <code>link_medium = wireless</code><br>satellite element | <code>source_authentication</code> | <code>AERO:SV-IT-1</code> → <code>D3FEND:WirelessLink</code> (source text) |
| flow | <code>link_medium = wireless</code> | <code>source_authentication</code> | <code>CAPEC:CAPEC-667</code> → <code>D3FEND:WirelessLink</code> (source text) |
| flow | <code>path = bus_transfer</code><br>satellite element | <code>message_freshness</code> | <code>AERO:SV-AC-2</code> → <code>D3FEND:BusNetworkTraffic</code> (source text)<br><code>SPARTA:EX-0001</code> → <code>SPARTA:SD-0.0_1.0_6.0</code> (published list)<br><code>SPARTA:EX-0001.02</code> → <code>D3FEND:BusNetworkTraffic</code> (source text)<br><code>SPARTA:EX-0001.02</code> → <code>SPARTA:SD-0.0_1.0_6.0</code> (published relation)<br><code>SPARTA:EX-0001.02</code> → <code>SPARTA:SD-0.0_1.0_6.0_1.0</code> (published relation)<br><code>SPARTA:EX-0001.02</code> → <code>SPARTA:SD-0.0_1.0_6.0_2.0</code> (published relation) |
| flow | <code>path = bus_transfer</code><br>satellite element | <code>source_authentication</code> | <code>AERO:SV-AV-8</code> → <code>D3FEND:BusNetworkTraffic</code> (source text)<br><code>SPACESHIELD:T2031</code> → <code>D3FEND:BusNetworkTraffic</code> (source text)<br><code>SPARTA:EX-0014</code> → <code>D3FEND:BusNetworkTraffic</code> (source text)<br><code>SPARTA:EX-0014.02</code> → <code>D3FEND:BusNetworkTraffic</code> (published relation)<br><code>SPARTA:LM-0002</code> → <code>D3FEND:BusNetworkTraffic</code> (source text)<br><code>SPARTA:LM-0002</code> → <code>SPARTA:SD-0.0_1.0_6.0</code> (published list) |
| flow | <code>path = bus_transfer</code> | <code>source_authentication</code> | <code>ESTM:EST000083</code> → <code>D3FEND:BusNetworkTraffic</code> (source text)<br><code>ESTM:EST000085</code> → <code>D3FEND:BusNetworkTraffic</code> (source text)<br><code>ESTM:EST000103</code> → <code>D3FEND:BusNetworkTraffic</code> (source text)<br><code>ESTM:EST000212</code> → <code>D3FEND:BusNetworkTraffic</code> (source text) |
| flow | <code>path = crosslink</code><br>UAV element | <code>source_authentication</code> | <code>A38:NL-M</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (published relation)<br><code>A38:NL-M</code> → <code>SPARTA:SD-0.0_3.0_9.0</code> (published relation) |
| flow | <code>path = crosslink</code><br>satellite element | <code>source_authentication</code> | <code>SPARTA:IA-0008</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (published list)<br><code>SPARTA:IA-0008.02</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (source text) |
| flow | Any instance | <code>source_authentication</code> | <code>CAPEC:CAPEC-145</code> → <code>D3FEND:DigitalMessage</code> (source text)<br><code>CAPEC:CAPEC-218</code> → <code>D3FEND:DigitalMessage</code> (source text)<br><code>CAPEC:CAPEC-473</code> → <code>D3FEND:DigitalMessage</code> (source text)<br><code>CAPEC:CAPEC-474</code> → <code>D3FEND:DigitalMessage</code> (source text)<br><code>CAPEC:CAPEC-475</code> → <code>D3FEND:DigitalMessage</code> (source text)<br><code>CAPEC:CAPEC-476</code> → <code>D3FEND:DigitalMessage</code> (source text)<br><code>CAPEC:CAPEC-477</code> → <code>D3FEND:DigitalMessage</code> (source text)<br><code>CAPEC:CAPEC-485</code> → <code>D3FEND:DigitalMessage</code> (source text) |

**Also applies to** · [Actuator command](stencils-data-flow.md#f-exchange-actuator-command), [Authentication request](stencils-data-flow.md#f-exchange-authentication-request), [Data release](stencils-data-flow.md#f-exchange-data-release), [Database query](stencils-data-flow.md#f-exchange-database-query), [Identification broadcast](stencils-data-flow.md#f-exchange-identification-broadcast), [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request), [Management request](stencils-data-flow.md#f-exchange-management-request), [Mission data](stencils-data-flow.md#f-exchange-mission-data), [Parameter file](stencils-data-flow.md#f-exchange-parameter-file), [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement), [Scheduling request](stencils-data-flow.md#f-exchange-scheduling-request), [Sensor observation](stencils-data-flow.md#f-exchange-sensor-observation), [Software update](stencils-data-flow.md#f-exchange-software-update), [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization)

<a id="forged-industrial-message"></a>

### Forged industrial message

An attacker may send false or repeated industrial message as if it came from the legitimate sender.

**Stencil** · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>industrial_operation = alarm</code> | <code>source_authentication</code> | <code>ATTACK:T1692.002</code> → <code>D3FEND:OTAlarmMessage</code> (published relation)<br><code>ESTM:EST000104</code> → <code>D3FEND:OTAlarmMessage</code> (source text)<br><code>ESTM:EST000214</code> → <code>D3FEND:OTAlarmMessage</code> (source text) |
| flow | <code>industrial_operation = control</code> | <code>source_authentication</code> | <code>ATTACK:T1692.001</code> → <code>D3FEND:OTControlCommand</code> (published relation)<br><code>ESTM:EST000215</code> → <code>D3FEND:OTControlCommand</code> (published relation) |
| flow | <code>industrial_operation = diagnostics</code> | <code>source_authentication</code> | <code>ATTACK:T1692.002</code> → <code>D3FEND:OTDiagnosticsMessage</code> (published relation)<br><code>ESTM:EST000104</code> → <code>D3FEND:OTDiagnosticsMessage</code> (published relation)<br><code>ESTM:EST000214</code> → <code>D3FEND:OTDiagnosticsMessage</code> (published relation) |
| flow | <code>industrial_operation = process_data</code> | <code>source_authentication</code> | <code>ATTACK:T1692.002</code> → <code>D3FEND:OTProcessDataCommand</code> (published relation)<br><code>ESTM:EST000104</code> → <code>D3FEND:OTProcessDataCommand</code> (published relation)<br><code>ESTM:EST000214</code> → <code>D3FEND:OTProcessDataCommand</code> (published relation) |

**Paths from the general flow** · [Forged data exchange](threats-deception-and-impersonation.md#forged-data-exchange)

<a id="forged-navigation-reference"></a>

### Forged navigation reference

An attacker may send false or repeated navigation reference as if it came from the legitimate sender.

**Stencil** · [Navigation reference](stencils-data-flow.md#f-exchange-navigation-reference)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>navigation_source = GNSS</code><br><code>medium = RF</code> if stated<br>UAV element | — | <code>A38:HW-S/GPS</code> → <code>D3FEND:GNSSSignal</code> (published relation) |
| flow | <code>navigation_source = GNSS</code><br>UAV element | — | <code>A38:HW-S</code> → <code>D3FEND:GNSSSignal</code> (source text) |
| flow | <code>navigation_source = GNSS</code><br><code>medium = RF</code> if stated<br>satellite element | — | <code>SPARTA:EX-0014.04</code> → <code>D3FEND:GNSSSignal</code> (published relation) |
| flow | <code>navigation_source = GNSS</code><br>satellite element | — | <code>AERO:SV-IT-1</code> → <code>D3FEND:GNSSSignal</code> (source text)<br><code>SPARTA:DE-0003.10</code> → <code>D3FEND:GNSSSignal</code> (source text)<br><code>SPARTA:EX-0014</code> → <code>D3FEND:GNSSSignal</code> (source text) |
| flow | <code>navigation_source = GNSS</code><br><code>medium = RF</code> if stated | — | <code>CAPEC:CAPEC-627</code> → <code>D3FEND:GNSSSignal</code> (published relation)<br><code>CAPEC:CAPEC-628</code> → <code>D3FEND:GNSSSignal</code> (published relation) |

**Paths from the general flow** · [Forged data exchange](threats-deception-and-impersonation.md#forged-data-exchange)

<a id="forged-session"></a>

### Forged session

An attacker may send false or repeated session as if it came from the legitimate sender.

**Stencil** · [Session](stencils-data-flow.md#f-exchange-session)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | Any instance | <code>source_authentication</code> | <code>CAPEC:CAPEC-61</code> → <code>D3FEND:Session</code> (source text)<br><code>CAPEC:CAPEC-62</code> → <code>D3FEND:Session</code> (source text)<br><code>CAPEC:CAPEC-701</code> → <code>D3FEND:Session</code> (source text) |

**Paths from the general flow** · [Forged data exchange](threats-deception-and-impersonation.md#forged-data-exchange)

<a id="forged-vehicle-telemetry"></a>

### Forged vehicle telemetry

An attacker may send false or repeated vehicle telemetry as if it came from the legitimate sender.

**Stencil** · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>path = downlink</code><br>UAV element | <code>source_authentication</code> | <code>A38:NL-M</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (published relation) |
| flow | <code>path = downlink</code><br>satellite element | <code>message_freshness</code> | <code>SPACESHIELD:T2008.006</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (source text) |
| flow | <code>telemetry_kind = fault</code><br>satellite element | <code>source_authentication</code> | <code>SPARTA:EX-0014</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0_8.0</code> (source text) |

**Paths from the general flow** · [Forged data exchange](threats-deception-and-impersonation.md#forged-data-exchange)

## Data store

<a id="forged-records-in-file-and-volume-repository"></a>

### Forged records in file and volume repository

An attacker may place false records in the file and volume repository.

**Stencil** · [File and volume repository](stencils-data-store.md#s-data-storage-repository)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>access_scope = web</code><br><code>representation = file</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>CAPEC:CAPEC-11</code> → <code>D3FEND:WebFileResource</code> (source text)<br><code>CAPEC:CAPEC-148</code> → <code>D3FEND:WebFileResource</code> (source text) |
| target | <code>representation = file</code><br><code>stored_content = executable</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1036.003</code> → <code>D3FEND:ExecutableFile</code> (published relation)<br><code>ATTACK:T1553.002</code> → <code>D3FEND:ExecutableFile</code> (source text)<br><code>ESTM:EST000070</code> → <code>D3FEND:ExecutableFile</code> (source text) |
| target | <code>representation = file</code><br><code>stored_content = operating_system_executable</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1036.003</code> → <code>D3FEND:OperatingSystemExecutableFile</code> (published relation) |
| target | <code>representation = file</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br>satellite element | <code>flow.authorization</code> | <code>SPACESHIELD:T2040</code> → <code>D3FEND:File</code> (source text) |
| target | <code>representation = file</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T0849</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1036</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1036.005</code> → <code>D3FEND:File</code> (published relation)<br><code>ATTACK:T1036.006</code> → <code>D3FEND:File</code> (published relation)<br><code>ATTACK:T1036.008</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1655.001</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-635</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-649</code> → <code>D3FEND:File</code> (source text)<br><code>NISTMTC:APP-14</code> → <code>D3FEND:File</code> (common object)<br><code>NISTMTC:APP-31</code> → <code>D3FEND:File</code> (common object) |
| target | <code>representation = record</code><br><code>stored_content = dns</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>CAPEC:CAPEC-142</code> → <code>D3FEND:DNSRecord</code> (source text) |
| target | <code>representation = record</code><br><code>stored_content = time</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br>satellite element | <code>flow.authorization</code> | <code>SPARTA:EX-0014</code> → <code>D3FEND:TimeRecord</code> (source text)<br><code>SPARTA:EX-0014.01</code> → <code>D3FEND:TimeRecord</code> (published relation) |
| target | <code>stored_content = code</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>CAPEC:CAPEC-692</code> → <code>D3FEND:CodeRepository</code> (source text)<br><code>CAPEC:CAPEC-695</code> → <code>D3FEND:CodeRepository</code> (source text) |
| target | <code>stored_content = email</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T0865</code> → <code>D3FEND:Email</code> (source text)<br><code>ATTACK:T1534</code> → <code>D3FEND:Email</code> (source text)<br><code>ATTACK:T1566.001</code> → <code>D3FEND:Email</code> (source text)<br><code>ATTACK:T1566.002</code> → <code>D3FEND:Email</code> (source text)<br><code>ATTACK:T1684.002</code> → <code>D3FEND:Email</code> (source text)<br><code>CAPEC:CAPEC-163</code> → <code>D3FEND:Email</code> (source text) |
| target | <code>stored_content = executable_binary</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1036.001</code> → <code>D3FEND:ExecutableBinary</code> (published relation) |
| target | <code>stored_content = file_system_metadata</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1036.002</code> → <code>D3FEND:FileSystemMetadata</code> (published relation)<br><code>ATTACK:T1036.007</code> → <code>D3FEND:FileSystemMetadata</code> (published relation) |
| target | <code>stored_content = software_package</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>CAPEC:CAPEC-206</code> → <code>D3FEND:SoftwarePackage</code> (source text)<br><code>CAPEC:CAPEC-657</code> → <code>D3FEND:SoftwarePackage</code> (source text)<br><code>CAPEC:CAPEC-68</code> → <code>D3FEND:SoftwarePackage</code> (source text)<br><code>CAPEC:CAPEC-690</code> → <code>D3FEND:SoftwarePackage</code> (source text)<br><code>CAPEC:CAPEC-691</code> → <code>D3FEND:SoftwarePackage</code> (source text)<br><code>CAPEC:CAPEC-693</code> → <code>D3FEND:SoftwarePackage</code> (source text) |

**Also applies to** · [API Credential and Token Management](stencils-process.md#p-ground-station-as-a-service-api-credential-and-token-management), [Access enforcement](stencils-process.md#p-shared-access-control), [Active Defense Execution](stencils-process.md#p-ground-security-operations-center-active-defense-execution), [Adversary Deception Techniques](stencils-process.md#p-ground-security-operations-center-adversary-deception-techniques), [Anomaly Detection and Trend Analysis](stencils-process.md#p-mission-operations-center-anomaly-detection-and-trend-analysis), [Approach guidance](stencils-process.md#p-docking-approach-guidance), [Asset Resource Modeling](stencils-process.md#p-mission-operations-center-asset-resource-modeling), [Asset and Threat Telemetry Aggregation](stencils-process.md#p-ground-security-operations-center-asset-and-threat-telemetry-aggregation), [Asset inventory](stencils-process.md#p-computing-asset-inventory), [Attitude control](stencils-process.md#p-attitude-determination-and-control-attitude-control), [Attitude determination](stencils-process.md#p-attitude-determination-and-control-attitude-determination), [Audit Logging &amp; Centralized Log Management](stencils-process.md#p-mission-operations-center-audit-logging-centralized-log-management), [Authorization](stencils-process.md#p-access-management-authorization), [Auto-tracking](stencils-process.md#p-ground-station-auto-tracking), [Autonomous Recovery](stencils-process.md#p-command-and-data-handling-autonomous-recovery), [Autonomous command processing](stencils-process.md#p-shared-autonomous-command-processing), [Boot loading](stencils-process.md#p-computing-boot-loading), [Bootstrapping protocols](stencils-process.md#p-networking-bootstrapping-protocols), [Command &amp; Telemetry Dictionary Management](stencils-process.md#p-mission-operations-center-command-telemetry-dictionary-management), [Command Execution](stencils-process.md#p-command-and-data-handling-command-execution), [Command History Logging and Playback](stencils-process.md#p-mission-operations-center-command-history-logging-and-playback), [Command Sequencing](stencils-process.md#p-mission-operations-center-command-sequencing), [Command Uplink Gateway](stencils-process.md#p-ground-station-as-a-service-command-uplink-gateway), [Control law execution](stencils-process.md#p-industrial-control-control-logic), [Cybersecurity Operations](stencils-process.md#p-launch-integration-operations-cybersecurity-operations), [DHCP Service](stencils-process.md#p-computing-dhcp-service), [Data Analysis](stencils-process.md#p-launch-integration-operations-data-analysis), [Data Distribution Services](stencils-process.md#p-mission-operations-center-data-distribution-services), [Data Mux / Demux](stencils-process.md#p-ground-station-data-mux-demux), [Data acquisition](stencils-process.md#p-sensors-and-actuators-data-acquisition), [Database Service](stencils-process.md#p-computing-database-service), [Diagnostic Algorithms](stencils-process.md#p-command-and-data-handling-diagnostic-algorithms), [Directory Service](stencils-process.md#p-computing-directory-service), [Encryption and decryption](stencils-process.md#p-cryptographic-processing-encryption), [Ephemeris Management](stencils-process.md#p-mission-operations-center-ephemeris-management), [Error Handling](stencils-process.md#p-command-and-data-handling-error-handling), [Event Logging](stencils-process.md#p-command-and-data-handling-event-logging), [Fault detection and recovery](stencils-process.md#p-shared-fault-detection-and-recovery), [File Share Service](stencils-process.md#p-computing-file-share-service), [Flight System Safety](stencils-process.md#p-launch-integration-operations-flight-system-safety), [Flight software execution](stencils-process.md#p-computing-flight-software-execution), [Ground payload commanding](stencils-process.md#p-mission-operations-center-payload-command-and-control), [Infrastructure as Code / Platform as Code](stencils-process.md#p-mission-operations-center-infrastructure-as-code-platform-as-code), [Interactive commanding](stencils-process.md#p-mission-operations-center-real-time-commanding-interface), [Launch Visualization](stencils-process.md#p-launch-integration-operations-launch-visualization), [Launch control](stencils-process.md#p-launch-integration-operations-launch-control), [Mail Service](stencils-process.md#p-computing-mail-service), [Mail relay](stencils-process.md#p-networking-mail-relay), [Maneuver execution](stencils-process.md#p-propulsion-maneuver-execution), [Mission Data Processing](stencils-process.md#p-mission-operations-center-mission-data-processing), [Mission partner integration](stencils-process.md#p-networking-mission-partner-integration), [Network reporting](stencils-process.md#p-networking-network-reporting), [Onboard data processing](stencils-process.md#p-command-and-data-handling-data-processing), [Onboard payload command processing](stencils-process.md#p-payload-payload-command-processing), [One-way forwarding](stencils-process.md#p-networking-one-way-forwarding), [Operating system services](stencils-process.md#p-computing-operating-system-services), [Orbit Determination](stencils-process.md#p-mission-operations-center-orbit-determination), [Orbit Propagation/Pass Predictions](stencils-process.md#p-mission-operations-center-orbit-propagation-pass-predictions), [Out of band access control](stencils-process.md#p-networking-out-of-band-access-control), [Payload data handling](stencils-process.md#p-payload-payload-data-handling), [Payload telemetry and command link](stencils-process.md#p-payload-payload-telemetry-tracking-and-command), [Perimeter enforcement](stencils-process.md#p-networking-perimeter-enforcement), [Planning](stencils-process.md#p-mission-operations-center-planning), [Position Determination](stencils-process.md#p-attitude-determination-and-control-position-determination), [Power management](stencils-process.md#p-electrical-power-power-management), [Power monitoring](stencils-process.md#p-electrical-power-power-monitoring), [Privilege Management](stencils-process.md#p-access-management-privilege-management), [Protocol handling](stencils-process.md#p-command-and-data-handling-protocol-handling), [Protocol stack management](stencils-process.md#p-networking-protocol-stack-management), [Proxy forwarding](stencils-process.md#p-networking-proxy-forwarding), [Ranging / Doppler Measure](stencils-process.md#p-ground-station-ranging-doppler-measure), [Rate Checkers](stencils-process.md#p-mission-operations-center-rate-checkers), [Redundancy Analysis](stencils-process.md#p-command-and-data-handling-redundancy-analysis), [Remote Access Security &amp; Session Management](stencils-process.md#p-mission-operations-center-remote-access-security-session-management), [Resource Estimation/Modeling and Allocation](stencils-process.md#p-mission-operations-center-resource-estimation-modeling-and-allocation), [Routing and traffic integrity](stencils-process.md#p-networking-routing-and-traffic-integrity), [SOC Automation &amp; Orchestration](stencils-process.md#p-ground-security-operations-center-soc-automation-orchestration), [Safe Mode](stencils-process.md#p-command-and-data-handling-safe-mode), [Scheduling](stencils-process.md#p-mission-operations-center-scheduling), [Scheduling API Access](stencils-process.md#p-ground-station-as-a-service-scheduling-api-access), [Secure Boot and Firmware Verification](stencils-process.md#p-cryptographic-processing-secure-boot-and-firmware-verification), [Secure Configuration Management](stencils-process.md#p-mission-operations-center-secure-configuration-management), [Secure Key Exchange/Key Management](stencils-process.md#p-cryptographic-processing-secure-key-exchange-key-management), [Secure Over-the-Air Update](stencils-process.md#p-command-and-data-handling-secure-over-the-air-update), [Sensor Data Analytics](stencils-process.md#p-command-and-data-handling-sensor-data-analytics), [Sensor Fusion](stencils-process.md#p-attitude-determination-and-control-sensor-fusion), [Software Monitoring](stencils-process.md#p-command-and-data-handling-software-monitoring), [Spacecraft Performance Monitoring](stencils-process.md#p-mission-operations-center-spacecraft-performance-monitoring), [Task scheduling](stencils-process.md#p-computing-task-scheduling), [Telemetry Downlink Gateway](stencils-process.md#p-ground-station-as-a-service-telemetry-downlink-gateway), [Telemetry Ingestion and Decoding](stencils-process.md#p-mission-operations-center-telemetry-ingestion-and-decoding), [Telemetry and Commanding Relay](stencils-process.md#p-launch-integration-operations-telemetry-and-commanding-relay), [Test Management](stencils-process.md#p-launch-integration-operations-test-management), [Threat Intelligence Correlation](stencils-process.md#p-ground-security-operations-center-threat-intelligence-correlation), [Time Synchronization Services](stencils-process.md#p-mission-operations-center-time-synchronization-services), [Time distribution management](stencils-process.md#p-networking-time-distribution-management), [Vulnerability Risk Management](stencils-process.md#p-ground-security-operations-center-vulnerability-risk-management)

<a id="forged-records-in-data-store"></a>

### Forged records in data store

An attacker may place false records in the data store.

**Stencil** · [Generic store](stencils-data-store.md#s-data-storage)


**Paths from its functions or kinds** · [Forged records in job schedule](threats-deception-and-impersonation.md#forged-records-in-job-schedule), [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="forged-records-in-job-schedule"></a>

### Forged records in job schedule

An attacker may place false records in the job schedule.

**Stencil** · [Job Schedule](stencils-data-store.md#s-data-storage-job-schedule)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1036.004</code> → <code>D3FEND:JobSchedule</code> (published relation) |

## External entity

<a id="deception-of-external-requester"></a>

### Deception of external requester

An attacker may deceive external requester by posing as a trusted party.

**Stencil** · [External requester](stencils-external-entity.md#e-participant)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>participant_role = user</code> | — | <code>A38:GCS-SE</code> → <code>D3FEND:User</code> (source text)<br><code>AERO:SV-AC-4</code> → <code>D3FEND:User</code> (source text)<br><code>ATTACK:T0863</code> → <code>D3FEND:User</code> (source text)<br><code>ATTACK:T0865</code> → <code>D3FEND:User</code> (source text)<br><code>ATTACK:T1534</code> → <code>D3FEND:User</code> (source text)<br><code>ATTACK:T1566</code> → <code>D3FEND:User</code> (source text)<br><code>ATTACK:T1566.001</code> → <code>D3FEND:User</code> (source text)<br><code>ATTACK:T1566.002</code> → <code>D3FEND:User</code> (source text)<br><code>ATTACK:T1566.003</code> → <code>D3FEND:User</code> (source text)<br><code>ATTACK:T1566.004</code> → <code>D3FEND:User</code> (common object)<br><code>ATTACK:T1660</code> → <code>D3FEND:User</code> (source text)<br><code>ATTACK:T1684</code> → <code>D3FEND:User</code> (source text)<br><code>ATTACK:T1684.001</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-151</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-163</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-164</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-194</code> → <code>D3FEND:User</code> (common object)<br><code>CAPEC:CAPEC-195</code> → <code>D3FEND:User</code> (common object)<br><code>CAPEC:CAPEC-412</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-413</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-414</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-415</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-416</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-417</code> → <code>D3FEND:User</code> (common object)<br><code>CAPEC:CAPEC-418</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-420</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-421</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-422</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-423</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-424</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-425</code> → <code>D3FEND:User</code> (common object)<br><code>CAPEC:CAPEC-426</code> → <code>D3FEND:User</code> (common object)<br><code>CAPEC:CAPEC-427</code> → <code>D3FEND:User</code> (common object)<br><code>CAPEC:CAPEC-428</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-433</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-434</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-435</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-504</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-543</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-611</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-616</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-630</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-631</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-632</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-654</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-656</code> → <code>D3FEND:User</code> (source text)<br><code>CAPEC:CAPEC-89</code> → <code>D3FEND:User</code> (common object)<br><code>CAPEC:CAPEC-98</code> → <code>D3FEND:User</code> (source text)<br><code>NASA-UAM:III.C</code> → <code>D3FEND:User</code> (source text)<br><code>NISTMTC:AUT-9</code> → <code>D3FEND:User</code> (common object)<br><code>SPACESHIELD:T1598</code> → <code>D3FEND:User</code> (source text)<br><code>SPACESHIELD:T1598.001</code> → <code>D3FEND:User</code> (source text)<br><code>SPACESHIELD:T1598.002</code> → <code>D3FEND:User</code> (source text) |
| target | <code>participant_type = organization</code> | — | <code>CAPEC:CAPEC-544</code> → <code>D3FEND:Organization</code> (source text) |

<a id="deception-of-service-provider"></a>

### Deception of service provider

An attacker may deceive service provider by posing as a trusted party.

**Stencil** · [Service provider](stencils-external-entity.md#e-service-provider)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | — | <code>ATTACK:T1451</code> → <code>D3FEND:ServiceProvider</code> (source text)<br><code>NISTMTC:STA-22</code> → <code>D3FEND:ServiceProvider</code> (common object) |

## Process

<a id="deception-of-access-management"></a>

### Deception of access management

Access management may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Access management](stencils-process.md#p-access-management)


**Paths from its functions or kinds** · [Deception of authentication](threats-deception-and-impersonation.md#deception-of-authentication)

**Paths from the parts that it contains** · [Deception of computing](threats-deception-and-impersonation.md#deception-of-computing), [Deception of application execution](threats-deception-and-impersonation.md#deception-of-application-execution), [Deception of operator interface](threats-deception-and-impersonation.md#deception-of-operator-interface), [Deception of security event collection](threats-deception-and-impersonation.md#deception-of-security-event-collection), [Deception of intrusion detection](threats-deception-and-impersonation.md#deception-of-intrusion-detection), [Deception of timekeeping](threats-deception-and-impersonation.md#deception-of-timekeeping), [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking)

<a id="deception-of-actuator-drive"></a>

### Deception of actuator drive

Actuator drive may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Actuator drive](stencils-process.md#p-sensors-and-actuators-actuation)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br>flow = [Actuator command](stencils-data-flow.md#f-exchange-actuator-command) if stated<br>UAV element | <code>flow.source_authentication</code> | <code>A38:HW-S/ADSB-ID#2</code> → <code>A38:HW/Actuator</code> (published relation) |

<a id="deception-of-application-execution"></a>

### Deception of application execution

Application execution may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Application execution](stencils-process.md#p-computing-application-execution)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>application_kind = browser</code> | <code>flow.source_authentication</code> | <code>CAPEC:CAPEC-587</code> → <code>D3FEND:Browser</code> (source text) |
| target | Any instance | <code>flow.source_authentication</code> | <code>ATTACK:T1036.009</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1036.011</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1134.004</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1476</code> → <code>D3FEND:Application</code> (source text)<br><code>ATTACK:T1655</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-154</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-505</code> → <code>D3FEND:Application</code> (source text)<br><code>ESTM:EST000011</code> → <code>D3FEND:Application</code> (source text)<br><code>ESTM:EST000084</code> → <code>D3FEND:Process</code> (source text)<br><code>ESTM:EST000206</code> → <code>D3FEND:Process</code> (source text)<br><code>ESTM:EST000207</code> → <code>D3FEND:Process</code> (source text)<br><code>NISTMTC:APP-14</code> → <code>D3FEND:Application</code> (common object)<br><code>NISTMTC:APP-31</code> → <code>D3FEND:Application</code> (common object)<br><code>NISTMTC:AUT-9</code> → <code>D3FEND:Application</code> (common object)<br><code>NISTMTC:ECO-13</code> → <code>D3FEND:Application</code> (common object)<br><code>NISTMTC:ECO-21</code> → <code>D3FEND:Application</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Deception of computing](threats-deception-and-impersonation.md#deception-of-computing)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-attitude-determination-and-control"></a>

### Deception of attitude determination and control

Attitude determination and control may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Attitude determination and control](stencils-process.md#p-attitude-determination-and-control)


**Paths from its functions or kinds** · [Deception of actuator drive](threats-deception-and-impersonation.md#deception-of-actuator-drive), [Deception of timekeeping](threats-deception-and-impersonation.md#deception-of-timekeeping)

<a id="deception-of-authentication"></a>

### Deception of authentication

Authentication may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Authentication](stencils-process.md#p-shared-authentication)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | <code>input_validation</code><br><code>flow.source_authentication</code> | <code>CAPEC:CAPEC-22</code> → <code>D3FEND:AuthenticationService</code> (source text) |
| target | Any instance | <code>flow.source_authentication</code> | <code>AERO:SV-AC-4</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ATTACK:T1558</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ATTACK:T1558.001</code> → <code>D3FEND:AuthenticationService</code> (published relation)<br><code>ATTACK:T1558.002</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ATTACK:T1606</code> → <code>D3FEND:AuthenticationService</code> (published relation)<br><code>ATTACK:T1606.001</code> → <code>D3FEND:AuthenticationService</code> (published relation)<br><code>ATTACK:T1606.002</code> → <code>D3FEND:AuthenticationService</code> (common object)<br><code>ATTACK:T1649</code> → <code>D3FEND:AuthenticationService</code> (published relation)<br><code>CAPEC:CAPEC-102</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-196</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-202</code> → <code>D3FEND:AuthenticationService</code> (common object)<br><code>CAPEC:CAPEC-207</code> → <code>D3FEND:AuthenticationService</code> (common object)<br><code>CAPEC:CAPEC-226</code> → <code>D3FEND:AuthenticationService</code> (common object)<br><code>CAPEC:CAPEC-39</code> → <code>D3FEND:AuthenticationService</code> (common object)<br><code>CAPEC:CAPEC-397</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-398</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-399</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-459</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-59</code> → <code>D3FEND:AuthenticationService</code> (common object)<br><code>CAPEC:CAPEC-633</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-645</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>CAPEC:CAPEC-654</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>ESTM:EST000133</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>SPACESHIELD:T1557.002</code> → <code>D3FEND:AuthenticationService</code> (source text)<br><code>SPACESHIELD:T2009.002</code> → <code>D3FEND:AuthenticationService</code> (source text) |

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-command-acceptance"></a>

### Deception of command acceptance

Command acceptance may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Command acceptance](stencils-process.md#p-command-and-data-handling-receiving-commands)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>boundary = True</code><br><code>crossing = in</code><br>satellite element | <code>flow.source_authentication</code> | <code>SPARTA:IA-0008</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text) |
| target | satellite element | <code>flow.message_freshness</code> | <code>SPARTA:EX-0001.01</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text) |
| target | <code>flow.path = uplink</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) if stated<br>satellite element | <code>flow.source_authentication</code> | <code>SPARTA:IA-0008.01</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text) |
| target | satellite element | <code>flow.source_authentication</code> | <code>SPARTA:DE-0004</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Deception of command and data handling](threats-deception-and-impersonation.md#deception-of-command-and-data-handling)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-command-and-data-handling"></a>

### Deception of command and data handling

Command and data handling may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Command and data handling](stencils-process.md#p-command-and-data-handling)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>flow.path = uplink</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) if stated<br>satellite element | <code>flow.source_authentication</code> | <code>SPARTA:IA-0008.01</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (published relation) |

**Paths from its functions or kinds** · [Deception of vehicle health monitoring](threats-deception-and-impersonation.md#deception-of-vehicle-health-monitoring), [Deception of command acceptance](threats-deception-and-impersonation.md#deception-of-command-acceptance), [Deception of intrusion detection](threats-deception-and-impersonation.md#deception-of-intrusion-detection), [Deception of telemetry collection](threats-deception-and-impersonation.md#deception-of-telemetry-collection), [Deception of timekeeping](threats-deception-and-impersonation.md#deception-of-timekeeping)

**Paths from the parts that it contains** · [Deception of computing](threats-deception-and-impersonation.md#deception-of-computing), [Deception of application execution](threats-deception-and-impersonation.md#deception-of-application-execution), [Deception of operator interface](threats-deception-and-impersonation.md#deception-of-operator-interface), [Deception of identification broadcast processing](threats-deception-and-impersonation.md#deception-of-identification-broadcast-processing), [Deception of transmission and reception](threats-deception-and-impersonation.md#deception-of-transmission-and-reception), [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking), [Deception of authentication](threats-deception-and-impersonation.md#deception-of-authentication)

**Also applies to** · [Autonomous Recovery](stencils-process.md#p-command-and-data-handling-autonomous-recovery), [Autonomous command processing](stencils-process.md#p-shared-autonomous-command-processing), [Command Execution](stencils-process.md#p-command-and-data-handling-command-execution), [Diagnostic Algorithms](stencils-process.md#p-command-and-data-handling-diagnostic-algorithms), [Error Handling](stencils-process.md#p-command-and-data-handling-error-handling), [Event Logging](stencils-process.md#p-command-and-data-handling-event-logging), [Fault detection and recovery](stencils-process.md#p-shared-fault-detection-and-recovery), [Onboard data processing](stencils-process.md#p-command-and-data-handling-data-processing), [Protocol handling](stencils-process.md#p-command-and-data-handling-protocol-handling), [Redundancy Analysis](stencils-process.md#p-command-and-data-handling-redundancy-analysis), [Safe Mode](stencils-process.md#p-command-and-data-handling-safe-mode), [Secure Over-the-Air Update](stencils-process.md#p-command-and-data-handling-secure-over-the-air-update), [Sensor Data Analytics](stencils-process.md#p-command-and-data-handling-sensor-data-analytics), [Software Monitoring](stencils-process.md#p-command-and-data-handling-software-monitoring)

<a id="deception-of-communications"></a>

### Deception of communications

Communications may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Communications](stencils-process.md#p-communications)


**Paths from its functions or kinds** · [Deception of identification broadcast processing](threats-deception-and-impersonation.md#deception-of-identification-broadcast-processing), [Deception of transmission and reception](threats-deception-and-impersonation.md#deception-of-transmission-and-reception)

**Paths from the parts that it contains** · [Deception of computing](threats-deception-and-impersonation.md#deception-of-computing), [Deception of application execution](threats-deception-and-impersonation.md#deception-of-application-execution), [Deception of operator interface](threats-deception-and-impersonation.md#deception-of-operator-interface), [Deception of security event collection](threats-deception-and-impersonation.md#deception-of-security-event-collection), [Deception of intrusion detection](threats-deception-and-impersonation.md#deception-of-intrusion-detection), [Deception of timekeeping](threats-deception-and-impersonation.md#deception-of-timekeeping), [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking), [Deception of integrity check](threats-deception-and-impersonation.md#deception-of-integrity-check), [Deception of authentication](threats-deception-and-impersonation.md#deception-of-authentication), [Deception of command acceptance](threats-deception-and-impersonation.md#deception-of-command-acceptance)

<a id="deception-of-computing"></a>

### Deception of computing

Computing may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Computing](stencils-process.md#p-computing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>client_type = client</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1566</code> → <code>D3FEND:ClientComputer</code> (source text)<br><code>ATTACK:T1566.001</code> → <code>D3FEND:ClientComputer</code> (source text)<br><code>ATTACK:T1566.002</code> → <code>D3FEND:ClientComputer</code> (source text)<br><code>ATTACK:T1566.003</code> → <code>D3FEND:ClientComputer</code> (source text)<br><code>ATTACK:T1566.004</code> → <code>D3FEND:ClientComputer</code> (common object) |
| target | <code>compute_role = host</code><br><code>workload = jump</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0012</code> (published relation)<br><code>ATTACK:T0849</code> → <code>ATTACK:A0012</code> (published relation) |
| target | <code>compute_role = server</code><br><code>server_role = application</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0008</code> (published relation)<br><code>ATTACK:T0849</code> → <code>ATTACK:A0008</code> (published relation) |
| target | <code>compute_role = server</code><br><code>server_role = control</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T0848</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T0848</code> → <code>D3FEND:ControlServer</code> (published relation)<br><code>ATTACK:T0849</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T1692</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T1692.001</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T1692.002</code> → <code>ATTACK:A0007</code> (published relation) |
| target | <code>compute_role = workstation</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0001</code> (published relation)<br><code>ATTACK:T0849</code> → <code>ATTACK:A0001</code> (published relation) |
| target | Any instance | <code>flow.source_authentication</code> | <code>ESTM:EST000205</code> → <code>D3FEND:ComputerPlatform</code> (source text) |

**Paths from its functions or kinds** · [Deception of application execution](threats-deception-and-impersonation.md#deception-of-application-execution), [Deception of operator interface](threats-deception-and-impersonation.md#deception-of-operator-interface), [Deception of security event collection](threats-deception-and-impersonation.md#deception-of-security-event-collection), [Deception of intrusion detection](threats-deception-and-impersonation.md#deception-of-intrusion-detection), [Deception of timekeeping](threats-deception-and-impersonation.md#deception-of-timekeeping)

**Paths from the parts that it contains** · [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking), [Deception of authentication](threats-deception-and-impersonation.md#deception-of-authentication)

**Also applies to** · [Asset inventory](stencils-process.md#p-computing-asset-inventory), [Boot loading](stencils-process.md#p-computing-boot-loading), [DHCP Service](stencils-process.md#p-computing-dhcp-service), [Database Service](stencils-process.md#p-computing-database-service), [Directory Service](stencils-process.md#p-computing-directory-service), [File Share Service](stencils-process.md#p-computing-file-share-service), [Flight software execution](stencils-process.md#p-computing-flight-software-execution), [Mail Service](stencils-process.md#p-computing-mail-service), [Operating system services](stencils-process.md#p-computing-operating-system-services), [Task scheduling](stencils-process.md#p-computing-task-scheduling)

<a id="deception-of-cryptographic-processing"></a>

### Deception of cryptographic processing

Cryptographic processing may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Cryptographic processing](stencils-process.md#p-cryptographic-processing)


**Paths from its functions or kinds** · [Deception of integrity check](threats-deception-and-impersonation.md#deception-of-integrity-check), [Deception of authentication](threats-deception-and-impersonation.md#deception-of-authentication)

**Paths from the parts that it contains** · [Deception of computing](threats-deception-and-impersonation.md#deception-of-computing), [Deception of application execution](threats-deception-and-impersonation.md#deception-of-application-execution), [Deception of operator interface](threats-deception-and-impersonation.md#deception-of-operator-interface), [Deception of security event collection](threats-deception-and-impersonation.md#deception-of-security-event-collection), [Deception of intrusion detection](threats-deception-and-impersonation.md#deception-of-intrusion-detection), [Deception of timekeeping](threats-deception-and-impersonation.md#deception-of-timekeeping)

<a id="deception-of-enterprise-it-integration"></a>

### Deception of enterprise it integration

Enterprise it integration may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Enterprise it integration](stencils-process.md#p-networking-enterprise-it-integration)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1566</code> → <code>AEROGND:GF:External Connectivity Services/Enterprise IT Integration</code> (published list)<br><code>ATTACK:T1566.004</code> → <code>AEROGND:GF:External Connectivity Services/Enterprise IT Integration</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-field-input-and-output"></a>

### Deception of field input and output

Field input and output may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Field input and output](stencils-process.md#p-industrial-control-field-input-and-output)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0013</code> (published relation) |

<a id="deception-of-gnss-reception"></a>

### Deception of GNSS reception

GNSS reception may accept input from an attacker who poses as a legitimate source.

**Stencil** · [GNSS reception](stencils-process.md#p-sensors-and-actuators-position-reception)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>navigation_source = GNSS</code><br>satellite element | <code>flow.source_authentication</code> | <code>SPARTA:DE-0003.10</code> → <code>SPARTA:SD-0.0_1.0_9.0_1.0_1.0</code> (published list)<br><code>SPARTA:EX-0014.04</code> → <code>SPARTA:SD-0.0_1.0_9.0_1.0_1.0</code> (published list) |

<a id="deception-of-gateway"></a>

### Deception of gateway

Gateway may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Gateway](stencils-process.md#p-networking-gateway)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T0848</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T0849</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T1692.002</code> → <code>ATTACK:A0009</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-ground-security-operations-center"></a>

### Deception of ground security operations center

Ground security operations center may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Ground Security Operations Center](stencils-process.md#p-ground-security-operations-center)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1036</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (published list)<br><code>ATTACK:T1036.008</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1557</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (published list)<br><code>ATTACK:T1557.004</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object) |

**Paths from its functions or kinds** · [Deception of malware and artifact analysis](threats-deception-and-impersonation.md#deception-of-malware-and-artifact-analysis), [Deception of intrusion detection](threats-deception-and-impersonation.md#deception-of-intrusion-detection)

**Paths from the parts that it contains** · [Deception of computing](threats-deception-and-impersonation.md#deception-of-computing), [Deception of application execution](threats-deception-and-impersonation.md#deception-of-application-execution), [Deception of operator interface](threats-deception-and-impersonation.md#deception-of-operator-interface), [Deception of security event collection](threats-deception-and-impersonation.md#deception-of-security-event-collection), [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking), [Deception of authentication](threats-deception-and-impersonation.md#deception-of-authentication)

**Also applies to** · [Active Defense Execution](stencils-process.md#p-ground-security-operations-center-active-defense-execution), [Adversary Deception Techniques](stencils-process.md#p-ground-security-operations-center-adversary-deception-techniques), [Asset and Threat Telemetry Aggregation](stencils-process.md#p-ground-security-operations-center-asset-and-threat-telemetry-aggregation), [Cyber Incident Coordination](stencils-process.md#p-ground-security-operations-center-cyber-incident-coordination), [Red Team Integration &amp; Adversary Emulation](stencils-process.md#p-ground-security-operations-center-red-team-integration-adversary-emulation), [SOC Automation &amp; Orchestration](stencils-process.md#p-ground-security-operations-center-soc-automation-orchestration), [Threat Intelligence Correlation](stencils-process.md#p-ground-security-operations-center-threat-intelligence-correlation), [Vulnerability Risk Management](stencils-process.md#p-ground-security-operations-center-vulnerability-risk-management)

<a id="deception-of-ground-station"></a>

### Deception of ground station

Ground station may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Ground Station](stencils-process.md#p-ground-station)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1036</code> → <code>AEROGND:GA:Ground Station</code> (published list)<br><code>ATTACK:T1036.008</code> → <code>AEROGND:GA:Ground Station</code> (common object)<br><code>ATTACK:T1557</code> → <code>AEROGND:GA:Ground Station</code> (published list)<br><code>ATTACK:T1557.004</code> → <code>AEROGND:GA:Ground Station</code> (common object) |

**Paths from the parts that it contains** · [Deception of computing](threats-deception-and-impersonation.md#deception-of-computing), [Deception of application execution](threats-deception-and-impersonation.md#deception-of-application-execution), [Deception of operator interface](threats-deception-and-impersonation.md#deception-of-operator-interface), [Deception of security event collection](threats-deception-and-impersonation.md#deception-of-security-event-collection), [Deception of intrusion detection](threats-deception-and-impersonation.md#deception-of-intrusion-detection), [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking), [Deception of authentication](threats-deception-and-impersonation.md#deception-of-authentication), [Deception of transmission and reception](threats-deception-and-impersonation.md#deception-of-transmission-and-reception)

**Also applies to** · [Air to Cable](stencils-process.md#p-ground-station-air-to-cable), [Amplification](stencils-process.md#p-ground-station-amplification), [Antenna position feedback](stencils-process.md#p-ground-station-antenna-position-feedback), [Anti-jamming Systems](stencils-process.md#p-ground-station-anti-jamming-systems), [Auto-tracking](stencils-process.md#p-ground-station-auto-tracking), [Beam Pattern Calibration](stencils-process.md#p-ground-station-beam-pattern-calibration), [Data Mux / Demux](stencils-process.md#p-ground-station-data-mux-demux), [Frequency Conversion](stencils-process.md#p-ground-station-frequency-conversion), [Polarization Handling](stencils-process.md#p-ground-station-polarization-handling), [Ranging / Doppler Measure](stencils-process.md#p-ground-station-ranging-doppler-measure), [Servo-driving](stencils-process.md#p-ground-station-servo-driving), [Signal Processing &amp; Analog to Digital Conversion](stencils-process.md#p-ground-station-signal-processing-analog-to-digital-conversion)

<a id="deception-of-ground-control"></a>

### Deception of ground control

Ground control may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Ground control](stencils-process.md#p-ground-control)


**Paths from the parts that it contains** · [Deception of computing](threats-deception-and-impersonation.md#deception-of-computing), [Deception of application execution](threats-deception-and-impersonation.md#deception-of-application-execution), [Deception of operator interface](threats-deception-and-impersonation.md#deception-of-operator-interface), [Deception of security event collection](threats-deception-and-impersonation.md#deception-of-security-event-collection), [Deception of intrusion detection](threats-deception-and-impersonation.md#deception-of-intrusion-detection), [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking), [Deception of authentication](threats-deception-and-impersonation.md#deception-of-authentication), [Deception of transmission and reception](threats-deception-and-impersonation.md#deception-of-transmission-and-reception)

<a id="deception-of-ground-station-service"></a>

### Deception of ground station service

Ground station service may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Ground station service](stencils-process.md#p-ground-station-as-a-service)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1557</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (published list)<br><code>ATTACK:T1557.004</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (common object) |

**Paths from the parts that it contains** · [Deception of computing](threats-deception-and-impersonation.md#deception-of-computing), [Deception of application execution](threats-deception-and-impersonation.md#deception-of-application-execution), [Deception of operator interface](threats-deception-and-impersonation.md#deception-of-operator-interface), [Deception of security event collection](threats-deception-and-impersonation.md#deception-of-security-event-collection), [Deception of intrusion detection](threats-deception-and-impersonation.md#deception-of-intrusion-detection), [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking), [Deception of authentication](threats-deception-and-impersonation.md#deception-of-authentication), [Deception of transmission and reception](threats-deception-and-impersonation.md#deception-of-transmission-and-reception)

**Also applies to** · [API Credential and Token Management](stencils-process.md#p-ground-station-as-a-service-api-credential-and-token-management), [Command Uplink Gateway](stencils-process.md#p-ground-station-as-a-service-command-uplink-gateway), [Encryption and decryption](stencils-process.md#p-cryptographic-processing-encryption), [Scheduling API Access](stencils-process.md#p-ground-station-as-a-service-scheduling-api-access), [Telemetry Downlink Gateway](stencils-process.md#p-ground-station-as-a-service-telemetry-downlink-gateway)

<a id="deception-of-human-machine-interface"></a>

### Deception of human machine interface

Human machine interface may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Human machine interface](stencils-process.md#p-industrial-control-human-machine-interface)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>flow.industrial_operation = alarm or diagnostics or process_data</code> if stated<br>flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) if stated | <code>flow.source_authentication</code> | <code>ATTACK:T1692.002</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1692.002</code> → <code>D3FEND:HMIApplication</code> (published relation)<br><code>ATTACK:T1692.002</code> → <code>D3FEND:HMIApplicationProcess</code> (published relation)<br><code>ATTACK:T1692.002</code> → <code>D3FEND:OTHumanMachineInterface</code> (published relation)<br><code>ESTM:EST000104</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ESTM:EST000104</code> → <code>D3FEND:HMIApplication</code> (published relation)<br><code>ESTM:EST000104</code> → <code>D3FEND:HMIApplicationProcess</code> (published relation)<br><code>ESTM:EST000104</code> → <code>D3FEND:OTHumanMachineInterface</code> (published relation)<br><code>ESTM:EST000214</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ESTM:EST000214</code> → <code>D3FEND:HMIApplication</code> (published relation)<br><code>ESTM:EST000214</code> → <code>D3FEND:HMIApplicationProcess</code> (published relation)<br><code>ESTM:EST000214</code> → <code>D3FEND:OTHumanMachineInterface</code> (published relation) |
| target | Any instance | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T0832</code> → <code>ATTACK:A0002</code> (source text)<br><code>ATTACK:T0848</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T0849</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1692</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1692.001</code> → <code>ATTACK:A0002</code> (published relation) |

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-ip-address-and-dns-management"></a>

### Deception of IP address and DNS management

IP address and DNS management may accept input from an attacker who poses as a legitimate source.

**Stencil** · [IP address and DNS management](stencils-process.md#p-networking-ips-and-dns)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1557.001</code> → <code>AEROGND:GF:IP Address &amp; Name Services/IPs and DNS</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-identification-broadcast-processing"></a>

### Deception of identification broadcast processing

Identification broadcast processing may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Identification broadcast processing](stencils-process.md#p-communications-identification-broadcast)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br><code>transceiver_role = bidirectional or receive</code> if stated<br><code>flow.broadcast_type = ads_b or remote_id</code> if stated<br><code>flow.medium = RF</code> if stated<br>flow = [Identification broadcast](stencils-data-flow.md#f-exchange-identification-broadcast) if stated<br>UAV element | <code>flow.source_authentication</code> | <code>A38:HW-S/ADSB-ID</code> → <code>A38:HW/ADS-B, Remote ID</code> (published relation) |

<a id="deception-of-industrial-control"></a>

### Deception of industrial control

Industrial control may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Industrial control](stencils-process.md#p-industrial-control)


**Paths from its functions or kinds** · [Deception of field input and output](threats-deception-and-impersonation.md#deception-of-field-input-and-output), [Deception of human machine interface](threats-deception-and-impersonation.md#deception-of-human-machine-interface), [Deception of industrial controller operation](threats-deception-and-impersonation.md#deception-of-industrial-controller-operation)

**Paths from the parts that it contains** · [Deception of computing](threats-deception-and-impersonation.md#deception-of-computing), [Deception of application execution](threats-deception-and-impersonation.md#deception-of-application-execution), [Deception of operator interface](threats-deception-and-impersonation.md#deception-of-operator-interface), [Deception of security event collection](threats-deception-and-impersonation.md#deception-of-security-event-collection), [Deception of intrusion detection](threats-deception-and-impersonation.md#deception-of-intrusion-detection), [Deception of timekeeping](threats-deception-and-impersonation.md#deception-of-timekeeping), [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking)

<a id="deception-of-industrial-controller-operation"></a>

### Deception of industrial controller operation

Industrial controller operation may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Industrial controller operation](stencils-process.md#p-industrial-control-process-control)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>controller_type = distributed_control_system_controller</code> | <code>flow.authorization</code> | <code>ATTACK:T1692.001</code> → <code>ATTACK:A0017</code> (published relation) |
| target | <code>controller_type = distributed_control_system_controller</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0017</code> (published relation)<br><code>ATTACK:T0848</code> → <code>ATTACK:A0017</code> (published relation)<br><code>ATTACK:T1692</code> → <code>ATTACK:A0017</code> (published relation)<br><code>ATTACK:T1692.002</code> → <code>ATTACK:A0017</code> (published relation) |
| target | <code>controller_type = intelligent_electronic_device</code> | <code>flow.authorization</code> | <code>ATTACK:T1692.001</code> → <code>ATTACK:A0005</code> (published relation) |
| target | <code>controller_type = intelligent_electronic_device</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0005</code> (published relation)<br><code>ATTACK:T0848</code> → <code>ATTACK:A0005</code> (published relation)<br><code>ATTACK:T1692</code> → <code>ATTACK:A0005</code> (published relation)<br><code>ATTACK:T1692.002</code> → <code>ATTACK:A0005</code> (published relation) |
| target | <code>controller_type = ot_controller</code> | <code>flow.authorization</code> | <code>ATTACK:T1692.001</code> → <code>D3FEND:OTController</code> (published relation)<br><code>ESTM:EST000215</code> → <code>D3FEND:OTController</code> (published relation) |
| target | <code>controller_type = programmable_automation_controller</code> | <code>flow.authorization</code> | <code>ATTACK:T1692.001</code> → <code>ATTACK:A0018</code> (published relation) |
| target | <code>controller_type = programmable_automation_controller</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0018</code> (published relation)<br><code>ATTACK:T0848</code> → <code>ATTACK:A0018</code> (published relation)<br><code>ATTACK:T1692</code> → <code>ATTACK:A0018</code> (published relation)<br><code>ATTACK:T1692.002</code> → <code>ATTACK:A0018</code> (published relation) |
| target | <code>controller_type = programmable_logic_controller</code> | <code>flow.authorization</code> | <code>ATTACK:T1692.001</code> → <code>ATTACK:A0003</code> (published relation) |
| target | <code>controller_type = programmable_logic_controller</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0003</code> (published relation)<br><code>ATTACK:T0848</code> → <code>ATTACK:A0003</code> (published relation)<br><code>ATTACK:T1692</code> → <code>ATTACK:A0003</code> (published relation)<br><code>ATTACK:T1692.002</code> → <code>ATTACK:A0003</code> (published relation) |
| target | <code>controller_type = remote_terminal_unit</code> | <code>flow.authorization</code> | <code>ATTACK:T1692.001</code> → <code>ATTACK:A0004</code> (published relation) |
| target | <code>controller_type = remote_terminal_unit</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T0848</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T1692</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T1692.002</code> → <code>ATTACK:A0004</code> (published relation) |
| target | <code>controller_type = safety_controller</code> | <code>flow.authorization</code> | <code>ATTACK:T1692.001</code> → <code>ATTACK:A0010</code> (published relation) |
| target | <code>controller_type = safety_controller</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T0848</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T1692</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T1692.002</code> → <code>ATTACK:A0010</code> (published relation) |

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-integrity-check"></a>

### Deception of integrity check

Integrity check may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Integrity Check](stencils-process.md#p-cryptographic-processing-integrity-check)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.message_freshness</code> | <code>SPARTA:EX-0001.01</code> → <code>SPARTA:SD-0.0_1.0_2.0_3.0</code> (published list) |

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-intrusion-detection"></a>

### Deception of intrusion detection

Intrusion detection may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Intrusion detection](stencils-process.md#p-shared-intrusion-detection)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1036</code> → <code>AEROGND:GF:Defensive Cyber Ops (DCO)/Intrusion Detection / Anomaly Detection</code> (published list)<br><code>ATTACK:T1036.008</code> → <code>AEROGND:GF:Defensive Cyber Ops (DCO)/Intrusion Detection / Anomaly Detection</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Deception of command and data handling](threats-deception-and-impersonation.md#deception-of-command-and-data-handling), [Deception of computing](threats-deception-and-impersonation.md#deception-of-computing), [Deception of ground security operations center](threats-deception-and-impersonation.md#deception-of-ground-security-operations-center)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-launch-integration-operations"></a>

### Deception of launch integration &amp; operations

Launch integration &amp; operations may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Launch Integration &amp; Operations](stencils-process.md#p-launch-integration-operations)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0832</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T1036</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T1036.008</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (common object)<br><code>ATTACK:T1557</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T1557.004</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (common object) |

**Paths from its functions or kinds** · [Deception of telemetry collection](threats-deception-and-impersonation.md#deception-of-telemetry-collection)

**Paths from the parts that it contains** · [Deception of computing](threats-deception-and-impersonation.md#deception-of-computing), [Deception of application execution](threats-deception-and-impersonation.md#deception-of-application-execution), [Deception of operator interface](threats-deception-and-impersonation.md#deception-of-operator-interface), [Deception of security event collection](threats-deception-and-impersonation.md#deception-of-security-event-collection), [Deception of intrusion detection](threats-deception-and-impersonation.md#deception-of-intrusion-detection), [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking), [Deception of authentication](threats-deception-and-impersonation.md#deception-of-authentication)

**Also applies to** · [Access enforcement](stencils-process.md#p-shared-access-control), [Cybersecurity Operations](stencils-process.md#p-launch-integration-operations-cybersecurity-operations), [Data Analysis](stencils-process.md#p-launch-integration-operations-data-analysis), [Encryption and decryption](stencils-process.md#p-cryptographic-processing-encryption), [Flight System Safety](stencils-process.md#p-launch-integration-operations-flight-system-safety), [Launch Visualization](stencils-process.md#p-launch-integration-operations-launch-visualization), [Launch control](stencils-process.md#p-launch-integration-operations-launch-control), [Launch equipment control](stencils-process.md#p-launch-integration-operations-launch-equipment-control), [Telemetry and Commanding Relay](stencils-process.md#p-launch-integration-operations-telemetry-and-commanding-relay), [Test Management](stencils-process.md#p-launch-integration-operations-test-management)

<a id="deception-of-malware-and-artifact-analysis"></a>

### Deception of malware and artifact analysis

Malware and artifact analysis may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Malware and Artifact Analysis](stencils-process.md#p-ground-security-operations-center-malware-and-artifact-analysis)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1036</code> → <code>AEROGND:GF:Incident Response &amp; Management/Malware and Artifact Analysis</code> (published list)<br><code>ATTACK:T1036.008</code> → <code>AEROGND:GF:Incident Response &amp; Management/Malware and Artifact Analysis</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Deception of ground security operations center](threats-deception-and-impersonation.md#deception-of-ground-security-operations-center)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-mission-operations-center"></a>

### Deception of mission operations center

Mission operations center may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1036</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1036.008</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1557</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1557.004</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object) |

**Paths from its functions or kinds** · [Deception of security event collection](threats-deception-and-impersonation.md#deception-of-security-event-collection), [Deception of operator console management](threats-deception-and-impersonation.md#deception-of-operator-console-management), [Deception of telemetry trending and visualization](threats-deception-and-impersonation.md#deception-of-telemetry-trending-and-visualization), [Deception of patch management](threats-deception-and-impersonation.md#deception-of-patch-management)

**Paths from the parts that it contains** · [Deception of computing](threats-deception-and-impersonation.md#deception-of-computing), [Deception of application execution](threats-deception-and-impersonation.md#deception-of-application-execution), [Deception of operator interface](threats-deception-and-impersonation.md#deception-of-operator-interface), [Deception of intrusion detection](threats-deception-and-impersonation.md#deception-of-intrusion-detection), [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking), [Deception of authentication](threats-deception-and-impersonation.md#deception-of-authentication)

**Also applies to** · [Access enforcement](stencils-process.md#p-shared-access-control), [Anomaly Detection and Trend Analysis](stencils-process.md#p-mission-operations-center-anomaly-detection-and-trend-analysis), [Asset Resource Modeling](stencils-process.md#p-mission-operations-center-asset-resource-modeling), [Audit Logging &amp; Centralized Log Management](stencils-process.md#p-mission-operations-center-audit-logging-centralized-log-management), [Command &amp; Telemetry Dictionary Management](stencils-process.md#p-mission-operations-center-command-telemetry-dictionary-management), [Command History Logging and Playback](stencils-process.md#p-mission-operations-center-command-history-logging-and-playback), [Command Sequencing](stencils-process.md#p-mission-operations-center-command-sequencing), [Data Distribution Services](stencils-process.md#p-mission-operations-center-data-distribution-services), [Encryption and decryption](stencils-process.md#p-cryptographic-processing-encryption), [Ephemeris Management](stencils-process.md#p-mission-operations-center-ephemeris-management), [Ground payload commanding](stencils-process.md#p-mission-operations-center-payload-command-and-control), [Infrastructure as Code / Platform as Code](stencils-process.md#p-mission-operations-center-infrastructure-as-code-platform-as-code), [Interactive commanding](stencils-process.md#p-mission-operations-center-real-time-commanding-interface), [Mission Data Processing](stencils-process.md#p-mission-operations-center-mission-data-processing), [Orbit Determination](stencils-process.md#p-mission-operations-center-orbit-determination), [Orbit Propagation/Pass Predictions](stencils-process.md#p-mission-operations-center-orbit-propagation-pass-predictions), [Planning](stencils-process.md#p-mission-operations-center-planning), [Rate Checkers](stencils-process.md#p-mission-operations-center-rate-checkers), [Remote Access Security &amp; Session Management](stencils-process.md#p-mission-operations-center-remote-access-security-session-management), [Resource Estimation/Modeling and Allocation](stencils-process.md#p-mission-operations-center-resource-estimation-modeling-and-allocation), [Scheduling](stencils-process.md#p-mission-operations-center-scheduling), [Secure Configuration Management](stencils-process.md#p-mission-operations-center-secure-configuration-management), [Spacecraft Performance Monitoring](stencils-process.md#p-mission-operations-center-spacecraft-performance-monitoring), [Telemetry Ingestion and Decoding](stencils-process.md#p-mission-operations-center-telemetry-ingestion-and-decoding), [Time Synchronization Services](stencils-process.md#p-mission-operations-center-time-synchronization-services)

<a id="deception-of-networking"></a>

### Deception of networking

Networking may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Networking](stencils-process.md#p-networking)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br><code>forwarding_service = routing_and_switching</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1557</code> → <code>AEROGND:GF:Network Access Control Services/Routing and Switching Operations</code> (published list)<br><code>ATTACK:T1557.002</code> → <code>AEROGND:GF:Network Access Control Services/Routing and Switching Operations</code> (published list)<br><code>ATTACK:T1557.004</code> → <code>AEROGND:GF:Network Access Control Services/Routing and Switching Operations</code> (common object) |
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1557</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1557.004</code> → <code>AEROGND:GA:Ground Networking Services</code> (common object) |
| target | Any instance | <code>flow.source_authentication</code> | <code>SPACESHIELD:T1557.001</code> → <code>D3FEND:NetworkNode</code> (source text) |

**Paths from its functions or kinds** · [Deception of security event collection](threats-deception-and-impersonation.md#deception-of-security-event-collection), [Deception of enterprise it integration](threats-deception-and-impersonation.md#deception-of-enterprise-it-integration), [Deception of gateway](threats-deception-and-impersonation.md#deception-of-gateway), [Deception of IP address and DNS management](threats-deception-and-impersonation.md#deception-of-ip-address-and-dns-management), [Deception of routing](threats-deception-and-impersonation.md#deception-of-routing), [Deception of switching](threats-deception-and-impersonation.md#deception-of-switching), [Deception of traffic filtering](threats-deception-and-impersonation.md#deception-of-traffic-filtering), [Deception of VPN termination](threats-deception-and-impersonation.md#deception-of-vpn-termination), [Deception of wireless access](threats-deception-and-impersonation.md#deception-of-wireless-access)

**Paths from the parts that it contains** · [Deception of computing](threats-deception-and-impersonation.md#deception-of-computing), [Deception of application execution](threats-deception-and-impersonation.md#deception-of-application-execution), [Deception of operator interface](threats-deception-and-impersonation.md#deception-of-operator-interface), [Deception of intrusion detection](threats-deception-and-impersonation.md#deception-of-intrusion-detection), [Deception of timekeeping](threats-deception-and-impersonation.md#deception-of-timekeeping)

**Also applies to** · [Bootstrapping protocols](stencils-process.md#p-networking-bootstrapping-protocols), [Encryption and decryption](stencils-process.md#p-cryptographic-processing-encryption), [Mail relay](stencils-process.md#p-networking-mail-relay), [Mission partner integration](stencils-process.md#p-networking-mission-partner-integration), [Network reporting](stencils-process.md#p-networking-network-reporting), [One-way forwarding](stencils-process.md#p-networking-one-way-forwarding), [Out of band access control](stencils-process.md#p-networking-out-of-band-access-control), [Perimeter enforcement](stencils-process.md#p-networking-perimeter-enforcement), [Protocol stack management](stencils-process.md#p-networking-protocol-stack-management), [Proxy forwarding](stencils-process.md#p-networking-proxy-forwarding), [Routing and traffic integrity](stencils-process.md#p-networking-routing-and-traffic-integrity), [Time distribution management](stencils-process.md#p-networking-time-distribution-management)

<a id="deception-of-operator-console-management"></a>

### Deception of operator console management

Operator console management may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Operator Console Management](stencils-process.md#p-mission-operations-center-operator-console-management)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0832</code> → <code>AEROGND:GF:Engineering Operations/Operator Console Management</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Deception of mission operations center](threats-deception-and-impersonation.md#deception-of-mission-operations-center)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-operator-interface"></a>

### Deception of operator interface

Operator interface may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Operator interface](stencils-process.md#p-computing-operator-interface)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>interface_type = graphical_user_interface</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1685.003</code> → <code>D3FEND:GraphicalUserInterface</code> (source text)<br><code>CAPEC:CAPEC-103</code> → <code>D3FEND:GraphicalUserInterface</code> (common object)<br><code>CAPEC:CAPEC-173</code> → <code>D3FEND:GraphicalUserInterface</code> (source text)<br><code>CAPEC:CAPEC-181</code> → <code>D3FEND:GraphicalUserInterface</code> (source text)<br><code>CAPEC:CAPEC-222</code> → <code>D3FEND:GraphicalUserInterface</code> (source text)<br><code>CAPEC:CAPEC-501</code> → <code>D3FEND:GraphicalUserInterface</code> (common object)<br><code>CAPEC:CAPEC-506</code> → <code>D3FEND:GraphicalUserInterface</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Deception of computing](threats-deception-and-impersonation.md#deception-of-computing)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-patch-management"></a>

### Deception of patch management

Patch management may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Patch management](stencils-process.md#p-shared-patch-management)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>CAPEC:CAPEC-657</code> → <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Deception of mission operations center](threats-deception-and-impersonation.md#deception-of-mission-operations-center)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-payload"></a>

### Deception of payload

Payload may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Payload](stencils-process.md#p-payload)


**Paths from its functions or kinds** · [Deception of command acceptance](threats-deception-and-impersonation.md#deception-of-command-acceptance), [Deception of telemetry collection](threats-deception-and-impersonation.md#deception-of-telemetry-collection)

**Paths from the parts that it contains** · [Deception of computing](threats-deception-and-impersonation.md#deception-of-computing), [Deception of application execution](threats-deception-and-impersonation.md#deception-of-application-execution), [Deception of operator interface](threats-deception-and-impersonation.md#deception-of-operator-interface), [Deception of timekeeping](threats-deception-and-impersonation.md#deception-of-timekeeping), [Deception of identification broadcast processing](threats-deception-and-impersonation.md#deception-of-identification-broadcast-processing), [Deception of transmission and reception](threats-deception-and-impersonation.md#deception-of-transmission-and-reception)

<a id="deception-of-routing"></a>

### Deception of routing

Routing may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Routing](stencils-process.md#p-networking-routing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | flow = [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) if stated | <code>flow.identity_binding</code> | <code>A38:NL-Syb</code> → <code>ATTACK:A0014</code> (published relation)<br><code>A38:NL-Syb</code> → <code>D3FEND:Router</code> (published relation) |
| target | flow = [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) if stated | <code>flow.neighbor_validation</code> | <code>A38:NL-W</code> → <code>ATTACK:A0014</code> (published relation)<br><code>A38:NL-W</code> → <code>D3FEND:Router</code> (published relation) |
| target | flow = [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) if stated | <code>flow.route_validation</code> | <code>A38:NL-Sink</code> → <code>ATTACK:A0014</code> (published relation)<br><code>A38:NL-Sink</code> → <code>D3FEND:Router</code> (published relation) |
| target | Any instance | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0014</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-security-event-collection"></a>

### Deception of security event collection

Security event collection may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Security event collection](stencils-process.md#p-computing-security-monitoring)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br><code>monitoring_target = host</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1036</code> → <code>AEROGND:GF:MOC Security Services/Host Monitoring</code> (published list)<br><code>ATTACK:T1036.008</code> → <code>AEROGND:GF:MOC Security Services/Host Monitoring</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Deception of computing](threats-deception-and-impersonation.md#deception-of-computing), [Deception of mission operations center](threats-deception-and-impersonation.md#deception-of-mission-operations-center), [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-sensing"></a>

### Deception of sensing

Sensing may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Sensing](stencils-process.md#p-sensors-and-actuators-sensing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>sensor_device = sun_sensor</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.source_authentication</code> | <code>SPARTA:EX-0014.03</code> → <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_2.0</code> (published list) |
| target | UAV element | <code>flow.plausibility_check</code> | <code>A38:HW-S/OS</code> → <code>A38:HW/Other Sensors</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.source_authentication</code> | <code>SPARTA:DE-0009.04</code> → <code>D3FEND:Sensor</code> (source text)<br><code>SPARTA:EX-0014.03</code> → <code>D3FEND:Sensor</code> (source text) |
| target | satellite element | <code>flow.source_authentication</code> | <code>SPARTA:DE-0009</code> → <code>D3FEND:Sensor</code> (source text)<br><code>SPARTA:DE-0009.03</code> → <code>D3FEND:Sensor</code> (source text)<br><code>SPARTA:EX-0014</code> → <code>D3FEND:Sensor</code> (source text)<br><code>SPARTA:EX-0014.05</code> → <code>D3FEND:Sensor</code> (source text) |

**Also applies to** · [Thermal control](stencils-process.md#p-thermal-control)

<a id="deception-of-sensors-and-actuators"></a>

### Deception of sensors and actuators

Sensors and actuators may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Sensors and actuators](stencils-process.md#p-sensors-and-actuators)


**Paths from its functions or kinds** · [Deception of actuator drive](threats-deception-and-impersonation.md#deception-of-actuator-drive), [Deception of GNSS reception](threats-deception-and-impersonation.md#deception-of-gnss-reception), [Deception of sensing](threats-deception-and-impersonation.md#deception-of-sensing)

<a id="deception-of-switching"></a>

### Deception of switching

Switching may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Switching](stencils-process.md#p-networking-switching)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0015</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-telemetry-trending-and-visualization"></a>

### Deception of telemetry trending and visualization

Telemetry trending and visualization may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Telemetry Trending and Visualization](stencils-process.md#p-mission-operations-center-telemetry-trending-and-visualization)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0832</code> → <code>AEROGND:GF:Engineering Operations/Telemetry Trending and Visualization</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Deception of mission operations center](threats-deception-and-impersonation.md#deception-of-mission-operations-center)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-telemetry-collection"></a>

### Deception of telemetry collection

Telemetry collection may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Telemetry collection](stencils-process.md#p-shared-telemetry-collection)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | UAV element | <code>flow.source_authentication</code> | <code>A38:HW-S</code> → <code>SPARTA:SD-0.0_2.0_7.0_1.0</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Deception of command and data handling](threats-deception-and-impersonation.md#deception-of-command-and-data-handling), [Deception of launch integration &amp; operations](threats-deception-and-impersonation.md#deception-of-launch-integration-operations)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-timekeeping"></a>

### Deception of timekeeping

Timekeeping may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Timekeeping](stencils-process.md#p-shared-timekeeping)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br>flow = [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) if stated<br>satellite element | <code>flow.source_authentication</code> | <code>SPARTA:EX-0014.01</code> → <code>SPARTA:SD-0.0_1.0_1.0_12.0</code> (published relation)<br><code>SPARTA:EX-0014.01</code> → <code>SPARTA:SD-0.0_1.0_9.0_3.0</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.source_authentication</code> | <code>AERO:SV-AV-8</code> → <code>D3FEND:Clock</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Deception of command and data handling](threats-deception-and-impersonation.md#deception-of-command-and-data-handling), [Deception of computing](threats-deception-and-impersonation.md#deception-of-computing)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-traffic-filtering"></a>

### Deception of traffic filtering

Traffic filtering may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Traffic filtering](stencils-process.md#p-networking-traffic-filtering)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0016</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-transmission-and-reception"></a>

### Deception of transmission and reception

Transmission and reception may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | <code>flow.source_authentication</code> | <code>CAPEC:CAPEC-617</code> → <code>D3FEND:Transceiver</code> (source text) |

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-vpn-termination"></a>

### Deception of VPN termination

VPN termination may accept input from an attacker who poses as a legitimate source.

**Stencil** · [VPN termination](stencils-process.md#p-networking-vpn-termination)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0011</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-vehicle"></a>

### Deception of vehicle

Vehicle may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Vehicle](stencils-process.md#p-vehicle)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | UAV element | <code>flow.source_authentication</code> | <code>A38:HW-S/ADSB-ID</code> → <code>A38:4.2.1</code> (published relation)<br><code>A38:HW-S/ADSB-ID#2</code> → <code>A38:4.2.1</code> (published relation)<br><code>A38:HW-S/OS</code> → <code>A38:4.2.1</code> (published relation) |
| target | satellite element | <code>flow.source_authentication</code> | <code>SPARTA:DE-0009.01</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:DE-0009.02</code> → <code>D3FEND:Spacecraft</code> (source text) |

**Paths from the parts that it contains** · [Deception of command and data handling](threats-deception-and-impersonation.md#deception-of-command-and-data-handling), [Deception of vehicle health monitoring](threats-deception-and-impersonation.md#deception-of-vehicle-health-monitoring), [Deception of command acceptance](threats-deception-and-impersonation.md#deception-of-command-acceptance), [Deception of telemetry collection](threats-deception-and-impersonation.md#deception-of-telemetry-collection), [Deception of timekeeping](threats-deception-and-impersonation.md#deception-of-timekeeping), [Deception of identification broadcast processing](threats-deception-and-impersonation.md#deception-of-identification-broadcast-processing), [Deception of transmission and reception](threats-deception-and-impersonation.md#deception-of-transmission-and-reception), [Deception of computing](threats-deception-and-impersonation.md#deception-of-computing), [Deception of application execution](threats-deception-and-impersonation.md#deception-of-application-execution), [Deception of operator interface](threats-deception-and-impersonation.md#deception-of-operator-interface), [Deception of integrity check](threats-deception-and-impersonation.md#deception-of-integrity-check), [Deception of authentication](threats-deception-and-impersonation.md#deception-of-authentication), [Deception of sensing](threats-deception-and-impersonation.md#deception-of-sensing), [Deception of actuator drive](threats-deception-and-impersonation.md#deception-of-actuator-drive), [Deception of GNSS reception](threats-deception-and-impersonation.md#deception-of-gnss-reception)

**Also applies to** · [Flight termination](stencils-process.md#p-vehicle-flight-termination), [Mechanism deployment](stencils-process.md#p-vehicle-mechanism-deployment)

<a id="deception-of-vehicle-health-monitoring"></a>

### Deception of vehicle health monitoring

Vehicle health monitoring may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Vehicle health monitoring](stencils-process.md#p-command-and-data-handling-health-monitoring-health-and-safety)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | satellite element | <code>flow.source_authentication</code> | <code>SPARTA:EX-0014.02</code> → <code>SPARTA:SD-0.0_1.0_1.0_6.0</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Deception of command and data handling](threats-deception-and-impersonation.md#deception-of-command-and-data-handling)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)

<a id="deception-of-wireless-access"></a>

### Deception of wireless access

Wireless access may accept input from an attacker who poses as a legitimate source.

**Stencil** · [Wireless access](stencils-process.md#p-networking-wireless-access)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | <code>flow.source_authentication</code> | <code>CAPEC:CAPEC-615</code> → <code>D3FEND:WirelessAccessPoint</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Deception of networking](threats-deception-and-impersonation.md#deception-of-networking)

**Paths from the stores that it opens, for a path or a command in the input** · [Forged records in file and volume repository](threats-deception-and-impersonation.md#forged-records-in-file-and-volume-repository)
