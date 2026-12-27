# Loss of availability

[Index](README.md) · [Executable rules](../../web/kb/threat_catalog.json) · [Library and rules](../LIBRARY.md)

## Data flow

<a id="interruption-of-control-command"></a>

### Interruption of control command

An attacker may block, jam or flood the control command.

**Stencil** · [Control command](stencils-data-flow.md#f-exchange-command)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>link_medium = wireless</code><br><code>medium = RF</code> if stated<br><code>path = uplink</code> if stated<br><code>radio_network = wifi</code> if stated<br>UAV element | <code>management_frame_protection</code> | <code>A38:NL-D</code> → <code>D3FEND:WirelessCommand</code> (published relation) |
| flow | <code>link_medium = wireless</code><br><code>path = uplink</code> if stated<br>UAV element | <code>rate_limiting</code> | <code>A38:NL-PBJam</code> → <code>D3FEND:WirelessCommand</code> (published relation) |
| flow | <code>link_medium = wireless</code><br>UAV element | — | <code>A38:GCS-FQA</code> → <code>D3FEND:WirelessCommand</code> (published relation)<br><code>A38:NL-F</code> → <code>D3FEND:WirelessCommand</code> (published relation) |
| flow | <code>link_medium = wireless</code><br>satellite element | <code>rate_limiting</code> | <code>SPARTA:EX-0013.01</code> → <code>D3FEND:WirelessCommand</code> (source text) |
| flow | <code>link_medium = wireless</code><br>satellite element | — | <code>SPACESHIELD:T2055</code> → <code>D3FEND:WirelessCommand</code> (source text) |
| flow | <code>link_medium = wireless</code><br><code>medium = RF</code> if stated<br><code>radio_network = cellular</code> if stated | — | <code>CAPEC:CAPEC-605</code> → <code>D3FEND:WirelessCommand</code> (published relation) |
| flow | <code>link_medium = wireless</code><br><code>medium = RF</code> if stated<br><code>radio_network = wifi</code> if stated | — | <code>CAPEC:CAPEC-604</code> → <code>D3FEND:WirelessCommand</code> (published relation) |
| flow | Any instance | — | <code>ESTM:EST000191</code> → <code>D3FEND:Command</code> (source text) |

**Paths from the general flow** · [Interruption of data exchange](threats-loss-of-availability.md#interruption-of-data-exchange)

<a id="interruption-of-data-exchange"></a>

### Interruption of data exchange

An attacker may block, jam or flood the data exchange.

**Stencil** · [Generic flow](stencils-data-flow.md#f-exchange)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>delivery = network</code><br><code>network_domain = ot</code> | — | <code>ATTACK:T1695</code> → <code>D3FEND:OTNetworkTraffic</code> (source text)<br><code>ATTACK:T1695.002</code> → <code>D3FEND:OTNetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code><br><code>network_scope = internet</code><br><code>perimeter_direction = inbound</code><br><code>boundary = True</code><br><code>crossing = in</code><br><code>audience = public</code> if stated<br><code>exposure = external</code> if stated | <code>rate_limiting</code> | <code>ATTACK:T1498.001</code> → <code>D3FEND:InboundInternetNetworkTraffic</code> (published relation) |
| flow | <code>delivery = network</code><br><code>network_scope = internet</code><br><code>perimeter_direction = inbound</code> | <code>rate_limiting</code> | <code>CAPEC:CAPEC-125</code> → <code>D3FEND:InboundInternetNetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-482</code> → <code>D3FEND:InboundInternetNetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-488</code> → <code>D3FEND:InboundInternetNetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-489</code> → <code>D3FEND:InboundInternetNetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-490</code> → <code>D3FEND:InboundInternetNetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-528</code> → <code>D3FEND:InboundInternetNetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code><br><code>protocol_layer = physical</code> | — | <code>ATTACK:T1695.001</code> → <code>D3FEND:PhysicalLink</code> (source text) |
| flow | <code>delivery = network</code><br><code>service = dns</code> | — | <code>CAPEC:CAPEC-589</code> → <code>D3FEND:DNSNetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code><br><code>medium = RF</code> if stated<br><code>path = downlink or uplink</code> if stated<br><code>radio_network = wifi</code> if stated<br>UAV element | <code>management_frame_protection</code> | <code>A38:NL-D</code> → <code>A38:4.2.4</code> (published relation) |
| flow | <code>delivery = network</code><br>UAV element | — | <code>A38:NL-BH/GH</code> → <code>A38:4.2.4</code> (published relation)<br><code>A38:NL-BH/GH</code> → <code>D3FEND:NetworkTraffic</code> (published relation)<br><code>A38:NL-F</code> → <code>A38:4.2.4</code> (published relation) |
| flow | <code>delivery = network</code><br><code>boundary = True</code><br><code>crossing = in</code><br><code>audience = public</code> if stated<br><code>exposure = external</code> if stated | <code>rate_limiting</code> | <code>ATTACK:T1498.001</code> → <code>D3FEND:NetworkTraffic</code> (published relation) |
| flow | <code>delivery = network</code> | <code>rate_limiting</code> | <code>ATTACK:T1464</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ATTACK:T1498</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ATTACK:T1498.002</code> → <code>D3FEND:NetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code> | — | <code>CAPEC:CAPEC-582</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>CAPEC:CAPEC-596</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-603</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-607</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>NISTMTC:CEL-7</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>NISTMTC:CEL-8</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>NISTMTC:GPS-0</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>NISTMTC:LPN-5</code> → <code>D3FEND:NetworkTraffic</code> (common object) |
| flow | <code>link_medium = wireless</code><br>UAV element | <code>rate_limiting</code> | <code>A38:NL-PBJam</code> → <code>A38:4.2.4</code> (published relation) |
| flow | <code>link_medium = wireless</code><br><code>medium = RF</code> if stated<br>UAV element | — | <code>A38:NL-RFJam</code> → <code>D3FEND:WirelessLink</code> (published relation) |
| flow | <code>link_medium = wireless</code><br>UAV element | — | <code>A38:HW-J</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>A38:HW-J/ADSB-ID</code> → <code>D3FEND:WirelessLink</code> (published relation) |
| flow | <code>link_medium = wireless</code><br>satellite element | <code>rate_limiting</code> | <code>SPARTA:EX-0013</code> → <code>D3FEND:WirelessLink</code> (source text) |
| flow | <code>link_medium = wireless</code><br><code>medium = RF</code> if stated<br><code>path = downlink or uplink</code> if stated<br>satellite element | — | <code>AERO:SV-AV-1</code> → <code>D3FEND:WirelessLink</code> (source text) |
| flow | <code>link_medium = wireless</code><br><code>medium = RF</code> if stated<br><code>path = downlink</code> if stated<br>satellite element | — | <code>SPACESHIELD:T2050</code> → <code>D3FEND:WirelessLink</code> (published relation)<br><code>SPARTA:EX-0016.02</code> → <code>D3FEND:WirelessLink</code> (published relation) |
| flow | <code>link_medium = wireless</code><br><code>medium = RF</code> if stated<br><code>path = uplink</code> if stated<br>satellite element | — | <code>SPACESHIELD:T2049</code> → <code>D3FEND:WirelessLink</code> (published relation)<br><code>SPARTA:EX-0016.01</code> → <code>D3FEND:WirelessLink</code> (published relation) |
| flow | <code>link_medium = wireless</code><br>satellite element | — | <code>SPACESHIELD:T2049.002</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPACESHIELD:T2050.001</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPACESHIELD:T2050.002</code> → <code>D3FEND:WirelessLink</code> (common object)<br><code>SPARTA:EX-0013.02</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPARTA:EX-0016</code> → <code>D3FEND:WirelessLink</code> (source text) |
| flow | <code>link_medium = wireless</code> | <code>rate_limiting</code> | <code>CAPEC:CAPEC-666</code> → <code>D3FEND:WirelessLink</code> (source text) |
| flow | <code>link_medium = wireless</code><br><code>medium = RF</code> if stated<br><code>path = downlink</code> if stated | — | <code>CAPEC:CAPEC-599</code> → <code>D3FEND:WirelessLink</code> (published relation) |
| flow | <code>link_medium = wireless</code><br><code>medium = RF</code> if stated<br><code>path = uplink</code> if stated | — | <code>CAPEC:CAPEC-559</code> → <code>D3FEND:WirelessLink</code> (published relation) |
| flow | <code>link_medium = wireless</code><br><code>medium = RF</code> if stated<br><code>radio_network = cellular</code> if stated | — | <code>CAPEC:CAPEC-605</code> → <code>D3FEND:WirelessLink</code> (published relation) |
| flow | <code>link_medium = wireless</code><br><code>medium = RF</code> if stated<br><code>radio_network = wifi</code> if stated | — | <code>CAPEC:CAPEC-604</code> → <code>D3FEND:WirelessLink</code> (published relation) |
| flow | <code>link_medium = wireless</code><br><code>medium = RF</code> if stated | — | <code>CAPEC:CAPEC-601</code> → <code>D3FEND:WirelessLink</code> (published relation) |
| flow | <code>link_medium = wireless</code> | — | <code>ATTACK:T1695.003</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>CAPEC:CAPEC-603</code> → <code>D3FEND:WirelessLink</code> (source text) |
| flow | <code>path = bus_transfer</code><br>satellite element | <code>rate_limiting</code> | <code>SPACESHIELD:T2053.002</code> → <code>D3FEND:BusNetworkTraffic</code> (source text)<br><code>SPARTA:EX-0013</code> → <code>D3FEND:BusNetworkTraffic</code> (source text)<br><code>SPARTA:EX-0013.01</code> → <code>D3FEND:BusNetworkTraffic</code> (source text)<br><code>SPARTA:EX-0013.01</code> → <code>SPARTA:SD-0.0_1.0_6.0</code> (published list) |
| flow | <code>path = crosslink</code><br>satellite element | <code>rate_limiting</code> | <code>SPACESHIELD:T2052</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (source text) |
| flow | <code>path = crosslink</code><br>satellite element | — | <code>SPACESHIELD:T2052.001</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (source text) |
| flow | <code>path = crosslink</code><br><code>medium = RF</code> if stated<br><code>radio_network = cellular</code> if stated | — | <code>CAPEC:CAPEC-605</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (published relation) |
| flow | <code>path = crosslink</code><br><code>medium = RF</code> if stated<br><code>radio_network = wifi</code> if stated | — | <code>CAPEC:CAPEC-604</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (published relation) |

**Also applies to** · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request), [Data release](stencils-data-flow.md#f-exchange-data-release), [Database query](stencils-data-flow.md#f-exchange-database-query), [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request), [Management request](stencils-data-flow.md#f-exchange-management-request), [Mission data](stencils-data-flow.md#f-exchange-mission-data), [Parameter file](stencils-data-flow.md#f-exchange-parameter-file), [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement), [Scheduling request](stencils-data-flow.md#f-exchange-scheduling-request), [Software update](stencils-data-flow.md#f-exchange-software-update), [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization)

<a id="interruption-of-industrial-message"></a>

### Interruption of industrial message

An attacker may block, jam or flood the industrial message.

**Stencil** · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>industrial_operation = alarm</code> | — | <code>ATTACK:T1691.002</code> → <code>D3FEND:OTAlarmMessage</code> (source text)<br><code>ESTM:EST000190</code> → <code>D3FEND:OTAlarmMessage</code> (source text)<br><code>ESTM:EST000192</code> → <code>D3FEND:OTAlarmMessage</code> (source text) |
| flow | <code>industrial_operation = control</code> | — | <code>ATTACK:T1691</code> → <code>D3FEND:OTControlCommand</code> (source text)<br><code>ATTACK:T1691.001</code> → <code>D3FEND:OTControlCommand</code> (source text) |
| flow | <code>industrial_operation = diagnostics</code> | — | <code>ATTACK:T0878</code> → <code>D3FEND:OTDiagnosticsMessage</code> (published relation)<br><code>ATTACK:T1691.002</code> → <code>D3FEND:OTDiagnosticsMessage</code> (source text) |
| flow | <code>industrial_operation = process_data</code> | — | <code>ATTACK:T1691</code> → <code>D3FEND:OTProcessDataCommand</code> (source text)<br><code>ATTACK:T1691.002</code> → <code>D3FEND:OTProcessDataCommand</code> (source text) |

**Paths from the general flow** · [Interruption of data exchange](threats-loss-of-availability.md#interruption-of-data-exchange)

<a id="interruption-of-navigation-reference"></a>

### Interruption of navigation reference

An attacker may block, jam or flood the navigation reference.

**Stencil** · [Navigation reference](stencils-data-flow.md#f-exchange-navigation-reference)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>navigation_source = GNSS</code><br><code>medium = RF</code> if stated<br>UAV element | — | <code>A38:HW-J/GPS</code> → <code>D3FEND:GNSSSignal</code> (published relation) |
| flow | <code>navigation_source = GNSS</code><br><code>medium = RF</code> if stated<br>satellite element | — | <code>SPARTA:EX-0016.03</code> → <code>D3FEND:GNSSSignal</code> (published relation) |
| flow | <code>navigation_source = GNSS</code><br>satellite element | — | <code>AERO:SV-AV-2</code> → <code>D3FEND:GNSSSignal</code> (source text) |

<a id="interruption-of-session"></a>

### Interruption of session

An attacker may block, jam or flood the session.

**Stencil** · [Session](stencils-data-flow.md#f-exchange-session)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>session_kind = network</code> | — | <code>CAPEC:CAPEC-595</code> → <code>D3FEND:NetworkSession</code> (source text) |

**Paths from the general flow** · [Interruption of data exchange](threats-loss-of-availability.md#interruption-of-data-exchange)

<a id="interruption-of-vehicle-telemetry"></a>

### Interruption of vehicle telemetry

An attacker may block, jam or flood the vehicle telemetry.

**Stencil** · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>path = downlink</code><br><code>medium = RF</code> if stated<br><code>radio_network = wifi</code> if stated<br>UAV element | <code>management_frame_protection</code> | <code>A38:NL-D</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (published relation) |
| flow | <code>path = downlink</code><br><code>medium = RF</code> if stated<br>satellite element | — | <code>SPARTA:EX-0016.02</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (published list) |
| flow | <code>path = downlink</code><br>satellite element | — | <code>SPARTA:DE-0002</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (source text)<br><code>SPARTA:DE-0002.02</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (source text) |
| flow | <code>path = downlink</code><br><code>medium = RF</code> if stated<br><code>radio_network = cellular</code> if stated | — | <code>CAPEC:CAPEC-605</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (published relation) |
| flow | <code>path = downlink</code><br><code>medium = RF</code> if stated<br><code>radio_network = wifi</code> if stated | — | <code>CAPEC:CAPEC-604</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (published relation) |
| flow | <code>path = downlink</code><br><code>medium = RF</code> if stated | — | <code>CAPEC:CAPEC-599</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (published relation) |

**Paths from the general flow** · [Interruption of data exchange](threats-loss-of-availability.md#interruption-of-data-exchange)

## Data store

<a id="disruption-of-configuration"></a>

### Disruption of configuration

An attacker may delete or overwrite records in the configuration.

**Stencil** · [Configuration](stencils-data-store.md#s-data-storage-configuration)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>configuration_kind = cloud_metadata</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>ATTACK:T1578.003</code> → <code>D3FEND:CloudInstanceMetadata</code> (published relation) |
| target | <code>configuration_kind = operating_system_configuration</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>ATTACK:T1490</code> → <code>D3FEND:OperatingSystemConfiguration</code> (published relation) |

<a id="disruption-of-credential-storage"></a>

### Disruption of credential storage

An attacker may delete or overwrite records in the credential storage.

**Stencil** · [Credential storage](stencils-data-store.md#s-data-storage-credential-storage)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>credential_kind = digital_access_badge</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>CAPEC:CAPEC-400</code> → <code>D3FEND:DigitalAccessBadge</code> (source text) |

<a id="disruption-of-event-logs"></a>

### Disruption of event logs

An attacker may delete or overwrite records in the event logs.

**Stencil** · [Event logs](stencils-data-store.md#s-data-storage-event-logs)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>log_kind = command_history_log</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>ATTACK:T1690</code> → <code>D3FEND:CommandHistoryLog</code> (source text) |
| target | <code>log_kind = event_log</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>retention</code> | <code>SPARTA:DE-0010</code> → <code>D3FEND:EventLog</code> (published relation) |
| target | <code>log_kind = event_log</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>ATTACK:T1685.001</code> → <code>D3FEND:EventLog</code> (source text)<br><code>ATTACK:T1685.002</code> → <code>D3FEND:EventLog</code> (source text)<br><code>ATTACK:T1685.004</code> → <code>D3FEND:EventLog</code> (source text)<br><code>CAPEC:CAPEC-571</code> → <code>D3FEND:EventLog</code> (source text)<br><code>ESTM:EST000079</code> → <code>D3FEND:EventLog</code> (source text) |

<a id="disruption-of-file-and-volume-repository"></a>

### Disruption of file and volume repository

An attacker may delete or overwrite records in the file and volume repository.

**Stencil** · [File and volume repository](stencils-data-store.md#s-data-storage-repository)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>access_scope = network</code><br><code>storage_model = file_share</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>ATTACK:T1070.005</code> → <code>D3FEND:NetworkFileShareResource</code> (published relation) |
| target | <code>deployment = cloud</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>ATTACK:T1485.001</code> → <code>D3FEND:CloudStorage</code> (source text) |
| target | <code>representation = file</code><br><code>stored_content = shared_library</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>CAPEC:CAPEC-96</code> → <code>D3FEND:SharedLibraryFile</code> (source text) |
| target | <code>representation = file</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:EX-0010.01</code> → <code>D3FEND:File</code> (published relation)<br><code>SPARTA:EX-0010.02</code> → <code>D3FEND:File</code> (published relation) |
| target | <code>representation = file</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>ATTACK:T0809</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1070.004</code> → <code>D3FEND:File</code> (published relation)<br><code>ATTACK:T1471</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1485</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1486</code> → <code>D3FEND:File</code> (published relation)<br><code>ATTACK:T1662</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1679</code> → <code>D3FEND:File</code> (source text)<br><code>ESTM:EST000078</code> → <code>D3FEND:File</code> (source text)<br><code>NISTMTC:APP-28</code> → <code>D3FEND:File</code> (common object) |
| target | <code>representation = record</code><br><code>stored_content = dns</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>CAPEC:CAPEC-585</code> → <code>D3FEND:DNSRecord</code> (source text) |
| target | <code>snapshot_scope = volume</code><br><code>stored_content = snapshot</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>ATTACK:T1490</code> → <code>D3FEND:VolumeSnapshot</code> (source text) |
| target | <code>storage_medium = ram</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:EX-0007</code> → <code>D3FEND:RAM</code> (source text) |
| target | <code>storage_model = block_device</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>ATTACK:T1561.001</code> → <code>D3FEND:BlockDevice</code> (published relation) |
| target | <code>storage_model = partition</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>ATTACK:T1561.001</code> → <code>D3FEND:Partition</code> (published relation) |
| target | <code>storage_model = volume</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>ATTACK:T1561.001</code> → <code>D3FEND:Volume</code> (published relation) |
| target | <code>storage_tier = secondary</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>ATTACK:T1561</code> → <code>D3FEND:SecondaryStorage</code> (source text) |
| target | <code>stored_content = boot_sector</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>ATTACK:T1561.001</code> → <code>D3FEND:BootSector</code> (published relation)<br><code>ATTACK:T1561.002</code> → <code>D3FEND:BootSector</code> (published relation) |
| target | <code>stored_content = email</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>ATTACK:T1667</code> → <code>D3FEND:Email</code> (source text) |
| target | <code>stored_content = partition_table</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>ATTACK:T1561.001</code> → <code>D3FEND:PartitionTable</code> (published relation)<br><code>ATTACK:T1561.002</code> → <code>D3FEND:PartitionTable</code> (published relation) |

<a id="disruption-of-data-store"></a>

### Disruption of data store

An attacker may delete or overwrite records in the data store.

**Stencil** · [Generic store](stencils-data-store.md#s-data-storage)


**Paths from its functions or kinds** · [Disruption of configuration](threats-loss-of-availability.md#disruption-of-configuration), [Disruption of credential storage](threats-loss-of-availability.md#disruption-of-credential-storage), [Disruption of event logs](threats-loss-of-availability.md#disruption-of-event-logs), [Disruption of identity records](threats-loss-of-availability.md#disruption-of-identity-records), [Disruption of mission archive](threats-loss-of-availability.md#disruption-of-mission-archive), [Disruption of file and volume repository](threats-loss-of-availability.md#disruption-of-file-and-volume-repository)

<a id="disruption-of-identity-records"></a>

### Disruption of identity records

An attacker may delete or overwrite records in the identity records.

**Stencil** · [Identity records](stencils-data-store.md#s-data-storage-identity-records)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>account_type = user</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>ATTACK:T1531</code> → <code>D3FEND:UserAccount</code> (published relation)<br><code>ATTACK:T1640</code> → <code>D3FEND:UserAccount</code> (source text)<br><code>CAPEC:CAPEC-2</code> → <code>D3FEND:UserAccount</code> (source text) |

<a id="disruption-of-mission-archive"></a>

### Disruption of mission archive

An attacker may delete or overwrite records in the mission archive.

**Stencil** · [Mission archive](stencils-data-store.md#s-data-storage-mission-archive)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['delete', 'write']</code> | <code>flow.authorization</code> | <code>ATTACK:T1485</code> → <code>AEROGND:GF:Data Processing/Telemetry &amp; Mission Data Archival</code> (published list)<br><code>ATTACK:T1485</code> → <code>AEROGND:GF:Network Storage Services/Mission Storage Services (e.g., NAS/SAN)</code> (published list)<br><code>ATTACK:T1486</code> → <code>AEROGND:GF:Data Processing/Telemetry &amp; Mission Data Archival</code> (published list) |

## Process

<a id="disruption-of-access-management"></a>

### Disruption of access management

An attacker may stop, delay or exhaust access management.

**Stencil** · [Access management](stencils-process.md#p-access-management)


**Paths from its functions or kinds** · [Disruption of authentication](threats-loss-of-availability.md#disruption-of-authentication)

**Paths from the parts that it contains** · [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing), [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution), [Disruption of flight software execution](threats-loss-of-availability.md#disruption-of-flight-software-execution), [Disruption of operating system services](threats-loss-of-availability.md#disruption-of-operating-system-services), [Disruption of security event collection](threats-loss-of-availability.md#disruption-of-security-event-collection), [Disruption of intrusion detection](threats-loss-of-availability.md#disruption-of-intrusion-detection), [Disruption of timekeeping](threats-loss-of-availability.md#disruption-of-timekeeping), [Disruption of networking](threats-loss-of-availability.md#disruption-of-networking)

<a id="disruption-of-actuator-drive"></a>

### Disruption of actuator drive

An attacker may stop, delay or exhaust actuator drive.

**Stencil** · [Actuator drive](stencils-process.md#p-sensors-and-actuators-actuation)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br>flow = [Actuator command](stencils-data-flow.md#f-exchange-actuator-command) if stated<br>UAV element | <code>flow.signal_protection</code> | <code>A38:HW-J/A</code> → <code>A38:HW/Actuator</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Disruption of attitude determination and control](threats-loss-of-availability.md#disruption-of-attitude-determination-and-control)

<a id="disruption-of-antenna-coupling"></a>

### Disruption of antenna coupling

An attacker may stop, delay or exhaust antenna coupling.

**Stencil** · [Antenna coupling](stencils-process.md#p-communications-antenna-coupling)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPARTA:EX-0018.03</code> → <code>SPARTA:SD-0.0_1.0_1.0_15.0_1.0</code> (published list) |

<a id="disruption-of-application-execution"></a>

### Disruption of application execution

An attacker may stop, delay or exhaust application execution.

**Stencil** · [Application execution](stencils-process.md#p-computing-application-execution)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>application_kind = virtualization_software</code><br><code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPACESHIELD:T2053.007</code> → <code>D3FEND:VirtualizationSoftware</code> (source text) |
| target | <code>execution_role = service</code><br><code>flow.managed_resource = service_state</code> if stated<br><code>flow.operation = stop</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated | <code>flow.authorization</code> | <code>ATTACK:T1489</code> → <code>D3FEND:ServiceApplication</code> (published relation)<br><code>ATTACK:T1489</code> → <code>D3FEND:ServiceApplicationProcess</code> (published relation) |
| target | UAV element | <code>flow.rate_limiting</code> | <code>A38:SW-BD</code> → <code>A38:4.2.2</code> (published relation) |
| target | UAV element | — | <code>A38:GCS-FQA</code> → <code>D3FEND:Application</code> (published relation) |
| target | <code>boundary = True</code><br><code>crossing = in</code> | — | <code>CAPEC:CAPEC-221</code> → <code>D3FEND:Application</code> (source text) |
| target | Any instance | <code>input_validation</code><br><code>flow.rate_limiting</code> | <code>CAPEC:CAPEC-231</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-491</code> → <code>D3FEND:Application</code> (common object) |
| target | Any instance | <code>input_validation</code> | <code>CAPEC:CAPEC-197</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-229</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-230</code> → <code>D3FEND:Application</code> (source text) |
| target | Any instance | <code>flow.rate_limiting</code> | <code>ATTACK:T1499.003</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-25</code> → <code>D3FEND:Process</code> (source text) |
| target | Any instance | — | <code>ATTACK:T0820</code> → <code>D3FEND:Process</code> (published relation)<br><code>ATTACK:T1499.004</code> → <code>D3FEND:Application</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing)

**Also applies to** · [API Credential and Token Management](stencils-process.md#p-ground-station-as-a-service-api-credential-and-token-management), [Access enforcement](stencils-process.md#p-shared-access-control), [Active Defense Execution](stencils-process.md#p-ground-security-operations-center-active-defense-execution), [Adversary Deception Techniques](stencils-process.md#p-ground-security-operations-center-adversary-deception-techniques), [Anomaly Detection and Trend Analysis](stencils-process.md#p-mission-operations-center-anomaly-detection-and-trend-analysis), [Approach guidance](stencils-process.md#p-docking-approach-guidance), [Asset Resource Modeling](stencils-process.md#p-mission-operations-center-asset-resource-modeling), [Asset and Threat Telemetry Aggregation](stencils-process.md#p-ground-security-operations-center-asset-and-threat-telemetry-aggregation), [Asset inventory](stencils-process.md#p-computing-asset-inventory), [Attitude control](stencils-process.md#p-attitude-determination-and-control-attitude-control), [Attitude determination](stencils-process.md#p-attitude-determination-and-control-attitude-determination), [Audit Logging &amp; Centralized Log Management](stencils-process.md#p-mission-operations-center-audit-logging-centralized-log-management), [Authorization](stencils-process.md#p-access-management-authorization), [Auto-tracking](stencils-process.md#p-ground-station-auto-tracking), [Autonomous Recovery](stencils-process.md#p-command-and-data-handling-autonomous-recovery), [Autonomous command processing](stencils-process.md#p-shared-autonomous-command-processing), [Boot loading](stencils-process.md#p-computing-boot-loading), [Bootstrapping protocols](stencils-process.md#p-networking-bootstrapping-protocols), [Command &amp; Telemetry Dictionary Management](stencils-process.md#p-mission-operations-center-command-telemetry-dictionary-management), [Command Execution](stencils-process.md#p-command-and-data-handling-command-execution), [Command History Logging and Playback](stencils-process.md#p-mission-operations-center-command-history-logging-and-playback), [Command Sequencing](stencils-process.md#p-mission-operations-center-command-sequencing), [Command Uplink Gateway](stencils-process.md#p-ground-station-as-a-service-command-uplink-gateway), [Cybersecurity Operations](stencils-process.md#p-launch-integration-operations-cybersecurity-operations), [DHCP Service](stencils-process.md#p-computing-dhcp-service), [Data Analysis](stencils-process.md#p-launch-integration-operations-data-analysis), [Data Mux / Demux](stencils-process.md#p-ground-station-data-mux-demux), [Data acquisition](stencils-process.md#p-sensors-and-actuators-data-acquisition), [Database Service](stencils-process.md#p-computing-database-service), [Diagnostic Algorithms](stencils-process.md#p-command-and-data-handling-diagnostic-algorithms), [Directory Service](stencils-process.md#p-computing-directory-service), [Enterprise it integration](stencils-process.md#p-networking-enterprise-it-integration), [Ephemeris Management](stencils-process.md#p-mission-operations-center-ephemeris-management), [Error Handling](stencils-process.md#p-command-and-data-handling-error-handling), [Event Logging](stencils-process.md#p-command-and-data-handling-event-logging), [File Share Service](stencils-process.md#p-computing-file-share-service), [Flight System Safety](stencils-process.md#p-launch-integration-operations-flight-system-safety), [Ground payload commanding](stencils-process.md#p-mission-operations-center-payload-command-and-control), [Infrastructure as Code / Platform as Code](stencils-process.md#p-mission-operations-center-infrastructure-as-code-platform-as-code), [Integrity Check](stencils-process.md#p-cryptographic-processing-integrity-check), [Interactive commanding](stencils-process.md#p-mission-operations-center-real-time-commanding-interface), [Launch Visualization](stencils-process.md#p-launch-integration-operations-launch-visualization), [Launch control](stencils-process.md#p-launch-integration-operations-launch-control), [Mail Service](stencils-process.md#p-computing-mail-service), [Mail relay](stencils-process.md#p-networking-mail-relay), [Malware and Artifact Analysis](stencils-process.md#p-ground-security-operations-center-malware-and-artifact-analysis), [Maneuver execution](stencils-process.md#p-propulsion-maneuver-execution), [Mission Data Processing](stencils-process.md#p-mission-operations-center-mission-data-processing), [Mission partner integration](stencils-process.md#p-networking-mission-partner-integration), [Network reporting](stencils-process.md#p-networking-network-reporting), [Onboard data processing](stencils-process.md#p-command-and-data-handling-data-processing), [Onboard payload command processing](stencils-process.md#p-payload-payload-command-processing), [One-way forwarding](stencils-process.md#p-networking-one-way-forwarding), [Operator Console Management](stencils-process.md#p-mission-operations-center-operator-console-management), [Operator interface](stencils-process.md#p-computing-operator-interface), [Orbit Determination](stencils-process.md#p-mission-operations-center-orbit-determination), [Orbit Propagation/Pass Predictions](stencils-process.md#p-mission-operations-center-orbit-propagation-pass-predictions), [Out of band access control](stencils-process.md#p-networking-out-of-band-access-control), [Patch management](stencils-process.md#p-shared-patch-management), [Payload telemetry and command link](stencils-process.md#p-payload-payload-telemetry-tracking-and-command), [Perimeter enforcement](stencils-process.md#p-networking-perimeter-enforcement), [Planning](stencils-process.md#p-mission-operations-center-planning), [Position Determination](stencils-process.md#p-attitude-determination-and-control-position-determination), [Power management](stencils-process.md#p-electrical-power-power-management), [Power monitoring](stencils-process.md#p-electrical-power-power-monitoring), [Privilege Management](stencils-process.md#p-access-management-privilege-management), [Protocol handling](stencils-process.md#p-command-and-data-handling-protocol-handling), [Protocol stack management](stencils-process.md#p-networking-protocol-stack-management), [Proxy forwarding](stencils-process.md#p-networking-proxy-forwarding), [Ranging / Doppler Measure](stencils-process.md#p-ground-station-ranging-doppler-measure), [Rate Checkers](stencils-process.md#p-mission-operations-center-rate-checkers), [Redundancy Analysis](stencils-process.md#p-command-and-data-handling-redundancy-analysis), [Remote Access Security &amp; Session Management](stencils-process.md#p-mission-operations-center-remote-access-security-session-management), [Resource Estimation/Modeling and Allocation](stencils-process.md#p-mission-operations-center-resource-estimation-modeling-and-allocation), [Routing and traffic integrity](stencils-process.md#p-networking-routing-and-traffic-integrity), [SOC Automation &amp; Orchestration](stencils-process.md#p-ground-security-operations-center-soc-automation-orchestration), [Safe Mode](stencils-process.md#p-command-and-data-handling-safe-mode), [Scheduling](stencils-process.md#p-mission-operations-center-scheduling), [Secure Boot and Firmware Verification](stencils-process.md#p-cryptographic-processing-secure-boot-and-firmware-verification), [Secure Configuration Management](stencils-process.md#p-mission-operations-center-secure-configuration-management), [Secure Key Exchange/Key Management](stencils-process.md#p-cryptographic-processing-secure-key-exchange-key-management), [Secure Over-the-Air Update](stencils-process.md#p-command-and-data-handling-secure-over-the-air-update), [Sensor Data Analytics](stencils-process.md#p-command-and-data-handling-sensor-data-analytics), [Sensor Fusion](stencils-process.md#p-attitude-determination-and-control-sensor-fusion), [Software Monitoring](stencils-process.md#p-command-and-data-handling-software-monitoring), [Spacecraft Performance Monitoring](stencils-process.md#p-mission-operations-center-spacecraft-performance-monitoring), [Task scheduling](stencils-process.md#p-computing-task-scheduling), [Telemetry Downlink Gateway](stencils-process.md#p-ground-station-as-a-service-telemetry-downlink-gateway), [Telemetry Ingestion and Decoding](stencils-process.md#p-mission-operations-center-telemetry-ingestion-and-decoding), [Telemetry Trending and Visualization](stencils-process.md#p-mission-operations-center-telemetry-trending-and-visualization), [Telemetry and Commanding Relay](stencils-process.md#p-launch-integration-operations-telemetry-and-commanding-relay), [Test Management](stencils-process.md#p-launch-integration-operations-test-management), [Threat Intelligence Correlation](stencils-process.md#p-ground-security-operations-center-threat-intelligence-correlation), [Time Synchronization Services](stencils-process.md#p-mission-operations-center-time-synchronization-services), [Time distribution management](stencils-process.md#p-networking-time-distribution-management), [Vehicle health monitoring](stencils-process.md#p-command-and-data-handling-health-monitoring-health-and-safety), [Vulnerability Risk Management](stencils-process.md#p-ground-security-operations-center-vulnerability-risk-management), [Wireless access](stencils-process.md#p-networking-wireless-access)

<a id="disruption-of-attitude-determination-and-control"></a>

### Disruption of attitude determination and control

An attacker may stop, delay or exhaust attitude determination and control.

**Stencil** · [Attitude determination and control](stencils-process.md#p-attitude-determination-and-control)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | satellite element | — | <code>AERO:SV-MA-3</code> → <code>SPARTA:SD-0.0_1.0_9.0</code> (source text) |

**Paths from its functions or kinds** · [Disruption of actuator drive](threats-loss-of-availability.md#disruption-of-actuator-drive), [Disruption of timekeeping](threats-loss-of-availability.md#disruption-of-timekeeping)

**Also applies to** · [Attitude control](stencils-process.md#p-attitude-determination-and-control-attitude-control), [Attitude determination](stencils-process.md#p-attitude-determination-and-control-attitude-determination), [Position Determination](stencils-process.md#p-attitude-determination-and-control-position-determination), [Sensor Fusion](stencils-process.md#p-attitude-determination-and-control-sensor-fusion), [Thrust actuation](stencils-process.md#p-propulsion-thrust-actuation)

<a id="disruption-of-authentication"></a>

### Disruption of authentication

An attacker may stop, delay or exhaust authentication.

**Stencil** · [Authentication](stencils-process.md#p-shared-authentication)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | <code>flow.rate_limiting</code> | <code>CAPEC:CAPEC-2</code> → <code>D3FEND:AuthenticationService</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Disruption of cryptographic processing](threats-loss-of-availability.md#disruption-of-cryptographic-processing)

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-command-acceptance"></a>

### Disruption of command acceptance

An attacker may stop, delay or exhaust command acceptance.

**Stencil** · [Command acceptance](stencils-process.md#p-command-and-data-handling-receiving-commands)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | satellite element | <code>flow.rate_limiting</code> | <code>SPARTA:EX-0013</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text)<br><code>SPARTA:EX-0013.01</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text) |
| target | satellite element | — | <code>SPACESHIELD:T2026</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text)<br><code>SPACESHIELD:T2027</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (source text)<br><code>SPARTA:EX-0016.01</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Disruption of command and data handling](threats-loss-of-availability.md#disruption-of-command-and-data-handling), [Disruption of payload](threats-loss-of-availability.md#disruption-of-payload)

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-command-and-data-handling"></a>

### Disruption of command and data handling

An attacker may stop, delay or exhaust command and data handling.

**Stencil** · [Command and data handling](stencils-process.md#p-command-and-data-handling)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | satellite element | <code>flow.rate_limiting</code> | <code>SPACESHIELD:T2053</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (source text)<br><code>SPARTA:IMP-0013</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (source text) |
| target | satellite element | — | <code>AERO:SV-AV-3</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (source text)<br><code>SPACESHIELD:T2053.003</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (source text) |

**Paths from its functions or kinds** · [Disruption of command acceptance](threats-loss-of-availability.md#disruption-of-command-acceptance), [Disruption of fault detection and recovery](threats-loss-of-availability.md#disruption-of-fault-detection-and-recovery), [Disruption of intrusion detection](threats-loss-of-availability.md#disruption-of-intrusion-detection), [Disruption of telemetry collection](threats-loss-of-availability.md#disruption-of-telemetry-collection), [Disruption of timekeeping](threats-loss-of-availability.md#disruption-of-timekeeping)

**Paths from the parts that it contains** · [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing), [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution), [Disruption of flight software execution](threats-loss-of-availability.md#disruption-of-flight-software-execution), [Disruption of operating system services](threats-loss-of-availability.md#disruption-of-operating-system-services), [Disruption of security event collection](threats-loss-of-availability.md#disruption-of-security-event-collection), [Disruption of antenna coupling](threats-loss-of-availability.md#disruption-of-antenna-coupling), [Disruption of identification broadcast processing](threats-loss-of-availability.md#disruption-of-identification-broadcast-processing), [Disruption of transmission and reception](threats-loss-of-availability.md#disruption-of-transmission-and-reception), [Disruption of networking](threats-loss-of-availability.md#disruption-of-networking), [Disruption of authentication](threats-loss-of-availability.md#disruption-of-authentication)

**Also applies to** · [Autonomous Recovery](stencils-process.md#p-command-and-data-handling-autonomous-recovery), [Autonomous command processing](stencils-process.md#p-shared-autonomous-command-processing), [Command Execution](stencils-process.md#p-command-and-data-handling-command-execution), [Diagnostic Algorithms](stencils-process.md#p-command-and-data-handling-diagnostic-algorithms), [Error Handling](stencils-process.md#p-command-and-data-handling-error-handling), [Event Logging](stencils-process.md#p-command-and-data-handling-event-logging), [Onboard data processing](stencils-process.md#p-command-and-data-handling-data-processing), [Protocol handling](stencils-process.md#p-command-and-data-handling-protocol-handling), [Redundancy Analysis](stencils-process.md#p-command-and-data-handling-redundancy-analysis), [Safe Mode](stencils-process.md#p-command-and-data-handling-safe-mode), [Secure Over-the-Air Update](stencils-process.md#p-command-and-data-handling-secure-over-the-air-update), [Sensor Data Analytics](stencils-process.md#p-command-and-data-handling-sensor-data-analytics), [Software Monitoring](stencils-process.md#p-command-and-data-handling-software-monitoring), [Vehicle health monitoring](stencils-process.md#p-command-and-data-handling-health-monitoring-health-and-safety)

<a id="disruption-of-communications"></a>

### Disruption of communications

An attacker may stop, delay or exhaust communications.

**Stencil** · [Communications](stencils-process.md#p-communications)


**Paths from its functions or kinds** · [Disruption of antenna coupling](threats-loss-of-availability.md#disruption-of-antenna-coupling), [Disruption of identification broadcast processing](threats-loss-of-availability.md#disruption-of-identification-broadcast-processing), [Disruption of transmission and reception](threats-loss-of-availability.md#disruption-of-transmission-and-reception)

**Paths from the parts that it contains** · [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing), [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution), [Disruption of flight software execution](threats-loss-of-availability.md#disruption-of-flight-software-execution), [Disruption of operating system services](threats-loss-of-availability.md#disruption-of-operating-system-services), [Disruption of security event collection](threats-loss-of-availability.md#disruption-of-security-event-collection), [Disruption of intrusion detection](threats-loss-of-availability.md#disruption-of-intrusion-detection), [Disruption of timekeeping](threats-loss-of-availability.md#disruption-of-timekeeping), [Disruption of networking](threats-loss-of-availability.md#disruption-of-networking), [Disruption of cryptographic processing](threats-loss-of-availability.md#disruption-of-cryptographic-processing), [Disruption of encryption and decryption](threats-loss-of-availability.md#disruption-of-encryption-and-decryption), [Disruption of authentication](threats-loss-of-availability.md#disruption-of-authentication), [Disruption of command acceptance](threats-loss-of-availability.md#disruption-of-command-acceptance)

<a id="disruption-of-computing"></a>

### Disruption of computing

An attacker may stop, delay or exhaust computing.

**Stencil** · [Computing](stencils-process.md#p-computing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>compute_role = host</code><br><code>workload = jump</code> | — | <code>ATTACK:T0820</code> → <code>ATTACK:A0012</code> (published relation)<br><code>ATTACK:T0881</code> → <code>ATTACK:A0012</code> (published relation)<br><code>ATTACK:T1695</code> → <code>ATTACK:A0012</code> (published relation)<br><code>ATTACK:T1695.001</code> → <code>ATTACK:A0012</code> (published relation)<br><code>ATTACK:T1695.002</code> → <code>ATTACK:A0012</code> (published relation)<br><code>ATTACK:T1695.003</code> → <code>ATTACK:A0012</code> (published relation) |
| target | <code>compute_role = host</code><br><code>deployment = vehicle</code> if stated<br><code>power_source = battery</code> if stated<br><code>flow.managed_resource = scheduled_workload</code> if stated<br><code>flow.operation = schedule</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>UAV element | <code>workload_limit</code><br><code>flow.authorization</code> | <code>A38:SW-BD</code> → <code>D3FEND:Host</code> (published relation) |
| target | <code>compute_role = host</code> | <code>flow.authorization</code> | <code>ATTACK:T1578.003</code> → <code>D3FEND:Host</code> (published relation) |
| target | <code>compute_role = host</code> | — | <code>ATTACK:T0816</code> → <code>D3FEND:Host</code> (published relation)<br><code>ATTACK:T1489</code> → <code>D3FEND:Host</code> (published relation) |
| target | <code>compute_role = server</code><br><code>server_role = application</code> | — | <code>ATTACK:T0820</code> → <code>ATTACK:A0008</code> (published relation)<br><code>ATTACK:T0881</code> → <code>ATTACK:A0008</code> (published relation)<br><code>ATTACK:T1695</code> → <code>ATTACK:A0008</code> (published relation)<br><code>ATTACK:T1695.002</code> → <code>ATTACK:A0008</code> (published relation)<br><code>ATTACK:T1695.003</code> → <code>ATTACK:A0008</code> (published relation) |
| target | <code>compute_role = server</code><br><code>server_role = control</code> | — | <code>ATTACK:T0820</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T0881</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T1691</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T1691.001</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T1691.002</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T1695</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T1695.001</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T1695.002</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T1695.003</code> → <code>ATTACK:A0007</code> (published relation) |
| target | <code>compute_role = server</code><br>UAV element | <code>workload_limit</code> | <code>NASA-UAM:III.D</code> → <code>D3FEND:Server</code> (source text) |
| target | <code>compute_role = server</code> | <code>workload_limit</code> | <code>ATTACK:T1498.002</code> → <code>D3FEND:Server</code> (source text)<br><code>ATTACK:T1499</code> → <code>D3FEND:Server</code> (source text)<br><code>ATTACK:T1499.002</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-125</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-469</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-482</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-486</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-487</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-488</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-489</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-490</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-528</code> → <code>D3FEND:Server</code> (source text) |
| target | <code>compute_role = server</code> | — | <code>ATTACK:T1496</code> → <code>D3FEND:Server</code> (source text)<br><code>ATTACK:T1496.001</code> → <code>D3FEND:Server</code> (common object)<br><code>ATTACK:T1496.003</code> → <code>D3FEND:Server</code> (common object)<br><code>ATTACK:T1496.004</code> → <code>D3FEND:Server</code> (common object)<br><code>CAPEC:CAPEC-130</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-131</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-147</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-227</code> → <code>D3FEND:Server</code> (source text)<br><code>CAPEC:CAPEC-492</code> → <code>D3FEND:Server</code> (common object)<br><code>CAPEC:CAPEC-493</code> → <code>D3FEND:Server</code> (common object)<br><code>CAPEC:CAPEC-495</code> → <code>D3FEND:Server</code> (common object)<br><code>CAPEC:CAPEC-496</code> → <code>D3FEND:Server</code> (common object) |
| target | <code>compute_role = workstation</code> | — | <code>ATTACK:T0820</code> → <code>ATTACK:A0001</code> (published relation)<br><code>ATTACK:T0881</code> → <code>ATTACK:A0001</code> (published relation)<br><code>ATTACK:T1695</code> → <code>ATTACK:A0001</code> (published relation)<br><code>ATTACK:T1695.001</code> → <code>ATTACK:A0001</code> (published relation)<br><code>ATTACK:T1695.002</code> → <code>ATTACK:A0001</code> (published relation)<br><code>ATTACK:T1695.003</code> → <code>ATTACK:A0001</code> (published relation) |
| target | <code>deployment = vehicle</code><br><code>power_source = battery</code> if stated<br><code>flow.managed_resource = scheduled_workload</code> if stated<br><code>flow.operation = schedule</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>UAV element | <code>workload_limit</code><br><code>flow.authorization</code> | <code>A38:SW-BD</code> → <code>D3FEND:VehicleComputer</code> (published relation) |
| target | <code>form_factor = embedded</code><br><code>sector = ot</code> | — | <code>ATTACK:T0816</code> → <code>D3FEND:OTEmbeddedComputer</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>AERO:SV-AV-7</code> → <code>D3FEND:HardwareDevice</code> (source text) |
| target | Any instance | <code>workload_limit</code> | <code>ATTACK:T1642</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>ESTM:EST000194</code> → <code>D3FEND:ComputerPlatform</code> (source text) |
| target | Any instance | — | <code>ATTACK:T0826</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>ATTACK:T0828</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>ATTACK:T1629.002</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>CAPEC:CAPEC-547</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-624</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-625</code> → <code>D3FEND:HardwareDevice</code> (common object)<br><code>ESTM:EST000068</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>ESTM:EST000095</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>ESTM:EST000195</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>NISTMTC:APP-22</code> → <code>D3FEND:ComputerPlatform</code> (common object) |

**Paths from its functions or kinds** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution), [Disruption of flight software execution](threats-loss-of-availability.md#disruption-of-flight-software-execution), [Disruption of operating system services](threats-loss-of-availability.md#disruption-of-operating-system-services), [Disruption of security event collection](threats-loss-of-availability.md#disruption-of-security-event-collection), [Disruption of intrusion detection](threats-loss-of-availability.md#disruption-of-intrusion-detection), [Disruption of timekeeping](threats-loss-of-availability.md#disruption-of-timekeeping)

**Paths from the parts that it contains** · [Disruption of networking](threats-loss-of-availability.md#disruption-of-networking), [Disruption of authentication](threats-loss-of-availability.md#disruption-of-authentication)

**Also applies to** · [Asset inventory](stencils-process.md#p-computing-asset-inventory), [Boot loading](stencils-process.md#p-computing-boot-loading), [DHCP Service](stencils-process.md#p-computing-dhcp-service), [Database Service](stencils-process.md#p-computing-database-service), [Directory Service](stencils-process.md#p-computing-directory-service), [File Share Service](stencils-process.md#p-computing-file-share-service), [Mail Service](stencils-process.md#p-computing-mail-service), [Operator interface](stencils-process.md#p-computing-operator-interface), [Task scheduling](stencils-process.md#p-computing-task-scheduling)

<a id="disruption-of-control-law-execution"></a>

### Disruption of control law execution

An attacker may stop, delay or exhaust control law execution.

**Stencil** · [Control law execution](stencils-process.md#p-industrial-control-control-logic)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>flow.industrial_operation = control</code> if stated<br>flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) if stated | <code>recovery_path</code><br><code>flow.rate_limiting</code> | <code>ATTACK:T0813</code> → <code>D3FEND:OTControlLogicProcess</code> (published relation) |
| target | Any instance | <code>flow.rate_limiting</code> | <code>ATTACK:T0814</code> → <code>D3FEND:OTControlLogicProcess</code> (published relation) |

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-cryptographic-processing"></a>

### Disruption of cryptographic processing

An attacker may stop, delay or exhaust cryptographic processing.

**Stencil** · [Cryptographic processing](stencils-process.md#p-cryptographic-processing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPARTA:EX-0006</code> → <code>SPARTA:SD-0.0_1.0_2.0</code> (source text) |

**Paths from its functions or kinds** · [Disruption of encryption and decryption](threats-loss-of-availability.md#disruption-of-encryption-and-decryption), [Disruption of authentication](threats-loss-of-availability.md#disruption-of-authentication)

**Paths from the parts that it contains** · [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing), [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution), [Disruption of flight software execution](threats-loss-of-availability.md#disruption-of-flight-software-execution), [Disruption of operating system services](threats-loss-of-availability.md#disruption-of-operating-system-services), [Disruption of security event collection](threats-loss-of-availability.md#disruption-of-security-event-collection), [Disruption of intrusion detection](threats-loss-of-availability.md#disruption-of-intrusion-detection), [Disruption of timekeeping](threats-loss-of-availability.md#disruption-of-timekeeping)

**Also applies to** · [Integrity Check](stencils-process.md#p-cryptographic-processing-integrity-check), [Secure Boot and Firmware Verification](stencils-process.md#p-cryptographic-processing-secure-boot-and-firmware-verification), [Secure Key Exchange/Key Management](stencils-process.md#p-cryptographic-processing-secure-key-exchange-key-management)

<a id="disruption-of-data-distribution-services"></a>

### Disruption of data distribution services

An attacker may stop, delay or exhaust data distribution services.

**Stencil** · [Data Distribution Services](stencils-process.md#p-mission-operations-center-data-distribution-services)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.rate_limiting</code> | <code>ATTACK:T1499</code> → <code>AEROGND:GF:Data Processing/Data Distribution Services</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Disruption of mission operations center](threats-loss-of-availability.md#disruption-of-mission-operations-center)

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-electrical-power"></a>

### Disruption of electrical power

An attacker may stop, delay or exhaust electrical power.

**Stencil** · [Electrical power](stencils-process.md#p-electrical-power)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | satellite element | <code>flow.rate_limiting</code> | <code>SPACESHIELD:T2053</code> → <code>SPARTA:SD-0.0_1.0_4.0</code> (source text) |
| target | satellite element | — | <code>AERO:SV-MA-8</code> → <code>SPARTA:SD-0.0_1.0_4.0</code> (source text)<br><code>SPACESHIELD:T2053.004</code> → <code>SPARTA:SD-0.0_1.0_4.0</code> (source text) |

**Paths from its functions or kinds** · [Disruption of fault detection and recovery](threats-loss-of-availability.md#disruption-of-fault-detection-and-recovery)

**Also applies to** · [Power distribution](stencils-process.md#p-electrical-power-power-distribution), [Power management](stencils-process.md#p-electrical-power-power-management), [Power monitoring](stencils-process.md#p-electrical-power-power-monitoring), [Power regulation](stencils-process.md#p-electrical-power-power-regulation)

<a id="disruption-of-encryption-and-decryption"></a>

### Disruption of encryption and decryption

An attacker may stop, delay or exhaust encryption and decryption.

**Stencil** · [Encryption and decryption](stencils-process.md#p-cryptographic-processing-encryption)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br><code>protection_scope = command_telemetry</code> | — | <code>ATTACK:T1600.002</code> → <code>AEROGND:GF:Launch Security Services/Cryptographic Services</code> (published list) |
| target | <code>deployment = ground</code><br><code>protection_scope = customer_link</code> | — | <code>ATTACK:T1600.002</code> → <code>AEROGND:GF:Encryption &amp; Network Security/GaaS Link Encryption</code> (published list) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPARTA:EX-0006</code> → <code>SPARTA:SD-0.0_1.0_2.0_1.0</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Disruption of cryptographic processing](threats-loss-of-availability.md#disruption-of-cryptographic-processing), [Disruption of ground station service](threats-loss-of-availability.md#disruption-of-ground-station-service), [Disruption of launch integration &amp; operations](threats-loss-of-availability.md#disruption-of-launch-integration-operations), [Disruption of mission operations center](threats-loss-of-availability.md#disruption-of-mission-operations-center), [Disruption of networking](threats-loss-of-availability.md#disruption-of-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-fault-detection-and-recovery"></a>

### Disruption of fault detection and recovery

An attacker may stop, delay or exhaust fault detection and recovery.

**Stencil** · [Fault detection and recovery](stencils-process.md#p-shared-fault-detection-and-recovery)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>AERO:SV-AV-3</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Disruption of command and data handling](threats-loss-of-availability.md#disruption-of-command-and-data-handling), [Disruption of electrical power](threats-loss-of-availability.md#disruption-of-electrical-power)

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-field-input-and-output"></a>

### Disruption of field input and output

An attacker may stop, delay or exhaust field input and output.

**Stencil** · [Field input and output](stencils-process.md#p-industrial-control-field-input-and-output)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | — | <code>ATTACK:T1691</code> → <code>ATTACK:A0013</code> (published relation)<br><code>ATTACK:T1691.001</code> → <code>ATTACK:A0013</code> (published relation)<br><code>ATTACK:T1691.002</code> → <code>ATTACK:A0013</code> (published relation)<br><code>ATTACK:T1695</code> → <code>ATTACK:A0013</code> (published relation)<br><code>ATTACK:T1695.001</code> → <code>ATTACK:A0013</code> (published relation)<br><code>ATTACK:T1695.002</code> → <code>ATTACK:A0013</code> (published relation)<br><code>ATTACK:T1695.003</code> → <code>ATTACK:A0013</code> (published relation) |

<a id="disruption-of-flight-software-execution"></a>

### Disruption of flight software execution

An attacker may stop, delay or exhaust flight software execution.

**Stencil** · [Flight software execution](stencils-process.md#p-computing-flight-software-execution)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | UAV element | <code>input_validation</code><br><code>flow.rate_limiting</code> | <code>A38:NL-F</code> → <code>D3FEND:FlightSoftware</code> (published relation)<br><code>A38:NL-F</code> → <code>SPARTA:SD-0.0_1.0_1.0_2.0</code> (published relation) |
| target | satellite element | — | <code>AERO:SV-MA-3</code> → <code>D3FEND:FlightSoftware</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing)

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-gnss-reception"></a>

### Disruption of GNSS reception

An attacker may stop, delay or exhaust GNSS reception.

**Stencil** · [GNSS reception](stencils-process.md#p-sensors-and-actuators-position-reception)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>navigation_source = GNSS</code><br>satellite element | — | <code>SPARTA:EX-0016.03</code> → <code>SPARTA:SD-0.0_1.0_9.0_1.0_1.0</code> (published list) |

<a id="disruption-of-gateway"></a>

### Disruption of gateway

An attacker may stop, delay or exhaust gateway.

**Stencil** · [Gateway](stencils-process.md#p-networking-gateway)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | — | <code>ATTACK:T0820</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T0881</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T1691.002</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T1695</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T1695.001</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T1695.002</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T1695.003</code> → <code>ATTACK:A0009</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Disruption of networking](threats-loss-of-availability.md#disruption-of-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-ground-security-operations-center"></a>

### Disruption of ground security operations center

An attacker may stop, delay or exhaust ground security operations center.

**Stencil** · [Ground Security Operations Center](stencils-process.md#p-ground-security-operations-center)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.rate_limiting</code> | <code>ATTACK:T1499</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (published list) |
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1489</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (published list) |

**Paths from its functions or kinds** · [Disruption of intrusion detection](threats-loss-of-availability.md#disruption-of-intrusion-detection)

**Paths from the parts that it contains** · [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing), [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution), [Disruption of flight software execution](threats-loss-of-availability.md#disruption-of-flight-software-execution), [Disruption of operating system services](threats-loss-of-availability.md#disruption-of-operating-system-services), [Disruption of security event collection](threats-loss-of-availability.md#disruption-of-security-event-collection), [Disruption of networking](threats-loss-of-availability.md#disruption-of-networking), [Disruption of encryption and decryption](threats-loss-of-availability.md#disruption-of-encryption-and-decryption), [Disruption of authentication](threats-loss-of-availability.md#disruption-of-authentication)

**Also applies to** · [Active Defense Execution](stencils-process.md#p-ground-security-operations-center-active-defense-execution), [Adversary Deception Techniques](stencils-process.md#p-ground-security-operations-center-adversary-deception-techniques), [Asset and Threat Telemetry Aggregation](stencils-process.md#p-ground-security-operations-center-asset-and-threat-telemetry-aggregation), [Cyber Incident Coordination](stencils-process.md#p-ground-security-operations-center-cyber-incident-coordination), [Malware and Artifact Analysis](stencils-process.md#p-ground-security-operations-center-malware-and-artifact-analysis), [Red Team Integration &amp; Adversary Emulation](stencils-process.md#p-ground-security-operations-center-red-team-integration-adversary-emulation), [SOC Automation &amp; Orchestration](stencils-process.md#p-ground-security-operations-center-soc-automation-orchestration), [Threat Intelligence Correlation](stencils-process.md#p-ground-security-operations-center-threat-intelligence-correlation), [Vulnerability Risk Management](stencils-process.md#p-ground-security-operations-center-vulnerability-risk-management)

<a id="disruption-of-ground-station"></a>

### Disruption of ground station

An attacker may stop, delay or exhaust ground station.

**Stencil** · [Ground Station](stencils-process.md#p-ground-station)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.rate_limiting</code> | <code>ATTACK:T1498</code> → <code>AEROGND:GA:Ground Station</code> (published list)<br><code>ATTACK:T1499</code> → <code>AEROGND:GA:Ground Station</code> (published list) |
| target | <code>deployment = ground</code> | — | <code>ATTACK:T0829</code> → <code>AEROGND:GA:Ground Station</code> (published list)<br><code>ATTACK:T1489</code> → <code>AEROGND:GA:Ground Station</code> (published list)<br><code>SPACESHIELD:T1489.001</code> → <code>AEROGND:GA:Ground Station</code> (source text)<br><code>SPARTA:DE-0002.01</code> → <code>AEROGND:GA:Ground Station</code> (source text)<br><code>SPARTA:DE-0009.05</code> → <code>AEROGND:GA:Ground Station</code> (source text) |

**Paths from the parts that it contains** · [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing), [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution), [Disruption of flight software execution](threats-loss-of-availability.md#disruption-of-flight-software-execution), [Disruption of operating system services](threats-loss-of-availability.md#disruption-of-operating-system-services), [Disruption of security event collection](threats-loss-of-availability.md#disruption-of-security-event-collection), [Disruption of intrusion detection](threats-loss-of-availability.md#disruption-of-intrusion-detection), [Disruption of networking](threats-loss-of-availability.md#disruption-of-networking), [Disruption of encryption and decryption](threats-loss-of-availability.md#disruption-of-encryption-and-decryption), [Disruption of authentication](threats-loss-of-availability.md#disruption-of-authentication), [Disruption of transmission and reception](threats-loss-of-availability.md#disruption-of-transmission-and-reception)

**Also applies to** · [Air to Cable](stencils-process.md#p-ground-station-air-to-cable), [Amplification](stencils-process.md#p-ground-station-amplification), [Antenna position feedback](stencils-process.md#p-ground-station-antenna-position-feedback), [Anti-jamming Systems](stencils-process.md#p-ground-station-anti-jamming-systems), [Auto-tracking](stencils-process.md#p-ground-station-auto-tracking), [Beam Pattern Calibration](stencils-process.md#p-ground-station-beam-pattern-calibration), [Data Mux / Demux](stencils-process.md#p-ground-station-data-mux-demux), [Frequency Conversion](stencils-process.md#p-ground-station-frequency-conversion), [Polarization Handling](stencils-process.md#p-ground-station-polarization-handling), [Ranging / Doppler Measure](stencils-process.md#p-ground-station-ranging-doppler-measure), [Servo-driving](stencils-process.md#p-ground-station-servo-driving), [Signal Processing &amp; Analog to Digital Conversion](stencils-process.md#p-ground-station-signal-processing-analog-to-digital-conversion)

<a id="disruption-of-ground-control"></a>

### Disruption of ground control

An attacker may stop, delay or exhaust ground control.

**Stencil** · [Ground control](stencils-process.md#p-ground-control)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br><code>flow.path = uplink</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) if stated | <code>recovery_path</code> | <code>A38:GCS-FQA</code> → <code>A38:4.2.3</code> (published relation) |

**Paths from the parts that it contains** · [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing), [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution), [Disruption of flight software execution](threats-loss-of-availability.md#disruption-of-flight-software-execution), [Disruption of operating system services](threats-loss-of-availability.md#disruption-of-operating-system-services), [Disruption of security event collection](threats-loss-of-availability.md#disruption-of-security-event-collection), [Disruption of intrusion detection](threats-loss-of-availability.md#disruption-of-intrusion-detection), [Disruption of networking](threats-loss-of-availability.md#disruption-of-networking), [Disruption of encryption and decryption](threats-loss-of-availability.md#disruption-of-encryption-and-decryption), [Disruption of authentication](threats-loss-of-availability.md#disruption-of-authentication), [Disruption of transmission and reception](threats-loss-of-availability.md#disruption-of-transmission-and-reception)

**Also applies to** · [Interactive commanding](stencils-process.md#p-mission-operations-center-real-time-commanding-interface)

<a id="disruption-of-ground-station-service"></a>

### Disruption of ground station service

An attacker may stop, delay or exhaust ground station service.

**Stencil** · [Ground station service](stencils-process.md#p-ground-station-as-a-service)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.rate_limiting</code> | <code>ATTACK:T1499</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (published list) |

**Paths from its functions or kinds** · [Disruption of encryption and decryption](threats-loss-of-availability.md#disruption-of-encryption-and-decryption), [Disruption of scheduling API access](threats-loss-of-availability.md#disruption-of-scheduling-api-access)

**Paths from the parts that it contains** · [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing), [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution), [Disruption of flight software execution](threats-loss-of-availability.md#disruption-of-flight-software-execution), [Disruption of operating system services](threats-loss-of-availability.md#disruption-of-operating-system-services), [Disruption of security event collection](threats-loss-of-availability.md#disruption-of-security-event-collection), [Disruption of intrusion detection](threats-loss-of-availability.md#disruption-of-intrusion-detection), [Disruption of networking](threats-loss-of-availability.md#disruption-of-networking), [Disruption of authentication](threats-loss-of-availability.md#disruption-of-authentication), [Disruption of transmission and reception](threats-loss-of-availability.md#disruption-of-transmission-and-reception)

**Also applies to** · [API Credential and Token Management](stencils-process.md#p-ground-station-as-a-service-api-credential-and-token-management), [Command Uplink Gateway](stencils-process.md#p-ground-station-as-a-service-command-uplink-gateway), [Telemetry Downlink Gateway](stencils-process.md#p-ground-station-as-a-service-telemetry-downlink-gateway)

<a id="disruption-of-human-machine-interface"></a>

### Disruption of human machine interface

An attacker may stop, delay or exhaust human machine interface.

**Stencil** · [Human machine interface](stencils-process.md#p-industrial-control-human-machine-interface)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | — | <code>ATTACK:T0815</code> → <code>ATTACK:A0002</code> (source text)<br><code>ATTACK:T0820</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T0829</code> → <code>ATTACK:A0002</code> (source text)<br><code>ATTACK:T0881</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1691</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1691.001</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1691.002</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1695</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1695.001</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1695.002</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1695.003</code> → <code>ATTACK:A0002</code> (published relation) |

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-ip-address-and-dns-management"></a>

### Disruption of IP address and DNS management

An attacker may stop, delay or exhaust IP address and DNS management.

**Stencil** · [IP address and DNS management](stencils-process.md#p-networking-ips-and-dns)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.rate_limiting</code> | <code>ATTACK:T1498</code> → <code>AEROGND:GF:IP Address &amp; Name Services/IPs and DNS</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Disruption of networking](threats-loss-of-availability.md#disruption-of-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-identification-broadcast-processing"></a>

### Disruption of identification broadcast processing

An attacker may stop, delay or exhaust identification broadcast processing.

**Stencil** · [Identification broadcast processing](stencils-process.md#p-communications-identification-broadcast)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>flow_attrs.link_medium = wireless</code><br><code>deployment = vehicle</code> if stated<br><code>transceiver_role = bidirectional or receive</code> if stated<br><code>flow.broadcast_type = ads_b</code> if stated<br><code>flow.medium = RF</code> if stated<br>flow = [Identification broadcast](stencils-data-flow.md#f-exchange-identification-broadcast) if stated<br>UAV element | — | <code>A38:HW-J/ADSB-ID</code> → <code>A38:HW/ADS-B, Remote ID</code> (published relation) |

<a id="disruption-of-industrial-control"></a>

### Disruption of industrial control

An attacker may stop, delay or exhaust industrial control.

**Stencil** · [Industrial control](stencils-process.md#p-industrial-control)


**Paths from its functions or kinds** · [Disruption of control law execution](threats-loss-of-availability.md#disruption-of-control-law-execution), [Disruption of field input and output](threats-loss-of-availability.md#disruption-of-field-input-and-output), [Disruption of human machine interface](threats-loss-of-availability.md#disruption-of-human-machine-interface), [Disruption of industrial controller operation](threats-loss-of-availability.md#disruption-of-industrial-controller-operation)

**Paths from the parts that it contains** · [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing), [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution), [Disruption of flight software execution](threats-loss-of-availability.md#disruption-of-flight-software-execution), [Disruption of operating system services](threats-loss-of-availability.md#disruption-of-operating-system-services), [Disruption of security event collection](threats-loss-of-availability.md#disruption-of-security-event-collection), [Disruption of intrusion detection](threats-loss-of-availability.md#disruption-of-intrusion-detection), [Disruption of timekeeping](threats-loss-of-availability.md#disruption-of-timekeeping), [Disruption of networking](threats-loss-of-availability.md#disruption-of-networking)

<a id="disruption-of-industrial-controller-operation"></a>

### Disruption of industrial controller operation

An attacker may stop, delay or exhaust industrial controller operation.

**Stencil** · [Industrial controller operation](stencils-process.md#p-industrial-control-process-control)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>controller_type = distributed_control_system_controller</code> | — | <code>ATTACK:T0820</code> → <code>ATTACK:A0017</code> (published relation)<br><code>ATTACK:T1691</code> → <code>ATTACK:A0017</code> (published relation)<br><code>ATTACK:T1691.001</code> → <code>ATTACK:A0017</code> (published relation)<br><code>ATTACK:T1691.002</code> → <code>ATTACK:A0017</code> (published relation)<br><code>ATTACK:T1695</code> → <code>ATTACK:A0017</code> (published relation)<br><code>ATTACK:T1695.001</code> → <code>ATTACK:A0017</code> (published relation)<br><code>ATTACK:T1695.002</code> → <code>ATTACK:A0017</code> (published relation)<br><code>ATTACK:T1695.003</code> → <code>ATTACK:A0017</code> (published relation) |
| target | <code>controller_type = intelligent_electronic_device</code> | — | <code>ATTACK:T0820</code> → <code>ATTACK:A0005</code> (published relation)<br><code>ATTACK:T0881</code> → <code>ATTACK:A0005</code> (published relation)<br><code>ATTACK:T1691</code> → <code>ATTACK:A0005</code> (published relation)<br><code>ATTACK:T1691.001</code> → <code>ATTACK:A0005</code> (published relation)<br><code>ATTACK:T1691.002</code> → <code>ATTACK:A0005</code> (published relation)<br><code>ATTACK:T1695</code> → <code>ATTACK:A0005</code> (published relation)<br><code>ATTACK:T1695.001</code> → <code>ATTACK:A0005</code> (published relation)<br><code>ATTACK:T1695.002</code> → <code>ATTACK:A0005</code> (published relation)<br><code>ATTACK:T1695.003</code> → <code>ATTACK:A0005</code> (published relation) |
| target | <code>controller_type = ot_controller</code><br><code>flow.managed_resource = controller_state</code> if stated<br><code>flow.operation = restart or shutdown</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated | <code>flow.authorization</code> | <code>ATTACK:T0816</code> → <code>D3FEND:OTController</code> (published relation) |
| target | <code>controller_type = ot_controller</code> | — | <code>ATTACK:T0827</code> → <code>D3FEND:OTController</code> (source text)<br><code>ATTACK:T0879</code> → <code>D3FEND:OTController</code> (source text)<br><code>ESTM:EST000188</code> → <code>D3FEND:OTController</code> (source text)<br><code>ESTM:EST000190</code> → <code>D3FEND:OTController</code> (source text)<br><code>ESTM:EST000202</code> → <code>D3FEND:OTController</code> (source text) |
| target | <code>controller_type = programmable_automation_controller</code> | — | <code>ATTACK:T0820</code> → <code>ATTACK:A0018</code> (published relation)<br><code>ATTACK:T1691</code> → <code>ATTACK:A0018</code> (published relation)<br><code>ATTACK:T1691.001</code> → <code>ATTACK:A0018</code> (published relation)<br><code>ATTACK:T1691.002</code> → <code>ATTACK:A0018</code> (published relation)<br><code>ATTACK:T1695</code> → <code>ATTACK:A0018</code> (published relation)<br><code>ATTACK:T1695.001</code> → <code>ATTACK:A0018</code> (published relation)<br><code>ATTACK:T1695.002</code> → <code>ATTACK:A0018</code> (published relation)<br><code>ATTACK:T1695.003</code> → <code>ATTACK:A0018</code> (published relation) |
| target | <code>controller_type = programmable_logic_controller</code> | — | <code>ATTACK:T0820</code> → <code>ATTACK:A0003</code> (published relation)<br><code>ATTACK:T1691</code> → <code>ATTACK:A0003</code> (published relation)<br><code>ATTACK:T1691.001</code> → <code>ATTACK:A0003</code> (published relation)<br><code>ATTACK:T1691.002</code> → <code>ATTACK:A0003</code> (published relation)<br><code>ATTACK:T1695</code> → <code>ATTACK:A0003</code> (published relation)<br><code>ATTACK:T1695.001</code> → <code>ATTACK:A0003</code> (published relation)<br><code>ATTACK:T1695.002</code> → <code>ATTACK:A0003</code> (published relation)<br><code>ATTACK:T1695.003</code> → <code>ATTACK:A0003</code> (published relation) |
| target | <code>controller_type = remote_terminal_unit</code> | — | <code>ATTACK:T0881</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T1691</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T1691.001</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T1691.002</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T1695</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T1695.001</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T1695.002</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T1695.003</code> → <code>ATTACK:A0004</code> (published relation) |
| target | <code>controller_type = safety_controller</code> | — | <code>ATTACK:T0820</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T0837</code> → <code>ATTACK:A0010</code> (source text)<br><code>ATTACK:T0880</code> → <code>ATTACK:A0010</code> (source text)<br><code>ATTACK:T0881</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T1691</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T1691.001</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T1691.002</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T1695</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T1695.001</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T1695.002</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T1695.003</code> → <code>ATTACK:A0010</code> (published relation) |

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-intrusion-detection"></a>

### Disruption of intrusion detection

An attacker may stop, delay or exhaust intrusion detection.

**Stencil** · [Intrusion detection](stencils-process.md#p-shared-intrusion-detection)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1211</code> → <code>AEROGND:GF:Defensive Cyber Ops (DCO)/Intrusion Detection / Anomaly Detection</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Disruption of command and data handling](threats-loss-of-availability.md#disruption-of-command-and-data-handling), [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing), [Disruption of ground security operations center](threats-loss-of-availability.md#disruption-of-ground-security-operations-center)

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-launch-integration-operations"></a>

### Disruption of launch integration &amp; operations

An attacker may stop, delay or exhaust launch integration &amp; operations.

**Stencil** · [Launch Integration &amp; Operations](stencils-process.md#p-launch-integration-operations)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.rate_limiting</code> | <code>ATTACK:T1498</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T1499</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list) |
| target | <code>deployment = ground</code> | — | <code>ATTACK:T0826</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T0829</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T1070.004</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T1485</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T1489</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list) |

**Paths from its functions or kinds** · [Disruption of encryption and decryption](threats-loss-of-availability.md#disruption-of-encryption-and-decryption), [Disruption of launch equipment control](threats-loss-of-availability.md#disruption-of-launch-equipment-control), [Disruption of telemetry collection](threats-loss-of-availability.md#disruption-of-telemetry-collection)

**Paths from the parts that it contains** · [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing), [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution), [Disruption of flight software execution](threats-loss-of-availability.md#disruption-of-flight-software-execution), [Disruption of operating system services](threats-loss-of-availability.md#disruption-of-operating-system-services), [Disruption of security event collection](threats-loss-of-availability.md#disruption-of-security-event-collection), [Disruption of intrusion detection](threats-loss-of-availability.md#disruption-of-intrusion-detection), [Disruption of networking](threats-loss-of-availability.md#disruption-of-networking), [Disruption of authentication](threats-loss-of-availability.md#disruption-of-authentication)

**Also applies to** · [Access enforcement](stencils-process.md#p-shared-access-control), [Cybersecurity Operations](stencils-process.md#p-launch-integration-operations-cybersecurity-operations), [Data Analysis](stencils-process.md#p-launch-integration-operations-data-analysis), [Flight System Safety](stencils-process.md#p-launch-integration-operations-flight-system-safety), [Launch Visualization](stencils-process.md#p-launch-integration-operations-launch-visualization), [Launch control](stencils-process.md#p-launch-integration-operations-launch-control), [Telemetry and Commanding Relay](stencils-process.md#p-launch-integration-operations-telemetry-and-commanding-relay), [Test Management](stencils-process.md#p-launch-integration-operations-test-management)

<a id="disruption-of-launch-equipment-control"></a>

### Disruption of launch equipment control

An attacker may stop, delay or exhaust launch equipment control.

**Stencil** · [Launch equipment control](stencils-process.md#p-launch-integration-operations-launch-equipment-control)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.rate_limiting</code> | <code>ATTACK:T0814</code> → <code>AEROGND:GF:Facility Management/Industrial Control Systems (ICS) / Operational Technology (OT)</code> (published list) |
| target | <code>deployment = ground</code> | — | <code>ATTACK:T0809</code> → <code>AEROGND:GF:Facility Management/Industrial Control Systems (ICS) / Operational Technology (OT)</code> (published list)<br><code>ATTACK:T0815</code> → <code>AEROGND:GF:Facility Management/Industrial Control Systems (ICS) / Operational Technology (OT)</code> (published list)<br><code>ATTACK:T0820</code> → <code>AEROGND:GF:Facility Management/Industrial Control Systems (ICS) / Operational Technology (OT)</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Disruption of launch integration &amp; operations](threats-loss-of-availability.md#disruption-of-launch-integration-operations)

<a id="disruption-of-mission-operations-center"></a>

### Disruption of mission operations center

An attacker may stop, delay or exhaust mission operations center.

**Stencil** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.rate_limiting</code> | <code>ATTACK:T1498</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1499</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list) |
| target | <code>deployment = ground</code> | — | <code>ATTACK:T0828</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1489</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1490</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list) |

**Paths from its functions or kinds** · [Disruption of security event collection](threats-loss-of-availability.md#disruption-of-security-event-collection), [Disruption of encryption and decryption](threats-loss-of-availability.md#disruption-of-encryption-and-decryption), [Disruption of data distribution services](threats-loss-of-availability.md#disruption-of-data-distribution-services)

**Paths from the parts that it contains** · [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing), [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution), [Disruption of flight software execution](threats-loss-of-availability.md#disruption-of-flight-software-execution), [Disruption of operating system services](threats-loss-of-availability.md#disruption-of-operating-system-services), [Disruption of intrusion detection](threats-loss-of-availability.md#disruption-of-intrusion-detection), [Disruption of networking](threats-loss-of-availability.md#disruption-of-networking), [Disruption of authentication](threats-loss-of-availability.md#disruption-of-authentication)

**Also applies to** · [Access enforcement](stencils-process.md#p-shared-access-control), [Anomaly Detection and Trend Analysis](stencils-process.md#p-mission-operations-center-anomaly-detection-and-trend-analysis), [Asset Resource Modeling](stencils-process.md#p-mission-operations-center-asset-resource-modeling), [Audit Logging &amp; Centralized Log Management](stencils-process.md#p-mission-operations-center-audit-logging-centralized-log-management), [Command &amp; Telemetry Dictionary Management](stencils-process.md#p-mission-operations-center-command-telemetry-dictionary-management), [Command History Logging and Playback](stencils-process.md#p-mission-operations-center-command-history-logging-and-playback), [Command Sequencing](stencils-process.md#p-mission-operations-center-command-sequencing), [Ephemeris Management](stencils-process.md#p-mission-operations-center-ephemeris-management), [Ground payload commanding](stencils-process.md#p-mission-operations-center-payload-command-and-control), [Infrastructure as Code / Platform as Code](stencils-process.md#p-mission-operations-center-infrastructure-as-code-platform-as-code), [Interactive commanding](stencils-process.md#p-mission-operations-center-real-time-commanding-interface), [Mission Data Processing](stencils-process.md#p-mission-operations-center-mission-data-processing), [Operator Console Management](stencils-process.md#p-mission-operations-center-operator-console-management), [Orbit Determination](stencils-process.md#p-mission-operations-center-orbit-determination), [Orbit Propagation/Pass Predictions](stencils-process.md#p-mission-operations-center-orbit-propagation-pass-predictions), [Patch management](stencils-process.md#p-shared-patch-management), [Planning](stencils-process.md#p-mission-operations-center-planning), [Rate Checkers](stencils-process.md#p-mission-operations-center-rate-checkers), [Remote Access Security &amp; Session Management](stencils-process.md#p-mission-operations-center-remote-access-security-session-management), [Resource Estimation/Modeling and Allocation](stencils-process.md#p-mission-operations-center-resource-estimation-modeling-and-allocation), [Scheduling](stencils-process.md#p-mission-operations-center-scheduling), [Secure Configuration Management](stencils-process.md#p-mission-operations-center-secure-configuration-management), [Spacecraft Performance Monitoring](stencils-process.md#p-mission-operations-center-spacecraft-performance-monitoring), [Telemetry Ingestion and Decoding](stencils-process.md#p-mission-operations-center-telemetry-ingestion-and-decoding), [Telemetry Trending and Visualization](stencils-process.md#p-mission-operations-center-telemetry-trending-and-visualization), [Time Synchronization Services](stencils-process.md#p-mission-operations-center-time-synchronization-services)

<a id="disruption-of-networking"></a>

### Disruption of networking

An attacker may stop, delay or exhaust networking.

**Stencil** · [Networking](stencils-process.md#p-networking)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br><code>forwarding_service = routing_and_switching</code> | <code>flow.rate_limiting</code> | <code>ATTACK:T1498</code> → <code>AEROGND:GF:Network Access Control Services/Routing and Switching Operations</code> (published list) |
| target | <code>deployment = ground</code> | <code>flow.rate_limiting</code> | <code>ATTACK:T1499</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list) |
| target | <code>deployment = ground</code> | — | <code>ATTACK:T0826</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1489</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1490</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list) |
| target | Any instance | — | <code>CAPEC:CAPEC-583</code> → <code>D3FEND:NetworkNode</code> (source text)<br><code>CAPEC:CAPEC-590</code> → <code>D3FEND:NetworkNode</code> (source text) |

**Paths from its functions or kinds** · [Disruption of security event collection](threats-loss-of-availability.md#disruption-of-security-event-collection), [Disruption of encryption and decryption](threats-loss-of-availability.md#disruption-of-encryption-and-decryption), [Disruption of gateway](threats-loss-of-availability.md#disruption-of-gateway), [Disruption of IP address and DNS management](threats-loss-of-availability.md#disruption-of-ip-address-and-dns-management), [Disruption of routing](threats-loss-of-availability.md#disruption-of-routing), [Disruption of switching](threats-loss-of-availability.md#disruption-of-switching), [Disruption of traffic filtering](threats-loss-of-availability.md#disruption-of-traffic-filtering), [Disruption of VPN termination](threats-loss-of-availability.md#disruption-of-vpn-termination)

**Paths from the parts that it contains** · [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing), [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution), [Disruption of flight software execution](threats-loss-of-availability.md#disruption-of-flight-software-execution), [Disruption of operating system services](threats-loss-of-availability.md#disruption-of-operating-system-services), [Disruption of intrusion detection](threats-loss-of-availability.md#disruption-of-intrusion-detection), [Disruption of timekeeping](threats-loss-of-availability.md#disruption-of-timekeeping)

**Also applies to** · [Bootstrapping protocols](stencils-process.md#p-networking-bootstrapping-protocols), [Enterprise it integration](stencils-process.md#p-networking-enterprise-it-integration), [Mail relay](stencils-process.md#p-networking-mail-relay), [Mission partner integration](stencils-process.md#p-networking-mission-partner-integration), [Network reporting](stencils-process.md#p-networking-network-reporting), [One-way forwarding](stencils-process.md#p-networking-one-way-forwarding), [Out of band access control](stencils-process.md#p-networking-out-of-band-access-control), [Perimeter enforcement](stencils-process.md#p-networking-perimeter-enforcement), [Protocol stack management](stencils-process.md#p-networking-protocol-stack-management), [Proxy forwarding](stencils-process.md#p-networking-proxy-forwarding), [Routing and traffic integrity](stencils-process.md#p-networking-routing-and-traffic-integrity), [Time distribution management](stencils-process.md#p-networking-time-distribution-management), [Wireless access](stencils-process.md#p-networking-wireless-access)

<a id="disruption-of-operating-system-services"></a>

### Disruption of operating system services

An attacker may stop, delay or exhaust operating system services.

**Stencil** · [Operating system services](stencils-process.md#p-computing-operating-system-services)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>os_component = system_service_software</code><br>satellite element | — | <code>SPACESHIELD:T1489</code> → <code>D3FEND:SystemServiceSoftware</code> (source text) |
| target | <code>os_component = system_service_software</code> | — | <code>ATTACK:T1490</code> → <code>D3FEND:SystemServiceSoftware</code> (published relation)<br><code>ESTM:EST000213</code> → <code>D3FEND:SystemServiceSoftware</code> (source text) |
| target | <code>scheduling_class = real_time</code><br><code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPACESHIELD:T2053.006</code> → <code>D3FEND:Real-timeOperatingSystem</code> (source text) |
| target | Any instance | <code>flow.rate_limiting</code> | <code>ATTACK:T1499.001</code> → <code>D3FEND:OperatingSystem</code> (source text) |
| target | Any instance | — | <code>ATTACK:T1529</code> → <code>D3FEND:OperatingSystem</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing)

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-payload"></a>

### Disruption of payload

An attacker may stop, delay or exhaust payload.

**Stencil** · [Payload](stencils-process.md#p-payload)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | satellite element | — | <code>AERO:SV-MA-8</code> → <code>SPARTA:SD-0.0_2.0</code> (source text)<br><code>SPACESHIELD:T1489.002</code> → <code>SPARTA:SD-0.0_2.0</code> (source text) |

**Paths from its functions or kinds** · [Disruption of command acceptance](threats-loss-of-availability.md#disruption-of-command-acceptance), [Disruption of payload data handling](threats-loss-of-availability.md#disruption-of-payload-data-handling), [Disruption of telemetry collection](threats-loss-of-availability.md#disruption-of-telemetry-collection)

**Paths from the parts that it contains** · [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing), [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution), [Disruption of flight software execution](threats-loss-of-availability.md#disruption-of-flight-software-execution), [Disruption of operating system services](threats-loss-of-availability.md#disruption-of-operating-system-services), [Disruption of security event collection](threats-loss-of-availability.md#disruption-of-security-event-collection), [Disruption of timekeeping](threats-loss-of-availability.md#disruption-of-timekeeping), [Disruption of antenna coupling](threats-loss-of-availability.md#disruption-of-antenna-coupling), [Disruption of identification broadcast processing](threats-loss-of-availability.md#disruption-of-identification-broadcast-processing), [Disruption of transmission and reception](threats-loss-of-availability.md#disruption-of-transmission-and-reception)

**Also applies to** · [Mechanism deployment](stencils-process.md#p-vehicle-mechanism-deployment), [Onboard payload command processing](stencils-process.md#p-payload-payload-command-processing), [Payload telemetry and command link](stencils-process.md#p-payload-payload-telemetry-tracking-and-command)

<a id="disruption-of-payload-data-handling"></a>

### Disruption of payload data handling

An attacker may stop, delay or exhaust payload data handling.

**Stencil** · [Payload data handling](stencils-process.md#p-payload-payload-data-handling)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | satellite element | — | <code>SPARTA:EX-0010.01</code> → <code>SPARTA:SD-0.0_2.0_2.0</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Disruption of payload](threats-loss-of-availability.md#disruption-of-payload)

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-propulsion"></a>

### Disruption of propulsion

An attacker may stop, delay or exhaust propulsion.

**Stencil** · [Propulsion](stencils-process.md#p-propulsion)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | satellite element | — | <code>SPACESHIELD:T2053.005</code> → <code>SPARTA:SD-0.0_1.0_5.0</code> (source text) |

**Also applies to** · [Maneuver execution](stencils-process.md#p-propulsion-maneuver-execution), [Thrust actuation](stencils-process.md#p-propulsion-thrust-actuation)

<a id="disruption-of-routing"></a>

### Disruption of routing

An attacker may stop, delay or exhaust routing.

**Stencil** · [Routing](stencils-process.md#p-networking-routing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | flow = [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) if stated | <code>forwarding</code><br><code>flow.route_validation</code> | <code>A38:NL-BH/GH</code> → <code>ATTACK:A0014</code> (published relation)<br><code>A38:NL-BH/GH</code> → <code>D3FEND:Router</code> (published relation) |
| target | Any instance | — | <code>ATTACK:T0820</code> → <code>ATTACK:A0014</code> (published relation)<br><code>ATTACK:T1600.002</code> → <code>D3FEND:Router</code> (source text)<br><code>ATTACK:T1695</code> → <code>ATTACK:A0014</code> (published relation)<br><code>ATTACK:T1695.002</code> → <code>ATTACK:A0014</code> (published relation)<br><code>ATTACK:T1695.003</code> → <code>ATTACK:A0014</code> (published relation)<br><code>CAPEC:CAPEC-584</code> → <code>D3FEND:Router</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Disruption of networking](threats-loss-of-availability.md#disruption-of-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-scheduling-api-access"></a>

### Disruption of scheduling API access

An attacker may stop, delay or exhaust scheduling API access.

**Stencil** · [Scheduling API Access](stencils-process.md#p-ground-station-as-a-service-scheduling-api-access)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.rate_limiting</code> | <code>ATTACK:T1499</code> → <code>AEROGND:GF:Access Scheduling Interface/Scheduling API Access</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Disruption of ground station service](threats-loss-of-availability.md#disruption-of-ground-station-service)

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-security-event-collection"></a>

### Disruption of security event collection

An attacker may stop, delay or exhaust security event collection.

**Stencil** · [Security event collection](stencils-process.md#p-computing-security-monitoring)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br><code>monitoring_target = network_traffic</code> | — | <code>ATTACK:T1211</code> → <code>AEROGND:GF:Network Monitoring and Visibility/Network Traffic Monitoring</code> (published list) |
| target | <code>monitoring_target = endpoint</code><br><code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPARTA:DE-0003.13</code> → <code>D3FEND:EndpointSensor</code> (source text) |
| target | <code>monitoring_target = endpoint</code><br>satellite element | — | <code>AERO:SV-DCO-1</code> → <code>D3FEND:EndpointSensor</code> (source text)<br><code>SPACESHIELD:T1562</code> → <code>D3FEND:EndpointSensor</code> (source text) |
| target | <code>monitoring_target = endpoint</code> | — | <code>ATTACK:T1629</code> → <code>D3FEND:EndpointSensor</code> (source text)<br><code>ATTACK:T1629.001</code> → <code>D3FEND:EndpointSensor</code> (common object)<br><code>ATTACK:T1629.003</code> → <code>D3FEND:EndpointSensor</code> (common object)<br><code>ATTACK:T1685</code> → <code>D3FEND:EndpointSensor</code> (source text)<br><code>ATTACK:T1685.007</code> → <code>D3FEND:EndpointSensor</code> (common object)<br><code>ATTACK:T1687</code> → <code>D3FEND:EndpointSensor</code> (source text)<br><code>ATTACK:T1688</code> → <code>D3FEND:EndpointSensor</code> (source text)<br><code>CAPEC:CAPEC-571</code> → <code>D3FEND:EndpointSensor</code> (source text)<br><code>CAPEC:CAPEC-578</code> → <code>D3FEND:EndpointSensor</code> (source text)<br><code>ESTM:EST000075</code> → <code>D3FEND:EndpointSensor</code> (source text)<br><code>ESTM:EST000077</code> → <code>D3FEND:EndpointSensor</code> (source text)<br><code>NISTMTC:APP-22</code> → <code>D3FEND:EndpointSensor</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing), [Disruption of mission operations center](threats-loss-of-availability.md#disruption-of-mission-operations-center), [Disruption of networking](threats-loss-of-availability.md#disruption-of-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-sensing"></a>

### Disruption of sensing

An attacker may stop, delay or exhaust sensing.

**Stencil** · [Sensing](stencils-process.md#p-sensors-and-actuators-sensing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | UAV element | — | <code>A38:HW-J/OS</code> → <code>A38:HW/Other Sensors</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPACESHIELD:T2028.009</code> → <code>D3FEND:Sensor</code> (source text) |
| target | satellite element | — | <code>SPACESHIELD:T2049.002</code> → <code>D3FEND:Sensor</code> (source text) |

**Also applies to** · [Thermal control](stencils-process.md#p-thermal-control)

<a id="disruption-of-sensors-and-actuators"></a>

### Disruption of sensors and actuators

An attacker may stop, delay or exhaust sensors and actuators.

**Stencil** · [Sensors and actuators](stencils-process.md#p-sensors-and-actuators)


**Paths from its functions or kinds** · [Disruption of actuator drive](threats-loss-of-availability.md#disruption-of-actuator-drive), [Disruption of GNSS reception](threats-loss-of-availability.md#disruption-of-gnss-reception), [Disruption of sensing](threats-loss-of-availability.md#disruption-of-sensing)

<a id="disruption-of-switching"></a>

### Disruption of switching

An attacker may stop, delay or exhaust switching.

**Stencil** · [Switching](stencils-process.md#p-networking-switching)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | — | <code>ATTACK:T0820</code> → <code>ATTACK:A0015</code> (published relation)<br><code>ATTACK:T0881</code> → <code>ATTACK:A0015</code> (published relation)<br><code>ATTACK:T1695</code> → <code>ATTACK:A0015</code> (published relation)<br><code>ATTACK:T1695.002</code> → <code>ATTACK:A0015</code> (published relation)<br><code>ATTACK:T1695.003</code> → <code>ATTACK:A0015</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Disruption of networking](threats-loss-of-availability.md#disruption-of-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-telemetry-collection"></a>

### Disruption of telemetry collection

An attacker may stop, delay or exhaust telemetry collection.

**Stencil** · [Telemetry collection](stencils-process.md#p-shared-telemetry-collection)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | satellite element | <code>flow.rate_limiting</code> | <code>SPARTA:DE-0002.02</code> → <code>SPARTA:SD-0.0_1.0_1.0_5.0</code> (published list)<br><code>SPARTA:EX-0013</code> → <code>SPARTA:SD-0.0_1.0_1.0_5.0</code> (published list) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPARTA:DE-0002.03</code> → <code>SPARTA:SD-0.0_1.0_1.0_5.0</code> (published list)<br><code>SPARTA:DE-0002.03</code> → <code>SPARTA:SD-0.0_2.0_7.0_1.0</code> (source text)<br><code>SPARTA:DE-0003.13</code> → <code>SPARTA:SD-0.0_2.0_7.0_1.0</code> (source text) |
| target | satellite element | — | <code>SPARTA:DE-0002</code> → <code>SPARTA:SD-0.0_1.0_1.0_5.0</code> (published list)<br><code>SPARTA:DE-0002</code> → <code>SPARTA:SD-0.0_2.0_7.0_1.0</code> (source text)<br><code>SPARTA:DE-0002.01</code> → <code>SPARTA:SD-0.0_1.0_1.0_5.0</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Disruption of command and data handling](threats-loss-of-availability.md#disruption-of-command-and-data-handling), [Disruption of launch integration &amp; operations](threats-loss-of-availability.md#disruption-of-launch-integration-operations), [Disruption of payload](threats-loss-of-availability.md#disruption-of-payload)

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-timekeeping"></a>

### Disruption of timekeeping

An attacker may stop, delay or exhaust timekeeping.

**Stencil** · [Timekeeping](stencils-process.md#p-shared-timekeeping)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.source_authentication</code> | <code>AERO:SV-AV-2</code> → <code>D3FEND:Clock</code> (source text)<br><code>AERO:SV-AV-2</code> → <code>SPARTA:SD-0.0_1.0_1.0_12.0</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Disruption of attitude determination and control](threats-loss-of-availability.md#disruption-of-attitude-determination-and-control), [Disruption of command and data handling](threats-loss-of-availability.md#disruption-of-command-and-data-handling), [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing)

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-traffic-filtering"></a>

### Disruption of traffic filtering

An attacker may stop, delay or exhaust traffic filtering.

**Stencil** · [Traffic filtering](stencils-process.md#p-networking-traffic-filtering)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | <code>input_validation</code> | <code>CAPEC:CAPEC-24</code> → <code>D3FEND:Firewall</code> (source text) |
| target | Any instance | — | <code>ATTACK:T0820</code> → <code>ATTACK:A0016</code> (published relation)<br><code>ATTACK:T0881</code> → <code>ATTACK:A0016</code> (published relation)<br><code>ATTACK:T1695</code> → <code>ATTACK:A0016</code> (published relation)<br><code>ATTACK:T1695.002</code> → <code>ATTACK:A0016</code> (published relation)<br><code>ATTACK:T1695.003</code> → <code>ATTACK:A0016</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Disruption of networking](threats-loss-of-availability.md#disruption-of-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-transmission-and-reception"></a>

### Disruption of transmission and reception

An attacker may stop, delay or exhaust transmission and reception.

**Stencil** · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>carrier = RF</code><br><code>radio_type = software_defined</code><br>satellite element | — | <code>SPACESHIELD:T2049.003</code> → <code>D3FEND:Software-definedRadio</code> (source text) |
| target | <code>transceiver_role = receive</code><br><code>flow_attrs.link_medium = wireless</code><br><code>carrier = RF</code> if stated<br><code>deployment = ground</code> if stated<br><code>flow.medium = RF</code> if stated<br><code>flow.path = downlink</code> if stated<br>flow = [Generic flow](stencils-data-flow.md#f-exchange) or [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) or [Data release](stencils-data-flow.md#f-exchange-data-release) or [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) or [Management request](stencils-data-flow.md#f-exchange-management-request) or [Mission data](stencils-data-flow.md#f-exchange-mission-data) or [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) or [Session](stencils-data-flow.md#f-exchange-session) or [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) or [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) if stated<br>satellite element | — | <code>SPARTA:EX-0016.02</code> → <code>D3FEND:Receiver</code> (published relation) |
| target | <code>transceiver_role = receive</code><br><code>flow_attrs.link_medium = wireless</code><br><code>carrier = RF</code> if stated<br><code>deployment = vehicle</code> if stated<br><code>flow.medium = RF</code> if stated<br><code>flow.path = uplink</code> if stated<br>flow = [Generic flow](stencils-data-flow.md#f-exchange) or [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) or [Control command](stencils-data-flow.md#f-exchange-command) or [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) or [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) or [Management request](stencils-data-flow.md#f-exchange-management-request) or [Mission data](stencils-data-flow.md#f-exchange-mission-data) or [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) or [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) or [Session](stencils-data-flow.md#f-exchange-session) or [Software update](stencils-data-flow.md#f-exchange-software-update) or [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) if stated<br>satellite element | — | <code>SPARTA:EX-0016.01</code> → <code>D3FEND:Receiver</code> (published relation) |
| target | <code>transceiver_role = receive</code><br><code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPACESHIELD:T2028.010</code> → <code>D3FEND:Receiver</code> (source text) |
| target | <code>transceiver_role = receive</code><br>satellite element | — | <code>SPACESHIELD:T2049.001</code> → <code>D3FEND:Receiver</code> (source text)<br><code>SPARTA:EX-0013.02</code> → <code>D3FEND:Receiver</code> (source text) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.rate_limiting</code> | <code>SPACESHIELD:T2053.001</code> → <code>D3FEND:Transceiver</code> (source text) |
| target | satellite element | — | <code>SPACESHIELD:(empty in source)</code> → <code>D3FEND:Transceiver</code> (source text) |

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-vpn-termination"></a>

### Disruption of VPN termination

An attacker may stop, delay or exhaust VPN termination.

**Stencil** · [VPN termination](stencils-process.md#p-networking-vpn-termination)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | — | <code>ATTACK:T0820</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T0881</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T1695</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T1695.001</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T1695.002</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T1695.003</code> → <code>ATTACK:A0011</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Disruption of networking](threats-loss-of-availability.md#disruption-of-networking)

**Paths from the software that it runs, for attacks that arrive in the input** · [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution)

<a id="disruption-of-vehicle"></a>

### Disruption of vehicle

An attacker may stop, delay or exhaust vehicle.

**Stencil** · [Vehicle](stencils-process.md#p-vehicle)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | UAV element | <code>flow.rate_limiting</code> | <code>A38:HW-J/A</code> → <code>A38:4.2.1</code> (published relation) |
| target | UAV element | — | <code>A38:HW-J/OS</code> → <code>A38:4.2.1</code> (published relation) |
| target | satellite element | — | <code>AERO:SV-AV-7</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>AERO:SV-MA-1</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>AERO:SV-MA-5</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPACESHIELD:T2028</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPACESHIELD:T2028.004</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPACESHIELD:T2028.005</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPACESHIELD:T2028.007</code> → <code>D3FEND:Spacecraft</code> (common object)<br><code>SPACESHIELD:T2028.011</code> → <code>D3FEND:Spacecraft</code> (common object)<br><code>SPACESHIELD:T2028.012</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:EX-0017</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:EX-0017.01</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:EX-0017.02</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:EX-0018</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:EX-0018.01</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:EX-0018.02</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:EX-0018.03</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>SPARTA:IA-0008.03</code> → <code>D3FEND:Spacecraft</code> (source text) |

**Paths from the parts that it contains** · [Disruption of command and data handling](threats-loss-of-availability.md#disruption-of-command-and-data-handling), [Disruption of command acceptance](threats-loss-of-availability.md#disruption-of-command-acceptance), [Disruption of fault detection and recovery](threats-loss-of-availability.md#disruption-of-fault-detection-and-recovery), [Disruption of telemetry collection](threats-loss-of-availability.md#disruption-of-telemetry-collection), [Disruption of timekeeping](threats-loss-of-availability.md#disruption-of-timekeeping), [Disruption of antenna coupling](threats-loss-of-availability.md#disruption-of-antenna-coupling), [Disruption of identification broadcast processing](threats-loss-of-availability.md#disruption-of-identification-broadcast-processing), [Disruption of transmission and reception](threats-loss-of-availability.md#disruption-of-transmission-and-reception), [Disruption of computing](threats-loss-of-availability.md#disruption-of-computing), [Disruption of application execution](threats-loss-of-availability.md#disruption-of-application-execution), [Disruption of flight software execution](threats-loss-of-availability.md#disruption-of-flight-software-execution), [Disruption of operating system services](threats-loss-of-availability.md#disruption-of-operating-system-services), [Disruption of security event collection](threats-loss-of-availability.md#disruption-of-security-event-collection), [Disruption of cryptographic processing](threats-loss-of-availability.md#disruption-of-cryptographic-processing), [Disruption of encryption and decryption](threats-loss-of-availability.md#disruption-of-encryption-and-decryption), [Disruption of authentication](threats-loss-of-availability.md#disruption-of-authentication), [Disruption of electrical power](threats-loss-of-availability.md#disruption-of-electrical-power), [Disruption of propulsion](threats-loss-of-availability.md#disruption-of-propulsion), [Disruption of sensing](threats-loss-of-availability.md#disruption-of-sensing), [Disruption of attitude determination and control](threats-loss-of-availability.md#disruption-of-attitude-determination-and-control), [Disruption of actuator drive](threats-loss-of-availability.md#disruption-of-actuator-drive), [Disruption of payload](threats-loss-of-availability.md#disruption-of-payload), [Disruption of payload data handling](threats-loss-of-availability.md#disruption-of-payload-data-handling), [Disruption of GNSS reception](threats-loss-of-availability.md#disruption-of-gnss-reception)

**Also applies to** · [Flight termination](stencils-process.md#p-vehicle-flight-termination), [Mechanism deployment](stencils-process.md#p-vehicle-mechanism-deployment)
