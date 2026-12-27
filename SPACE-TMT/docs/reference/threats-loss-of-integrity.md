# Loss of integrity

[Index](README.md) · [Executable rules](../../web/kb/threat_catalog.json) · [Library and rules](../LIBRARY.md)

## Data flow

<a id="tampering-with-control-command"></a>

### Tampering with control command

An attacker may alter the content of the control command in transit.

**Stencil** · [Control command](stencils-data-flow.md#f-exchange-command)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | satellite element | <code>source_authentication</code> | <code>SPARTA:IMP-0011</code> → <code>D3FEND:Command</code> (source text) |

**Paths from the general flow** · [Tampering with data exchange](threats-loss-of-integrity.md#tampering-with-data-exchange)

<a id="tampering-with-database-query"></a>

### Tampering with database query

An attacker may alter the content of the database query in transit.

**Stencil** · [Database query](stencils-data-flow.md#f-exchange-database-query)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>access_scope = remote</code><br>UAV element | <code>source_authentication</code> | <code>A38:SW-DI</code> → <code>D3FEND:RemoteDatabaseQuery</code> (published relation) |
| flow | Any instance | <code>query_binding</code> | <code>CAPEC:CAPEC-108</code> → <code>D3FEND:DatabaseQuery</code> (source text)<br><code>CAPEC:CAPEC-110</code> → <code>D3FEND:DatabaseQuery</code> (source text)<br><code>CAPEC:CAPEC-250</code> → <code>D3FEND:DatabaseQuery</code> (source text)<br><code>CAPEC:CAPEC-66</code> → <code>D3FEND:DatabaseQuery</code> (source text)<br><code>CAPEC:CAPEC-676</code> → <code>D3FEND:DatabaseQuery</code> (source text)<br><code>CAPEC:CAPEC-7</code> → <code>D3FEND:DatabaseQuery</code> (source text)<br><code>CAPEC:CAPEC-84</code> → <code>D3FEND:DatabaseQuery</code> (source text) |
| flow | Any instance | <code>source_authentication</code> | <code>ATTACK:T1190</code> → <code>D3FEND:DatabaseQuery</code> (published relation)<br><code>CAPEC:CAPEC-109</code> → <code>D3FEND:DatabaseQuery</code> (source text)<br><code>CAPEC:CAPEC-83</code> → <code>D3FEND:DatabaseQuery</code> (source text) |

**Paths from the general flow** · [Tampering with data exchange](threats-loss-of-integrity.md#tampering-with-data-exchange)

<a id="tampering-with-data-exchange"></a>

### Tampering with data exchange

An attacker may alter the content of the data exchange in transit.

**Stencil** · [Generic flow](stencils-data-flow.md#f-exchange)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>delivery = network</code><br><code>network_scope = internet</code><br><code>perimeter_direction = inbound</code> | <code>source_authentication</code> | <code>ATTACK:T1659</code> → <code>D3FEND:InboundInternetNetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code><br><code>protocol_layer = network</code> | <code>source_authentication</code> | <code>CAPEC:CAPEC-216</code> → <code>D3FEND:NetworkLink</code> (source text) |
| flow | <code>delivery = network</code><br><code>service = web</code> | <code>source_authentication</code> | <code>ATTACK:T1185</code> → <code>D3FEND:WebNetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-105</code> → <code>D3FEND:WebNetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-137</code> → <code>D3FEND:WebNetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-273</code> → <code>D3FEND:WebNetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-274</code> → <code>D3FEND:WebNetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-279</code> → <code>D3FEND:WebNetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-33</code> → <code>D3FEND:WebNetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-34</code> → <code>D3FEND:WebNetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-384</code> → <code>D3FEND:WebNetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-385</code> → <code>D3FEND:WebNetworkTraffic</code> (common object)<br><code>CAPEC:CAPEC-386</code> → <code>D3FEND:WebNetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-387</code> → <code>D3FEND:WebNetworkTraffic</code> (common object)<br><code>CAPEC:CAPEC-388</code> → <code>D3FEND:WebNetworkTraffic</code> (common object)<br><code>CAPEC:CAPEC-389</code> → <code>D3FEND:WebNetworkTraffic</code> (common object)<br><code>CAPEC:CAPEC-466</code> → <code>D3FEND:WebNetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-662</code> → <code>D3FEND:WebNetworkTraffic</code> (source text) |
| flow | <code>delivery = network</code> | <code>source_authentication</code> | <code>ATTACK:T0830</code> → <code>D3FEND:NetworkTraffic</code> (published relation)<br><code>ATTACK:T1557</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ATTACK:T1557.004</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>ATTACK:T1565</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ATTACK:T1565.002</code> → <code>D3FEND:NetworkTraffic</code> (published relation)<br><code>ATTACK:T1641.001</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-219</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-220</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>CAPEC:CAPEC-272</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-276</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>CAPEC:CAPEC-277</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>CAPEC:CAPEC-278</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>CAPEC:CAPEC-594</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-610</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-620</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>CAPEC:CAPEC-90</code> → <code>D3FEND:NetworkTraffic</code> (common object)<br><code>CAPEC:CAPEC-94</code> → <code>D3FEND:NetworkTraffic</code> (source text)<br><code>ESTM:EST000015</code> → <code>D3FEND:NetworkTraffic</code> (source text) |
| flow | <code>link_medium = wireless</code><br>satellite element | <code>source_authentication</code> | <code>SPACESHIELD:T2024</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>SPACESHIELD:T2054.002</code> → <code>D3FEND:WirelessLink</code> (source text) |
| flow | <code>link_medium = wireless</code> | <code>source_authentication</code> | <code>CAPEC:CAPEC-606</code> → <code>D3FEND:WirelessLink</code> (source text)<br><code>CAPEC:CAPEC-668</code> → <code>D3FEND:WirelessLink</code> (source text) |
| flow | <code>path = bus_transfer</code><br>satellite element | <code>source_authentication</code> | <code>AERO:SV-AC-6</code> → <code>D3FEND:BusNetworkTraffic</code> (source text) |
| flow | Any instance | <code>source_authentication</code> | <code>ATTACK:T1582</code> → <code>D3FEND:DigitalMessage</code> (source text)<br><code>NISTMTC:APP-16</code> → <code>D3FEND:DigitalMessage</code> (common object)<br><code>NISTMTC:CEL-41</code> → <code>D3FEND:DigitalMessage</code> (common object) |

**Also applies to** · [Actuator command](stencils-data-flow.md#f-exchange-actuator-command), [Authentication request](stencils-data-flow.md#f-exchange-authentication-request), [Data release](stencils-data-flow.md#f-exchange-data-release), [Identification broadcast](stencils-data-flow.md#f-exchange-identification-broadcast), [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request), [Management request](stencils-data-flow.md#f-exchange-management-request), [Mission data](stencils-data-flow.md#f-exchange-mission-data), [Navigation reference](stencils-data-flow.md#f-exchange-navigation-reference), [Parameter file](stencils-data-flow.md#f-exchange-parameter-file), [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement), [Scheduling request](stencils-data-flow.md#f-exchange-scheduling-request), [Sensor observation](stencils-data-flow.md#f-exchange-sensor-observation), [Session](stencils-data-flow.md#f-exchange-session), [Software update](stencils-data-flow.md#f-exchange-software-update), [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization)

<a id="tampering-with-industrial-message"></a>

### Tampering with industrial message

An attacker may alter the content of the industrial message in transit.

**Stencil** · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>industrial_operation = device_firmware</code> | <code>source_authentication</code> | <code>ATTACK:T0800</code> → <code>D3FEND:OTDeviceFirmwareCommand</code> (published relation) |
| flow | <code>industrial_operation = modify_device_operating_mode</code> | <code>source_authentication</code> | <code>ATTACK:T0858</code> → <code>D3FEND:OTModifyDeviceOperatingModeCommand</code> (published relation)<br><code>ESTM:EST000022</code> → <code>D3FEND:OTModifyDeviceOperatingModeCommand</code> (published relation) |
| flow | <code>industrial_operation = protocol</code> | <code>source_authentication</code> | <code>ATTACK:T0831</code> → <code>D3FEND:OTProtocolMessage</code> (source text) |
| flow | <code>industrial_operation = write</code> | <code>authorization</code><br><code>source_authentication</code> | <code>ATTACK:T0836</code> → <code>D3FEND:OTWriteCommand</code> (published relation)<br><code>ESTM:EST000209</code> → <code>D3FEND:OTWriteCommand</code> (published relation) |
| flow | <code>industrial_operation = write</code> | <code>source_authentication</code> | <code>ATTACK:T0806</code> → <code>D3FEND:OTWriteCommand</code> (published relation) |

**Paths from the general flow** · [Tampering with data exchange](threats-loss-of-integrity.md#tampering-with-data-exchange)

<a id="tampering-with-vehicle-telemetry"></a>

### Tampering with vehicle telemetry

An attacker may alter the content of the vehicle telemetry in transit.

**Stencil** · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| flow | <code>path = downlink</code><br>satellite element | <code>source_authentication</code> | <code>SPARTA:DE-0003</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (published list)<br><code>SPARTA:DE-0003.06</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (published list) |
| flow | <code>telemetry_kind = fault</code><br>satellite element | <code>source_authentication</code> | <code>SPARTA:IMP-0011</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0_8.0</code> (source text) |

**Paths from the general flow** · [Tampering with data exchange](threats-loss-of-integrity.md#tampering-with-data-exchange)

## Data store

<a id="unauthorized-modification-of-configuration"></a>

### Unauthorized modification of configuration

An attacker may change or add records in the configuration.

**Stencil** · [Configuration](stencils-data-store.md#s-data-storage-configuration)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>backend = windows_registry</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1112</code> → <code>D3FEND:WindowsRegistry</code> (published relation) |
| target | <code>configuration_kind = access_control_configuration</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:DE-0006</code> → <code>D3FEND:AccessControlConfiguration</code> (published relation) |
| target | <code>configuration_kind = access_control_configuration</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1134.005</code> → <code>D3FEND:AccessControlConfiguration</code> (published relation)<br><code>ATTACK:T1222</code> → <code>D3FEND:AccessControlConfiguration</code> (published relation)<br><code>ATTACK:T1222.001</code> → <code>D3FEND:AccessControlConfiguration</code> (common object)<br><code>ATTACK:T1222.002</code> → <code>D3FEND:AccessControlConfiguration</code> (common object)<br><code>ATTACK:T1484.002</code> → <code>D3FEND:AccessControlConfiguration</code> (source text)<br><code>ATTACK:T1548.001</code> → <code>D3FEND:AccessControlConfiguration</code> (published relation)<br><code>ATTACK:T1556.009</code> → <code>D3FEND:AccessControlConfiguration</code> (published relation) |
| target | <code>configuration_kind = application_configuration</code><br><code>representation = database</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1137.004</code> → <code>D3FEND:ApplicationConfigurationDatabase</code> (published relation)<br><code>ATTACK:T1137.005</code> → <code>D3FEND:ApplicationConfigurationDatabase</code> (published relation) |
| target | <code>configuration_kind = application_configuration</code><br><code>representation = file</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1547.007</code> → <code>D3FEND:ApplicationConfigurationFile</code> (published relation) |
| target | <code>configuration_kind = application_configuration</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:EX-0012.02</code> → <code>D3FEND:ApplicationConfiguration</code> (published relation)<br><code>SPARTA:EX-0012.04</code> → <code>D3FEND:ApplicationConfiguration</code> (published relation)<br><code>SPARTA:EX-0012.05</code> → <code>D3FEND:ApplicationConfiguration</code> (published relation)<br><code>SPARTA:EX-0012.10</code> → <code>D3FEND:ApplicationConfiguration</code> (published relation) |
| target | <code>configuration_kind = application_configuration</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br>satellite element | <code>flow.authorization</code> | <code>SPARTA:IMP-0009</code> → <code>D3FEND:ApplicationConfiguration</code> (source text) |
| target | <code>configuration_kind = application_configuration</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1114.003</code> → <code>D3FEND:ApplicationConfiguration</code> (published relation)<br><code>ATTACK:T1547</code> → <code>D3FEND:ApplicationConfiguration</code> (source text)<br><code>ATTACK:T1547.012</code> → <code>D3FEND:ApplicationConfiguration</code> (common object)<br><code>ATTACK:T1547.013</code> → <code>D3FEND:ApplicationConfiguration</code> (common object)<br><code>ATTACK:T1547.014</code> → <code>D3FEND:ApplicationConfiguration</code> (common object)<br><code>ATTACK:T1564.008</code> → <code>D3FEND:ApplicationConfiguration</code> (published relation)<br><code>ATTACK:T1624</code> → <code>D3FEND:ApplicationConfiguration</code> (source text)<br><code>ATTACK:T1624.001</code> → <code>D3FEND:ApplicationConfiguration</code> (common object)<br><code>ATTACK:T1653</code> → <code>D3FEND:ApplicationConfiguration</code> (source text)<br><code>CAPEC:CAPEC-176</code> → <code>D3FEND:ApplicationConfiguration</code> (source text)<br><code>CAPEC:CAPEC-271</code> → <code>D3FEND:ApplicationConfiguration</code> (common object)<br><code>CAPEC:CAPEC-38</code> → <code>D3FEND:ApplicationConfiguration</code> (source text)<br><code>CAPEC:CAPEC-536</code> → <code>D3FEND:ApplicationConfiguration</code> (common object)<br><code>CAPEC:CAPEC-75</code> → <code>D3FEND:ApplicationConfiguration</code> (common object)<br><code>ESTM:EST000008</code> → <code>D3FEND:ApplicationConfiguration</code> (source text)<br><code>ESTM:EST000065</code> → <code>D3FEND:ApplicationConfiguration</code> (source text) |
| target | <code>configuration_kind = cloud_configuration</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1535</code> → <code>D3FEND:CloudConfiguration</code> (source text)<br><code>ATTACK:T1578</code> → <code>D3FEND:CloudConfiguration</code> (source text)<br><code>ATTACK:T1578.005</code> → <code>D3FEND:CloudConfiguration</code> (published relation)<br><code>ATTACK:T1666</code> → <code>D3FEND:CloudConfiguration</code> (published relation) |
| target | <code>configuration_kind = cloud_metadata</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1578.002</code> → <code>D3FEND:CloudInstanceMetadata</code> (published relation)<br><code>ATTACK:T1578.004</code> → <code>D3FEND:CloudInstanceMetadata</code> (published relation) |
| target | <code>configuration_kind = compiler_configuration</code><br><code>representation = file</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1127.001</code> → <code>D3FEND:CompilerConfigurationFile</code> (published relation) |
| target | <code>configuration_kind = configuration_resource</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1546.014</code> → <code>D3FEND:ConfigurationResource</code> (published relation) |
| target | <code>configuration_kind = email_rule</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1564.008</code> → <code>D3FEND:EmailRule</code> (published relation) |
| target | <code>configuration_kind = group_policy</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1484</code> → <code>D3FEND:GroupPolicy</code> (published relation)<br><code>ATTACK:T1484.001</code> → <code>D3FEND:GroupPolicy</code> (common object) |
| target | <code>configuration_kind = operating_system_configuration</code><br><code>representation = file</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1543.002</code> → <code>D3FEND:OperatingSystemConfigurationFile</code> (published relation)<br><code>ATTACK:T1548.003</code> → <code>D3FEND:OperatingSystemConfigurationFile</code> (published relation)<br><code>ATTACK:T1556.003</code> → <code>D3FEND:OperatingSystemConfigurationFile</code> (published relation)<br><code>ATTACK:T1574.006</code> → <code>D3FEND:OperatingSystemConfigurationFile</code> (published relation) |
| target | <code>configuration_kind = operating_system_configuration</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:EX-0012.05</code> → <code>D3FEND:OperatingSystemConfiguration</code> (published relation) |
| target | <code>configuration_kind = operating_system_configuration</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1070.009</code> → <code>D3FEND:OperatingSystemConfiguration</code> (source text)<br><code>ATTACK:T1546</code> → <code>D3FEND:OperatingSystemConfiguration</code> (source text)<br><code>ATTACK:T1546.003</code> → <code>D3FEND:OperatingSystemConfiguration</code> (common object)<br><code>ATTACK:T1546.017</code> → <code>D3FEND:OperatingSystemConfiguration</code> (common object)<br><code>ATTACK:T1546.018</code> → <code>D3FEND:OperatingSystemConfiguration</code> (common object)<br><code>ATTACK:T1553.006</code> → <code>D3FEND:OperatingSystemConfiguration</code> (source text)<br><code>ATTACK:T1632.001</code> → <code>D3FEND:OperatingSystemConfiguration</code> (source text)<br><code>NISTMTC:STA-7</code> → <code>D3FEND:OperatingSystemConfiguration</code> (common object) |
| target | <code>configuration_kind = process_environment_variable</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1574.006</code> → <code>D3FEND:ProcessEnvironmentVariable</code> (source text)<br><code>ATTACK:T1574.007</code> → <code>D3FEND:ProcessEnvironmentVariable</code> (source text)<br><code>CAPEC:CAPEC-13</code> → <code>D3FEND:ProcessEnvironmentVariable</code> (source text) |
| target | <code>configuration_kind = script</code><br><code>script_context = system_init</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1037.004</code> → <code>D3FEND:SystemInitScript</code> (published relation) |
| target | <code>configuration_kind = shim</code><br><code>representation = database</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1546.011</code> → <code>D3FEND:ShimDatabase</code> (published relation) |
| target | <code>configuration_kind = software_defined_radio</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:EXF-0006.01</code> → <code>D3FEND:Software-definedRadioConfiguration</code> (published relation)<br><code>SPARTA:IA-0002</code> → <code>D3FEND:Software-definedRadioConfiguration</code> (published relation) |
| target | <code>configuration_kind = system_configuration</code><br><code>representation = database</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1027.011</code> → <code>D3FEND:SystemConfigurationDatabase</code> (source text)<br><code>ATTACK:T1137.006</code> → <code>D3FEND:SystemConfigurationDatabase</code> (published relation)<br><code>ATTACK:T1543.003</code> → <code>D3FEND:SystemConfigurationDatabase</code> (published relation)<br><code>ATTACK:T1546.012</code> → <code>D3FEND:SystemConfigurationDatabase</code> (published relation)<br><code>ATTACK:T1546.015</code> → <code>D3FEND:SystemConfigurationDatabase</code> (published relation)<br><code>ATTACK:T1564.003</code> → <code>D3FEND:SystemConfigurationDatabase</code> (published relation)<br><code>ATTACK:T1564.005</code> → <code>D3FEND:SystemConfigurationDatabase</code> (published relation)<br><code>CAPEC:CAPEC-203</code> → <code>D3FEND:SystemConfigurationDatabase</code> (source text)<br><code>CAPEC:CAPEC-270</code> → <code>D3FEND:SystemConfigurationDatabase</code> (source text)<br><code>CAPEC:CAPEC-556</code> → <code>D3FEND:SystemConfigurationDatabase</code> (source text)<br><code>CAPEC:CAPEC-579</code> → <code>D3FEND:SystemConfigurationDatabase</code> (source text)<br><code>ESTM:EST000053</code> → <code>D3FEND:SystemConfigurationDatabase</code> (source text) |
| target | <code>configuration_kind = system_configuration</code><br><code>representation = database_record</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1137.001</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (published relation)<br><code>ATTACK:T1137.002</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (published relation)<br><code>ATTACK:T1546.001</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (published relation)<br><code>ATTACK:T1546.002</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (published relation)<br><code>ATTACK:T1546.007</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (published relation)<br><code>ATTACK:T1546.008</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (published relation)<br><code>ATTACK:T1546.009</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (published relation)<br><code>ATTACK:T1546.010</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (published relation)<br><code>ATTACK:T1547.002</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (published relation)<br><code>ATTACK:T1547.003</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (published relation)<br><code>ATTACK:T1547.004</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (published relation)<br><code>ATTACK:T1547.005</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (published relation)<br><code>ATTACK:T1547.010</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (published relation)<br><code>ATTACK:T1548.002</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (published relation)<br><code>ATTACK:T1553.003</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (published relation)<br><code>ATTACK:T1556.002</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (published relation)<br><code>ATTACK:T1574.012</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (published relation) |
| target | <code>configuration_kind = system_configuration_init</code><br><code>representation = database_record</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1547.001</code> → <code>D3FEND:SystemConfigurationInitDatabaseRecord</code> (published relation)<br><code>ATTACK:T1574.011</code> → <code>D3FEND:SystemConfigurationInitDatabaseRecord</code> (published relation) |
| target | <code>configuration_kind = system_startup</code><br><code>representation = directory</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1037.005</code> → <code>D3FEND:SystemStartupDirectory</code> (published relation) |
| target | <code>configuration_kind = user_group</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1098.007</code> → <code>D3FEND:UserGroup</code> (source text) |
| target | <code>configuration_kind = user_init_configuration</code><br><code>representation = file</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1546.004</code> → <code>D3FEND:UserInitConfigurationFile</code> (published relation)<br><code>ATTACK:T1564.002</code> → <code>D3FEND:UserInitConfigurationFile</code> (published relation) |
| target | <code>configuration_kind = user_logon_init_resource</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1547.015</code> → <code>D3FEND:UserLogonInitResource</code> (published relation) |

<a id="unauthorized-modification-of-control-program"></a>

### Unauthorized modification of control program

An attacker may change or add records in the control program.

**Stencil** · [Control program](stencils-data-store.md#s-data-storage-control-program)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T0843</code> → <code>D3FEND:OTControlProgram</code> (published relation)<br><code>ATTACK:T0843.001</code> → <code>D3FEND:OTControlProgram</code> (common object)<br><code>ATTACK:T0843.002</code> → <code>D3FEND:OTControlProgram</code> (common object)<br><code>ATTACK:T0843.003</code> → <code>D3FEND:OTControlProgram</code> (common object)<br><code>ATTACK:T0873</code> → <code>D3FEND:OTControlProgram</code> (published relation)<br><code>ATTACK:T0873.001</code> → <code>D3FEND:OTControlProgram</code> (common object)<br><code>ATTACK:T0889</code> → <code>D3FEND:OTControlProgram</code> (published relation)<br><code>ESTM:EST000199</code> → <code>D3FEND:OTControlProgram</code> (source text)<br><code>ESTM:EST000211</code> → <code>D3FEND:OTControlProgram</code> (source text) |

<a id="unauthorized-modification-of-credential-storage"></a>

### Unauthorized modification of credential storage

An attacker may change or add records in the credential storage.

**Stencil** · [Credential storage](stencils-data-store.md#s-data-storage-credential-storage)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>backend = trust_store</code><br><code>credential_kind = certificate</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1553</code> → <code>D3FEND:CertificateTrustStore</code> (source text)<br><code>ATTACK:T1553.004</code> → <code>D3FEND:CertificateTrustStore</code> (published relation)<br><code>ATTACK:T1632</code> → <code>D3FEND:CertificateTrustStore</code> (source text)<br><code>CAPEC:CAPEC-479</code> → <code>D3FEND:CertificateTrustStore</code> (source text)<br><code>ESTM:EST000082</code> → <code>D3FEND:CertificateTrustStore</code> (source text)<br><code>NISTMTC:STA-7</code> → <code>D3FEND:CertificateTrustStore</code> (common object) |
| target | <code>credential_kind = access_token</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1134</code> → <code>D3FEND:AccessToken</code> (source text) |
| target | <code>credential_kind = cryptographic_key</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br><code>deployment = vehicle</code> if stated | <code>flow.authorization</code> | <code>SPARTA:PER-0004</code> → <code>D3FEND:CryptographicKey</code> (published relation) |
| target | <code>credential_kind = cryptographic_key</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>SPACESHIELD:T2013.001</code> → <code>D3FEND:CryptographicKey</code> (source text)<br><code>SPACESHIELD:T2013.002</code> → <code>D3FEND:CryptographicKey</code> (source text)<br><code>SPACESHIELD:T2026.001</code> → <code>D3FEND:CryptographicKey</code> (source text)<br><code>SPACESHIELD:T2027.001</code> → <code>D3FEND:CryptographicKey</code> (source text)<br><code>SPACESHIELD:T2055.001</code> → <code>D3FEND:CryptographicKey</code> (source text) |
| target | <code>credential_kind = session_cookie</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>CAPEC:CAPEC-31</code> → <code>D3FEND:SessionCookie</code> (source text)<br><code>CAPEC:CAPEC-464</code> → <code>D3FEND:SessionCookie</code> (source text) |
| target | flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T0892</code> → <code>D3FEND:Credential</code> (published relation)<br><code>ATTACK:T1098.001</code> → <code>D3FEND:Credential</code> (published relation)<br><code>SPACESHIELD:T2014.001</code> → <code>D3FEND:Credential</code> (source text) |

<a id="unauthorized-modification-of-event-logs"></a>

### Unauthorized modification of event logs

An attacker may change or add records in the event logs.

**Stencil** · [Event logs](stencils-data-store.md#s-data-storage-event-logs)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>log_kind = command_history_log</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.authorization</code> | <code>SPACESHIELD:T1070.001</code> → <code>D3FEND:CommandHistoryLog</code> (source text)<br><code>SPARTA:DE-0003.08</code> → <code>D3FEND:CommandHistoryLog</code> (published relation) |
| target | <code>log_kind = command_history_log</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1070.003</code> → <code>D3FEND:CommandHistoryLog</code> (published relation) |
| target | <code>log_kind = event_log</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br>satellite element | <code>flow.authorization</code> | <code>SPACESHIELD:T1070</code> → <code>D3FEND:EventLog</code> (source text) |
| target | <code>log_kind = event_log</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1070</code> → <code>D3FEND:EventLog</code> (source text)<br><code>ATTACK:T1070.007</code> → <code>D3FEND:EventLog</code> (common object)<br><code>ATTACK:T1630</code> → <code>D3FEND:EventLog</code> (source text)<br><code>ATTACK:T1630.001</code> → <code>D3FEND:EventLog</code> (common object)<br><code>ATTACK:T1630.002</code> → <code>D3FEND:EventLog</code> (common object)<br><code>ATTACK:T1630.003</code> → <code>D3FEND:EventLog</code> (common object)<br><code>ATTACK:T1685.005</code> → <code>D3FEND:EventLog</code> (source text)<br><code>ATTACK:T1685.006</code> → <code>D3FEND:EventLog</code> (source text)<br><code>CAPEC:CAPEC-268</code> → <code>D3FEND:EventLog</code> (source text)<br><code>CAPEC:CAPEC-81</code> → <code>D3FEND:EventLog</code> (source text)<br><code>CAPEC:CAPEC-93</code> → <code>D3FEND:EventLog</code> (source text)<br><code>ESTM:EST000081</code> → <code>D3FEND:EventLog</code> (source text)<br><code>NISTMTC:APP-43</code> → <code>D3FEND:EventLog</code> (common object)<br><code>NISTMTC:EMM-5</code> → <code>D3FEND:EventLog</code> (common object) |

<a id="unauthorized-modification-of-file-and-volume-repository"></a>

### Unauthorized modification of file and volume repository

An attacker may change or add records in the file and volume repository.

**Stencil** · [File and volume repository](stencils-data-store.md#s-data-storage-repository)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>access_scope = network</code><br><code>storage_model = file_share</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1074.002</code> → <code>D3FEND:NetworkFileShareResource</code> (published relation)<br><code>ATTACK:T1080</code> → <code>D3FEND:NetworkFileShareResource</code> (published relation)<br><code>ATTACK:T1491.002</code> → <code>D3FEND:NetworkFileShareResource</code> (published relation)<br><code>CAPEC:CAPEC-562</code> → <code>D3FEND:NetworkFileShareResource</code> (source text)<br><code>ESTM:EST000137</code> → <code>D3FEND:NetworkFileShareResource</code> (source text) |
| target | <code>access_scope = web</code><br><code>representation = file</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1491</code> → <code>D3FEND:WebFileResource</code> (source text)<br><code>ATTACK:T1491.001</code> → <code>D3FEND:WebFileResource</code> (common object)<br><code>ATTACK:T1491.002</code> → <code>D3FEND:WebFileResource</code> (source text)<br><code>CAPEC:CAPEC-650</code> → <code>D3FEND:WebFileResource</code> (source text) |
| target | <code>representation = file</code><br><code>script_context = network_init</code><br><code>stored_content = script</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1037.003</code> → <code>D3FEND:NetworkInitScriptFileResource</code> (published relation) |
| target | <code>representation = file</code><br><code>script_context = user_startup</code><br><code>stored_content = script</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1547.001</code> → <code>D3FEND:UserStartupScriptFile</code> (published relation)<br><code>ATTACK:T1547.009</code> → <code>D3FEND:UserStartupScriptFile</code> (published relation) |
| target | <code>representation = file</code><br><code>script_context = web</code><br><code>stored_content = script</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1505.003</code> → <code>D3FEND:WebScriptFile</code> (published relation) |
| target | <code>representation = file</code><br><code>stored_content = archive</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1560</code> → <code>D3FEND:ArchiveFile</code> (published relation)<br><code>ATTACK:T1560.001</code> → <code>D3FEND:ArchiveFile</code> (published relation)<br><code>ATTACK:T1560.002</code> → <code>D3FEND:ArchiveFile</code> (published relation) |
| target | <code>representation = file</code><br><code>stored_content = custom_archive</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1560.003</code> → <code>D3FEND:CustomArchiveFile</code> (published relation) |
| target | <code>representation = file</code><br><code>stored_content = document</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1221</code> → <code>D3FEND:DocumentFile</code> (source text)<br><code>CAPEC:CAPEC-146</code> → <code>D3FEND:DocumentFile</code> (source text) |
| target | <code>representation = file</code><br><code>stored_content = executable</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1027.002</code> → <code>D3FEND:ExecutableFile</code> (published relation)<br><code>ATTACK:T1027.004</code> → <code>D3FEND:ExecutableFile</code> (published relation)<br><code>ATTACK:T1140</code> → <code>D3FEND:ExecutableFile</code> (published relation)<br><code>ATTACK:T1546.002</code> → <code>D3FEND:ExecutableFile</code> (published relation)<br><code>ATTACK:T1565.003</code> → <code>D3FEND:ExecutableFile</code> (published relation)<br><code>ATTACK:T1574.005</code> → <code>D3FEND:ExecutableFile</code> (source text)<br><code>ATTACK:T1574.007</code> → <code>D3FEND:ExecutableFile</code> (published relation)<br><code>ATTACK:T1574.008</code> → <code>D3FEND:ExecutableFile</code> (published relation)<br><code>ATTACK:T1574.009</code> → <code>D3FEND:ExecutableFile</code> (published relation)<br><code>CAPEC:CAPEC-17</code> → <code>D3FEND:ExecutableFile</code> (source text)<br><code>CAPEC:CAPEC-177</code> → <code>D3FEND:ExecutableFile</code> (common object)<br><code>CAPEC:CAPEC-263</code> → <code>D3FEND:ExecutableFile</code> (common object)<br><code>CAPEC:CAPEC-558</code> → <code>D3FEND:ExecutableFile</code> (source text)<br><code>CAPEC:CAPEC-563</code> → <code>D3FEND:ExecutableFile</code> (common object)<br><code>CAPEC:CAPEC-572</code> → <code>D3FEND:ExecutableFile</code> (source text)<br><code>CAPEC:CAPEC-642</code> → <code>D3FEND:ExecutableFile</code> (source text)<br><code>CAPEC:CAPEC-655</code> → <code>D3FEND:ExecutableFile</code> (source text)<br><code>ESTM:EST000039</code> → <code>D3FEND:ExecutableFile</code> (source text)<br><code>ESTM:EST000047</code> → <code>D3FEND:ExecutableFile</code> (source text)<br><code>ESTM:EST000069</code> → <code>D3FEND:ExecutableFile</code> (source text)<br><code>ESTM:EST000071</code> → <code>D3FEND:ExecutableFile</code> (source text) |
| target | <code>representation = file</code><br><code>stored_content = office_application</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1137</code> → <code>D3FEND:OfficeApplicationFile</code> (source text)<br><code>ATTACK:T1137.003</code> → <code>D3FEND:OfficeApplicationFile</code> (published relation)<br><code>ATTACK:T1564.007</code> → <code>D3FEND:OfficeApplicationFile</code> (published relation) |
| target | <code>representation = file</code><br><code>stored_content = operating_system</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ESTM:EST000056</code> → <code>D3FEND:OperatingSystemFile</code> (source text) |
| target | <code>representation = file</code><br><code>stored_content = operating_system_executable</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1645</code> → <code>D3FEND:OperatingSystemExecutableFile</code> (source text)<br><code>NISTMTC:APP-27</code> → <code>D3FEND:OperatingSystemExecutableFile</code> (common object) |
| target | <code>representation = file</code><br><code>stored_content = operating_system_shared_library</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1556.003</code> → <code>D3FEND:OperatingSystemSharedLibraryFile</code> (published relation) |
| target | <code>representation = file</code><br><code>stored_content = property_list</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1543.001</code> → <code>D3FEND:PropertyListFile</code> (published relation)<br><code>ATTACK:T1543.004</code> → <code>D3FEND:PropertyListFile</code> (published relation)<br><code>ATTACK:T1546.014</code> → <code>D3FEND:PropertyListFile</code> (published relation)<br><code>ATTACK:T1564.003</code> → <code>D3FEND:PropertyListFile</code> (published relation)<br><code>ATTACK:T1647</code> → <code>D3FEND:PropertyListFile</code> (source text) |
| target | <code>representation = file</code><br><code>stored_content = shared_library</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T0851</code> → <code>D3FEND:SharedLibraryFile</code> (published relation)<br><code>ATTACK:T1014</code> → <code>D3FEND:SharedLibraryFile</code> (published relation)<br><code>ATTACK:T1505.005</code> → <code>D3FEND:SharedLibraryFile</code> (source text)<br><code>ATTACK:T1547.008</code> → <code>D3FEND:SharedLibraryFile</code> (published relation)<br><code>ATTACK:T1556.002</code> → <code>D3FEND:SharedLibraryFile</code> (published relation)<br><code>ATTACK:T1574</code> → <code>D3FEND:SharedLibraryFile</code> (source text)<br><code>ATTACK:T1574.001</code> → <code>D3FEND:SharedLibraryFile</code> (published relation)<br><code>ATTACK:T1574.004</code> → <code>D3FEND:SharedLibraryFile</code> (published relation)<br><code>ATTACK:T1574.012</code> → <code>D3FEND:SharedLibraryFile</code> (published relation)<br><code>ATTACK:T1574.014</code> → <code>D3FEND:SharedLibraryFile</code> (common object)<br><code>ATTACK:T1625</code> → <code>D3FEND:SharedLibraryFile</code> (source text)<br><code>ATTACK:T1625.001</code> → <code>D3FEND:SharedLibraryFile</code> (common object)<br><code>CAPEC:CAPEC-159</code> → <code>D3FEND:SharedLibraryFile</code> (source text)<br><code>CAPEC:CAPEC-448</code> → <code>D3FEND:SharedLibraryFile</code> (source text)<br><code>CAPEC:CAPEC-471</code> → <code>D3FEND:SharedLibraryFile</code> (source text)<br><code>CAPEC:CAPEC-641</code> → <code>D3FEND:SharedLibraryFile</code> (source text)<br><code>ESTM:EST000059</code> → <code>D3FEND:SharedLibraryFile</code> (source text)<br><code>NISTMTC:APP-27</code> → <code>D3FEND:SharedLibraryFile</code> (common object) |
| target | <code>representation = file</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br>satellite element | <code>flow.authorization</code> | <code>AERO:SV-IT-2</code> → <code>D3FEND:File</code> (source text)<br><code>SPACESHIELD:T2054</code> → <code>D3FEND:File</code> (source text)<br><code>SPACESHIELD:T2054.001</code> → <code>D3FEND:File</code> (source text)<br><code>SPARTA:DE-0003.12</code> → <code>D3FEND:File</code> (source text)<br><code>SPARTA:EX-0012.13</code> → <code>D3FEND:File</code> (source text)<br><code>SPARTA:IMP-0010</code> → <code>D3FEND:File</code> (source text) |
| target | <code>representation = file</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1027</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1027.003</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1027.006</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1027.007</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1027.008</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1027.009</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1027.010</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1027.012</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1027.013</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1027.014</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1027.015</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1027.016</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1027.017</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1027.018</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1070.009</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1070.010</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1074.001</code> → <code>D3FEND:File</code> (published relation)<br><code>ATTACK:T1105</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1220</code> → <code>D3FEND:File</code> (published relation)<br><code>ATTACK:T1406</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1406.001</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1406.002</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1544</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1564</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1564.009</code> → <code>D3FEND:File</code> (published relation)<br><code>ATTACK:T1564.012</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1565</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1565.001</code> → <code>D3FEND:File</code> (published relation)<br><code>ATTACK:T1570</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1628</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1628.003</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1630</code> → <code>D3FEND:File</code> (source text)<br><code>ATTACK:T1630.001</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1630.002</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1630.003</code> → <code>D3FEND:File</code> (common object)<br><code>ATTACK:T1641</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-132</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-165</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-168</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-23</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-27</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-29</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-35</code> → <code>D3FEND:File</code> (source text)<br><code>CAPEC:CAPEC-636</code> → <code>D3FEND:File</code> (source text)<br><code>ESTM:EST000017</code> → <code>D3FEND:File</code> (source text)<br><code>ESTM:EST000051</code> → <code>D3FEND:File</code> (source text)<br><code>ESTM:EST000061</code> → <code>D3FEND:File</code> (source text)<br><code>ESTM:EST000074</code> → <code>D3FEND:File</code> (source text)<br><code>ESTM:EST000086</code> → <code>D3FEND:File</code> (source text)<br><code>ESTM:EST000106</code> → <code>D3FEND:File</code> (source text)<br><code>ESTM:EST000134</code> → <code>D3FEND:File</code> (source text)<br><code>ESTM:EST000193</code> → <code>D3FEND:File</code> (source text)<br><code>NISTMTC:APP-21</code> → <code>D3FEND:File</code> (common object)<br><code>NISTMTC:APP-43</code> → <code>D3FEND:File</code> (common object)<br><code>NISTMTC:EMM-5</code> → <code>D3FEND:File</code> (common object) |
| target | <code>representation = record</code><br><code>stored_content = volume_boot</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1542.003</code> → <code>D3FEND:VolumeBootRecord</code> (published relation) |
| target | <code>script_context = executable</code><br><code>stored_content = script</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1137.001</code> → <code>D3FEND:ExecutableScript</code> (published relation)<br><code>ATTACK:T1546.005</code> → <code>D3FEND:ExecutableScript</code> (published relation) |
| target | <code>script_context = init</code><br><code>stored_content = script</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1037</code> → <code>D3FEND:InitScript</code> (source text)<br><code>ATTACK:T1398</code> → <code>D3FEND:InitScript</code> (source text)<br><code>CAPEC:CAPEC-564</code> → <code>D3FEND:InitScript</code> (source text)<br><code>NISTMTC:APP-26</code> → <code>D3FEND:InitScript</code> (common object)<br><code>NISTMTC:APP-27</code> → <code>D3FEND:InitScript</code> (common object) |
| target | <code>script_context = powershell_profile</code><br><code>stored_content = script</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1546.013</code> → <code>D3FEND:PowerShellProfileScript</code> (published relation) |
| target | <code>script_context = user_init</code><br><code>stored_content = script</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1037.001</code> → <code>D3FEND:UserInitScript</code> (published relation)<br><code>ATTACK:T1037.002</code> → <code>D3FEND:UserInitScript</code> (published relation) |
| target | <code>snapshot_scope = computing</code><br><code>stored_content = snapshot</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1578.001</code> → <code>D3FEND:ComputingSnapshot</code> (published relation) |
| target | <code>storage_medium = boot_rom</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:DE-0008</code> → <code>D3FEND:BootROM</code> (published relation)<br><code>SPARTA:EX-0004</code> → <code>D3FEND:BootROM</code> (published relation) |
| target | <code>storage_medium = flash_memory</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:EX-0007</code> → <code>D3FEND:FlashMemory</code> (published relation)<br><code>SPARTA:PER-0001</code> → <code>D3FEND:FlashMemory</code> (source text) |
| target | <code>storage_medium = flash_memory</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>CAPEC:CAPEC-458</code> → <code>D3FEND:FlashMemory</code> (source text)<br><code>ESTM:EST000058</code> → <code>D3FEND:FlashMemory</code> (source text) |
| target | <code>storage_medium = processor_cache_memory</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:EX-0007</code> → <code>D3FEND:CacheMemory</code> (published relation) |
| target | <code>storage_medium = processor_register</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:EX-0007</code> → <code>D3FEND:ProcessorRegister</code> (published relation)<br><code>SPARTA:EX-0012.01</code> → <code>D3FEND:ProcessorRegister</code> (source text) |
| target | <code>storage_medium = processor_register</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>CAPEC:CAPEC-680</code> → <code>D3FEND:ProcessorRegister</code> (source text) |
| target | <code>storage_medium = ram</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.authorization</code> | <code>AERO:SV-AV-6</code> → <code>D3FEND:RAM</code> (source text)<br><code>AERO:SV-IT-4</code> → <code>D3FEND:RAM</code> (source text)<br><code>SPARTA:EX-0007</code> → <code>D3FEND:RAM</code> (source text)<br><code>SPARTA:EX-0012.03</code> → <code>D3FEND:RAM</code> (source text) |
| target | <code>storage_medium = ram</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br>satellite element | <code>flow.authorization</code> | <code>SPACESHIELD:T2054.003</code> → <code>D3FEND:RAM</code> (source text) |
| target | <code>storage_medium = ram</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>CAPEC:CAPEC-124</code> → <code>D3FEND:RAM</code> (source text)<br><code>CAPEC:CAPEC-129</code> → <code>D3FEND:RAM</code> (source text)<br><code>CAPEC:CAPEC-456</code> → <code>D3FEND:RAM</code> (source text)<br><code>CAPEC:CAPEC-679</code> → <code>D3FEND:RAM</code> (source text)<br><code>ESTM:EST000010</code> → <code>D3FEND:RAM</code> (source text)<br><code>ESTM:EST000026</code> → <code>D3FEND:RAM</code> (source text) |
| target | <code>storage_medium = removable_media_device</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br>satellite element | <code>flow.authorization</code> | <code>SPARTA:IA-0011</code> → <code>D3FEND:RemovableMediaDevice</code> (source text) |
| target | <code>storage_medium = removable_media_device</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T0847</code> → <code>D3FEND:RemovableMediaDevice</code> (source text)<br><code>ATTACK:T1091</code> → <code>D3FEND:RemovableMediaDevice</code> (source text)<br><code>CAPEC:CAPEC-457</code> → <code>D3FEND:RemovableMediaDevice</code> (source text) |
| target | <code>storage_model = file_system</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1564.013</code> → <code>D3FEND:FileSystem</code> (source text) |
| target | <code>storage_tier = primary</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:PER-0001</code> → <code>D3FEND:PrimaryStorage</code> (published relation) |
| target | <code>stored_content = boot_sector</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:DE-0007</code> → <code>D3FEND:BootSector</code> (published relation)<br><code>SPARTA:EX-0010.03</code> → <code>D3FEND:BootSector</code> (published relation) |
| target | <code>stored_content = boot_sector</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T0851</code> → <code>D3FEND:BootSector</code> (published relation)<br><code>ATTACK:T1014</code> → <code>D3FEND:BootSector</code> (published relation)<br><code>ATTACK:T1542.003</code> → <code>D3FEND:BootSector</code> (published relation)<br><code>CAPEC:CAPEC-552</code> → <code>D3FEND:BootSector</code> (source text)<br><code>ESTM:EST000035</code> → <code>D3FEND:BootSector</code> (source text) |
| target | <code>stored_content = code</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br>satellite element | <code>flow.authorization</code> | <code>AERO:SV-SP-10</code> → <code>D3FEND:CodeRepository</code> (source text) |
| target | <code>stored_content = code</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1677</code> → <code>D3FEND:CodeRepository</code> (source text) |
| target | <code>stored_content = container_image</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1525</code> → <code>D3FEND:ContainerImage</code> (published relation)<br><code>ATTACK:T1612</code> → <code>D3FEND:ContainerImage</code> (source text) |
| target | <code>stored_content = email</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1070.008</code> → <code>D3FEND:Email</code> (source text)<br><code>CAPEC:CAPEC-134</code> → <code>D3FEND:Email</code> (source text) |
| target | <code>stored_content = executable_binary</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1027.001</code> → <code>D3FEND:ExecutableBinary</code> (published relation)<br><code>ATTACK:T1546.006</code> → <code>D3FEND:ExecutableBinary</code> (published relation)<br><code>ATTACK:T1546.008</code> → <code>D3FEND:ExecutableBinary</code> (published relation) |
| target | <code>stored_content = file_system_metadata</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1070.006</code> → <code>D3FEND:FileSystemMetadata</code> (published relation)<br><code>ATTACK:T1553.001</code> → <code>D3FEND:FileSystemMetadata</code> (published relation)<br><code>ATTACK:T1553.005</code> → <code>D3FEND:FileSystemMetadata</code> (source text)<br><code>ATTACK:T1564.001</code> → <code>D3FEND:FileSystemMetadata</code> (published relation)<br><code>ATTACK:T1564.004</code> → <code>D3FEND:FileSystemMetadata</code> (published relation)<br><code>ATTACK:T1564.014</code> → <code>D3FEND:FileSystemMetadata</code> (source text)<br><code>ESTM:EST000040</code> → <code>D3FEND:FileSystemMetadata</code> (source text)<br><code>ESTM:EST000093</code> → <code>D3FEND:FileSystemMetadata</code> (source text) |
| target | <code>stored_content = kernel_module</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:DE-0007</code> → <code>D3FEND:KernelModule</code> (published relation)<br><code>SPARTA:EX-0010.03</code> → <code>D3FEND:KernelModule</code> (published relation) |
| target | <code>stored_content = kernel_module</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T0851</code> → <code>D3FEND:KernelModule</code> (published relation)<br><code>ATTACK:T1014</code> → <code>D3FEND:KernelModule</code> (published relation)<br><code>ATTACK:T1547.006</code> → <code>D3FEND:KernelModule</code> (published relation)<br><code>ESTM:EST000043</code> → <code>D3FEND:KernelModule</code> (source text) |
| target | <code>stored_content = software_library</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>CAPEC:CAPEC-538</code> → <code>D3FEND:SoftwareLibrary</code> (source text) |
| target | <code>stored_content = software_package</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br>satellite element | <code>flow.authorization</code> | <code>SPARTA:IA-0001.02</code> → <code>D3FEND:SoftwarePackage</code> (source text) |
| target | <code>stored_content = software_package</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1474</code> → <code>D3FEND:SoftwarePackage</code> (source text)<br><code>ATTACK:T1474.001</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>ATTACK:T1474.003</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>ATTACK:T1546.016</code> → <code>D3FEND:SoftwarePackage</code> (source text)<br><code>CAPEC:CAPEC-184</code> → <code>D3FEND:SoftwarePackage</code> (source text)<br><code>CAPEC:CAPEC-185</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>CAPEC:CAPEC-186</code> → <code>D3FEND:SoftwarePackage</code> (source text)<br><code>CAPEC:CAPEC-187</code> → <code>D3FEND:SoftwarePackage</code> (source text)<br><code>CAPEC:CAPEC-445</code> → <code>D3FEND:SoftwarePackage</code> (source text)<br><code>CAPEC:CAPEC-446</code> → <code>D3FEND:SoftwarePackage</code> (source text)<br><code>CAPEC:CAPEC-533</code> → <code>D3FEND:SoftwarePackage</code> (source text)<br><code>CAPEC:CAPEC-669</code> → <code>D3FEND:SoftwarePackage</code> (source text)<br><code>CAPEC:CAPEC-673</code> → <code>D3FEND:SoftwarePackage</code> (source text)<br><code>ESTM:EST000066</code> → <code>D3FEND:SoftwarePackage</code> (source text)<br><code>ESTM:EST000131</code> → <code>D3FEND:SoftwarePackage</code> (source text)<br><code>NISTMTC:APP-6</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-0</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-1</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-10</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-11</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-12</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-13</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-14</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-15</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-16</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-17</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-18</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-19</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-2</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-20</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-21</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-3</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-4</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-5</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-6</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-7</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-8</code> → <code>D3FEND:SoftwarePackage</code> (common object)<br><code>NISTMTC:SPC-9</code> → <code>D3FEND:SoftwarePackage</code> (common object) |
| target | <code>stored_content = symbolic_link</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1547.009</code> → <code>D3FEND:SymbolicLink</code> (published relation) |
| target | flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1564.005</code> → <code>D3FEND:Storage</code> (published relation) |

<a id="unauthorized-modification-of-firmware"></a>

### Unauthorized modification of firmware

An attacker may change or add records in the firmware.

**Stencil** · [Firmware](stencils-data-store.md#s-data-storage-firmware)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>firmware_target = system</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:DE-0007</code> → <code>D3FEND:SystemFirmware</code> (published relation)<br><code>SPARTA:DE-0008</code> → <code>D3FEND:SystemFirmware</code> (published relation)<br><code>SPARTA:EX-0010.03</code> → <code>D3FEND:SystemFirmware</code> (published relation) |
| target | <code>firmware_target = system</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1542</code> → <code>D3FEND:SystemFirmware</code> (source text)<br><code>ATTACK:T1542.001</code> → <code>D3FEND:SystemFirmware</code> (published relation)<br><code>ATTACK:T1542.004</code> → <code>D3FEND:SystemFirmware</code> (published relation)<br><code>ATTACK:T1693.001</code> → <code>D3FEND:SystemFirmware</code> (source text)<br><code>CAPEC:CAPEC-532</code> → <code>D3FEND:SystemFirmware</code> (source text)<br><code>ESTM:EST000036</code> → <code>D3FEND:SystemFirmware</code> (source text)<br><code>ESTM:EST000052</code> → <code>D3FEND:SystemFirmware</code> (source text)<br><code>ESTM:EST000060</code> → <code>D3FEND:SystemFirmware</code> (source text)<br><code>ESTM:EST000201</code> → <code>D3FEND:SystemFirmware</code> (source text)<br><code>ESTM:EST000210</code> → <code>D3FEND:SystemFirmware</code> (source text) |
| target | flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br>UAV element | <code>flow.authorization</code> | <code>A38:HW-FF</code> → <code>D3FEND:Firmware</code> (published relation)<br><code>A38:SW-FM</code> → <code>D3FEND:Firmware</code> (published relation)<br><code>A38:SW-SCA</code> → <code>D3FEND:Firmware</code> (published relation) |
| target | flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:EX-0005</code> → <code>D3FEND:Firmware</code> (source text) |
| target | flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br>satellite element | <code>flow.authorization</code> | <code>SPACESHIELD:T1542.001</code> → <code>D3FEND:Firmware</code> (published relation)<br><code>SPACESHIELD:T2041.001</code> → <code>D3FEND:Firmware</code> (published relation)<br><code>SPARTA:IMP-0012</code> → <code>D3FEND:Firmware</code> (published relation) |
| target | flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T0851</code> → <code>D3FEND:Firmware</code> (published relation)<br><code>ATTACK:T1014</code> → <code>D3FEND:Firmware</code> (published relation)<br><code>ATTACK:T1495</code> → <code>D3FEND:Firmware</code> (source text)<br><code>ATTACK:T1542.002</code> → <code>D3FEND:Firmware</code> (published relation)<br><code>ATTACK:T1693</code> → <code>D3FEND:Firmware</code> (source text)<br><code>ATTACK:T1693.002</code> → <code>D3FEND:Firmware</code> (source text)<br><code>CAPEC:CAPEC-552</code> → <code>D3FEND:Firmware</code> (source text)<br><code>CAPEC:CAPEC-638</code> → <code>D3FEND:Firmware</code> (published relation)<br><code>CAPEC:CAPEC-665</code> → <code>D3FEND:Firmware</code> (source text)<br><code>CAPEC:CAPEC-677</code> → <code>D3FEND:Firmware</code> (source text)<br><code>CAPEC:CAPEC-682</code> → <code>D3FEND:Firmware</code> (source text)<br><code>ESTM:EST000072</code> → <code>D3FEND:Firmware</code> (source text) |

<a id="unauthorized-modification-of-data-store"></a>

### Unauthorized modification of data store

An attacker may change or add records in the data store.

**Stencil** · [Generic store](stencils-data-store.md#s-data-storage)


**Paths from its functions or kinds** · [Unauthorized modification of configuration](threats-loss-of-integrity.md#unauthorized-modification-of-configuration), [Unauthorized modification of control program](threats-loss-of-integrity.md#unauthorized-modification-of-control-program), [Unauthorized modification of credential storage](threats-loss-of-integrity.md#unauthorized-modification-of-credential-storage), [Unauthorized modification of event logs](threats-loss-of-integrity.md#unauthorized-modification-of-event-logs), [Unauthorized modification of firmware](threats-loss-of-integrity.md#unauthorized-modification-of-firmware), [Unauthorized modification of identity records](threats-loss-of-integrity.md#unauthorized-modification-of-identity-records), [Unauthorized modification of job schedule](threats-loss-of-integrity.md#unauthorized-modification-of-job-schedule), [Unauthorized modification of mission archive](threats-loss-of-integrity.md#unauthorized-modification-of-mission-archive), [Unauthorized modification of file and volume repository](threats-loss-of-integrity.md#unauthorized-modification-of-file-and-volume-repository)

<a id="unauthorized-modification-of-identity-records"></a>

### Unauthorized modification of identity records

An attacker may change or add records in the identity records.

**Stencil** · [Identity records](stencils-data-store.md#s-data-storage-identity-records)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>account_type = user</code><br><code>identity_scope = cloud</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1136.003</code> → <code>D3FEND:CloudUserAccount</code> (published relation) |
| target | <code>account_type = user</code><br><code>identity_scope = domain</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1098.002</code> → <code>D3FEND:DomainUserAccount</code> (published relation)<br><code>ATTACK:T1136.002</code> → <code>D3FEND:DomainUserAccount</code> (published relation) |
| target | <code>account_type = user</code><br><code>identity_scope = global</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1098.003</code> → <code>D3FEND:GlobalUserAccount</code> (published relation) |
| target | <code>account_type = user</code><br><code>identity_scope = local</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1136.001</code> → <code>D3FEND:LocalUserAccount</code> (published relation)<br><code>ATTACK:T1564.002</code> → <code>D3FEND:LocalUserAccount</code> (source text) |
| target | <code>account_type = user</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1036.010</code> → <code>D3FEND:UserAccount</code> (source text)<br><code>ATTACK:T1098</code> → <code>D3FEND:UserAccount</code> (published relation)<br><code>ATTACK:T1098.004</code> → <code>D3FEND:UserAccount</code> (common object)<br><code>ATTACK:T1098.005</code> → <code>D3FEND:UserAccount</code> (common object)<br><code>ATTACK:T1098.006</code> → <code>D3FEND:UserAccount</code> (common object)<br><code>ATTACK:T1136</code> → <code>D3FEND:UserAccount</code> (published relation)<br><code>ESTM:EST000034</code> → <code>D3FEND:UserAccount</code> (source text)<br><code>ESTM:EST000037</code> → <code>D3FEND:UserAccount</code> (source text) |

<a id="unauthorized-modification-of-job-schedule"></a>

### Unauthorized modification of job schedule

An attacker may change or add records in the job schedule.

**Stencil** · [Job Schedule](stencils-data-store.md#s-data-storage-job-schedule)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.authorization</code> | <code>AERO:SV-AV-4</code> → <code>D3FEND:JobSchedule</code> (source text)<br><code>SPARTA:EX-0008</code> → <code>D3FEND:JobSchedule</code> (source text)<br><code>SPARTA:EX-0008.01</code> → <code>D3FEND:JobSchedule</code> (source text)<br><code>SPARTA:EX-0008.02</code> → <code>D3FEND:JobSchedule</code> (source text) |
| target | flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1053</code> → <code>D3FEND:JobSchedule</code> (published relation)<br><code>ATTACK:T1053.002</code> → <code>D3FEND:JobSchedule</code> (common object)<br><code>ATTACK:T1053.003</code> → <code>D3FEND:JobSchedule</code> (common object)<br><code>ATTACK:T1053.006</code> → <code>D3FEND:JobSchedule</code> (common object)<br><code>ATTACK:T1053.007</code> → <code>D3FEND:JobSchedule</code> (common object) |

<a id="unauthorized-modification-of-mission-archive"></a>

### Unauthorized modification of mission archive

An attacker may change or add records in the mission archive.

**Stencil** · [Mission archive](stencils-data-store.md#s-data-storage-mission-archive)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br>flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code> | <code>flow.authorization</code> | <code>ATTACK:T1565</code> → <code>AEROGND:GF:Data Processing/Telemetry &amp; Mission Data Archival</code> (published list)<br><code>ATTACK:T1565.001</code> → <code>AEROGND:GF:Network Storage Services/Mission Storage Services (e.g., NAS/SAN)</code> (published list) |
| target | flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>flow_attrs.operation = ['write', 'create', 'append']</code><br>satellite element | <code>flow.authorization</code> | <code>SPACESHIELD:T2054.001</code> → <code>SPARTA:SD-0.0_1.0_1.0_9.0</code> (source text)<br><code>SPARTA:EX-0012.06</code> → <code>SPARTA:SD-0.0_1.0_1.0_9.0</code> (published list) |

## Process

<a id="unauthorized-modification-of-api-credential-and-token-management"></a>

### Unauthorized modification of API credential and token management

An attacker may change the program, settings or state of API credential and token management, so its output can no longer be trusted.

**Stencil** · [API Credential and Token Management](stencils-process.md#p-ground-station-as-a-service-api-credential-and-token-management)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1098</code> → <code>AEROGND:GF:Access &amp; Credential Management/API Credential and Token Management</code> (published list)<br><code>ATTACK:T1098.004</code> → <code>AEROGND:GF:Access &amp; Credential Management/API Credential and Token Management</code> (common object)<br><code>ATTACK:T1098.005</code> → <code>AEROGND:GF:Access &amp; Credential Management/API Credential and Token Management</code> (common object)<br><code>ATTACK:T1098.006</code> → <code>AEROGND:GF:Access &amp; Credential Management/API Credential and Token Management</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of ground station service](threats-loss-of-integrity.md#unauthorized-modification-of-ground-station-service)

<a id="unauthorized-modification-of-access-enforcement"></a>

### Unauthorized modification of access enforcement

An attacker may change the program, settings or state of access enforcement, so its output can no longer be trusted.

**Stencil** · [Access enforcement](stencils-process.md#p-shared-access-control)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1484</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (published list)<br><code>ATTACK:T1484.001</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (common object)<br><code>ATTACK:T1556</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (published list)<br><code>ATTACK:T1556.001</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (common object)<br><code>ATTACK:T1556.004</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (common object)<br><code>ATTACK:T1556.005</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (common object)<br><code>ATTACK:T1556.006</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (common object)<br><code>ATTACK:T1556.007</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (common object)<br><code>ATTACK:T1556.008</code> → <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of launch integration &amp; operations](threats-loss-of-integrity.md#unauthorized-modification-of-launch-integration-operations), [Unauthorized modification of mission operations center](threats-loss-of-integrity.md#unauthorized-modification-of-mission-operations-center)

<a id="unauthorized-modification-of-access-management"></a>

### Unauthorized modification of access management

An attacker may change the program, settings or state of access management, so its output can no longer be trusted.

**Stencil** · [Access management](stencils-process.md#p-access-management)


**Paths from its functions or kinds** · [Unauthorized modification of access enforcement](threats-loss-of-integrity.md#unauthorized-modification-of-access-enforcement), [Unauthorized modification of authentication](threats-loss-of-integrity.md#unauthorized-modification-of-authentication)

<a id="unauthorized-modification-of-application-execution"></a>

### Unauthorized modification of application execution

An attacker may change the program, settings or state of application execution, so its output can no longer be trusted.

**Stencil** · [Application execution](stencils-process.md#p-computing-application-execution)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>application_interface = web</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1056.003</code> → <code>D3FEND:WebApplication</code> (published relation) |
| target | <code>application_kind = browser</code> | <code>input_validation</code> | <code>CAPEC:CAPEC-104</code> → <code>D3FEND:Browser</code> (source text)<br><code>CAPEC:CAPEC-18</code> → <code>D3FEND:Browser</code> (source text)<br><code>CAPEC:CAPEC-182</code> → <code>D3FEND:Browser</code> (source text)<br><code>CAPEC:CAPEC-198</code> → <code>D3FEND:Browser</code> (common object)<br><code>CAPEC:CAPEC-209</code> → <code>D3FEND:Browser</code> (common object)<br><code>CAPEC:CAPEC-243</code> → <code>D3FEND:Browser</code> (common object)<br><code>CAPEC:CAPEC-244</code> → <code>D3FEND:Browser</code> (source text)<br><code>CAPEC:CAPEC-245</code> → <code>D3FEND:Browser</code> (common object)<br><code>CAPEC:CAPEC-247</code> → <code>D3FEND:Browser</code> (common object)<br><code>CAPEC:CAPEC-32</code> → <code>D3FEND:Browser</code> (source text)<br><code>CAPEC:CAPEC-500</code> → <code>D3FEND:Browser</code> (source text)<br><code>CAPEC:CAPEC-588</code> → <code>D3FEND:Browser</code> (source text)<br><code>CAPEC:CAPEC-591</code> → <code>D3FEND:Browser</code> (source text)<br><code>CAPEC:CAPEC-592</code> → <code>D3FEND:Browser</code> (source text)<br><code>CAPEC:CAPEC-63</code> → <code>D3FEND:Browser</code> (source text) |
| target | <code>application_kind = browser</code> | <code>flow.source_authentication</code> | <code>CAPEC:CAPEC-178</code> → <code>D3FEND:Browser</code> (source text)<br><code>CAPEC:CAPEC-199</code> → <code>D3FEND:Browser</code> (source text) |
| target | <code>application_kind = browser</code> | — | <code>CAPEC:CAPEC-86</code> → <code>D3FEND:Browser</code> (source text) |
| target | <code>application_kind = browser_extension</code> | — | <code>ATTACK:T1176</code> → <code>D3FEND:BrowserExtension</code> (published relation)<br><code>ATTACK:T1176.001</code> → <code>D3FEND:BrowserExtension</code> (common object) |
| target | <code>application_kind = office_application</code> | — | <code>ATTACK:T1137.006</code> → <code>D3FEND:OfficeApplication</code> (published relation) |
| target | <code>application_kind = waveform_processing</code><br><code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPARTA:EXF-0006.01</code> → <code>D3FEND:Software-definedRadioWaveformApplication</code> (published relation)<br><code>SPARTA:IA-0002</code> → <code>D3FEND:Software-definedRadioWaveformApplication</code> (published relation) |
| target | <code>execution_role = client</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1554</code> → <code>D3FEND:ClientApplication</code> (published relation) |
| target | <code>execution_role = service</code><br><code>network_service = present</code><br><code>boundary = True</code><br><code>crossing = in</code><br><code>flow.audience = public</code> if stated<br><code>flow.delivery = network</code> if stated<br><code>flow.exposure = external</code> if stated<br>flow = [Generic flow](stencils-data-flow.md#f-exchange) if stated | <code>input_validation</code> | <code>ATTACK:T0819</code> → <code>D3FEND:NetworkServiceApplicationProcess</code> (published relation)<br><code>ATTACK:T1190</code> → <code>D3FEND:NetworkServiceApplicationProcess</code> (source text) |
| target | <code>execution_role = service</code> | — | <code>ATTACK:T1574.010</code> → <code>D3FEND:ServiceApplication</code> (published relation) |
| target | <code>intended_user = developer</code><br>satellite element | — | <code>SPARTA:IA-0001.01</code> → <code>D3FEND:DeveloperApplication</code> (source text) |
| target | <code>intended_user = developer</code> | — | <code>ATTACK:T1176.002</code> → <code>D3FEND:DeveloperApplication</code> (source text)<br><code>CAPEC:CAPEC-511</code> → <code>D3FEND:DeveloperApplication</code> (source text)<br><code>CAPEC:CAPEC-670</code> → <code>D3FEND:DeveloperApplication</code> (source text) |
| target | <code>isolation = container</code> | — | <code>ATTACK:T1610</code> → <code>D3FEND:ContainerProcess</code> (source text) |
| target | <code>boundary = True</code><br><code>crossing = in</code><br><code>deployment = vehicle</code> if stated<br><code>flow.delivery = network</code> if stated<br>flow = [Generic flow](stencils-data-flow.md#f-exchange) or [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) or [Control command](stencils-data-flow.md#f-exchange-command) or [Data release](stencils-data-flow.md#f-exchange-data-release) or [Database query](stencils-data-flow.md#f-exchange-database-query) or [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) or [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) or [Management request](stencils-data-flow.md#f-exchange-management-request) or [Mission data](stencils-data-flow.md#f-exchange-mission-data) or [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) or [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) or [Scheduling request](stencils-data-flow.md#f-exchange-scheduling-request) or [Session](stencils-data-flow.md#f-exchange-session) or [Software update](stencils-data-flow.md#f-exchange-software-update) or [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) or [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) if stated<br>UAV element | <code>bounds_checking</code> | <code>A38:SW-BO</code> → <code>D3FEND:Application</code> (source text) |
| target | UAV element | <code>input_validation</code> | <code>A38:SW-CI</code> → <code>A38:4.2.2</code> (published relation)<br><code>A38:SW-DI</code> → <code>A38:4.2.2</code> (published relation) |
| target | UAV element | — | <code>A38:SW-MI</code> → <code>A38:4.2.2</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | <code>input_validation</code> | <code>SPARTA:EX-0009.03</code> → <code>D3FEND:Software</code> (source text)<br><code>SPARTA:EX-0010.05</code> → <code>D3FEND:Process</code> (source text) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.source_authentication</code> | <code>SPARTA:EX-0012.02</code> → <code>D3FEND:Process</code> (published relation)<br><code>SPARTA:EX-0012.04</code> → <code>D3FEND:Process</code> (published relation)<br><code>SPARTA:EX-0012.10</code> → <code>D3FEND:Process</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>AERO:SV-SP-7</code> → <code>D3FEND:Software</code> (source text)<br><code>SPACESHIELD:T2017</code> → <code>D3FEND:Process</code> (source text)<br><code>SPACESHIELD:T2046.001</code> → <code>D3FEND:Process</code> (source text)<br><code>SPACESHIELD:T2046.002</code> → <code>D3FEND:Application</code> (source text)<br><code>SPARTA:EX-0007</code> → <code>D3FEND:Process</code> (published relation)<br><code>SPARTA:EX-0012.01</code> → <code>D3FEND:Process</code> (published relation)<br><code>SPARTA:PER-0002.02</code> → <code>D3FEND:Software</code> (source text) |
| target | satellite element | — | <code>AERO:SV-SP-3</code> → <code>D3FEND:Software</code> (source text)<br><code>AERO:SV-SP-4</code> → <code>D3FEND:Software</code> (source text)<br><code>AERO:SV-SP-6</code> → <code>D3FEND:Software</code> (source text)<br><code>SPACESHIELD:T1195</code> → <code>D3FEND:Software</code> (source text)<br><code>SPACESHIELD:T1195.001</code> → <code>D3FEND:Software</code> (source text)<br><code>SPACESHIELD:T1195.002</code> → <code>D3FEND:Software</code> (source text)<br><code>SPARTA:IA-0001</code> → <code>D3FEND:Software</code> (source text)<br><code>SPARTA:IA-0001.01</code> → <code>D3FEND:Software</code> (source text) |
| target | <code>boundary = True</code><br><code>crossing = in</code><br><code>execution_role = service</code> if stated<br><code>network_service = present</code> if stated<br><code>flow.audience = public</code> if stated<br><code>flow.delivery = network</code> if stated<br><code>flow.exposure = external</code> if stated<br>flow = [Generic flow](stencils-data-flow.md#f-exchange) if stated | <code>input_validation</code> | <code>ATTACK:T1190</code> → <code>D3FEND:Process</code> (published relation) |
| target | Any instance | <code>bounds_checking</code><br><code>input_validation</code> | <code>CAPEC:CAPEC-10</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-100</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-123</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-135</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-14</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-256</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-42</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-44</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-45</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-46</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-47</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-67</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-8</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-92</code> → <code>D3FEND:Application</code> (source text) |
| target | Any instance | <code>input_validation</code> | <code>ATTACK:T1055</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1055.001</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1055.002</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1055.003</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1055.004</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1055.005</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1055.008</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1055.009</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1055.011</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1055.012</code> → <code>D3FEND:Process</code> (published relation)<br><code>ATTACK:T1055.013</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1055.014</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1055.015</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1218.013</code> → <code>D3FEND:Process</code> (published relation)<br><code>ATTACK:T1631</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1631.001</code> → <code>D3FEND:Process</code> (common object)<br><code>ATTACK:T1698</code> → <code>D3FEND:Application</code> (source text)<br><code>ATTACK:T1699</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-101</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-120</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-138</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-153</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-174</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-183</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-19</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-200</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-228</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-240</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-242</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-248</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-267</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-3</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-30</code> → <code>D3FEND:Process</code> (source text)<br><code>CAPEC:CAPEC-4</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-41</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-43</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-443</code> → <code>D3FEND:Software</code> (source text)<br><code>CAPEC:CAPEC-460</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-52</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-586</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-6</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-64</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-71</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-72</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-78</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-79</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-80</code> → <code>D3FEND:Application</code> (source text)<br><code>ESTM:EST000089</code> → <code>D3FEND:Process</code> (source text) |
| target | Any instance | <code>flow.source_authentication</code> | <code>ATTACK:T1564.010</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1564.011</code> → <code>D3FEND:Process</code> (source text)<br><code>CAPEC:CAPEC-15</code> → <code>D3FEND:Application</code> (source text) |
| target | Any instance | — | <code>ATTACK:T0866</code> → <code>D3FEND:Process</code> (published relation)<br><code>ATTACK:T0874</code> → <code>D3FEND:Process</code> (published relation)<br><code>ATTACK:T0890</code> → <code>D3FEND:Process</code> (published relation)<br><code>ATTACK:T1027.005</code> → <code>D3FEND:Software</code> (source text)<br><code>ATTACK:T1056.004</code> → <code>D3FEND:Process</code> (published relation)<br><code>ATTACK:T1068</code> → <code>D3FEND:Process</code> (published relation)<br><code>ATTACK:T1137.006</code> → <code>D3FEND:Software</code> (published relation)<br><code>ATTACK:T1189</code> → <code>D3FEND:Process</code> (published relation)<br><code>ATTACK:T1195.001</code> → <code>D3FEND:Software</code> (published relation)<br><code>ATTACK:T1195.002</code> → <code>D3FEND:Software</code> (published relation)<br><code>ATTACK:T1203</code> → <code>D3FEND:Process</code> (published relation)<br><code>ATTACK:T1210</code> → <code>D3FEND:Process</code> (published relation)<br><code>ATTACK:T1211</code> → <code>D3FEND:Process</code> (published relation)<br><code>ATTACK:T1505.004</code> → <code>D3FEND:Software</code> (published relation)<br><code>ATTACK:T1574.013</code> → <code>D3FEND:Process</code> (source text)<br><code>ATTACK:T1577</code> → <code>D3FEND:Application</code> (source text)<br><code>ATTACK:T1620</code> → <code>D3FEND:Process</code> (published relation)<br><code>ATTACK:T1628.002</code> → <code>D3FEND:Application</code> (source text)<br><code>ATTACK:T1661</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-128</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-140</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-162</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-166</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-175</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-193</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-208</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-251</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-252</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-253</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-26</code> → <code>D3FEND:Process</code> (source text)<br><code>CAPEC:CAPEC-438</code> → <code>D3FEND:Software</code> (source text)<br><code>CAPEC:CAPEC-439</code> → <code>D3FEND:Software</code> (source text)<br><code>CAPEC:CAPEC-441</code> → <code>D3FEND:Software</code> (source text)<br><code>CAPEC:CAPEC-442</code> → <code>D3FEND:Software</code> (source text)<br><code>CAPEC:CAPEC-444</code> → <code>D3FEND:Software</code> (source text)<br><code>CAPEC:CAPEC-51</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-523</code> → <code>D3FEND:Software</code> (source text)<br><code>CAPEC:CAPEC-53</code> → <code>D3FEND:Application</code> (common object)<br><code>CAPEC:CAPEC-640</code> → <code>D3FEND:Process</code> (source text)<br><code>CAPEC:CAPEC-660</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-661</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-678</code> → <code>D3FEND:Software</code> (source text)<br><code>CAPEC:CAPEC-698</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-73</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-74</code> → <code>D3FEND:Application</code> (source text)<br><code>CAPEC:CAPEC-77</code> → <code>D3FEND:Application</code> (source text)<br><code>ESTM:EST000004</code> → <code>D3FEND:Software</code> (source text)<br><code>ESTM:EST000041</code> → <code>D3FEND:Process</code> (source text)<br><code>ESTM:EST000080</code> → <code>D3FEND:Application</code> (source text)<br><code>ESTM:EST000088</code> → <code>D3FEND:Process</code> (source text)<br><code>NISTMTC:SPC-20</code> → <code>D3FEND:Application</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of computing](threats-loss-of-integrity.md#unauthorized-modification-of-computing)

<a id="unauthorized-modification-of-attitude-determination-and-control"></a>

### Unauthorized modification of attitude determination and control

An attacker may change the program, settings or state of attitude determination and control, so its output can no longer be trusted.

**Stencil** · [Attitude determination and control](stencils-process.md#p-attitude-determination-and-control)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br><code>flow.operation = parameter_write</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) or [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) or [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) if stated<br>satellite element | <code>command_parameter_update</code> | <code>SPARTA:EX-0012.08</code> → <code>SPARTA:SD-0.0_1.0_9.0</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br><code>flow.operation = parameter_write</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) or [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) or [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) if stated<br>satellite element | <code>file_parameter_update</code> | <code>SPARTA:EX-0012.08</code> → <code>SPARTA:SD-0.0_1.0_9.0</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br><code>flow.operation = parameter_write</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) or [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) or [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) if stated<br>satellite element | <code>maintenance_parameter_update</code> | <code>SPARTA:EX-0012.08</code> → <code>SPARTA:SD-0.0_1.0_9.0</code> (published relation) |

**Paths from its functions or kinds** · [Unauthorized modification of timekeeping](threats-loss-of-integrity.md#unauthorized-modification-of-timekeeping)

**Also applies to** · [Actuator drive](stencils-process.md#p-sensors-and-actuators-actuation), [Attitude control](stencils-process.md#p-attitude-determination-and-control-attitude-control), [Attitude determination](stencils-process.md#p-attitude-determination-and-control-attitude-determination), [Position Determination](stencils-process.md#p-attitude-determination-and-control-position-determination), [Sensor Fusion](stencils-process.md#p-attitude-determination-and-control-sensor-fusion), [Thrust actuation](stencils-process.md#p-propulsion-thrust-actuation)

<a id="unauthorized-modification-of-audit-logging-centralized-log-management"></a>

### Unauthorized modification of audit logging &amp; centralized log management

An attacker may change the program, settings or state of audit logging &amp; centralized log management, so its output can no longer be trusted.

**Stencil** · [Audit Logging &amp; Centralized Log Management](stencils-process.md#p-mission-operations-center-audit-logging-centralized-log-management)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1070</code> → <code>AEROGND:GF:MOC Security Services/Audit Logging &amp; Centralized Log Management</code> (published list)<br><code>ATTACK:T1070.007</code> → <code>AEROGND:GF:MOC Security Services/Audit Logging &amp; Centralized Log Management</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of mission operations center](threats-loss-of-integrity.md#unauthorized-modification-of-mission-operations-center)

<a id="unauthorized-modification-of-authentication"></a>

### Unauthorized modification of authentication

An attacker may change the program, settings or state of authentication, so its output can no longer be trusted.

**Stencil** · [Authentication](stencils-process.md#p-shared-authentication)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated | — | <code>SPARTA:DE-0003.07</code> → <code>SPARTA:SD-0.0_1.0_2.0_2.0</code> (published list)<br><code>SPARTA:EX-0003</code> → <code>SPARTA:SD-0.0_1.0_2.0_2.0</code> (published list)<br><code>SPARTA:PER-0004</code> → <code>SPARTA:SD-0.0_1.0_2.0_2.0</code> (published list) |
| target | Any instance | — | <code>ATTACK:T1556</code> → <code>D3FEND:AuthenticationService</code> (published relation)<br><code>ATTACK:T1556.001</code> → <code>D3FEND:AuthenticationService</code> (common object)<br><code>ATTACK:T1556.004</code> → <code>D3FEND:AuthenticationService</code> (common object)<br><code>ATTACK:T1556.005</code> → <code>D3FEND:AuthenticationService</code> (common object)<br><code>ATTACK:T1556.006</code> → <code>D3FEND:AuthenticationService</code> (common object)<br><code>ATTACK:T1556.007</code> → <code>D3FEND:AuthenticationService</code> (common object)<br><code>ATTACK:T1556.008</code> → <code>D3FEND:AuthenticationService</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of cryptographic processing](threats-loss-of-integrity.md#unauthorized-modification-of-cryptographic-processing)

<a id="unauthorized-modification-of-autonomous-command-processing"></a>

### Unauthorized modification of autonomous command processing

An attacker may change the program, settings or state of autonomous command processing, so its output can no longer be trusted.

**Stencil** · [Autonomous command processing](stencils-process.md#p-shared-autonomous-command-processing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | satellite element | — | <code>SPACESHIELD:T2010</code> → <code>SPARTA:SD-0.0_1.0_1.0_10.0</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of command and data handling](threats-loss-of-integrity.md#unauthorized-modification-of-command-and-data-handling)

<a id="unauthorized-modification-of-boot-loading"></a>

### Unauthorized modification of boot loading

An attacker may change the program, settings or state of boot loading, so its output can no longer be trusted.

**Stencil** · [Boot loading](stencils-process.md#p-computing-boot-loading)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br>flow = [Software update](stencils-data-flow.md#f-exchange-software-update) if stated<br>satellite element | <code>image_verification</code> | <code>SPARTA:EX-0010.04</code> → <code>D3FEND:BootLoader</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | <code>image_verification</code> | <code>AERO:SV-IT-3</code> → <code>D3FEND:BootLoader</code> (source text)<br><code>SPARTA:DE-0008</code> → <code>D3FEND:BootLoader</code> (published relation)<br><code>SPARTA:EX-0004</code> → <code>D3FEND:BootLoader</code> (published relation) |
| target | satellite element | <code>image_verification</code> | <code>SPACESHIELD:T1542</code> → <code>D3FEND:BootLoader</code> (source text)<br><code>SPACESHIELD:T2041</code> → <code>D3FEND:BootLoader</code> (source text) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPARTA:EX-0003</code> → <code>D3FEND:BootLoader</code> (published relation)<br><code>SPARTA:PER-0001</code> → <code>D3FEND:BootLoader</code> (source text) |
| target | Any instance | <code>image_verification</code> | <code>ATTACK:T1542</code> → <code>D3FEND:BootLoader</code> (source text)<br><code>ATTACK:T1542.003</code> → <code>D3FEND:BootLoader</code> (published relation)<br><code>ESTM:EST000035</code> → <code>D3FEND:BootLoader</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of computing](threats-loss-of-integrity.md#unauthorized-modification-of-computing)

<a id="unauthorized-modification-of-command-telemetry-dictionary-management"></a>

### Unauthorized modification of command &amp; telemetry dictionary management

An attacker may change the program, settings or state of command &amp; telemetry dictionary management, so its output can no longer be trusted.

**Stencil** · [Command &amp; Telemetry Dictionary Management](stencils-process.md#p-mission-operations-center-command-telemetry-dictionary-management)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1565</code> → <code>AEROGND:GF:Command and Control/Command &amp; Telemetry Dictionary Management</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of mission operations center](threats-loss-of-integrity.md#unauthorized-modification-of-mission-operations-center)

<a id="unauthorized-modification-of-command-history-logging-and-playback"></a>

### Unauthorized modification of command history logging and playback

An attacker may change the program, settings or state of command history logging and playback, so its output can no longer be trusted.

**Stencil** · [Command History Logging and Playback](stencils-process.md#p-mission-operations-center-command-history-logging-and-playback)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1070</code> → <code>AEROGND:GF:Command and Control/Command History Logging and Playback</code> (published list)<br><code>ATTACK:T1070.007</code> → <code>AEROGND:GF:Command and Control/Command History Logging and Playback</code> (common object)<br><code>ATTACK:T1565</code> → <code>AEROGND:GF:Command and Control/Command History Logging and Playback</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of mission operations center](threats-loss-of-integrity.md#unauthorized-modification-of-mission-operations-center)

<a id="unauthorized-modification-of-command-uplink-gateway"></a>

### Unauthorized modification of command uplink gateway

An attacker may change the program, settings or state of command uplink gateway, so its output can no longer be trusted.

**Stencil** · [Command Uplink Gateway](stencils-process.md#p-ground-station-as-a-service-command-uplink-gateway)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br><code>boundary = True</code><br><code>crossing = in</code> | — | <code>ATTACK:T1190</code> → <code>AEROGND:GF:Command and Telemetry Gateways/Command Uplink Gateway</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of ground station service](threats-loss-of-integrity.md#unauthorized-modification-of-ground-station-service)

<a id="unauthorized-modification-of-command-acceptance"></a>

### Unauthorized modification of command acceptance

An attacker may change the program, settings or state of command acceptance, so its output can no longer be trusted.

**Stencil** · [Command acceptance](stencils-process.md#p-command-and-data-handling-receiving-commands)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br><code>flow.managed_resource = accepted_command_counter</code> if stated<br><code>flow.operation = set_value</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:DE-0003.01</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br><code>flow.managed_resource = rejected_command_counter</code> if stated<br><code>flow.operation = set_value</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:DE-0003.02</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (published relation) |
| target | satellite element | <code>flow.source_authentication</code> | <code>SPARTA:DE-0003.03</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (published list)<br><code>SPARTA:DE-0003.04</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (published list)<br><code>SPARTA:DE-0003.05</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of command and data handling](threats-loss-of-integrity.md#unauthorized-modification-of-command-and-data-handling), [Unauthorized modification of payload](threats-loss-of-integrity.md#unauthorized-modification-of-payload)

<a id="unauthorized-modification-of-command-and-data-handling"></a>

### Unauthorized modification of command and data handling

An attacker may change the program, settings or state of command and data handling, so its output can no longer be trusted.

**Stencil** · [Command and data handling](stencils-process.md#p-command-and-data-handling)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br><code>flow.operation = parameter_write</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) or [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) or [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) if stated<br>satellite element | <code>command_parameter_update</code> | <code>SPARTA:EX-0012.10</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (source text) |
| target | <code>deployment = vehicle</code> if stated<br><code>flow.operation = parameter_write</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) or [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) or [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) if stated<br>satellite element | <code>file_parameter_update</code> | <code>SPARTA:EX-0012.10</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (source text) |
| target | <code>deployment = vehicle</code> if stated<br><code>flow.operation = parameter_write</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) or [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) or [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) if stated<br>satellite element | <code>maintenance_parameter_update</code> | <code>SPARTA:EX-0012.10</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (source text) |
| target | satellite element | <code>flow.source_authentication</code> | <code>SPARTA:DE-0003</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (source text)<br><code>SPARTA:DE-0003.01</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (published relation)<br><code>SPARTA:DE-0003.02</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (published relation)<br><code>SPARTA:DE-0003.03</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (published relation)<br><code>SPARTA:DE-0003.04</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (published relation)<br><code>SPARTA:DE-0003.05</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (published relation)<br><code>SPARTA:DE-0003.06</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (published relation)<br><code>SPARTA:EX-0012</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (source text) |
| target | satellite element | — | <code>AERO:SV-AV-4</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (source text)<br><code>SPARTA:IMP-0008</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (source text) |

**Paths from its functions or kinds** · [Unauthorized modification of protocol handling](threats-loss-of-integrity.md#unauthorized-modification-of-protocol-handling), [Unauthorized modification of command acceptance](threats-loss-of-integrity.md#unauthorized-modification-of-command-acceptance), [Unauthorized modification of safe mode](threats-loss-of-integrity.md#unauthorized-modification-of-safe-mode), [Unauthorized modification of secure Over-the-Air update](threats-loss-of-integrity.md#unauthorized-modification-of-secure-over-the-air-update), [Unauthorized modification of software monitoring](threats-loss-of-integrity.md#unauthorized-modification-of-software-monitoring), [Unauthorized modification of autonomous command processing](threats-loss-of-integrity.md#unauthorized-modification-of-autonomous-command-processing), [Unauthorized modification of fault detection and recovery](threats-loss-of-integrity.md#unauthorized-modification-of-fault-detection-and-recovery), [Unauthorized modification of telemetry collection](threats-loss-of-integrity.md#unauthorized-modification-of-telemetry-collection), [Unauthorized modification of timekeeping](threats-loss-of-integrity.md#unauthorized-modification-of-timekeeping)

**Also applies to** · [Autonomous Recovery](stencils-process.md#p-command-and-data-handling-autonomous-recovery), [Command Execution](stencils-process.md#p-command-and-data-handling-command-execution), [Diagnostic Algorithms](stencils-process.md#p-command-and-data-handling-diagnostic-algorithms), [Error Handling](stencils-process.md#p-command-and-data-handling-error-handling), [Event Logging](stencils-process.md#p-command-and-data-handling-event-logging), [Intrusion detection](stencils-process.md#p-shared-intrusion-detection), [Onboard data processing](stencils-process.md#p-command-and-data-handling-data-processing), [Redundancy Analysis](stencils-process.md#p-command-and-data-handling-redundancy-analysis), [Sensor Data Analytics](stencils-process.md#p-command-and-data-handling-sensor-data-analytics), [Vehicle health monitoring](stencils-process.md#p-command-and-data-handling-health-monitoring-health-and-safety)

<a id="unauthorized-modification-of-computing"></a>

### Unauthorized modification of computing

An attacker may change the program, settings or state of computing, so its output can no longer be trusted.

**Stencil** · [Computing](stencils-process.md#p-computing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>compute_role = host</code><br><code>workload = jump</code> | <code>image_verification</code> | <code>ATTACK:T0851</code> → <code>ATTACK:A0012</code> (published relation) |
| target | <code>compute_role = host</code><br><code>workload = jump</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0012</code> (published relation) |
| target | <code>compute_role = host</code><br><code>workload = jump</code> | — | <code>ATTACK:T0862</code> → <code>ATTACK:A0012</code> (published relation)<br><code>ATTACK:T0867</code> → <code>ATTACK:A0012</code> (published relation)<br><code>ATTACK:T0872</code> → <code>ATTACK:A0012</code> (published relation)<br><code>ATTACK:T0874</code> → <code>ATTACK:A0012</code> (published relation) |
| target | <code>compute_role = host</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.source_authentication</code> | <code>SPARTA:DE-0003.01</code> → <code>D3FEND:Host</code> (published relation)<br><code>SPARTA:DE-0003.02</code> → <code>D3FEND:Host</code> (published relation)<br><code>SPARTA:DE-0003.03</code> → <code>D3FEND:Host</code> (published relation)<br><code>SPARTA:DE-0003.04</code> → <code>D3FEND:Host</code> (published relation)<br><code>SPARTA:DE-0003.05</code> → <code>D3FEND:Host</code> (published relation)<br><code>SPARTA:DE-0003.06</code> → <code>D3FEND:Host</code> (published relation)<br><code>SPARTA:DE-0003.09</code> → <code>D3FEND:Host</code> (published relation)<br><code>SPARTA:DE-0003.11</code> → <code>D3FEND:Host</code> (published relation)<br><code>SPARTA:EX-0012.02</code> → <code>D3FEND:Host</code> (published relation)<br><code>SPARTA:EX-0012.03</code> → <code>D3FEND:Host</code> (published relation)<br><code>SPARTA:EX-0012.04</code> → <code>D3FEND:Host</code> (published relation)<br><code>SPARTA:EX-0012.05</code> → <code>D3FEND:Host</code> (published relation) |
| target | <code>compute_role = host</code><br><code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPARTA:DE-0003.07</code> → <code>D3FEND:Host</code> (published relation)<br><code>SPARTA:EX-0012.01</code> → <code>D3FEND:Host</code> (published relation)<br><code>SPARTA:EX-0012.11</code> → <code>D3FEND:Host</code> (published relation)<br><code>SPARTA:EX-0012.12</code> → <code>D3FEND:Host</code> (published relation) |
| target | <code>compute_role = host</code><br>satellite element | — | <code>SPARTA:EX-0012.06</code> → <code>D3FEND:Host</code> (published relation) |
| target | <code>compute_role = host</code><br><code>deployment = cloud</code> if stated<br><code>flow.managed_resource = cloud_instance</code> if stated<br><code>flow.operation = create</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated | <code>flow.authorization</code> | <code>ATTACK:T1578.002</code> → <code>D3FEND:Host</code> (published relation) |
| target | <code>compute_role = host</code><br><code>deployment = cloud</code> if stated<br><code>flow.managed_resource = cloud_instance</code> if stated<br><code>flow.operation = delete</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated | <code>flow.authorization</code> | <code>ATTACK:T1578.003</code> → <code>D3FEND:Host</code> (published relation) |
| target | <code>compute_role = host</code><br><code>deployment = cloud</code> if stated<br><code>flow.managed_resource = cloud_instance</code> if stated<br><code>flow.operation = restore</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated | <code>flow.authorization</code> | <code>ATTACK:T1578.004</code> → <code>D3FEND:Host</code> (published relation) |
| target | <code>compute_role = server</code><br><code>server_role = application</code> | <code>image_verification</code> | <code>ATTACK:T0851</code> → <code>ATTACK:A0008</code> (published relation) |
| target | <code>compute_role = server</code><br><code>server_role = application</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0008</code> (published relation) |
| target | <code>compute_role = server</code><br><code>server_role = application</code> | — | <code>ATTACK:T0862</code> → <code>ATTACK:A0008</code> (published relation)<br><code>ATTACK:T0867</code> → <code>ATTACK:A0008</code> (published relation)<br><code>ATTACK:T0872</code> → <code>ATTACK:A0008</code> (published relation)<br><code>ATTACK:T0874</code> → <code>ATTACK:A0008</code> (published relation) |
| target | <code>compute_role = server</code><br><code>server_role = control</code> | <code>image_verification</code> | <code>ATTACK:T0851</code> → <code>ATTACK:A0007</code> (published relation) |
| target | <code>compute_role = server</code><br><code>server_role = control</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0007</code> (published relation) |
| target | <code>compute_role = server</code><br><code>server_role = control</code> | — | <code>ATTACK:T0806</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T0862</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T0867</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T0872</code> → <code>ATTACK:A0007</code> (published relation)<br><code>ATTACK:T0874</code> → <code>ATTACK:A0007</code> (published relation) |
| target | <code>compute_role = server</code><br><code>server_role = mail</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1505.002</code> → <code>D3FEND:MailServer</code> (published relation) |
| target | <code>compute_role = server</code><br><code>server_role = web</code> | — | <code>ATTACK:T1505.003</code> → <code>D3FEND:WebServer</code> (published relation) |
| target | <code>compute_role = server</code> | — | <code>ATTACK:T1505</code> → <code>D3FEND:Server</code> (source text)<br><code>ATTACK:T1505.001</code> → <code>D3FEND:Server</code> (common object)<br><code>ATTACK:T1505.006</code> → <code>D3FEND:Server</code> (common object)<br><code>CAPEC:CAPEC-141</code> → <code>D3FEND:Server</code> (source text) |
| target | <code>compute_role = workstation</code> | <code>image_verification</code> | <code>ATTACK:T0851</code> → <code>ATTACK:A0001</code> (published relation) |
| target | <code>compute_role = workstation</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0001</code> (published relation) |
| target | <code>compute_role = workstation</code> | — | <code>ATTACK:T0862</code> → <code>ATTACK:A0001</code> (published relation)<br><code>ATTACK:T0867</code> → <code>ATTACK:A0001</code> (published relation)<br><code>ATTACK:T0872</code> → <code>ATTACK:A0001</code> (published relation)<br><code>ATTACK:T0874</code> → <code>ATTACK:A0001</code> (published relation) |
| target | <code>update_support = present</code><br><code>deployment = vehicle</code> if stated<br>flow = [Software update](stencils-data-flow.md#f-exchange-software-update) if stated<br>UAV element | <code>image_verification</code> | <code>A38:SW-SCA</code> → <code>EMB3D:PID-27</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | <code>image_verification</code> | <code>SPARTA:EX-0005</code> → <code>D3FEND:HardwareDevice</code> (source text) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>AERO:SV-AC-6</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>SPARTA:EX-0005.01</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>SPARTA:PER-0002.01</code> → <code>D3FEND:HardwareDevice</code> (source text) |
| target | satellite element | — | <code>AERO:SV-SP-4</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>AERO:SV-SP-5</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>SPACESHIELD:T1195</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>SPACESHIELD:T1195.003</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>SPACESHIELD:T2014.002</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>SPARTA:IA-0001</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>SPARTA:IA-0001.03</code> → <code>D3FEND:HardwareDevice</code> (source text) |
| target | Any instance | <code>image_verification</code> | <code>CAPEC:CAPEC-452</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-534</code> → <code>D3FEND:HardwareDevice</code> (common object) |
| target | Any instance | — | <code>ATTACK:T0817</code> → <code>D3FEND:ComputerPlatform</code> (common object)<br><code>ATTACK:T1195.003</code> → <code>D3FEND:HardwareDevice</code> (published relation)<br><code>ATTACK:T1200</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>ATTACK:T1458</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>ATTACK:T1474.002</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-401</code> → <code>D3FEND:HardwareDevice</code> (common object)<br><code>CAPEC:CAPEC-438</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-439</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-440</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-441</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-444</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-447</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-516</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-517</code> → <code>D3FEND:HardwareDevice</code> (common object)<br><code>CAPEC:CAPEC-518</code> → <code>D3FEND:HardwareDevice</code> (common object)<br><code>CAPEC:CAPEC-519</code> → <code>D3FEND:HardwareDevice</code> (common object)<br><code>CAPEC:CAPEC-520</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-521</code> → <code>D3FEND:HardwareDevice</code> (common object)<br><code>CAPEC:CAPEC-522</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-524</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-530</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-531</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-535</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-537</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-539</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-548</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>CAPEC:CAPEC-614</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-671</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-672</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-674</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>CAPEC:CAPEC-677</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>ESTM:EST000001</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>ESTM:EST000002</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>ESTM:EST000004</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>ESTM:EST000032</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>ESTM:EST000107</code> → <code>D3FEND:HardwareDevice</code> (source text)<br><code>ESTM:EST000144</code> → <code>D3FEND:ComputerPlatform</code> (source text)<br><code>NISTMTC:PHY-1</code> → <code>D3FEND:ComputerPlatform</code> (common object)<br><code>NISTMTC:PHY-2</code> → <code>D3FEND:ComputerPlatform</code> (common object)<br><code>NISTMTC:SPC-1</code> → <code>D3FEND:HardwareDevice</code> (common object)<br><code>NISTMTC:SPC-13</code> → <code>D3FEND:HardwareDevice</code> (common object)<br><code>NISTMTC:SPC-16</code> → <code>D3FEND:HardwareDevice</code> (common object)<br><code>NISTMTC:SPC-17</code> → <code>D3FEND:HardwareDevice</code> (common object)<br><code>NISTMTC:SPC-2</code> → <code>D3FEND:HardwareDevice</code> (common object)<br><code>NISTMTC:SPC-21</code> → <code>D3FEND:HardwareDevice</code> (common object)<br><code>NISTMTC:SPC-4</code> → <code>D3FEND:HardwareDevice</code> (common object)<br><code>NISTMTC:SPC-5</code> → <code>D3FEND:HardwareDevice</code> (common object)<br><code>NISTMTC:SPC-6</code> → <code>D3FEND:HardwareDevice</code> (common object)<br><code>NISTMTC:SPC-7</code> → <code>D3FEND:HardwareDevice</code> (common object)<br><code>NISTMTC:SPC-8</code> → <code>D3FEND:HardwareDevice</code> (common object)<br><code>NISTMTC:STA-6</code> → <code>D3FEND:ComputerPlatform</code> (common object) |

**Paths from its functions or kinds** · [Unauthorized modification of application execution](threats-loss-of-integrity.md#unauthorized-modification-of-application-execution), [Unauthorized modification of boot loading](threats-loss-of-integrity.md#unauthorized-modification-of-boot-loading), [Unauthorized modification of database service](threats-loss-of-integrity.md#unauthorized-modification-of-database-service), [Unauthorized modification of directory service](threats-loss-of-integrity.md#unauthorized-modification-of-directory-service), [Unauthorized modification of flight software execution](threats-loss-of-integrity.md#unauthorized-modification-of-flight-software-execution), [Unauthorized modification of operating system services](threats-loss-of-integrity.md#unauthorized-modification-of-operating-system-services), [Unauthorized modification of operator interface](threats-loss-of-integrity.md#unauthorized-modification-of-operator-interface), [Unauthorized modification of task scheduling](threats-loss-of-integrity.md#unauthorized-modification-of-task-scheduling), [Unauthorized modification of timekeeping](threats-loss-of-integrity.md#unauthorized-modification-of-timekeeping)

**Also applies to** · [Asset inventory](stencils-process.md#p-computing-asset-inventory), [DHCP Service](stencils-process.md#p-computing-dhcp-service), [File Share Service](stencils-process.md#p-computing-file-share-service), [Intrusion detection](stencils-process.md#p-shared-intrusion-detection), [Mail Service](stencils-process.md#p-computing-mail-service), [Security event collection](stencils-process.md#p-computing-security-monitoring)

<a id="unauthorized-modification-of-control-law-execution"></a>

### Unauthorized modification of control law execution

An attacker may change the program, settings or state of control law execution, so its output can no longer be trusted.

**Stencil** · [Control law execution](stencils-process.md#p-industrial-control-control-logic)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>flow.industrial_operation = device_configuration</code> if stated<br>flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) if stated | <code>task_reassignment</code> | <code>ATTACK:T0821</code> → <code>D3FEND:OTControlLogicProcess</code> (published relation) |
| target | Any instance | <code>flow.source_authentication</code> | <code>ATTACK:T0878</code> → <code>D3FEND:OTControlLogicProcess</code> (published relation) |
| target | Any instance | — | <code>ATTACK:T0806</code> → <code>D3FEND:OTControlLogicProcess</code> (published relation)<br><code>ESTM:EST000198</code> → <code>D3FEND:OTControlLogicProcess</code> (source text)<br><code>ESTM:EST000208</code> → <code>D3FEND:OTControlLogicProcess</code> (source text) |

<a id="unauthorized-modification-of-cryptographic-processing"></a>

### Unauthorized modification of cryptographic processing

An attacker may change the program, settings or state of cryptographic processing, so its output can no longer be trusted.

**Stencil** · [Cryptographic processing](stencils-process.md#p-cryptographic-processing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br><code>flow.managed_resource = cryptographic_mode</code> if stated<br><code>flow.operation = set_value</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:DE-0003.07</code> → <code>SPARTA:SD-0.0_1.0_2.0</code> (source text) |

**Paths from its functions or kinds** · [Unauthorized modification of encryption and decryption](threats-loss-of-integrity.md#unauthorized-modification-of-encryption-and-decryption), [Unauthorized modification of secure key Exchange/Key management](threats-loss-of-integrity.md#unauthorized-modification-of-secure-key-exchange-key-management), [Unauthorized modification of authentication](threats-loss-of-integrity.md#unauthorized-modification-of-authentication)

**Also applies to** · [Integrity Check](stencils-process.md#p-cryptographic-processing-integrity-check), [Secure Boot and Firmware Verification](stencils-process.md#p-cryptographic-processing-secure-boot-and-firmware-verification)

<a id="unauthorized-modification-of-data-distribution-services"></a>

### Unauthorized modification of data distribution services

An attacker may change the program, settings or state of data distribution services, so its output can no longer be trusted.

**Stencil** · [Data Distribution Services](stencils-process.md#p-mission-operations-center-data-distribution-services)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br><code>boundary = True</code><br><code>crossing = in</code> | — | <code>ATTACK:T1190</code> → <code>AEROGND:GF:Data Processing/Data Distribution Services</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of mission operations center](threats-loss-of-integrity.md#unauthorized-modification-of-mission-operations-center)

<a id="unauthorized-modification-of-database-service"></a>

### Unauthorized modification of database service

An attacker may change the program, settings or state of database service, so its output can no longer be trusted.

**Stencil** · [Database Service](stencils-process.md#p-computing-database-service)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>flow.access_scope = remote</code> if stated<br>flow = [Database query](stencils-data-flow.md#f-exchange-database-query) if stated<br>UAV element | <code>flow.query_binding</code> | <code>A38:SW-DI</code> → <code>D3FEND:DatabaseService</code> (published relation)<br><code>A38:SW-DI</code> → <code>D3FEND:DatabaseServiceApplication</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of computing](threats-loss-of-integrity.md#unauthorized-modification-of-computing)

<a id="unauthorized-modification-of-directory-service"></a>

### Unauthorized modification of directory service

An attacker may change the program, settings or state of directory service, so its output can no longer be trusted.

**Stencil** · [Directory Service](stencils-process.md#p-computing-directory-service)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | — | <code>ATTACK:T1207</code> → <code>D3FEND:DirectoryService</code> (source text)<br><code>CAPEC:CAPEC-136</code> → <code>D3FEND:DirectoryService</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of computing](threats-loss-of-integrity.md#unauthorized-modification-of-computing)

<a id="unauthorized-modification-of-electrical-power"></a>

### Unauthorized modification of electrical power

An attacker may change the program, settings or state of electrical power, so its output can no longer be trusted.

**Stencil** · [Electrical power](stencils-process.md#p-electrical-power)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br><code>flow.operation = parameter_write</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) or [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) or [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) if stated<br>satellite element | <code>command_parameter_update</code> | <code>SPARTA:EX-0012.09</code> → <code>SPARTA:SD-0.0_1.0_4.0</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br><code>flow.operation = parameter_write</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) or [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) or [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) if stated<br>satellite element | <code>file_parameter_update</code> | <code>SPARTA:EX-0012.09</code> → <code>SPARTA:SD-0.0_1.0_4.0</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br><code>flow.operation = parameter_write</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) or [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) or [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) if stated<br>satellite element | <code>maintenance_parameter_update</code> | <code>SPARTA:EX-0012.09</code> → <code>SPARTA:SD-0.0_1.0_4.0</code> (published relation) |

**Paths from its functions or kinds** · [Unauthorized modification of fault detection and recovery](threats-loss-of-integrity.md#unauthorized-modification-of-fault-detection-and-recovery)

**Also applies to** · [Power distribution](stencils-process.md#p-electrical-power-power-distribution), [Power management](stencils-process.md#p-electrical-power-power-management), [Power monitoring](stencils-process.md#p-electrical-power-power-monitoring), [Power regulation](stencils-process.md#p-electrical-power-power-regulation)

<a id="unauthorized-modification-of-encryption-and-decryption"></a>

### Unauthorized modification of encryption and decryption

An attacker may change the program, settings or state of encryption and decryption, so its output can no longer be trusted.

**Stencil** · [Encryption and decryption](stencils-process.md#p-cryptographic-processing-encryption)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPARTA:PER-0004</code> → <code>SPARTA:SD-0.0_1.0_2.0_1.0</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of cryptographic processing](threats-loss-of-integrity.md#unauthorized-modification-of-cryptographic-processing), [Unauthorized modification of ground station service](threats-loss-of-integrity.md#unauthorized-modification-of-ground-station-service), [Unauthorized modification of launch integration &amp; operations](threats-loss-of-integrity.md#unauthorized-modification-of-launch-integration-operations), [Unauthorized modification of mission operations center](threats-loss-of-integrity.md#unauthorized-modification-of-mission-operations-center), [Unauthorized modification of networking](threats-loss-of-integrity.md#unauthorized-modification-of-networking)

<a id="unauthorized-modification-of-fault-detection-and-recovery"></a>

### Unauthorized modification of fault detection and recovery

An attacker may change the program, settings or state of fault detection and recovery, so its output can no longer be trusted.

**Stencil** · [Fault detection and recovery](stencils-process.md#p-shared-fault-detection-and-recovery)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br><code>flow.managed_resource = watchdog_timeout</code> if stated<br><code>flow.operation = set_value</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:DE-0003.11</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0</code> (published relation)<br><code>SPARTA:DE-0003.11</code> → <code>SPARTA:SD-0.0_1.0_4.0_9.0</code> (published relation)<br><code>SPARTA:EX-0012.11</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0</code> (published relation)<br><code>SPARTA:EX-0012.11</code> → <code>SPARTA:SD-0.0_1.0_4.0_9.0</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPARTA:DE-0001</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of command and data handling](threats-loss-of-integrity.md#unauthorized-modification-of-command-and-data-handling), [Unauthorized modification of electrical power](threats-loss-of-integrity.md#unauthorized-modification-of-electrical-power)

<a id="unauthorized-modification-of-field-input-and-output"></a>

### Unauthorized modification of field input and output

An attacker may change the program, settings or state of field input and output, so its output can no longer be trusted.

**Stencil** · [Field input and output](stencils-process.md#p-industrial-control-field-input-and-output)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | <code>flow.authorization</code><br><code>flow.rate_limiting</code> | <code>ATTACK:T0806</code> → <code>ATTACK:A0013</code> (published relation)<br><code>ATTACK:T0806</code> → <code>D3FEND:IOModule</code> (published relation)<br><code>ATTACK:T0806</code> → <code>D3FEND:OTIOModule</code> (published relation) |
| target | Any instance | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0013</code> (published relation) |
| target | Any instance | — | <code>ATTACK:T0851</code> → <code>ATTACK:A0013</code> (published relation)<br><code>ATTACK:T0862</code> → <code>ATTACK:A0013</code> (published relation)<br><code>ATTACK:T0867</code> → <code>ATTACK:A0013</code> (published relation) |

<a id="unauthorized-modification-of-flight-software-execution"></a>

### Unauthorized modification of flight software execution

An attacker may change the program, settings or state of flight software execution, so its output can no longer be trusted.

**Stencil** · [Flight software execution](stencils-process.md#p-computing-flight-software-execution)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | flow = [Control command](stencils-data-flow.md#f-exchange-command) or [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) or [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) if stated<br>satellite element | <code>input_validation</code> | <code>SPARTA:EX-0009.01</code> → <code>D3FEND:FlightSoftware</code> (published relation)<br><code>SPARTA:EX-0009.01</code> → <code>SPARTA:SD-0.0_1.0_1.0_2.0</code> (published list) |
| target | satellite element | <code>input_validation</code> | <code>SPARTA:EX-0003</code> → <code>D3FEND:FlightSoftware</code> (published relation)<br><code>SPARTA:EX-0010</code> → <code>D3FEND:FlightSoftware</code> (source text) |
| target | <code>deployment = vehicle</code> if stated<br><code>flow.managed_resource = memory_region</code> if stated<br><code>flow.operation = set_value</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:EX-0012.03</code> → <code>D3FEND:FlightSoftware</code> (source text)<br><code>SPARTA:EX-0012.03</code> → <code>SPARTA:SD-0.0_1.0_1.0_2.0</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br><code>flow.managed_resource = processor_register</code> if stated<br><code>flow.operation = set_value</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:EX-0012.01</code> → <code>SPARTA:SD-0.0_1.0_1.0_2.0</code> (published relation) |
| target | satellite element | — | <code>AERO:SV-AV-6</code> → <code>D3FEND:FlightSoftware</code> (source text)<br><code>AERO:SV-SP-1</code> → <code>D3FEND:FlightSoftware</code> (source text)<br><code>AERO:SV-SP-3</code> → <code>D3FEND:FlightSoftware</code> (source text)<br><code>SPACESHIELD:T2010</code> → <code>D3FEND:FlightSoftware</code> (source text)<br><code>SPACESHIELD:T2014</code> → <code>D3FEND:FlightSoftware</code> (source text)<br><code>SPACESHIELD:T2014.003</code> → <code>D3FEND:FlightSoftware</code> (source text)<br><code>SPARTA:DE-0012</code> → <code>D3FEND:FlightSoftware</code> (source text)<br><code>SPARTA:EX-0009</code> → <code>D3FEND:FlightSoftware</code> (source text)<br><code>SPARTA:IMP-0012</code> → <code>D3FEND:FlightSoftware</code> (source text)<br><code>SPARTA:PER-0002</code> → <code>D3FEND:FlightSoftware</code> (source text)<br><code>SPARTA:PER-0002.02</code> → <code>D3FEND:FlightSoftware</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of computing](threats-loss-of-integrity.md#unauthorized-modification-of-computing)

<a id="unauthorized-modification-of-gateway"></a>

### Unauthorized modification of gateway

An attacker may change the program, settings or state of gateway, so its output can no longer be trusted.

**Stencil** · [Gateway](stencils-process.md#p-networking-gateway)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0009</code> (published relation) |
| target | Any instance | — | <code>ATTACK:T0851</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T0862</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T0872</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T0874</code> → <code>ATTACK:A0009</code> (published relation)<br><code>ATTACK:T1693.001</code> → <code>ATTACK:A0009</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of networking](threats-loss-of-integrity.md#unauthorized-modification-of-networking)

<a id="unauthorized-modification-of-ground-security-operations-center"></a>

### Unauthorized modification of ground security operations center

An attacker may change the program, settings or state of ground security operations center, so its output can no longer be trusted.

**Stencil** · [Ground Security Operations Center](stencils-process.md#p-ground-security-operations-center)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1027.010</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1027.012</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1565.002</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (published list) |
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1027</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (published list)<br><code>ATTACK:T1027.006</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1027.007</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1027.008</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1027.013</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1027.014</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1027.015</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1027.016</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1027.017</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1027.018</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1070</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (published list)<br><code>ATTACK:T1070.007</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1098</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (published list)<br><code>ATTACK:T1098.004</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1098.005</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1098.006</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1112</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (published list)<br><code>ATTACK:T1211</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (published list)<br><code>ATTACK:T1495</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (published list)<br><code>ATTACK:T1557</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (published list)<br><code>ATTACK:T1557.004</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (common object)<br><code>ATTACK:T1565</code> → <code>AEROGND:GA:Ground Security Operations Center</code> (published list) |

**Also applies to** · [Active Defense Execution](stencils-process.md#p-ground-security-operations-center-active-defense-execution), [Adversary Deception Techniques](stencils-process.md#p-ground-security-operations-center-adversary-deception-techniques), [Asset and Threat Telemetry Aggregation](stencils-process.md#p-ground-security-operations-center-asset-and-threat-telemetry-aggregation), [Cyber Incident Coordination](stencils-process.md#p-ground-security-operations-center-cyber-incident-coordination), [Intrusion detection](stencils-process.md#p-shared-intrusion-detection), [Malware and Artifact Analysis](stencils-process.md#p-ground-security-operations-center-malware-and-artifact-analysis), [Red Team Integration &amp; Adversary Emulation](stencils-process.md#p-ground-security-operations-center-red-team-integration-adversary-emulation), [SOC Automation &amp; Orchestration](stencils-process.md#p-ground-security-operations-center-soc-automation-orchestration), [Threat Intelligence Correlation](stencils-process.md#p-ground-security-operations-center-threat-intelligence-correlation), [Vulnerability Risk Management](stencils-process.md#p-ground-security-operations-center-vulnerability-risk-management)

<a id="unauthorized-modification-of-ground-station"></a>

### Unauthorized modification of ground station

An attacker may change the program, settings or state of ground station, so its output can no longer be trusted.

**Stencil** · [Ground Station](stencils-process.md#p-ground-station)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br><code>boundary = True</code><br><code>crossing = in</code> | — | <code>ATTACK:T1190</code> → <code>AEROGND:GA:Ground Station</code> (published list) |
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1600.001</code> → <code>AEROGND:GA:Ground Station</code> (common object) |
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1210</code> → <code>AEROGND:GA:Ground Station</code> (published list)<br><code>ATTACK:T1557</code> → <code>AEROGND:GA:Ground Station</code> (published list)<br><code>ATTACK:T1557.004</code> → <code>AEROGND:GA:Ground Station</code> (common object)<br><code>ATTACK:T1565</code> → <code>AEROGND:GA:Ground Station</code> (published list)<br><code>ATTACK:T1600</code> → <code>AEROGND:GA:Ground Station</code> (published list)<br><code>ATTACK:T1601</code> → <code>AEROGND:GA:Ground Station</code> (published list)<br><code>ATTACK:T1601.001</code> → <code>AEROGND:GA:Ground Station</code> (common object)<br><code>ATTACK:T1601.002</code> → <code>AEROGND:GA:Ground Station</code> (common object) |

**Also applies to** · [Air to Cable](stencils-process.md#p-ground-station-air-to-cable), [Amplification](stencils-process.md#p-ground-station-amplification), [Antenna position feedback](stencils-process.md#p-ground-station-antenna-position-feedback), [Anti-jamming Systems](stencils-process.md#p-ground-station-anti-jamming-systems), [Auto-tracking](stencils-process.md#p-ground-station-auto-tracking), [Beam Pattern Calibration](stencils-process.md#p-ground-station-beam-pattern-calibration), [Data Mux / Demux](stencils-process.md#p-ground-station-data-mux-demux), [Frequency Conversion](stencils-process.md#p-ground-station-frequency-conversion), [Polarization Handling](stencils-process.md#p-ground-station-polarization-handling), [Ranging / Doppler Measure](stencils-process.md#p-ground-station-ranging-doppler-measure), [Servo-driving](stencils-process.md#p-ground-station-servo-driving), [Signal Processing &amp; Analog to Digital Conversion](stencils-process.md#p-ground-station-signal-processing-analog-to-digital-conversion)

<a id="unauthorized-modification-of-ground-station-service"></a>

### Unauthorized modification of ground station service

An attacker may change the program, settings or state of ground station service, so its output can no longer be trusted.

**Stencil** · [Ground station service](stencils-process.md#p-ground-station-as-a-service)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1659</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (published list) |
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1098</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (published list)<br><code>ATTACK:T1098.004</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (common object)<br><code>ATTACK:T1098.005</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (common object)<br><code>ATTACK:T1098.006</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (common object)<br><code>ATTACK:T1211</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (published list)<br><code>ATTACK:T1556</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (published list)<br><code>ATTACK:T1556.001</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (common object)<br><code>ATTACK:T1556.004</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (common object)<br><code>ATTACK:T1556.005</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (common object)<br><code>ATTACK:T1556.006</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (common object)<br><code>ATTACK:T1556.007</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (common object)<br><code>ATTACK:T1556.008</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (common object)<br><code>ATTACK:T1557</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (published list)<br><code>ATTACK:T1557.004</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (common object)<br><code>ATTACK:T1565</code> → <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> (published list) |

**Paths from its functions or kinds** · [Unauthorized modification of API credential and token management](threats-loss-of-integrity.md#unauthorized-modification-of-api-credential-and-token-management), [Unauthorized modification of command uplink gateway](threats-loss-of-integrity.md#unauthorized-modification-of-command-uplink-gateway), [Unauthorized modification of scheduling API access](threats-loss-of-integrity.md#unauthorized-modification-of-scheduling-api-access), [Unauthorized modification of telemetry downlink gateway](threats-loss-of-integrity.md#unauthorized-modification-of-telemetry-downlink-gateway)

<a id="unauthorized-modification-of-human-machine-interface"></a>

### Unauthorized modification of human machine interface

An attacker may change the program, settings or state of human machine interface, so its output can no longer be trusted.

**Stencil** · [Human machine interface](stencils-process.md#p-industrial-control-human-machine-interface)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0002</code> (published relation) |
| target | Any instance | — | <code>ATTACK:T0806</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T0851</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T0862</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T0872</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T0874</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ATTACK:T1693.001</code> → <code>ATTACK:A0002</code> (published relation)<br><code>ESTM:EST000196</code> → <code>ATTACK:A0002</code> (source text) |

<a id="unauthorized-modification-of-industrial-control"></a>

### Unauthorized modification of industrial control

An attacker may change the program, settings or state of industrial control, so its output can no longer be trusted.

**Stencil** · [Industrial control](stencils-process.md#p-industrial-control)


**Paths from its functions or kinds** · [Unauthorized modification of control law execution](threats-loss-of-integrity.md#unauthorized-modification-of-control-law-execution), [Unauthorized modification of field input and output](threats-loss-of-integrity.md#unauthorized-modification-of-field-input-and-output), [Unauthorized modification of human machine interface](threats-loss-of-integrity.md#unauthorized-modification-of-human-machine-interface), [Unauthorized modification of industrial controller operation](threats-loss-of-integrity.md#unauthorized-modification-of-industrial-controller-operation)

<a id="unauthorized-modification-of-industrial-controller-operation"></a>

### Unauthorized modification of industrial controller operation

An attacker may change the program, settings or state of industrial controller operation, so its output can no longer be trusted.

**Stencil** · [Industrial controller operation](stencils-process.md#p-industrial-control-process-control)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>controller_type = distributed_control_system_controller</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0017</code> (published relation) |
| target | <code>controller_type = distributed_control_system_controller</code> | — | <code>ATTACK:T0806</code> → <code>ATTACK:A0017</code> (published relation)<br><code>ATTACK:T0851</code> → <code>ATTACK:A0017</code> (published relation)<br><code>ATTACK:T0862</code> → <code>ATTACK:A0017</code> (published relation)<br><code>ATTACK:T0872</code> → <code>ATTACK:A0017</code> (published relation)<br><code>ATTACK:T0874</code> → <code>ATTACK:A0017</code> (published relation)<br><code>ATTACK:T1693</code> → <code>ATTACK:A0017</code> (published relation)<br><code>ATTACK:T1693.001</code> → <code>ATTACK:A0017</code> (published relation)<br><code>ATTACK:T1693.002</code> → <code>ATTACK:A0017</code> (published relation) |
| target | <code>controller_type = intelligent_electronic_device</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0005</code> (published relation) |
| target | <code>controller_type = intelligent_electronic_device</code> | — | <code>ATTACK:T0806</code> → <code>ATTACK:A0005</code> (published relation)<br><code>ATTACK:T0851</code> → <code>ATTACK:A0005</code> (published relation)<br><code>ATTACK:T0862</code> → <code>ATTACK:A0005</code> (published relation)<br><code>ATTACK:T0872</code> → <code>ATTACK:A0005</code> (published relation)<br><code>ATTACK:T0874</code> → <code>ATTACK:A0005</code> (published relation)<br><code>ATTACK:T1693.001</code> → <code>ATTACK:A0005</code> (published relation) |
| target | <code>controller_type = ot_controller</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.source_authentication</code> | <code>SPARTA:EX-0012.07</code> → <code>D3FEND:OTController</code> (published relation)<br><code>SPARTA:EX-0012.08</code> → <code>D3FEND:OTController</code> (published relation)<br><code>SPARTA:EX-0012.09</code> → <code>D3FEND:OTController</code> (published relation) |
| target | <code>controller_type = ot_controller</code><br><code>flow.industrial_operation = device_firmware</code> if stated<br>flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) if stated | <code>flow.authorization</code> | <code>ATTACK:T0800</code> → <code>D3FEND:OTController</code> (published relation) |
| target | <code>controller_type = ot_controller</code><br><code>flow.industrial_operation = modify_device_operating_mode</code> if stated<br>flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) if stated | <code>flow.authorization</code> | <code>ATTACK:T0858</code> → <code>D3FEND:OTController</code> (published relation)<br><code>ESTM:EST000022</code> → <code>D3FEND:OTController</code> (source text) |
| target | <code>controller_type = ot_controller</code><br><code>flow.industrial_operation = write</code> if stated<br>flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) if stated | <code>flow.authorization</code> | <code>ATTACK:T0836</code> → <code>D3FEND:OTController</code> (published relation)<br><code>ESTM:EST000209</code> → <code>D3FEND:OTController</code> (source text) |
| target | <code>controller_type = ot_controller</code> | — | <code>ATTACK:T0806</code> → <code>D3FEND:OTController</code> (published relation)<br><code>ATTACK:T0831</code> → <code>D3FEND:OTController</code> (source text)<br><code>ATTACK:T0835</code> → <code>D3FEND:OTController</code> (published relation)<br><code>ATTACK:T0838</code> → <code>D3FEND:OTController</code> (common object)<br><code>ESTM:EST000105</code> → <code>D3FEND:OTController</code> (source text)<br><code>ESTM:EST000197</code> → <code>D3FEND:OTController</code> (source text) |
| target | <code>controller_type = programmable_automation_controller</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0018</code> (published relation) |
| target | <code>controller_type = programmable_automation_controller</code> | — | <code>ATTACK:T0806</code> → <code>ATTACK:A0018</code> (published relation)<br><code>ATTACK:T0851</code> → <code>ATTACK:A0018</code> (published relation)<br><code>ATTACK:T0862</code> → <code>ATTACK:A0018</code> (published relation)<br><code>ATTACK:T0872</code> → <code>ATTACK:A0018</code> (published relation)<br><code>ATTACK:T0874</code> → <code>ATTACK:A0018</code> (published relation)<br><code>ATTACK:T1693</code> → <code>ATTACK:A0018</code> (published relation)<br><code>ATTACK:T1693.002</code> → <code>ATTACK:A0018</code> (published relation) |
| target | <code>controller_type = programmable_logic_controller</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0003</code> (published relation) |
| target | <code>controller_type = programmable_logic_controller</code> | — | <code>ATTACK:T0806</code> → <code>ATTACK:A0003</code> (published relation)<br><code>ATTACK:T0851</code> → <code>ATTACK:A0003</code> (published relation)<br><code>ATTACK:T0862</code> → <code>ATTACK:A0003</code> (published relation)<br><code>ATTACK:T0872</code> → <code>ATTACK:A0003</code> (published relation)<br><code>ATTACK:T0874</code> → <code>ATTACK:A0003</code> (published relation)<br><code>ATTACK:T1693</code> → <code>ATTACK:A0003</code> (published relation)<br><code>ATTACK:T1693.001</code> → <code>ATTACK:A0003</code> (published relation)<br><code>ATTACK:T1693.002</code> → <code>ATTACK:A0003</code> (published relation) |
| target | <code>controller_type = remote_terminal_unit</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0004</code> (published relation) |
| target | <code>controller_type = remote_terminal_unit</code> | — | <code>ATTACK:T0806</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T0862</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T0872</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T0874</code> → <code>ATTACK:A0004</code> (published relation)<br><code>ATTACK:T1693.001</code> → <code>ATTACK:A0004</code> (published relation) |
| target | <code>controller_type = safety_controller</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0010</code> (published relation) |
| target | <code>controller_type = safety_controller</code> | — | <code>ATTACK:T0806</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T0851</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T0862</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T0872</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T0874</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T1693</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T1693.001</code> → <code>ATTACK:A0010</code> (published relation)<br><code>ATTACK:T1693.002</code> → <code>ATTACK:A0010</code> (published relation) |

<a id="unauthorized-modification-of-launch-integration-operations"></a>

### Unauthorized modification of launch integration &amp; operations

An attacker may change the program, settings or state of launch integration &amp; operations, so its output can no longer be trusted.

**Stencil** · [Launch Integration &amp; Operations](stencils-process.md#p-launch-integration-operations)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br><code>boundary = True</code><br><code>crossing = in</code> | — | <code>ATTACK:T1190</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list) |
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1565.002</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list) |
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1091</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T1105</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T1210</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T1557</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T1557.004</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (common object)<br><code>ATTACK:T1565</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T1601</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (published list)<br><code>ATTACK:T1601.001</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (common object)<br><code>ATTACK:T1601.002</code> → <code>AEROGND:GA:Launch Integration &amp; Operations</code> (common object) |

**Paths from its functions or kinds** · [Unauthorized modification of launch visualization](threats-loss-of-integrity.md#unauthorized-modification-of-launch-visualization), [Unauthorized modification of access enforcement](threats-loss-of-integrity.md#unauthorized-modification-of-access-enforcement)

**Also applies to** · [Cybersecurity Operations](stencils-process.md#p-launch-integration-operations-cybersecurity-operations), [Data Analysis](stencils-process.md#p-launch-integration-operations-data-analysis), [Flight System Safety](stencils-process.md#p-launch-integration-operations-flight-system-safety), [Launch control](stencils-process.md#p-launch-integration-operations-launch-control), [Launch equipment control](stencils-process.md#p-launch-integration-operations-launch-equipment-control), [Telemetry and Commanding Relay](stencils-process.md#p-launch-integration-operations-telemetry-and-commanding-relay), [Test Management](stencils-process.md#p-launch-integration-operations-test-management)

<a id="unauthorized-modification-of-launch-visualization"></a>

### Unauthorized modification of launch visualization

An attacker may change the program, settings or state of launch visualization, so its output can no longer be trusted.

**Stencil** · [Launch Visualization](stencils-process.md#p-launch-integration-operations-launch-visualization)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1491</code> → <code>AEROGND:GF:Launch Monitoring Systems/Launch Visualization</code> (published list)<br><code>ATTACK:T1491.001</code> → <code>AEROGND:GF:Launch Monitoring Systems/Launch Visualization</code> (common object) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of launch integration &amp; operations](threats-loss-of-integrity.md#unauthorized-modification-of-launch-integration-operations)

<a id="unauthorized-modification-of-mail-relay"></a>

### Unauthorized modification of mail relay

An attacker may change the program, settings or state of mail relay, so its output can no longer be trusted.

**Stencil** · [Mail relay](stencils-process.md#p-networking-mail-relay)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | <code>flow.source_authentication</code> | <code>ATTACK:T1505.002</code> → <code>D3FEND:MessageTransferAgent</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of networking](threats-loss-of-integrity.md#unauthorized-modification-of-networking)

<a id="unauthorized-modification-of-mission-operations-center"></a>

### Unauthorized modification of mission operations center

An attacker may change the program, settings or state of mission operations center, so its output can no longer be trusted.

**Stencil** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br><code>boundary = True</code><br><code>crossing = in</code> | — | <code>ATTACK:T1190</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list) |
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1027.010</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1027.012</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1554</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1600.001</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object) |
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1027</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1027.006</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1027.007</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1027.008</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1027.013</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1027.014</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1027.015</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1027.016</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1027.017</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1027.018</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1068</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1070</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1070.007</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1112</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1134</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1203</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1210</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1222</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1222.001</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1222.002</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1542</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1543</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1543.005</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1546</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1546.003</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1546.017</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1546.018</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1553</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1556</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1556.001</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1556.004</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1556.005</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1556.006</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1556.007</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1556.008</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1557</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1557.004</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1564</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1564.012</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1565</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1600</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1601</code> → <code>AEROGND:GA:Mission Operations Center</code> (published list)<br><code>ATTACK:T1601.001</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object)<br><code>ATTACK:T1601.002</code> → <code>AEROGND:GA:Mission Operations Center</code> (common object) |

**Paths from its functions or kinds** · [Unauthorized modification of audit logging &amp; centralized log management](threats-loss-of-integrity.md#unauthorized-modification-of-audit-logging-centralized-log-management), [Unauthorized modification of command history logging and playback](threats-loss-of-integrity.md#unauthorized-modification-of-command-history-logging-and-playback), [Unauthorized modification of command &amp; telemetry dictionary management](threats-loss-of-integrity.md#unauthorized-modification-of-command-telemetry-dictionary-management), [Unauthorized modification of data distribution services](threats-loss-of-integrity.md#unauthorized-modification-of-data-distribution-services), [Unauthorized modification of access enforcement](threats-loss-of-integrity.md#unauthorized-modification-of-access-enforcement), [Unauthorized modification of patch management](threats-loss-of-integrity.md#unauthorized-modification-of-patch-management)

**Also applies to** · [Anomaly Detection and Trend Analysis](stencils-process.md#p-mission-operations-center-anomaly-detection-and-trend-analysis), [Asset Resource Modeling](stencils-process.md#p-mission-operations-center-asset-resource-modeling), [Command Sequencing](stencils-process.md#p-mission-operations-center-command-sequencing), [Ephemeris Management](stencils-process.md#p-mission-operations-center-ephemeris-management), [Ground payload commanding](stencils-process.md#p-mission-operations-center-payload-command-and-control), [Infrastructure as Code / Platform as Code](stencils-process.md#p-mission-operations-center-infrastructure-as-code-platform-as-code), [Interactive commanding](stencils-process.md#p-mission-operations-center-real-time-commanding-interface), [Mission Data Processing](stencils-process.md#p-mission-operations-center-mission-data-processing), [Operator Console Management](stencils-process.md#p-mission-operations-center-operator-console-management), [Orbit Determination](stencils-process.md#p-mission-operations-center-orbit-determination), [Orbit Propagation/Pass Predictions](stencils-process.md#p-mission-operations-center-orbit-propagation-pass-predictions), [Planning](stencils-process.md#p-mission-operations-center-planning), [Rate Checkers](stencils-process.md#p-mission-operations-center-rate-checkers), [Remote Access Security &amp; Session Management](stencils-process.md#p-mission-operations-center-remote-access-security-session-management), [Resource Estimation/Modeling and Allocation](stencils-process.md#p-mission-operations-center-resource-estimation-modeling-and-allocation), [Scheduling](stencils-process.md#p-mission-operations-center-scheduling), [Secure Configuration Management](stencils-process.md#p-mission-operations-center-secure-configuration-management), [Security event collection](stencils-process.md#p-computing-security-monitoring), [Spacecraft Performance Monitoring](stencils-process.md#p-mission-operations-center-spacecraft-performance-monitoring), [Telemetry Ingestion and Decoding](stencils-process.md#p-mission-operations-center-telemetry-ingestion-and-decoding), [Telemetry Trending and Visualization](stencils-process.md#p-mission-operations-center-telemetry-trending-and-visualization), [Time Synchronization Services](stencils-process.md#p-mission-operations-center-time-synchronization-services)

<a id="unauthorized-modification-of-networking"></a>

### Unauthorized modification of networking

An attacker may change the program, settings or state of networking, so its output can no longer be trusted.

**Stencil** · [Networking](stencils-process.md#p-networking)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br><code>boundary = True</code><br><code>crossing = in</code> | — | <code>ATTACK:T1190</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list) |
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1554</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1565.002</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1600.001</code> → <code>AEROGND:GA:Ground Networking Services</code> (common object) |
| target | <code>deployment = ground</code> | — | <code>ATTACK:T1070</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1070.007</code> → <code>AEROGND:GA:Ground Networking Services</code> (common object)<br><code>ATTACK:T1098</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1098.004</code> → <code>AEROGND:GA:Ground Networking Services</code> (common object)<br><code>ATTACK:T1098.005</code> → <code>AEROGND:GA:Ground Networking Services</code> (common object)<br><code>ATTACK:T1098.006</code> → <code>AEROGND:GA:Ground Networking Services</code> (common object)<br><code>ATTACK:T1210</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1495</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1542.003</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1556</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1556.001</code> → <code>AEROGND:GA:Ground Networking Services</code> (common object)<br><code>ATTACK:T1556.004</code> → <code>AEROGND:GA:Ground Networking Services</code> (common object)<br><code>ATTACK:T1556.005</code> → <code>AEROGND:GA:Ground Networking Services</code> (common object)<br><code>ATTACK:T1556.006</code> → <code>AEROGND:GA:Ground Networking Services</code> (common object)<br><code>ATTACK:T1556.007</code> → <code>AEROGND:GA:Ground Networking Services</code> (common object)<br><code>ATTACK:T1556.008</code> → <code>AEROGND:GA:Ground Networking Services</code> (common object)<br><code>ATTACK:T1557</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1557.004</code> → <code>AEROGND:GA:Ground Networking Services</code> (common object)<br><code>ATTACK:T1565</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1565.001</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1565.003</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1600</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1601</code> → <code>AEROGND:GA:Ground Networking Services</code> (published list)<br><code>ATTACK:T1601.001</code> → <code>AEROGND:GA:Ground Networking Services</code> (common object)<br><code>ATTACK:T1601.002</code> → <code>AEROGND:GA:Ground Networking Services</code> (common object) |

**Paths from its functions or kinds** · [Unauthorized modification of encryption and decryption](threats-loss-of-integrity.md#unauthorized-modification-of-encryption-and-decryption), [Unauthorized modification of gateway](threats-loss-of-integrity.md#unauthorized-modification-of-gateway), [Unauthorized modification of mail relay](threats-loss-of-integrity.md#unauthorized-modification-of-mail-relay), [Unauthorized modification of routing](threats-loss-of-integrity.md#unauthorized-modification-of-routing), [Unauthorized modification of routing and traffic integrity](threats-loss-of-integrity.md#unauthorized-modification-of-routing-and-traffic-integrity), [Unauthorized modification of switching](threats-loss-of-integrity.md#unauthorized-modification-of-switching), [Unauthorized modification of traffic filtering](threats-loss-of-integrity.md#unauthorized-modification-of-traffic-filtering), [Unauthorized modification of VPN termination](threats-loss-of-integrity.md#unauthorized-modification-of-vpn-termination)

**Also applies to** · [Bootstrapping protocols](stencils-process.md#p-networking-bootstrapping-protocols), [Enterprise it integration](stencils-process.md#p-networking-enterprise-it-integration), [IP address and DNS management](stencils-process.md#p-networking-ips-and-dns), [Mission partner integration](stencils-process.md#p-networking-mission-partner-integration), [Network reporting](stencils-process.md#p-networking-network-reporting), [One-way forwarding](stencils-process.md#p-networking-one-way-forwarding), [Out of band access control](stencils-process.md#p-networking-out-of-band-access-control), [Perimeter enforcement](stencils-process.md#p-networking-perimeter-enforcement), [Protocol stack management](stencils-process.md#p-networking-protocol-stack-management), [Proxy forwarding](stencils-process.md#p-networking-proxy-forwarding), [Security event collection](stencils-process.md#p-computing-security-monitoring), [Time distribution management](stencils-process.md#p-networking-time-distribution-management), [Wireless access](stencils-process.md#p-networking-wireless-access)

<a id="unauthorized-modification-of-operating-system-services"></a>

### Unauthorized modification of operating system services

An attacker may change the program, settings or state of operating system services, so its output can no longer be trusted.

**Stencil** · [Operating system services](stencils-process.md#p-computing-operating-system-services)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>os_component = kernel</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.source_authentication</code> | <code>SPARTA:DE-0007</code> → <code>D3FEND:Kernel</code> (published relation)<br><code>SPARTA:EX-0010.03</code> → <code>D3FEND:Kernel</code> (published relation) |
| target | <code>os_component = kernel</code> | — | <code>ATTACK:T0851</code> → <code>D3FEND:Kernel</code> (published relation)<br><code>ATTACK:T1014</code> → <code>D3FEND:Kernel</code> (published relation)<br><code>CAPEC:CAPEC-552</code> → <code>D3FEND:Kernel</code> (source text)<br><code>ESTM:EST000055</code> → <code>D3FEND:Kernel</code> (source text)<br><code>ESTM:EST000098</code> → <code>D3FEND:Kernel</code> (source text) |
| target | <code>os_component = system_service_software</code> | <code>flow.source_authentication</code> | <code>CAPEC:CAPEC-478</code> → <code>D3FEND:SystemServiceSoftware</code> (source text) |
| target | <code>os_component = system_service_software</code> | — | <code>ATTACK:T1543</code> → <code>D3FEND:SystemServiceSoftware</code> (source text)<br><code>ATTACK:T1543.005</code> → <code>D3FEND:SystemServiceSoftware</code> (common object)<br><code>ATTACK:T1547.008</code> → <code>D3FEND:SystemServiceSoftware</code> (published relation)<br><code>CAPEC:CAPEC-550</code> → <code>D3FEND:SystemServiceSoftware</code> (source text)<br><code>CAPEC:CAPEC-551</code> → <code>D3FEND:SystemServiceSoftware</code> (source text)<br><code>ESTM:EST000045</code> → <code>D3FEND:SystemServiceSoftware</code> (source text)<br><code>ESTM:EST000046</code> → <code>D3FEND:SystemServiceSoftware</code> (source text) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.source_authentication</code> | <code>SPARTA:EX-0010.03</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>SPARTA:EX-0010.03</code> → <code>SPARTA:SD-0.0_1.0_1.0_14.0</code> (published list) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>AERO:SV-SP-7</code> → <code>D3FEND:OperatingSystem</code> (source text) |
| target | Any instance | <code>flow.source_authentication</code> | <code>CAPEC:CAPEC-88</code> → <code>D3FEND:OperatingSystem</code> (source text) |
| target | Any instance | — | <code>ATTACK:T1542.005</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1546.011</code> → <code>D3FEND:OperatingSystem</code> (published relation)<br><code>ATTACK:T1601</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1601.001</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1601.002</code> → <code>D3FEND:OperatingSystem</code> (common object)<br><code>ATTACK:T1617</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1668</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ATTACK:T1689</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ESTM:EST000042</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ESTM:EST000057</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ESTM:EST000091</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ESTM:EST000099</code> → <code>D3FEND:OperatingSystem</code> (source text)<br><code>ESTM:EST000200</code> → <code>D3FEND:OperatingSystem</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of computing](threats-loss-of-integrity.md#unauthorized-modification-of-computing)

<a id="unauthorized-modification-of-operator-interface"></a>

### Unauthorized modification of operator interface

An attacker may change the program, settings or state of operator interface, so its output can no longer be trusted.

**Stencil** · [Operator interface](stencils-process.md#p-computing-operator-interface)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>interface_type = command_line_interface</code> | <code>flow.source_authentication</code> | <code>CAPEC:CAPEC-40</code> → <code>D3FEND:CommandLineInterface</code> (source text)<br><code>CAPEC:CAPEC-9</code> → <code>D3FEND:CommandLineInterface</code> (source text) |
| target | <code>interface_type = graphical_user_interface</code> | — | <code>ATTACK:T1628.001</code> → <code>D3FEND:GraphicalUserInterface</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of computing](threats-loss-of-integrity.md#unauthorized-modification-of-computing)

<a id="unauthorized-modification-of-patch-management"></a>

### Unauthorized modification of patch management

An attacker may change the program, settings or state of patch management, so its output can no longer be trusted.

**Stencil** · [Patch management](stencils-process.md#p-shared-patch-management)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>SPARTA:IA-0007.01</code> → <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code> (source text) |
| target | <code>deployment = ground</code> | — | <code>A38:SW-SCA</code> → <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code> (published relation)<br><code>AERO:SV-SP-9</code> → <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code> (source text)<br><code>ATTACK:T1195</code> → <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code> (published list)<br><code>ATTACK:T1195</code> → <code>AEROGND:GF:MOC Security Services/Patch and Vulnerability Management</code> (published list)<br><code>ATTACK:T1195.002</code> → <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code> (published relation)<br><code>CAPEC:CAPEC-186</code> → <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code> (source text)<br><code>CAPEC:CAPEC-187</code> → <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code> (source text)<br><code>CAPEC:CAPEC-533</code> → <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code> (source text)<br><code>CAPEC:CAPEC-669</code> → <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code> (source text)<br><code>SPARTA:EX-0010.04</code> → <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code> (published relation)<br><code>SPARTA:IA-0001.02</code> → <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of mission operations center](threats-loss-of-integrity.md#unauthorized-modification-of-mission-operations-center)

<a id="unauthorized-modification-of-payload"></a>

### Unauthorized modification of payload

An attacker may change the program, settings or state of payload, so its output can no longer be trusted.

**Stencil** · [Payload](stencils-process.md#p-payload)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | satellite element | <code>flow.source_authentication</code> | <code>SPARTA:EX-0009.01</code> → <code>SPARTA:SD-0.0_2.0</code> (published list) |
| target | satellite element | — | <code>SPACESHIELD:T2014.005</code> → <code>SPARTA:SD-0.0_2.0</code> (source text)<br><code>SPARTA:EX-0010</code> → <code>SPARTA:SD-0.0_2.0</code> (published list)<br><code>SPARTA:EXF-0006</code> → <code>SPARTA:SD-0.0_2.0</code> (published list) |

**Paths from its functions or kinds** · [Unauthorized modification of command acceptance](threats-loss-of-integrity.md#unauthorized-modification-of-command-acceptance), [Unauthorized modification of payload data handling](threats-loss-of-integrity.md#unauthorized-modification-of-payload-data-handling), [Unauthorized modification of telemetry collection](threats-loss-of-integrity.md#unauthorized-modification-of-telemetry-collection)

**Also applies to** · [Mechanism deployment](stencils-process.md#p-vehicle-mechanism-deployment), [Onboard payload command processing](stencils-process.md#p-payload-payload-command-processing), [Payload telemetry and command link](stencils-process.md#p-payload-payload-telemetry-tracking-and-command)

<a id="unauthorized-modification-of-payload-data-handling"></a>

### Unauthorized modification of payload data handling

An attacker may change the program, settings or state of payload data handling, so its output can no longer be trusted.

**Stencil** · [Payload data handling](stencils-process.md#p-payload-payload-data-handling)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br><code>flow.managed_resource = payload_product</code> if stated<br><code>flow.operation = set_value</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:EX-0012.06</code> → <code>SPARTA:SD-0.0_2.0_2.0</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of payload](threats-loss-of-integrity.md#unauthorized-modification-of-payload)

<a id="unauthorized-modification-of-propulsion"></a>

### Unauthorized modification of propulsion

An attacker may change the program, settings or state of propulsion, so its output can no longer be trusted.

**Stencil** · [Propulsion](stencils-process.md#p-propulsion)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br><code>flow.operation = parameter_write</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) or [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) or [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) if stated<br>satellite element | <code>command_parameter_update</code> | <code>SPARTA:EX-0012.07</code> → <code>SPARTA:SD-0.0_1.0_5.0</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br><code>flow.operation = parameter_write</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) or [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) or [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) if stated<br>satellite element | <code>file_parameter_update</code> | <code>SPARTA:EX-0012.07</code> → <code>SPARTA:SD-0.0_1.0_5.0</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br><code>flow.operation = parameter_write</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) or [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) or [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) if stated<br>satellite element | <code>maintenance_parameter_update</code> | <code>SPARTA:EX-0012.07</code> → <code>SPARTA:SD-0.0_1.0_5.0</code> (published relation) |
| target | satellite element | — | <code>AERO:SV-MA-2</code> → <code>SPARTA:SD-0.0_1.0_5.0</code> (source text) |

**Also applies to** · [Maneuver execution](stencils-process.md#p-propulsion-maneuver-execution), [Thrust actuation](stencils-process.md#p-propulsion-thrust-actuation)

<a id="unauthorized-modification-of-protocol-handling"></a>

### Unauthorized modification of protocol handling

An attacker may change the program, settings or state of protocol handling, so its output can no longer be trusted.

**Stencil** · [Protocol handling](stencils-process.md#p-command-and-data-handling-protocol-handling)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br><code>flow.managed_resource = subscription_table</code> if stated<br><code>flow.operation = set_value</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:EX-0012.04</code> → <code>SPARTA:SD-0.0_1.0_1.0_13.0</code> (published relation) |
| target | satellite element | — | <code>SPARTA:IA-0001.01</code> → <code>SPARTA:SD-0.0_1.0_1.0_13.0</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of command and data handling](threats-loss-of-integrity.md#unauthorized-modification-of-command-and-data-handling)

<a id="unauthorized-modification-of-routing"></a>

### Unauthorized modification of routing

An attacker may change the program, settings or state of routing, so its output can no longer be trusted.

**Stencil** · [Routing](stencils-process.md#p-networking-routing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br><code>flow.managed_resource = routing_table</code> if stated<br><code>flow.operation = set_value</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated | <code>flow.authorization</code> | <code>SPARTA:EX-0012.02</code> → <code>ATTACK:A0014</code> (published relation)<br><code>SPARTA:EX-0012.02</code> → <code>D3FEND:Router</code> (source text) |
| target | Any instance | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0014</code> (published relation)<br><code>ATTACK:T1600.001</code> → <code>D3FEND:Router</code> (common object) |
| target | Any instance | — | <code>ATTACK:T0874</code> → <code>ATTACK:A0014</code> (published relation)<br><code>ATTACK:T1599</code> → <code>D3FEND:Router</code> (source text)<br><code>ATTACK:T1599.001</code> → <code>D3FEND:Router</code> (common object)<br><code>ATTACK:T1600</code> → <code>D3FEND:Router</code> (source text)<br><code>CAPEC:CAPEC-700</code> → <code>D3FEND:Router</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of networking](threats-loss-of-integrity.md#unauthorized-modification-of-networking)

<a id="unauthorized-modification-of-routing-and-traffic-integrity"></a>

### Unauthorized modification of routing and traffic integrity

An attacker may change the program, settings or state of routing and traffic integrity, so its output can no longer be trusted.

**Stencil** · [Routing and traffic integrity](stencils-process.md#p-networking-routing-and-traffic-integrity)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code> | <code>flow.source_authentication</code> | <code>ATTACK:T1565.002</code> → <code>AEROGND:GF:Network Access Control Services/Routing and Traffic Integrity</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of networking](threats-loss-of-integrity.md#unauthorized-modification-of-networking)

<a id="unauthorized-modification-of-safe-mode"></a>

### Unauthorized modification of safe mode

An attacker may change the program, settings or state of safe mode, so its output can no longer be trusted.

**Stencil** · [Safe Mode](stencils-process.md#p-command-and-data-handling-safe-mode)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | satellite element | <code>contingency_checks</code> | <code>SPARTA:DE-0005</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0_6.0</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of command and data handling](threats-loss-of-integrity.md#unauthorized-modification-of-command-and-data-handling)

<a id="unauthorized-modification-of-scheduling-api-access"></a>

### Unauthorized modification of scheduling API access

An attacker may change the program, settings or state of scheduling API access, so its output can no longer be trusted.

**Stencil** · [Scheduling API Access](stencils-process.md#p-ground-station-as-a-service-scheduling-api-access)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br><code>boundary = True</code><br><code>crossing = in</code> | — | <code>ATTACK:T1190</code> → <code>AEROGND:GF:Access Scheduling Interface/Scheduling API Access</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of ground station service](threats-loss-of-integrity.md#unauthorized-modification-of-ground-station-service)

<a id="unauthorized-modification-of-secure-key-exchange-key-management"></a>

### Unauthorized modification of secure key Exchange/Key management

An attacker may change the program, settings or state of secure key Exchange/Key management, so its output can no longer be trusted.

**Stencil** · [Secure Key Exchange/Key Management](stencils-process.md#p-cryptographic-processing-secure-key-exchange-key-management)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPARTA:PER-0004</code> → <code>SPARTA:SD-0.0_1.0_2.0_4.0</code> (published list) |
| target | satellite element | — | <code>SPACESHIELD:T2013</code> → <code>SPARTA:SD-0.0_1.0_2.0_4.0</code> (source text)<br><code>SPACESHIELD:T2026.001</code> → <code>SPARTA:SD-0.0_1.0_2.0_4.0</code> (source text)<br><code>SPACESHIELD:T2027.001</code> → <code>SPARTA:SD-0.0_1.0_2.0_4.0</code> (source text)<br><code>SPACESHIELD:T2055.001</code> → <code>SPARTA:SD-0.0_1.0_2.0_4.0</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of cryptographic processing](threats-loss-of-integrity.md#unauthorized-modification-of-cryptographic-processing)

<a id="unauthorized-modification-of-secure-over-the-air-update"></a>

### Unauthorized modification of secure Over-the-Air update

An attacker may change the program, settings or state of secure Over-the-Air update, so its output can no longer be trusted.

**Stencil** · [Secure Over-the-Air Update](stencils-process.md#p-command-and-data-handling-secure-over-the-air-update)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | UAV element | <code>image_verification</code> | <code>A38:SW-SCA</code> → <code>SPARTA:SD-0.0_1.0_1.0_3.0</code> (published relation) |
| target | flow = [Software update](stencils-data-flow.md#f-exchange-software-update) if stated<br>satellite element | <code>image_verification</code> | <code>AERO:SV-SP-9</code> → <code>SPARTA:SD-0.0_1.0_1.0_3.0</code> (source text)<br><code>SPARTA:IA-0007.01</code> → <code>SPARTA:SD-0.0_1.0_1.0_3.0</code> (source text) |
| target | satellite element | <code>image_verification</code> | <code>SPARTA:EX-0010.04</code> → <code>SPARTA:SD-0.0_1.0_1.0_3.0</code> (published relation) |
| target | satellite element | — | <code>SPARTA:EX-0003</code> → <code>SPARTA:SD-0.0_1.0_1.0_3.0</code> (published list)<br><code>SPARTA:EX-0010</code> → <code>SPARTA:SD-0.0_1.0_1.0_3.0</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of command and data handling](threats-loss-of-integrity.md#unauthorized-modification-of-command-and-data-handling)

<a id="unauthorized-modification-of-sensing"></a>

### Unauthorized modification of sensing

An attacker may change the program, settings or state of sensing, so its output can no longer be trusted.

**Stencil** · [Sensing](stencils-process.md#p-sensors-and-actuators-sensing)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>sensor_device = inertial_measurement_unit</code><br><code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.source_authentication</code> | <code>SPARTA:EX-0012.08</code> → <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_1.0</code> (published list) |
| target | satellite element | — | <code>SPARTA:IMP-0010</code> → <code>D3FEND:Sensor</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of thermal control](threats-loss-of-integrity.md#unauthorized-modification-of-thermal-control)

**Also applies to** · [Sensors and actuators](stencils-process.md#p-sensors-and-actuators)

<a id="unauthorized-modification-of-software-monitoring"></a>

### Unauthorized modification of software monitoring

An attacker may change the program, settings or state of software monitoring, so its output can no longer be trusted.

**Stencil** · [Software Monitoring](stencils-process.md#p-command-and-data-handling-software-monitoring)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | satellite element | <code>flow.source_authentication</code> | <code>SPARTA:DE-0003.11</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0_2.0</code> (published relation) |
| target | satellite element | — | <code>SPARTA:EX-0012.11</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0_2.0</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of command and data handling](threats-loss-of-integrity.md#unauthorized-modification-of-command-and-data-handling)

<a id="unauthorized-modification-of-switching"></a>

### Unauthorized modification of switching

An attacker may change the program, settings or state of switching, so its output can no longer be trusted.

**Stencil** · [Switching](stencils-process.md#p-networking-switching)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0015</code> (published relation) |
| target | Any instance | — | <code>ATTACK:T0851</code> → <code>ATTACK:A0015</code> (published relation)<br><code>ATTACK:T0862</code> → <code>ATTACK:A0015</code> (published relation)<br><code>ATTACK:T0872</code> → <code>ATTACK:A0015</code> (published relation)<br><code>ATTACK:T0874</code> → <code>ATTACK:A0015</code> (published relation)<br><code>ATTACK:T1693.001</code> → <code>ATTACK:A0015</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of networking](threats-loss-of-integrity.md#unauthorized-modification-of-networking)

<a id="unauthorized-modification-of-task-scheduling"></a>

### Unauthorized modification of task scheduling

An attacker may change the program, settings or state of task scheduling, so its output can no longer be trusted.

**Stencil** · [Task scheduling](stencils-process.md#p-computing-task-scheduling)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br><code>flow.managed_resource = scheduling_policy</code> if stated<br><code>flow.operation = set_value</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:EX-0012.05</code> → <code>D3FEND:JobSchedulerSoftware</code> (published relation)<br><code>SPARTA:EX-0012.05</code> → <code>D3FEND:ScheduledJob</code> (source text) |
| target | Any instance | — | <code>ATTACK:T1053.005</code> → <code>D3FEND:ScheduledJob</code> (source text)<br><code>ATTACK:T1603</code> → <code>D3FEND:ScheduledJob</code> (source text)<br><code>ESTM:EST000019</code> → <code>D3FEND:ScheduledJob</code> (source text)<br><code>ESTM:EST000025</code> → <code>D3FEND:ScheduledJob</code> (source text)<br><code>ESTM:EST000044</code> → <code>D3FEND:ScheduledJob</code> (source text)<br><code>ESTM:EST000204</code> → <code>D3FEND:ScheduledJob</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of computing](threats-loss-of-integrity.md#unauthorized-modification-of-computing)

<a id="unauthorized-modification-of-telemetry-downlink-gateway"></a>

### Unauthorized modification of telemetry downlink gateway

An attacker may change the program, settings or state of telemetry downlink gateway, so its output can no longer be trusted.

**Stencil** · [Telemetry Downlink Gateway](stencils-process.md#p-ground-station-as-a-service-telemetry-downlink-gateway)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = ground</code><br><code>boundary = True</code><br><code>crossing = in</code> | — | <code>ATTACK:T1190</code> → <code>AEROGND:GF:Command and Telemetry Gateways/Telemetry Downlink Gateway</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of ground station service](threats-loss-of-integrity.md#unauthorized-modification-of-ground-station-service)

<a id="unauthorized-modification-of-telemetry-collection"></a>

### Unauthorized modification of telemetry collection

An attacker may change the program, settings or state of telemetry collection, so its output can no longer be trusted.

**Stencil** · [Telemetry collection](stencils-process.md#p-shared-telemetry-collection)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>deployment = vehicle</code> if stated<br><code>flow.managed_resource = downlink_mode</code> if stated<br><code>flow.operation = set_value</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:DE-0003.06</code> → <code>SPARTA:SD-0.0_1.0_1.0_5.0</code> (published relation)<br><code>SPARTA:DE-0003.06</code> → <code>SPARTA:SD-0.0_2.0_7.0_1.0</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | <code>flow.source_authentication</code> | <code>SPARTA:DE-0003</code> → <code>SPARTA:SD-0.0_1.0_1.0_5.0</code> (published list)<br><code>SPARTA:EX-0012.02</code> → <code>SPARTA:SD-0.0_1.0_1.0_5.0</code> (published list)<br><code>SPARTA:EX-0012.10</code> → <code>SPARTA:SD-0.0_1.0_1.0_5.0</code> (published list) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of command and data handling](threats-loss-of-integrity.md#unauthorized-modification-of-command-and-data-handling), [Unauthorized modification of launch integration &amp; operations](threats-loss-of-integrity.md#unauthorized-modification-of-launch-integration-operations), [Unauthorized modification of payload](threats-loss-of-integrity.md#unauthorized-modification-of-payload)

<a id="unauthorized-modification-of-thermal-control"></a>

### Unauthorized modification of thermal control

An attacker may change the program, settings or state of thermal control, so its output can no longer be trusted.

**Stencil** · [Thermal control](stencils-process.md#p-thermal-control)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | satellite element | — | <code>AERO:SV-MA-2</code> → <code>SPARTA:SD-0.0_1.0_8.0</code> (source text) |

**Paths from its functions or kinds** · [Unauthorized modification of sensing](threats-loss-of-integrity.md#unauthorized-modification-of-sensing)

**Also applies to** · [Temperature regulation](stencils-process.md#p-thermal-control-temperature-regulation)

<a id="unauthorized-modification-of-timekeeping"></a>

### Unauthorized modification of timekeeping

An attacker may change the program, settings or state of timekeeping, so its output can no longer be trusted.

**Stencil** · [Timekeeping](stencils-process.md#p-shared-timekeeping)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>clock_type = operating_system</code><br><code>deployment = vehicle</code> if stated<br><code>flow.managed_resource = system_clock</code> if stated<br><code>flow.operation = set_value</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:DE-0003.09</code> → <code>D3FEND:OperatingSystemClock</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br><code>flow.managed_resource = system_clock</code> if stated<br><code>flow.operation = set_value</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:DE-0003.09</code> → <code>SPARTA:SD-0.0_1.0_1.0_12.0</code> (published relation)<br><code>SPARTA:DE-0003.09</code> → <code>SPARTA:SD-0.0_1.0_9.0_3.0</code> (published relation)<br><code>SPARTA:EX-0012.12</code> → <code>D3FEND:Clock</code> (published relation)<br><code>SPARTA:EX-0012.12</code> → <code>SPARTA:SD-0.0_1.0_1.0_12.0</code> (published relation)<br><code>SPARTA:EX-0012.12</code> → <code>SPARTA:SD-0.0_1.0_9.0_3.0</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPARTA:EX-0008</code> → <code>SPARTA:SD-0.0_1.0_1.0_12.0</code> (source text)<br><code>SPARTA:EX-0008.01</code> → <code>SPARTA:SD-0.0_1.0_1.0_12.0</code> (source text)<br><code>SPARTA:EX-0008.02</code> → <code>SPARTA:SD-0.0_1.0_1.0_12.0</code> (source text)<br><code>SPARTA:IMP-0014</code> → <code>D3FEND:Clock</code> (source text) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of attitude determination and control](threats-loss-of-integrity.md#unauthorized-modification-of-attitude-determination-and-control), [Unauthorized modification of command and data handling](threats-loss-of-integrity.md#unauthorized-modification-of-command-and-data-handling), [Unauthorized modification of computing](threats-loss-of-integrity.md#unauthorized-modification-of-computing)

<a id="unauthorized-modification-of-traffic-filtering"></a>

### Unauthorized modification of traffic filtering

An attacker may change the program, settings or state of traffic filtering, so its output can no longer be trusted.

**Stencil** · [Traffic filtering](stencils-process.md#p-networking-traffic-filtering)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0016</code> (published relation) |
| target | Any instance | — | <code>ATTACK:T0851</code> → <code>ATTACK:A0016</code> (published relation)<br><code>ATTACK:T0862</code> → <code>ATTACK:A0016</code> (published relation)<br><code>ATTACK:T0872</code> → <code>ATTACK:A0016</code> (published relation)<br><code>ATTACK:T0874</code> → <code>ATTACK:A0016</code> (published relation)<br><code>ATTACK:T1686</code> → <code>D3FEND:Firewall</code> (source text)<br><code>ATTACK:T1686.001</code> → <code>D3FEND:Firewall</code> (common object)<br><code>ATTACK:T1686.002</code> → <code>D3FEND:Firewall</code> (common object)<br><code>ATTACK:T1686.003</code> → <code>D3FEND:Firewall</code> (common object)<br><code>ATTACK:T1693.001</code> → <code>ATTACK:A0016</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of networking](threats-loss-of-integrity.md#unauthorized-modification-of-networking)

<a id="unauthorized-modification-of-transmission-and-reception"></a>

### Unauthorized modification of transmission and reception

An attacker may change the program, settings or state of transmission and reception, so its output can no longer be trusted.

**Stencil** · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | <code>carrier = RF</code><br><code>radio_type = software_defined</code><br><code>deployment = vehicle</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) or [Software update](stencils-data-flow.md#f-exchange-software-update) if stated<br>satellite element | <code>remote_configuration</code> | <code>SPARTA:EXF-0006.01</code> → <code>D3FEND:Software-definedRadio</code> (published relation)<br><code>SPARTA:IA-0002</code> → <code>D3FEND:Software-definedRadio</code> (published relation) |
| target | <code>carrier = RF</code><br><code>radio_type = software_defined</code><br>satellite element | — | <code>AERO:SV-SP-11</code> → <code>D3FEND:Software-definedRadio</code> (source text) |
| target | <code>transceiver_role = receive</code><br><code>carrier = RF</code> if stated<br><code>deployment = vehicle</code> if stated<br><code>flow.managed_resource = receiver_enable</code> if stated<br><code>flow.operation = set_value</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:DE-0003.03</code> → <code>D3FEND:Receiver</code> (published relation)<br><code>SPARTA:DE-0003.03</code> → <code>SPARTA:SD-0.0_1.0_1.0_15.0_5.0</code> (published list) |
| target | <code>transceiver_role = receive</code><br><code>carrier = RF</code> if stated<br><code>deployment = vehicle</code> if stated<br><code>flow.managed_resource = receiver_lock</code> if stated<br><code>flow.operation = set_value</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:DE-0003.05</code> → <code>D3FEND:Receiver</code> (published relation)<br><code>SPARTA:DE-0003.05</code> → <code>SPARTA:SD-0.0_1.0_1.0_15.0_5.0</code> (published list) |
| target | <code>transceiver_role = receive</code><br><code>carrier = RF</code> if stated<br><code>deployment = vehicle</code> if stated<br><code>flow.managed_resource = receiver_signal_strength</code> if stated<br><code>flow.operation = set_value</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:DE-0003.04</code> → <code>D3FEND:Receiver</code> (published relation)<br><code>SPARTA:DE-0003.04</code> → <code>SPARTA:SD-0.0_1.0_1.0_15.0_5.0</code> (published list) |
| target | <code>transceiver_role = relay</code><br><code>carrier = RF</code> if stated<br><code>deployment = vehicle</code> if stated<br>flow = [Control command](stencils-data-flow.md#f-exchange-command) or [Software update](stencils-data-flow.md#f-exchange-software-update) if stated<br>satellite element | <code>remote_configuration</code> | <code>SPARTA:EXF-0006.02</code> → <code>D3FEND:SatelliteTransponder</code> (published relation) |
| target | <code>carrier = RF</code> if stated<br><code>deployment = vehicle</code> if stated<br><code>flow.managed_resource = receiver_enable</code> if stated<br><code>flow.operation = set_value</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:DE-0003.03</code> → <code>D3FEND:Transceiver</code> (published relation) |
| target | <code>carrier = RF</code> if stated<br><code>deployment = vehicle</code> if stated<br><code>flow.managed_resource = receiver_lock</code> if stated<br><code>flow.operation = set_value</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:DE-0003.05</code> → <code>D3FEND:Transceiver</code> (published relation) |
| target | <code>carrier = RF</code> if stated<br><code>deployment = vehicle</code> if stated<br><code>flow.managed_resource = receiver_signal_strength</code> if stated<br><code>flow.operation = set_value</code> if stated<br>flow = [Management request](stencils-data-flow.md#f-exchange-management-request) if stated<br>satellite element | <code>flow.authorization</code> | <code>SPARTA:DE-0003.04</code> → <code>D3FEND:Transceiver</code> (published relation) |
| target | <code>deployment = vehicle</code> if stated<br>satellite element | — | <code>SPACESHIELD:T2014.004</code> → <code>D3FEND:Transceiver</code> (source text)<br><code>SPARTA:EXF-0006</code> → <code>D3FEND:Transceiver</code> (source text) |
| target | satellite element | — | <code>SPACESHIELD:T2036</code> → <code>D3FEND:Transceiver</code> (source text)<br><code>SPACESHIELD:T2037</code> → <code>D3FEND:Transceiver</code> (source text) |
| target | Any instance | <code>flow.source_authentication</code> | <code>ESTM:EST000033</code> → <code>D3FEND:Transceiver</code> (source text) |

**Also applies to** · [Communications](stencils-process.md#p-communications)

<a id="unauthorized-modification-of-vpn-termination"></a>

### Unauthorized modification of VPN termination

An attacker may change the program, settings or state of VPN termination, so its output can no longer be trusted.

**Stencil** · [VPN termination](stencils-process.md#p-networking-vpn-termination)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | Any instance | <code>flow.source_authentication</code> | <code>ATTACK:T0830</code> → <code>ATTACK:A0011</code> (published relation) |
| target | Any instance | — | <code>ATTACK:T0851</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T0862</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T0867</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T0872</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T0874</code> → <code>ATTACK:A0011</code> (published relation)<br><code>ATTACK:T1693.001</code> → <code>ATTACK:A0011</code> (published relation) |

**Paths from its system, for flows that enter from outside** · [Unauthorized modification of networking](threats-loss-of-integrity.md#unauthorized-modification-of-networking)

<a id="unauthorized-modification-of-vehicle"></a>

### Unauthorized modification of vehicle

An attacker may change the program, settings or state of vehicle, so its output can no longer be trusted.

**Stencil** · [Vehicle](stencils-process.md#p-vehicle)

| Affected role | Conditions | Protections | Source TTP → affected asset |
|---|---|---|---|
| target | UAV element | — | <code>A38:HW-SCA</code> → <code>A38:4.2.1</code> (published relation) |
| target | satellite element | <code>flow.source_authentication</code> | <code>SPARTA:IA-0012</code> → <code>D3FEND:Spacecraft</code> (source text) |
| target | satellite element | — | <code>AERO:SV-MA-6</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>AERO:SV-SP-2</code> → <code>D3FEND:Spacecraft</code> (source text)<br><code>ATTACK:T0864</code> → <code>D3FEND:Spacecraft</code> (common object) |

**Also applies to** · [Flight termination](stencils-process.md#p-vehicle-flight-termination), [Mechanism deployment](stencils-process.md#p-vehicle-mechanism-deployment)
