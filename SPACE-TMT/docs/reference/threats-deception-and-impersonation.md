# Deception and impersonation

[Index](README.md) · [Executable rules](../../web/kb/threat_catalog.json) · [Predicate semantics](../METHODOLOGY.md)

## Command injection

<a id="command-injection"></a>

### Command Injection

The recipient may act on a command from an unverified sender.

This scenario concerns Network/Communication Link. The related scenario “Unverified inter-vehicle command · Crosslink” concerns Crosslinks.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |

**Evidence**

- <code>A38:NL-CJ</code> → <code>A38:4.2.4</code> (link / U06#34). unauthenticated control command path

<a id="unverified-inter-vehicle-command-crosslink"></a>

### Unverified inter-vehicle command · Crosslink

The recipient may act on a command from an unverified sender.

This scenario concerns Crosslinks. The related scenario “Command Injection” concerns Network/Communication Link.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code><br><code>attributes.source_authentication = absent</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.source_role = [Peer vehicle](stencils-external-entity.md#e-peer-vehicle) |

**Evidence**

- <code>SPARTA:IA-0003</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (definition). A command from a peer vehicle enters a distinct trust zone without verifying its origin.
- <code>SPARTA:IA-0003</code> → <code>SPARTA:SD-0.0_3.0_9.0</code> (definition). A command from a peer vehicle enters a distinct trust zone without verifying its origin.
- <code>SPARTA:LM-0003</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (definition). A command from a peer vehicle enters a distinct trust zone without verifying its origin.
- <code>SPARTA:LM-0003</code> → <code>SPARTA:SD-0.0_3.0_9.0</code> (definition). A command from a peer vehicle enters a distinct trust zone without verifying its origin.

## False process reporting

<a id="unverified-industrial-reporting-human-machine-interface"></a>

### Unverified industrial reporting · Human machine interface

An operator may see a fabricated account of industrial process state.

Compare with Unverified actuator set point · Actuator drive. An actuator may follow a set point that the controller did not issue.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Human machine interface](stencils-process.md#p-industrial-control-human-machine-interface) | graph.flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message)<br><code>graph.flow_attrs.industrial_operation = alarm</code><br><code>graph.flow_attrs.source_authentication = absent</code><br><code>graph.source_kind = PROCESS</code> |
| 2 | target · [Human machine interface](stencils-process.md#p-industrial-control-human-machine-interface) | graph.flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message)<br><code>graph.flow_attrs.industrial_operation = diagnostics</code><br><code>graph.flow_attrs.source_authentication = absent</code><br><code>graph.source_kind = PROCESS</code> |
| 3 | target · [Human machine interface](stencils-process.md#p-industrial-control-human-machine-interface) | graph.flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message)<br><code>graph.flow_attrs.industrial_operation = process_data</code><br><code>graph.flow_attrs.source_authentication = absent</code><br><code>graph.source_kind = PROCESS</code> |

**Evidence**

- <code>ATTACK:T1692.002</code> → <code>D3FEND:OTAlarmMessage</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ATTACK:T1692.002</code> → <code>ATTACK:A0002</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ATTACK:T1692.002</code> → <code>D3FEND:HMIApplication</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ATTACK:T1692.002</code> → <code>D3FEND:HMIApplicationProcess</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ATTACK:T1692.002</code> → <code>D3FEND:OTHumanMachineInterface</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ESTM:EST000104</code> → <code>D3FEND:OTAlarmMessage</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ESTM:EST000104</code> → <code>ATTACK:A0002</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ESTM:EST000104</code> → <code>D3FEND:HMIApplication</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ESTM:EST000104</code> → <code>D3FEND:HMIApplicationProcess</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ESTM:EST000104</code> → <code>D3FEND:OTHumanMachineInterface</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ESTM:EST000214</code> → <code>D3FEND:OTAlarmMessage</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ESTM:EST000214</code> → <code>ATTACK:A0002</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ESTM:EST000214</code> → <code>D3FEND:HMIApplication</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ESTM:EST000214</code> → <code>D3FEND:HMIApplicationProcess</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ESTM:EST000214</code> → <code>D3FEND:OTHumanMachineInterface</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ATTACK:T1692.002</code> → <code>D3FEND:OTDiagnosticsMessage</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ESTM:EST000104</code> → <code>D3FEND:OTDiagnosticsMessage</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ESTM:EST000214</code> → <code>D3FEND:OTDiagnosticsMessage</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ATTACK:T1692.002</code> → <code>D3FEND:OTProcessDataCommand</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ESTM:EST000104</code> → <code>D3FEND:OTProcessDataCommand</code> (definition). A supervisory interface consumes reports with no source authentication.
- <code>ESTM:EST000214</code> → <code>D3FEND:OTProcessDataCommand</code> (definition). A supervisory interface consumes reports with no source authentication.

## False signal acceptance

<a id="spoofing-of-bus-network-traffic-satellite-bus-transfer"></a>

### Spoofing of Bus Network Traffic (satellite, Bus transfer)

A receiver may treat a fabricated observation or message as genuine.

Compare with Replay · Bus transfer. A previously valid message may trigger a repeated operation.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>attributes.source_authentication = absent</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 2 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>attributes.source_authentication = absent</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 3 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>attributes.source_authentication = absent</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 4 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>attributes.source_authentication = absent</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 5 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>attributes.source_authentication = absent</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 6 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>attributes.source_authentication = absent</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 7 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>attributes.source_authentication = absent</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 8 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>attributes.source_authentication = absent</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 9 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>attributes.source_authentication = absent</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 10 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>attributes.source_authentication = absent</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 11 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>attributes.source_authentication = absent</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |

**Evidence**

- <code>SPARTA:EX-0014.02</code> → <code>D3FEND:BusNetworkTraffic</code> (link / E103#70). unauthenticated onboard bus messages

<a id="spoofing-of-gnss-signal-navigation-reference"></a>

### Spoofing of GNSS Signal (Navigation reference)

A receiver may treat a fabricated observation or message as genuine.

Compare with Jamming of GNSS Signal (UAV, Navigation reference). Interference can prevent the receiver from recovering a usable signal.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Navigation reference](stencils-data-flow.md#f-exchange-navigation-reference) | <code>attributes.medium = RF</code><br><code>attributes.navigation_source = GNSS</code><br><code>graph.receiver = GNSS</code><br><code>graph.source_kind = EXTERNAL ENTITY</code><br>graph.source_role = [Navigation source](stencils-external-entity.md#e-navigation-source)<br><code>graph.target_deployment = vehicle</code> |

**Evidence**

- <code>CAPEC:CAPEC-627</code> → <code>D3FEND:GNSSSignal</code> (link_stage3 / S3#18). GNSS source to a modeled navigation receiver
- <code>CAPEC:CAPEC-628</code> → <code>D3FEND:GNSSSignal</code> (link_stage3 / S3#19). GNSS source to a modeled navigation receiver
- <code>A38:HW-S/GPS</code> → <code>D3FEND:GNSSSignal</code> (link_stage3 / S3#5). GNSS source to a modeled navigation receiver
- <code>SPARTA:EX-0014.04</code> → <code>D3FEND:GNSSSignal</code> (link / E103#71). GNSS source to a modeled navigation receiver

## False time reference

<a id="false-time-reference-timekeeping"></a>

### False time reference · Timekeeping

The local clock may follow a false reference and lose synchronization.

Compare with Unauthorized change to spacecraft clock · Timekeeping. An unchecked management request may change the spacecraft clock.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Timekeeping](stencils-process.md#p-shared-timekeeping) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization)<br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.flow_attrs.source_authentication = absent</code> |

**Evidence**

- <code>SPARTA:EX-0014.01</code> → <code>D3FEND:TimeRecord</code> (definition). An onboard clock accepts an unauthenticated time reference.
- <code>SPARTA:EX-0014.01</code> → <code>SPARTA:SD-0.0_1.0_1.0_12.0</code> (definition). An onboard clock accepts an unauthenticated time reference.
- <code>SPARTA:EX-0014.01</code> → <code>SPARTA:SD-0.0_1.0_9.0_3.0</code> (definition). An onboard clock accepts an unauthenticated time reference.
- <code>AERO:SV-AV-2</code> → <code>D3FEND:TimeRecord</code> (definition). disruption of time-dependent functions

## Forged actuator instruction

<a id="unverified-actuator-set-point-actuator-drive"></a>

### Unverified actuator set point · Actuator drive

An actuator may follow a set point that the controller did not issue.

Compare with Actuator signal interference · Actuator drive. Interference can alter or interrupt a drive signal before it reaches the actuator.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Actuator drive](stencils-process.md#p-sensors-and-actuators-actuation) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br>graph.flow = [Actuator command](stencils-data-flow.md#f-exchange-actuator-command)<br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.source_authentication = absent</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.source_kind = PROCESS</code> |

**Evidence**

- <code>A38:HW-S/ADSB-ID#2</code> → <code>A38:HW/Actuator</code> (definition). The controller-to-actuator signal lacks the modeled protection.

## Forged identification broadcast

<a id="unverified-identification-broadcast-identification-broadcast-processing"></a>

### Unverified identification broadcast · Identification broadcast processing

A false broadcast may be accepted as the identity or position of a real vehicle.

Compare with ADS-B reception interference · Identification broadcast processing. Interference can prevent the receiver from recovering a usable signal.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Identification broadcast processing](stencils-process.md#p-communications-identification-broadcast) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Identification broadcast](stencils-data-flow.md#f-exchange-identification-broadcast)<br><code>graph.flow_attrs.broadcast_type = ads_b</code><br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.source_authentication = absent</code> |
| 2 | target · [Identification broadcast processing](stencils-process.md#p-communications-identification-broadcast) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Identification broadcast](stencils-data-flow.md#f-exchange-identification-broadcast)<br><code>graph.flow_attrs.broadcast_type = remote_id</code><br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.source_authentication = absent</code> |
| 3 | target · [Identification broadcast processing](stencils-process.md#p-communications-identification-broadcast) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Identification broadcast](stencils-data-flow.md#f-exchange-identification-broadcast)<br><code>graph.flow_attrs.broadcast_type = ads_b</code><br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.source_authentication = absent</code> |
| 4 | target · [Identification broadcast processing](stencils-process.md#p-communications-identification-broadcast) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Identification broadcast](stencils-data-flow.md#f-exchange-identification-broadcast)<br><code>graph.flow_attrs.broadcast_type = remote_id</code><br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.source_authentication = absent</code> |

**Evidence**

- <code>A38:HW-S/ADSB-ID</code> → <code>A38:HW/ADS-B, Remote ID</code> (definition). The identification receiver accepts an unauthenticated broadcast.

## Forged route advertisement

<a id="unverified-route-preference-routing"></a>

### Unverified route preference · Routing

A router may select a path based on false routing information.

Compare with Unverified routing adjacency · Routing. A node posing as a legitimate neighbor may be allowed to advertise routes.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Routing](stencils-process.md#p-networking-routing) | <code>attributes.platform = UAV</code><br>graph.flow = [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement)<br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.route_validation = not_enforced</code><br>graph.source_role = [Peer vehicle](stencils-external-entity.md#e-peer-vehicle) |

**Evidence**

- <code>A38:NL-Sink</code> → <code>D3FEND:NetworkTraffic</code> (definition). A routing process relies on peer advertisements without route validation.
- <code>A38:NL-Sink</code> → <code>ATTACK:A0014</code> (definition). A routing process relies on peer advertisements without route validation.
- <code>A38:NL-Sink</code> → <code>D3FEND:Router</code> (definition). A routing process relies on peer advertisements without route validation.

## Live relay

<a id="relay-attack"></a>

### Relay Attack

Forwarding a live signal to a different location can defeat assumptions about distance or proximity.

Compare with Replay Attack. A previously valid message may trigger a repeated operation.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.platform = UAV</code> |
| 2 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.platform = UAV</code> |
| 3 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.platform = UAV</code> |
| 4 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.platform = UAV</code> |
| 5 | flow · [Database query](stencils-data-flow.md#f-exchange-database-query) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.platform = UAV</code> |
| 6 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.platform = UAV</code> |
| 7 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.platform = UAV</code> |
| 8 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.platform = UAV</code> |
| 9 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.platform = UAV</code> |
| 10 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.platform = UAV</code> |
| 11 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.platform = UAV</code> |
| 12 | flow · [Scheduling request](stencils-data-flow.md#f-exchange-scheduling-request) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.platform = UAV</code> |
| 13 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.platform = UAV</code> |
| 14 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.platform = UAV</code> |
| 15 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.platform = UAV</code> |
| 16 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.platform = UAV</code> |
| 17 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 18 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 19 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 20 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 21 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 22 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 23 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 24 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 25 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 26 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 27 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 28 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 29 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 30 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 31 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 32 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 33 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 34 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 35 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 36 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 37 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 38 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 39 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 40 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 41 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 42 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 43 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 44 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 45 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 46 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 47 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 48 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 49 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 50 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 51 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 52 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |

**Evidence**

- <code>A38:NL-RelayA</code> → <code>A38:4.2.4</code> (link / U06#37). wireless communication path

## Message replay

<a id="replay-attack"></a>

### Replay Attack

A previously valid message may trigger a repeated operation.

This scenario concerns Network/Communication Link. The related scenario “Replay · Bus transfer” concerns Communication Bus.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.delivery = network</code><br><code>attributes.message_freshness = not_checked</code><br><code>attributes.platform = UAV</code> |
| 2 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.delivery = network</code><br><code>attributes.message_freshness = not_checked</code><br><code>attributes.platform = UAV</code> |
| 3 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.delivery = network</code><br><code>attributes.message_freshness = not_checked</code><br><code>attributes.platform = UAV</code> |
| 4 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.delivery = network</code><br><code>attributes.message_freshness = not_checked</code><br><code>attributes.platform = UAV</code> |
| 5 | flow · [Database query](stencils-data-flow.md#f-exchange-database-query) | <code>attributes.delivery = network</code><br><code>attributes.message_freshness = not_checked</code><br><code>attributes.platform = UAV</code> |
| 6 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.delivery = network</code><br><code>attributes.message_freshness = not_checked</code><br><code>attributes.platform = UAV</code> |
| 7 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.delivery = network</code><br><code>attributes.message_freshness = not_checked</code><br><code>attributes.platform = UAV</code> |
| 8 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.delivery = network</code><br><code>attributes.message_freshness = not_checked</code><br><code>attributes.platform = UAV</code> |
| 9 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.delivery = network</code><br><code>attributes.message_freshness = not_checked</code><br><code>attributes.platform = UAV</code> |
| 10 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.delivery = network</code><br><code>attributes.message_freshness = not_checked</code><br><code>attributes.platform = UAV</code> |
| 11 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.delivery = network</code><br><code>attributes.message_freshness = not_checked</code><br><code>attributes.platform = UAV</code> |
| 12 | flow · [Scheduling request](stencils-data-flow.md#f-exchange-scheduling-request) | <code>attributes.delivery = network</code><br><code>attributes.message_freshness = not_checked</code><br><code>attributes.platform = UAV</code> |
| 13 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.delivery = network</code><br><code>attributes.message_freshness = not_checked</code><br><code>attributes.platform = UAV</code> |
| 14 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.delivery = network</code><br><code>attributes.message_freshness = not_checked</code><br><code>attributes.platform = UAV</code> |
| 15 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.delivery = network</code><br><code>attributes.message_freshness = not_checked</code><br><code>attributes.platform = UAV</code> |
| 16 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.delivery = network</code><br><code>attributes.message_freshness = not_checked</code><br><code>attributes.platform = UAV</code> |
| 17 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 18 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 19 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 20 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 21 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 22 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 23 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 24 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 25 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 26 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 27 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 28 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code> |
| 29 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 30 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 31 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 32 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 33 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 34 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 35 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 36 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 37 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 38 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code> |
| 39 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 40 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 41 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 42 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 43 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 44 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 45 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 46 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 47 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 48 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 49 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 50 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 51 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |
| 52 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code> |

**Evidence**

- <code>A38:NL-ReplayA</code> → <code>A38:4.2.4</code> (link / U06#36). recordable UAV exchange without a freshness check

<a id="replay-bus-transfer"></a>

### Replay · Bus transfer

A previously valid message may trigger a repeated operation.

This scenario concerns Communication Bus. The related scenario “Replay Attack” concerns Network/Communication Link.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 2 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 3 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 4 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 5 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 6 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 7 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 8 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 9 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 10 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 11 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = bus_transfer</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |

**Evidence**

- <code>SPARTA:EX-0001.02</code> → <code>SPARTA:SD-0.0_1.0_6.0</code> (definition). replayable message on the indicated channel without a freshness check
- <code>SPARTA:EX-0001.02</code> → <code>SPARTA:SD-0.0_1.0_6.0_1.0</code> (definition). replayable message on the indicated channel without a freshness check
- <code>SPARTA:EX-0001.02</code> → <code>SPARTA:SD-0.0_1.0_6.0_2.0</code> (definition). replayable message on the indicated channel without a freshness check

<a id="replay-uplink"></a>

### Replay · Uplink

A previously valid message may trigger a repeated operation.

This scenario concerns Wireless Command. The related scenario “Replay Attack” concerns Network/Communication Link.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.message_freshness = not_checked</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |

**Evidence**

- <code>SPARTA:EX-0001.01</code> → <code>D3FEND:WirelessCommand</code> (definition). replayable message on the indicated channel without a freshness check

## Neighbor impersonation

<a id="unverified-routing-adjacency-routing"></a>

### Unverified routing adjacency · Routing

A node posing as a legitimate neighbor may be allowed to advertise routes.

Compare with Unverified route preference · Routing. A router may select a path based on false routing information.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Routing](stencils-process.md#p-networking-routing) | <code>attributes.platform = UAV</code><br>graph.flow = [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement)<br><code>graph.flow_attrs.neighbor_validation = not_enforced</code><br><code>graph.flow_attrs.platform = UAV</code><br>graph.source_role = [Peer vehicle](stencils-external-entity.md#e-peer-vehicle) |

**Evidence**

- <code>A38:NL-W</code> → <code>D3FEND:NetworkTraffic</code> (definition). A routing process relies on peer advertisements without neighbor validation.
- <code>A38:NL-W</code> → <code>ATTACK:A0014</code> (definition). A routing process relies on peer advertisements without neighbor validation.
- <code>A38:NL-W</code> → <code>D3FEND:Router</code> (definition). A routing process relies on peer advertisements without neighbor validation.

## On-path interception

<a id="on-path-interception"></a>

### On-path interception

An intermediary may intercept messages while both endpoints believe they are communicating directly.

Compare with Command Injection. The recipient may act on a command from an unverified sender.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.delivery = network</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 2 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.delivery = network</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 3 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.delivery = network</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 4 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.delivery = network</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 5 | flow · [Database query](stencils-data-flow.md#f-exchange-database-query) | <code>attributes.delivery = network</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 6 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.delivery = network</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 7 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.delivery = network</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 8 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.delivery = network</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 9 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.delivery = network</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 10 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.delivery = network</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 11 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.delivery = network</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 12 | flow · [Scheduling request](stencils-data-flow.md#f-exchange-scheduling-request) | <code>attributes.delivery = network</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 13 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.delivery = network</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 14 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.delivery = network</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 15 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.delivery = network</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 16 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.delivery = network</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 17 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 18 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 19 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 20 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 21 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 22 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 23 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 24 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 25 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 26 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 27 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 28 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 29 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 30 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 31 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 32 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 33 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 34 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 35 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 36 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 37 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 38 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 39 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 40 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 41 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 42 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 43 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 44 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 45 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 46 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 47 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 48 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 49 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 50 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 51 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 52 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |

**Evidence**

- <code>A38:NL-PitM</code> → <code>A38:4.2.4</code> (link / U06#33). unauthenticated communication between peers

## Routing identity impersonation

<a id="unbound-routing-identities-routing"></a>

### Unbound routing identities · Routing

A routing identity may be presented by a different sender.

Compare with Unverified route preference · Routing. A router may select a path based on false routing information.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Routing](stencils-process.md#p-networking-routing) | <code>attributes.platform = UAV</code><br>graph.flow = [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement)<br><code>graph.flow_attrs.identity_binding = not_enforced</code><br><code>graph.flow_attrs.platform = UAV</code><br>graph.source_role = [Peer vehicle](stencils-external-entity.md#e-peer-vehicle) |

**Evidence**

- <code>A38:NL-Syb</code> → <code>D3FEND:NetworkTraffic</code> (definition). A routing process relies on peer advertisements without identity binding.
- <code>A38:NL-Syb</code> → <code>ATTACK:A0014</code> (definition). A routing process relies on peer advertisements without identity binding.
- <code>A38:NL-Syb</code> → <code>D3FEND:Router</code> (definition). A routing process relies on peer advertisements without identity binding.

## Sender impersonation

<a id="unauthenticated-uav-peer"></a>

### Unauthenticated UAV peer

The receiver may accept traffic from a transmitter posing as a trusted sender.

Compare with Forced disconnection of UAV link. Unprotected management traffic can interrupt the wireless association.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 2 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 3 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 4 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 5 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 6 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 7 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 8 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 9 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 10 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 11 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 12 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 13 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 14 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 15 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 16 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 17 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 18 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 19 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 20 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 21 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 22 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 23 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 24 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 25 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 26 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 27 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 28 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 29 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 30 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 31 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 32 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 33 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 34 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 35 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |
| 36 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.path = crosslink</code><br><code>attributes.platform = UAV</code><br><code>attributes.source_authentication = absent</code> |

**Evidence**

- <code>A38:NL-M</code> → <code>D3FEND:WirelessCommand</code> (definition). The communication channel accepts a peer without source authentication.
- <code>A38:NL-M</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (definition). The communication channel accepts a peer without source authentication.
- <code>A38:NL-M</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (definition). The communication channel accepts a peer without source authentication.
- <code>A38:NL-M</code> → <code>SPARTA:SD-0.0_3.0_9.0</code> (definition). The communication channel accepts a peer without source authentication.

<a id="unverified-ground-transmitter"></a>

### Unverified ground transmitter

The receiver may accept traffic from a transmitter posing as a trusted sender.

Compare with Unauthenticated UAV peer. This case concerns satellite. The other concerns UAV, crosslink, downlink.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Command acceptance](stencils-process.md#p-command-and-data-handling-receiving-commands) | <code>attributes.platform = satellite</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.flow_attrs.source_authentication = absent</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 2 | target · [Command and data handling](stencils-process.md#p-command-and-data-handling) | <code>attributes.platform = satellite</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.flow_attrs.source_authentication = absent</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |

**Evidence**

- <code>SPARTA:IA-0008.01</code> → <code>D3FEND:WirelessCommand</code> (definition). An unauthenticated ground command enters the spacecraft command acceptance domain.
- <code>SPARTA:IA-0008.01</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (definition). An unauthenticated ground command enters the spacecraft command acceptance domain.
- <code>SPARTA:IA-0008.01</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (definition). An unauthenticated ground command enters the spacecraft command acceptance domain.
