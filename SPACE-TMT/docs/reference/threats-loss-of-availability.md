# Loss of availability

[Index](README.md) · [Executable rules](../../web/kb/threat_catalog.json) · [Predicate semantics](../METHODOLOGY.md)

## Actuator signal interference

<a id="actuator-signal-interference-actuator-drive"></a>

### Actuator signal interference · Actuator drive

Interference can alter or interrupt a drive signal before it reaches the actuator.

Compare with Unverified actuator set point · Actuator drive. An actuator may follow a set point that the controller did not issue.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Actuator drive](stencils-process.md#p-sensors-and-actuators-actuation) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br>graph.flow = [Actuator command](stencils-data-flow.md#f-exchange-actuator-command)<br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.signal_protection = unshielded</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.source_kind = PROCESS</code> |

**Evidence**

- <code>A38:HW-J/A</code> → <code>A38:HW/Actuator</code> (definition). The controller-to-actuator signal lacks the modeled protection.

## Function disruption

<a id="disruption-of-ot-control-logic-process"></a>

### Disruption of OT Control Logic Process

Disruption of the input or processing path can prevent the component from performing its function.

Compare with Unauthorized modification of OT control logic process. A write operation may change existing data or behavior without authorization.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Control law execution](stencils-process.md#p-industrial-control-control-logic) | <code>attributes.recovery_path = single</code><br>graph.flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message)<br><code>graph.flow_attrs.industrial_operation = control</code><br><code>graph.flow_attrs.rate_limiting = disabled</code> |

**Evidence**

- <code>ATTACK:T0813</code> → <code>D3FEND:OTControlLogicProcess</code> (link / E072#28). a single control path accepts unthrottled control commands

<a id="disruption-of-receiver-satellite-downlink"></a>

### Disruption of Receiver (satellite, Downlink)

Disruption of the input or processing path can prevent the component from performing its function.

Compare with Disruption of Receiver (satellite, Uplink). This case concerns downlink, ground. The other concerns uplink, vehicle.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Generic flow](stencils-data-flow.md#f-exchange)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 2 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Authentication request](stencils-data-flow.md#f-exchange-authentication-request)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 3 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Data release](stencils-data-flow.md#f-exchange-data-release)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 4 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 5 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 6 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Mission data](stencils-data-flow.md#f-exchange-mission-data)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 7 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 8 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Session](stencils-data-flow.md#f-exchange-session)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 9 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 10 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 11 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Generic flow](stencils-data-flow.md#f-exchange)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 12 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Authentication request](stencils-data-flow.md#f-exchange-authentication-request)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 13 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Data release](stencils-data-flow.md#f-exchange-data-release)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 14 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 15 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 16 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Mission data](stencils-data-flow.md#f-exchange-mission-data)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 17 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 18 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Session](stencils-data-flow.md#f-exchange-session)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 19 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 20 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = downlink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |

**Evidence**

- <code>SPARTA:EX-0016.02</code> → <code>D3FEND:Receiver</code> (link / E103#74). receiver at receiving end of directed RF link

<a id="disruption-of-receiver-satellite-uplink"></a>

### Disruption of Receiver (satellite, Uplink)

Disruption of the input or processing path can prevent the component from performing its function.

Compare with Disruption of Receiver (satellite, Downlink). This case concerns uplink, vehicle. The other concerns downlink, ground.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Generic flow](stencils-data-flow.md#f-exchange)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 2 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Authentication request](stencils-data-flow.md#f-exchange-authentication-request)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 3 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 4 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 5 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 6 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 7 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Mission data](stencils-data-flow.md#f-exchange-mission-data)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 8 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Parameter file](stencils-data-flow.md#f-exchange-parameter-file)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 9 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 10 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Session](stencils-data-flow.md#f-exchange-session)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 11 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Software update](stencils-data-flow.md#f-exchange-software-update)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 12 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 13 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Generic flow](stencils-data-flow.md#f-exchange)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 14 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Authentication request](stencils-data-flow.md#f-exchange-authentication-request)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 15 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 16 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 17 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 18 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 19 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Mission data](stencils-data-flow.md#f-exchange-mission-data)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 20 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Parameter file](stencils-data-flow.md#f-exchange-parameter-file)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 21 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 22 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Session](stencils-data-flow.md#f-exchange-session)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 23 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Software update](stencils-data-flow.md#f-exchange-software-update)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 24 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization)<br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |

**Evidence**

- <code>SPARTA:EX-0016.01</code> → <code>D3FEND:Receiver</code> (link / E103#72). receiver at receiving end of directed RF link

## Log capacity exhaustion

<a id="overflow-of-event-log-satellite"></a>

### Overflow of Event Log (satellite)

New entries may exhaust log capacity or overwrite records needed for investigation.

Compare with Unauthorized modification of command history log (satellite). A write operation may change existing data or behavior without authorization.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Event logs](stencils-data-store.md#s-data-storage-event-logs) | <code>attributes.deployment = vehicle</code><br><code>attributes.log_kind = event_log</code><br><code>attributes.platform = satellite</code><br><code>attributes.retention = overwrite_oldest</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.operation = append</code> |

**Evidence**

- <code>SPARTA:DE-0010</code> → <code>D3FEND:EventLog</code> (link / E103#28). onboard circular log with an incoming append path

## Loss of connectivity

<a id="packet-loss-through-a-single-advertised-route-routing"></a>

### Packet loss through a single advertised route · Routing

Traffic can lose its only usable route.

Compare with Unverified route preference · Routing. A router may select a path based on false routing information.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Routing](stencils-process.md#p-networking-routing) | <code>attributes.forwarding = single_path</code><br><code>attributes.platform = UAV</code><br>graph.flow = [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement)<br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.route_validation = not_enforced</code><br>graph.source_role = [Peer vehicle](stencils-external-entity.md#e-peer-vehicle) |

**Evidence**

- <code>A38:NL-BH/GH</code> → <code>D3FEND:NetworkTraffic</code> (definition). The only forwarding path depends on an unchecked peer advertisement.
- <code>A38:NL-BH/GH</code> → <code>ATTACK:A0014</code> (definition). The only forwarding path depends on an unchecked peer advertisement.
- <code>A38:NL-BH/GH</code> → <code>D3FEND:Router</code> (definition). The only forwarding path depends on an unchecked peer advertisement.

## Loss of recovery path

<a id="loss-of-control-after-application-failure-ground-control"></a>

### Loss of control after application failure · Ground control

A failed control component may leave the operator without a working alternative.

Compare with Ground station data disclosure · Ground control. Information may leave its intended audience without a release decision.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Ground control](stencils-process.md#p-ground-control) | <code>attributes.platform = UAV</code><br><code>attributes.recovery_path = single</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.target_deployment = vehicle</code> |

**Evidence**

- <code>A38:GCS-FQA</code> → <code>D3FEND:WirelessCommand</code> (definition). The only control application sends commands to the vehicle with no redundant path.
- <code>A38:GCS-FQA</code> → <code>A38:4.2.3</code> (definition). The only control application sends commands to the vehicle with no redundant path.

## Reception interference

<a id="ads-b-reception-interference-identification-broadcast-processing"></a>

### ADS-B reception interference · Identification broadcast processing

Interference can prevent the receiver from recovering a usable signal.

Compare with Unverified identification broadcast · Identification broadcast processing. A false broadcast may be accepted as the identity or position of a real vehicle.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Identification broadcast processing](stencils-process.md#p-communications-identification-broadcast) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>attributes.transceiver_role = receive</code><br>graph.flow = [Identification broadcast](stencils-data-flow.md#f-exchange-identification-broadcast)<br><code>graph.flow_attrs.broadcast_type = ads_b</code><br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.platform = UAV</code> |
| 2 | target · [Identification broadcast processing](stencils-process.md#p-communications-identification-broadcast) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>attributes.transceiver_role = bidirectional</code><br>graph.flow = [Identification broadcast](stencils-data-flow.md#f-exchange-identification-broadcast)<br><code>graph.flow_attrs.broadcast_type = ads_b</code><br><code>graph.flow_attrs.medium = RF</code><br><code>graph.flow_attrs.platform = UAV</code> |

**Evidence**

- <code>A38:HW-J/ADSB-ID</code> → <code>A38:HW/ADS-B, Remote ID</code> (definition). The onboard unit receives an ADS-B broadcast on an RF channel.

<a id="cellular-radio-interference"></a>

### Cellular radio interference

Interference can prevent the receiver from recovering a usable signal.

Compare with Wi-Fi interference. This case concerns cellular. The other concerns wifi.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = cellular</code> |
| 2 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = cellular</code> |
| 3 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = cellular</code> |
| 4 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = cellular</code> |
| 5 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = cellular</code> |
| 6 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = cellular</code> |
| 7 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = cellular</code> |
| 8 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = cellular</code> |
| 9 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = cellular</code> |
| 10 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = cellular</code> |
| 11 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = cellular</code> |
| 12 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = cellular</code> |
| 13 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = cellular</code> |
| 14 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = cellular</code> |
| 15 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = cellular</code> |
| 16 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = cellular</code> |
| 17 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = cellular</code> |
| 18 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = cellular</code> |
| 19 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = cellular</code> |
| 20 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = cellular</code> |
| 21 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = cellular</code> |
| 22 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = cellular</code> |
| 23 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = cellular</code> |
| 24 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = cellular</code> |
| 25 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = cellular</code> |
| 26 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = cellular</code> |
| 27 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = cellular</code> |
| 28 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = cellular</code> |
| 29 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = cellular</code> |
| 30 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = cellular</code> |
| 31 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = cellular</code> |
| 32 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = cellular</code> |
| 33 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = cellular</code> |
| 34 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = cellular</code> |
| 35 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = cellular</code> |
| 36 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = cellular</code> |
| 37 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = cellular</code> |
| 38 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = cellular</code> |
| 39 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = cellular</code> |
| 40 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = cellular</code> |
| 41 | flow · [Database query](stencils-data-flow.md#f-exchange-database-query) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = cellular</code> |
| 42 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = cellular</code> |
| 43 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = cellular</code> |
| 44 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = cellular</code> |
| 45 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = cellular</code> |
| 46 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = cellular</code> |
| 47 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = cellular</code> |
| 48 | flow · [Scheduling request](stencils-data-flow.md#f-exchange-scheduling-request) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = cellular</code> |
| 49 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = cellular</code> |
| 50 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = cellular</code> |
| 51 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = cellular</code> |
| 52 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = cellular</code> |

**Evidence**

- <code>CAPEC:CAPEC-605</code> → <code>D3FEND:WirelessCommand</code> (definition). The RF network technology matches the affected wireless channel.
- <code>CAPEC:CAPEC-605</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (definition). The RF network technology matches the affected wireless channel.
- <code>CAPEC:CAPEC-605</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (definition). The RF network technology matches the affected wireless channel.
- <code>CAPEC:CAPEC-605</code> → <code>SPARTA:SD-0.0_3.0_9.0</code> (definition). The RF network technology matches the affected wireless channel.
- <code>CAPEC:CAPEC-605</code> → <code>D3FEND:WirelessLink</code> (definition). The RF network technology matches the affected wireless channel.

<a id="interference-at-a-subscriber-receiver-downlink"></a>

### Interference at a subscriber receiver · Downlink

Interference can prevent the receiver from recovering a usable signal.

Compare with Telemetry interference · Downlink. This case concerns RF. The other concerns the broader scope.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = user_site</code> |
| 2 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = user_site</code> |
| 3 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = user_site</code> |
| 4 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = user_site</code> |
| 5 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = user_site</code> |
| 6 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = user_site</code> |
| 7 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = user_site</code> |
| 8 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = user_site</code> |
| 9 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = user_site</code> |
| 10 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = user_site</code> |

**Evidence**

- <code>CAPEC:CAPEC-599</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (definition). An RF downlink terminates at a subscriber installation.

<a id="jamming-of-gnss-signal-satellite-navigation-reference"></a>

### Jamming of GNSS Signal (satellite, Navigation reference)

Interference can prevent the receiver from recovering a usable signal.

Compare with Jamming of GNSS Signal (UAV, Navigation reference). This case concerns satellite. The other concerns UAV.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Navigation reference](stencils-data-flow.md#f-exchange-navigation-reference) | <code>attributes.medium = RF</code><br><code>attributes.navigation_source = GNSS</code><br><code>attributes.platform = satellite</code><br><code>graph.receiver = GNSS</code><br><code>graph.source_kind = EXTERNAL ENTITY</code><br>graph.source_role = [Navigation source](stencils-external-entity.md#e-navigation-source)<br><code>graph.target_deployment = vehicle</code> |

**Evidence**

- <code>SPARTA:EX-0016.03</code> → <code>D3FEND:GNSSSignal</code> (link_stage3 / S3#26). GNSS source to a modeled navigation receiver

<a id="jamming-of-gnss-signal-uav-navigation-reference"></a>

### Jamming of GNSS Signal (UAV, Navigation reference)

Interference can prevent the receiver from recovering a usable signal.

Compare with Jamming of GNSS Signal (satellite, Navigation reference). This case concerns UAV. The other concerns satellite.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Navigation reference](stencils-data-flow.md#f-exchange-navigation-reference) | <code>attributes.medium = RF</code><br><code>attributes.navigation_source = GNSS</code><br><code>attributes.platform = UAV</code><br><code>graph.receiver = GNSS</code><br><code>graph.source_kind = EXTERNAL ENTITY</code><br>graph.source_role = [Navigation source](stencils-external-entity.md#e-navigation-source)<br><code>graph.target_deployment = vehicle</code> |

**Evidence**

- <code>A38:HW-J/GPS</code> → <code>D3FEND:GNSSSignal</code> (link_stage3 / S3#4). GNSS source to a modeled navigation receiver

<a id="jamming-of-wireless-link-satellite-downlink"></a>

### Jamming of Wireless Link (satellite, Downlink)

Interference can prevent the receiver from recovering a usable signal.

Compare with Jamming of Wireless Link (satellite, Uplink). This case concerns downlink. The other concerns uplink.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 2 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 3 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 4 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 5 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 6 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 7 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 8 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 9 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |
| 10 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |

**Evidence**

- <code>SPARTA:EX-0016.02</code> → <code>D3FEND:WirelessLink</code> (link / E103#75). directed RF link
- <code>SPACESHIELD:T2050</code> → <code>D3FEND:WirelessLink</code> (definition). RF interference with ground reception
- <code>AERO:SV-AV-1</code> → <code>D3FEND:WirelessLink</code> (definition). RF interference with ground reception

<a id="jamming-of-wireless-link-satellite-uplink"></a>

### Jamming of Wireless Link (satellite, Uplink)

Interference can prevent the receiver from recovering a usable signal.

Compare with Jamming of Wireless Link (satellite, Downlink). This case concerns uplink. The other concerns downlink.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 2 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 3 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 4 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 5 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 6 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 7 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 8 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 9 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 10 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 11 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 12 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |

**Evidence**

- <code>SPARTA:EX-0016.01</code> → <code>D3FEND:WirelessLink</code> (link / E103#73). directed RF link
- <code>CAPEC:CAPEC-559</code> → <code>D3FEND:WirelessLink</code> (definition). RF interference with spacecraft reception
- <code>SPACESHIELD:T2049</code> → <code>D3FEND:WirelessLink</code> (definition). RF interference with spacecraft reception
- <code>AERO:SV-AV-1</code> → <code>D3FEND:WirelessLink</code> (definition). RF interference with spacecraft reception

<a id="jamming-of-wireless-link-uav-network-communication"></a>

### Jamming of Wireless Link (UAV, Network communication)

Interference can prevent the receiver from recovering a usable signal.

Compare with Jamming of Wireless Link (satellite, Downlink). This case concerns UAV, crosslink, network, uplink, wireless. The other concerns satellite.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code><br><code>attributes.platform = UAV</code> |
| 2 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code><br><code>attributes.platform = UAV</code> |
| 3 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code><br><code>attributes.platform = UAV</code> |
| 4 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code><br><code>attributes.platform = UAV</code> |
| 5 | flow · [Database query](stencils-data-flow.md#f-exchange-database-query) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code><br><code>attributes.platform = UAV</code> |
| 6 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code><br><code>attributes.platform = UAV</code> |
| 7 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code><br><code>attributes.platform = UAV</code> |
| 8 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code><br><code>attributes.platform = UAV</code> |
| 9 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code><br><code>attributes.platform = UAV</code> |
| 10 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code><br><code>attributes.platform = UAV</code> |
| 11 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code><br><code>attributes.platform = UAV</code> |
| 12 | flow · [Scheduling request](stencils-data-flow.md#f-exchange-scheduling-request) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code><br><code>attributes.platform = UAV</code> |
| 13 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code><br><code>attributes.platform = UAV</code> |
| 14 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code><br><code>attributes.platform = UAV</code> |
| 15 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code><br><code>attributes.platform = UAV</code> |
| 16 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.delivery = network</code><br><code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code><br><code>attributes.platform = UAV</code> |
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

- <code>A38:NL-RFJam</code> → <code>D3FEND:WirelessLink</code> (link_stage3 / S3#8). RF transfer, including directed vehicle links
- <code>CAPEC:CAPEC-601</code> → <code>D3FEND:WirelessLink</code> (definition). radio channel interference

<a id="radio-link-interference"></a>

### Radio link interference

Interference can prevent reception over a radio channel. The result describes exposure and does not establish actual interference.

Wi-Fi interference identifies a specific channel technology. This finding covers radio links without a more specific interference match.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code> |
| 2 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code> |
| 3 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code> |
| 4 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code> |
| 5 | flow · [Database query](stencils-data-flow.md#f-exchange-database-query) | <code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code> |
| 6 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code> |
| 7 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code> |
| 8 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code> |
| 9 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code> |
| 10 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code> |
| 11 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code> |
| 12 | flow · [Scheduling request](stencils-data-flow.md#f-exchange-scheduling-request) | <code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code> |
| 13 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code> |
| 14 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code> |
| 15 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code> |
| 16 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.link_medium = wireless</code><br><code>attributes.medium = RF</code> |

**Evidence**

- <code>CAPEC:CAPEC-601</code> → <code>D3FEND:WirelessLink</code> (link_stage3 / S3#15). The attack pattern describes disruptive radio signals. The affected object is a wireless link.

<a id="telemetry-interference-downlink"></a>

### Telemetry interference · Downlink

Interference can prevent the receiver from recovering a usable signal.

Compare with Interference at a subscriber receiver · Downlink. This case concerns the broader scope. The other concerns RF.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = ground</code> |

**Evidence**

- <code>SPARTA:DE-0002.02</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (definition). telemetry delivery from vehicle to ground

<a id="wi-fi-interference"></a>

### Wi-Fi interference

Interference can prevent the receiver from recovering a usable signal.

Compare with Cellular radio interference. This case concerns wifi. The other concerns cellular.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = wifi</code> |
| 2 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = wifi</code> |
| 3 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = wifi</code> |
| 4 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = wifi</code> |
| 5 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = wifi</code> |
| 6 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = wifi</code> |
| 7 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = wifi</code> |
| 8 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = wifi</code> |
| 9 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = wifi</code> |
| 10 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = wifi</code> |
| 11 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = wifi</code> |
| 12 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.radio_network = wifi</code> |
| 13 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = wifi</code> |
| 14 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = wifi</code> |
| 15 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = wifi</code> |
| 16 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = wifi</code> |
| 17 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = wifi</code> |
| 18 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = wifi</code> |
| 19 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = wifi</code> |
| 20 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = wifi</code> |
| 21 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = wifi</code> |
| 22 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.radio_network = wifi</code> |
| 23 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = wifi</code> |
| 24 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = wifi</code> |
| 25 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = wifi</code> |
| 26 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = wifi</code> |
| 27 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = wifi</code> |
| 28 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = wifi</code> |
| 29 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = wifi</code> |
| 30 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = wifi</code> |
| 31 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = wifi</code> |
| 32 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = wifi</code> |
| 33 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = wifi</code> |
| 34 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = wifi</code> |
| 35 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = wifi</code> |
| 36 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.radio_network = wifi</code> |
| 37 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = wifi</code> |
| 38 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = wifi</code> |
| 39 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = wifi</code> |
| 40 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = wifi</code> |
| 41 | flow · [Database query](stencils-data-flow.md#f-exchange-database-query) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = wifi</code> |
| 42 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = wifi</code> |
| 43 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = wifi</code> |
| 44 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = wifi</code> |
| 45 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = wifi</code> |
| 46 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = wifi</code> |
| 47 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = wifi</code> |
| 48 | flow · [Scheduling request](stencils-data-flow.md#f-exchange-scheduling-request) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = wifi</code> |
| 49 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = wifi</code> |
| 50 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = wifi</code> |
| 51 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = wifi</code> |
| 52 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.delivery = network</code><br><code>attributes.medium = RF</code><br><code>attributes.radio_network = wifi</code> |

**Evidence**

- <code>CAPEC:CAPEC-604</code> → <code>D3FEND:WirelessCommand</code> (definition). The RF network technology matches the affected wireless channel.
- <code>CAPEC:CAPEC-604</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (definition). The RF network technology matches the affected wireless channel.
- <code>CAPEC:CAPEC-604</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (definition). The RF network technology matches the affected wireless channel.
- <code>CAPEC:CAPEC-604</code> → <code>SPARTA:SD-0.0_3.0_9.0</code> (definition). The RF network technology matches the affected wireless channel.
- <code>CAPEC:CAPEC-604</code> → <code>D3FEND:WirelessLink</code> (definition). The RF network technology matches the affected wireless channel.

## Resource exhaustion

<a id="unbounded-battery-powered-work-computing"></a>

### Unbounded battery-powered work · Computing

Unbounded requests or workloads may consume resources needed for normal operation.

Compare with Unauthorized cloud instance creation · Computing. A management operation may change the state of a cloud instance without permission.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Computing](stencils-process.md#p-computing) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>attributes.power_source = battery</code><br><code>attributes.workload_limit = not_enforced</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = scheduled_workload</code><br><code>graph.flow_attrs.operation = schedule</code><br><code>graph.flow_attrs.platform = UAV</code> |

**Evidence**

- <code>A38:SW-BD</code> → <code>D3FEND:Host</code> (definition). A battery-powered processor permits unrestricted remote work scheduling.
- <code>A38:SW-BD</code> → <code>D3FEND:VehicleComputer</code> (definition). A battery-powered processor permits unrestricted remote work scheduling.

<a id="unrestricted-public-network-traffic-network-traffic"></a>

### Unrestricted public network traffic · Network traffic

Unbounded requests or workloads may consume resources needed for normal operation.

This scenario concerns Network Traffic. The related scenario “Unrestricted UAV command traffic · Uplink” concerns Wireless Command.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.audience = public</code><br><code>attributes.delivery = network</code><br><code>attributes.exposure = external</code><br><code>attributes.rate_limiting = disabled</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code> |

**Evidence**

- <code>ATTACK:T1498.001</code> → <code>D3FEND:NetworkTraffic</code> (definition). Public ingress has no configured rate limit at the enclave boundary.

<a id="unrestricted-repeated-control-writes-field-input-and-output"></a>

### Unrestricted repeated control writes · Field input and output

Unbounded requests or workloads may consume resources needed for normal operation.

This scenario concerns I/O Module. The related scenario “Unrestricted UAV command traffic · Uplink” concerns Wireless Command.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Field input and output](stencils-process.md#p-industrial-control-field-input-and-output) | graph.flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.industrial_operation = write</code><br><code>graph.flow_attrs.rate_limiting = disabled</code> |

**Evidence**

- <code>ATTACK:T0806</code> → <code>D3FEND:OTWriteCommand</code> (definition). Repeated input or output writes face neither an authorization check nor a rate limit.
- <code>ATTACK:T0806</code> → <code>ATTACK:A0013</code> (definition). Repeated input or output writes face neither an authorization check nor a rate limit.
- <code>ATTACK:T0806</code> → <code>D3FEND:IOModule</code> (definition). Repeated input or output writes face neither an authorization check nor a rate limit.
- <code>ATTACK:T0806</code> → <code>D3FEND:OTIOModule</code> (definition). Repeated input or output writes face neither an authorization check nor a rate limit.

<a id="unrestricted-uav-command-traffic-uplink"></a>

### Unrestricted UAV command traffic · Uplink

Unbounded requests or workloads may consume resources needed for normal operation.

This scenario concerns Wireless Command. The related scenario “Unrestricted public network traffic · Network traffic” concerns Network Traffic.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.rate_limiting = disabled</code> |

**Evidence**

- <code>A38:NL-PBJam</code> → <code>D3FEND:WirelessCommand</code> (definition). Protocol traffic to a UAV command endpoint has no rate limit.

## Service interruption

<a id="unrestricted-controller-restart-or-shutdown-industrial-controller-operation"></a>

### Unrestricted controller restart or shutdown · Industrial controller operation

An unauthorized stop or restart may interrupt normal processing.

Compare with Unauthorized firmware mode command · Industrial controller operation. The controller may accept unauthorized parameter writes or mode changes.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Industrial controller operation](stencils-process.md#p-industrial-control-process-control) | graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = controller_state</code><br><code>graph.flow_attrs.operation = shutdown</code> |
| 2 | target · [Industrial controller operation](stencils-process.md#p-industrial-control-process-control) | graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = controller_state</code><br><code>graph.flow_attrs.operation = restart</code> |

**Evidence**

- <code>ATTACK:T0816</code> → <code>D3FEND:Host</code> (definition). A controller management operation can stop current processing without checking authority.
- <code>ATTACK:T0816</code> → <code>D3FEND:OTController</code> (definition). A controller management operation can stop current processing without checking authority.

<a id="unrestricted-service-stop-application-execution"></a>

### Unrestricted service stop · Application execution

An unauthorized stop or restart may interrupt normal processing.

Compare with Unvalidated public service input · Application execution. A handler may accept data outside the expected format or range.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Application execution](stencils-process.md#p-computing-application-execution) | <code>attributes.execution_role = service</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = service_state</code><br><code>graph.flow_attrs.operation = stop</code> |

**Evidence**

- <code>ATTACK:T1489</code> → <code>D3FEND:Host</code> (definition). A remote service management request can stop a running service without authorization.
- <code>ATTACK:T1489</code> → <code>D3FEND:ServiceApplicationProcess</code> (definition). A remote service management request can stop a running service without authorization.

## Unauthorized deletion

<a id="unauthorized-deletion-of-file"></a>

### Unauthorized deletion of file

A request may remove stored information without authorization.

Compare with Unauthorized file read. A process may read a file from a repository that does not check permission on the read operation.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.representation = file</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = delete</code> |

**Evidence**

- <code>ATTACK:T1070.004</code> → <code>D3FEND:File</code> (link / E072#268). the named storage operation lacks authorization on this exact read or write path

## Wireless disconnection

<a id="forced-disconnection-of-uav-link"></a>

### Forced disconnection of UAV link

Unprotected management traffic can interrupt the wireless association.

Compare with Jamming of Wireless Link (UAV, Network communication). Interference can prevent the receiver from recovering a usable signal.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 2 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 3 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 4 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 5 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 6 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 7 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 8 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 9 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 10 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 11 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 12 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 13 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 14 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 15 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 16 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 17 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 18 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 19 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 20 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 21 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |
| 22 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.management_frame_protection = disabled</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = UAV</code><br><code>attributes.radio_network = wifi</code> |

**Evidence**

- <code>A38:NL-D</code> → <code>D3FEND:WirelessCommand</code> (definition). The vehicle-to-ground Wi-Fi link lacks protected management frames.
- <code>A38:NL-D</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (definition). The vehicle-to-ground Wi-Fi link lacks protected management frames.
