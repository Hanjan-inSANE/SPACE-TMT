# Loss of integrity

[Index](README.md) · [Executable rules](../../web/kb/threat_catalog.json) · [Predicate semantics](../METHODOLOGY.md)

## Boot image tampering

<a id="unverified-pre-os-image-boot-loading"></a>

### Unverified pre-OS image · Boot loading

Unverified code may run before the operating system starts.

Compare with Unverified UAV firmware delivery · Computing. A modified software or firmware image may be installed without adequate verification.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Boot loading](stencils-process.md#p-computing-boot-loading) | <code>attributes.deployment = vehicle</code><br><code>attributes.image_verification = not_enforced</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Software update](stencils-data-flow.md#f-exchange-software-update)<br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.target_deployment = vehicle</code> |

**Evidence**

- <code>SPARTA:EX-0010.04</code> → <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code> (definition). The pre-OS loader accepts a replaceable image without verification.
- <code>SPARTA:EX-0010.04</code> → <code>SPARTA:SD-0.0_1.0_1.0_3.0</code> (definition). The pre-OS loader accepts a replaceable image without verification.
- <code>SPARTA:EX-0010.04</code> → <code>D3FEND:BootLoader</code> (definition). The pre-OS loader accepts a replaceable image without verification.

## Cloud instance lifecycle abuse

<a id="unauthorized-cloud-instance-creation-computing"></a>

### Unauthorized cloud instance creation · Computing

A management operation may change the state of a cloud instance without permission.

Compare with Unauthorized cloud instance deletion · Computing. This case concerns create. The other concerns delete.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Computing](stencils-process.md#p-computing) | <code>attributes.compute_role = host</code><br><code>attributes.deployment = cloud</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = cloud_instance</code><br><code>graph.flow_attrs.operation = create</code> |

**Evidence**

- <code>ATTACK:T1578.002</code> → <code>D3FEND:Host</code> (definition). A cloud management request changes the instance itself and lacks authorization.

<a id="unauthorized-cloud-instance-deletion-computing"></a>

### Unauthorized cloud instance deletion · Computing

A management operation may change the state of a cloud instance without permission.

Compare with Unauthorized cloud instance creation · Computing. This case concerns delete. The other concerns create.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Computing](stencils-process.md#p-computing) | <code>attributes.compute_role = host</code><br><code>attributes.deployment = cloud</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = cloud_instance</code><br><code>graph.flow_attrs.operation = delete</code> |

**Evidence**

- <code>ATTACK:T1578.003</code> → <code>D3FEND:Host</code> (definition). A cloud management request changes the instance itself and lacks authorization.

<a id="unauthorized-cloud-instance-restoration-computing"></a>

### Unauthorized cloud instance restoration · Computing

A management operation may change the state of a cloud instance without permission.

Compare with Unauthorized cloud instance creation · Computing. This case concerns restore. The other concerns create.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Computing](stencils-process.md#p-computing) | <code>attributes.compute_role = host</code><br><code>attributes.deployment = cloud</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = cloud_instance</code><br><code>graph.flow_attrs.operation = restore</code> |

**Evidence**

- <code>ATTACK:T1578.004</code> → <code>D3FEND:Host</code> (definition). A cloud management request changes the instance itself and lacks authorization.

## Industrial control tampering

<a id="unauthorized-firmware-mode-command-industrial-controller-operation"></a>

### Unauthorized firmware mode command · Industrial controller operation

The controller may accept unauthorized parameter writes or mode changes.

This scenario concerns OT Device Firmware Command. The related scenario “Unauthorized operating mode change · Industrial controller operation” concerns OT Modify Device Operating Mode Command.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Industrial controller operation](stencils-process.md#p-industrial-control-process-control) | graph.flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.industrial_operation = device_firmware</code> |

**Evidence**

- <code>ATTACK:T0800</code> → <code>D3FEND:OTDeviceFirmwareCommand</code> (definition). A controller receives the specified operation without checking authorization.
- <code>ATTACK:T0800</code> → <code>D3FEND:OTController</code> (definition). A controller receives the specified operation without checking authorization.

<a id="unauthorized-logic-parameter-write-industrial-controller-operation"></a>

### Unauthorized logic parameter write · Industrial controller operation

The controller may accept unauthorized parameter writes or mode changes.

This scenario concerns OT Write Command. The related scenario “Unauthorized firmware mode command · Industrial controller operation” concerns OT Device Firmware Command.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Industrial controller operation](stencils-process.md#p-industrial-control-process-control) | graph.flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.industrial_operation = write</code> |

**Evidence**

- <code>ATTACK:T0836</code> → <code>D3FEND:OTWriteCommand</code> (definition). A controller receives the specified operation without checking authorization.
- <code>ATTACK:T0836</code> → <code>D3FEND:OTController</code> (definition). A controller receives the specified operation without checking authorization.
- <code>ESTM:EST000209</code> → <code>D3FEND:OTWriteCommand</code> (definition). A controller receives the specified operation without checking authorization.
- <code>ESTM:EST000209</code> → <code>D3FEND:OTController</code> (definition). A controller receives the specified operation without checking authorization.

<a id="unauthorized-operating-mode-change-industrial-controller-operation"></a>

### Unauthorized operating mode change · Industrial controller operation

The controller may accept unauthorized parameter writes or mode changes.

This scenario concerns OT Modify Device Operating Mode Command. The related scenario “Unauthorized firmware mode command · Industrial controller operation” concerns OT Device Firmware Command.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Industrial controller operation](stencils-process.md#p-industrial-control-process-control) | graph.flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.industrial_operation = modify_device_operating_mode</code> |

**Evidence**

- <code>ATTACK:T0858</code> → <code>D3FEND:OTModifyDeviceOperatingModeCommand</code> (definition). A controller receives the specified operation without checking authorization.
- <code>ATTACK:T0858</code> → <code>D3FEND:OTController</code> (definition). A controller receives the specified operation without checking authorization.
- <code>ESTM:EST000022</code> → <code>D3FEND:OTModifyDeviceOperatingModeCommand</code> (definition). A controller receives the specified operation without checking authorization.
- <code>ESTM:EST000022</code> → <code>D3FEND:OTController</code> (definition). A controller receives the specified operation without checking authorization.

<a id="unverified-industrial-command-industrial-controller-operation"></a>

### Unverified industrial command · Industrial controller operation

The controller may accept unauthorized parameter writes or mode changes.

This scenario concerns OT Control Command. The related scenario “Unauthorized firmware mode command · Industrial controller operation” concerns OT Device Firmware Command.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Industrial controller operation](stencils-process.md#p-industrial-control-process-control) | graph.flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.industrial_operation = control</code> |

**Evidence**

- <code>ATTACK:T1692.001</code> → <code>D3FEND:OTControlCommand</code> (definition). The receiver accepts an industrial control command with no authorization check.
- <code>ATTACK:T1692.001</code> → <code>D3FEND:OTController</code> (definition). The receiver accepts an industrial control command with no authorization check.
- <code>ESTM:EST000215</code> → <code>D3FEND:OTControlCommand</code> (definition). The receiver accepts an industrial control command with no authorization check.
- <code>ESTM:EST000215</code> → <code>D3FEND:OTController</code> (definition). The receiver accepts an industrial control command with no authorization check.

## Managed resource tampering

<a id="unauthorized-change-to-accepted-command-count-command-acceptance"></a>

### Unauthorized change to accepted command count · Command acceptance

An unchecked management request may change the accepted command count.

Compare with Unauthorized change to rejected command count · Command acceptance. An unchecked management request may change the rejected command count.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Command acceptance](stencils-process.md#p-command-and-data-handling-receiving-commands) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = accepted_command_counter</code><br><code>graph.flow_attrs.operation = set_value</code><br><code>graph.flow_attrs.platform = satellite</code> |

**Evidence**

- <code>SPARTA:DE-0003.01</code> → <code>D3FEND:Host</code> (definition). A management write specifically addresses accepted_command_counter at the onboard owner without an authorization check.
- <code>SPARTA:DE-0003.01</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (definition). A management write specifically addresses accepted_command_counter at the onboard owner without an authorization check.

<a id="unauthorized-change-to-message-subscriptions-protocol-handling"></a>

### Unauthorized change to message subscriptions · Protocol handling

An unchecked management request may change the message subscriptions.

Compare with Unauthorized change to science data · Payload data handling. An unchecked management request may change the science data.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Protocol handling](stencils-process.md#p-command-and-data-handling-protocol-handling) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = subscription_table</code><br><code>graph.flow_attrs.operation = set_value</code><br><code>graph.flow_attrs.platform = satellite</code> |

**Evidence**

- <code>SPARTA:EX-0012.04</code> → <code>D3FEND:Host</code> (definition). A management write specifically addresses subscription_table at the onboard owner without an authorization check.
- <code>SPARTA:EX-0012.04</code> → <code>SPARTA:SD-0.0_1.0_1.0_13.0</code> (definition). A management write specifically addresses subscription_table at the onboard owner without an authorization check.

<a id="unauthorized-change-to-onboard-memory-region-flight-software-execution"></a>

### Unauthorized change to onboard memory region · Flight software execution

An unchecked management request may change the onboard memory region.

Compare with Unauthorized change to processor register · Flight software execution. An unchecked management request may change the processor register.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Flight software execution](stencils-process.md#p-computing-flight-software-execution) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = memory_region</code><br><code>graph.flow_attrs.operation = set_value</code><br><code>graph.flow_attrs.platform = satellite</code> |

**Evidence**

- <code>SPARTA:EX-0012.03</code> → <code>D3FEND:Host</code> (definition). A management write specifically addresses memory_region at the onboard owner without an authorization check.
- <code>SPARTA:EX-0012.03</code> → <code>SPARTA:SD-0.0_1.0_1.0_2.0</code> (definition). A management write specifically addresses memory_region at the onboard owner without an authorization check.

<a id="unauthorized-change-to-onboard-routing-table-routing"></a>

### Unauthorized change to onboard routing table · Routing

An unchecked management request may change the onboard routing table.

Compare with Unauthorized change to onboard memory region · Flight software execution. An unchecked management request may change the onboard memory region.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Routing](stencils-process.md#p-networking-routing) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = routing_table</code><br><code>graph.flow_attrs.operation = set_value</code><br><code>graph.flow_attrs.platform = satellite</code> |

**Evidence**

- <code>SPARTA:EX-0012.02</code> → <code>D3FEND:Host</code> (definition). A management write specifically addresses routing_table at the onboard owner without an authorization check.
- <code>SPARTA:EX-0012.02</code> → <code>ATTACK:A0014</code> (definition). A management write specifically addresses routing_table at the onboard owner without an authorization check.
- <code>SPARTA:EX-0012.02</code> → <code>D3FEND:Router</code> (definition). A management write specifically addresses routing_table at the onboard owner without an authorization check.

<a id="unauthorized-change-to-processor-register-flight-software-execution"></a>

### Unauthorized change to processor register · Flight software execution

An unchecked management request may change the processor register.

Compare with Unauthorized change to onboard memory region · Flight software execution. An unchecked management request may change the onboard memory region.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Flight software execution](stencils-process.md#p-computing-flight-software-execution) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = processor_register</code><br><code>graph.flow_attrs.operation = set_value</code><br><code>graph.flow_attrs.platform = satellite</code> |

**Evidence**

- <code>SPARTA:EX-0012.01</code> → <code>D3FEND:Host</code> (definition). A management write specifically addresses processor_register at the onboard owner without an authorization check.
- <code>SPARTA:EX-0012.01</code> → <code>SPARTA:SD-0.0_1.0_1.0_2.0</code> (definition). A management write specifically addresses processor_register at the onboard owner without an authorization check.

<a id="unauthorized-change-to-protection-mode-cryptographic-processing"></a>

### Unauthorized change to protection mode · Cryptographic processing

An unchecked management request may change the protection mode.

Compare with Unauthorized change to telemetry delivery mode · Telemetry collection. An unchecked management request may change the telemetry delivery mode.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Cryptographic processing](stencils-process.md#p-cryptographic-processing) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = cryptographic_mode</code><br><code>graph.flow_attrs.operation = set_value</code><br><code>graph.flow_attrs.platform = satellite</code> |

**Evidence**

- <code>SPARTA:DE-0003.07</code> → <code>D3FEND:Host</code> (definition). A management write specifically addresses cryptographic_mode at the onboard owner without an authorization check.
- <code>SPARTA:DE-0003.07</code> → <code>SPARTA:SD-0.0_1.0_2.0</code> (definition). A management write specifically addresses cryptographic_mode at the onboard owner without an authorization check.

<a id="unauthorized-change-to-receiver-enable-state-transmission-and-reception"></a>

### Unauthorized change to receiver enable state · Transmission and reception

An unchecked management request may change the receiver enable state.

Compare with Unauthorized change to receiver lock status · Transmission and reception. An unchecked management request may change the receiver lock status.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = receiver_enable</code><br><code>graph.flow_attrs.operation = set_value</code><br><code>graph.flow_attrs.platform = satellite</code> |

**Evidence**

- <code>SPARTA:DE-0003.03</code> → <code>D3FEND:Host</code> (definition). A management write specifically addresses receiver_enable at the onboard owner without an authorization check.
- <code>SPARTA:DE-0003.03</code> → <code>D3FEND:Receiver</code> (definition). A management write specifically addresses receiver_enable at the onboard owner without an authorization check.
- <code>SPARTA:DE-0003.03</code> → <code>D3FEND:Transceiver</code> (definition). A management write specifically addresses receiver_enable at the onboard owner without an authorization check.

<a id="unauthorized-change-to-receiver-lock-status-transmission-and-reception"></a>

### Unauthorized change to receiver lock status · Transmission and reception

An unchecked management request may change the receiver lock status.

Compare with Unauthorized change to receiver enable state · Transmission and reception. An unchecked management request may change the receiver enable state.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = receiver_lock</code><br><code>graph.flow_attrs.operation = set_value</code><br><code>graph.flow_attrs.platform = satellite</code> |

**Evidence**

- <code>SPARTA:DE-0003.05</code> → <code>D3FEND:Host</code> (definition). A management write specifically addresses receiver_lock at the onboard owner without an authorization check.
- <code>SPARTA:DE-0003.05</code> → <code>D3FEND:Receiver</code> (definition). A management write specifically addresses receiver_lock at the onboard owner without an authorization check.
- <code>SPARTA:DE-0003.05</code> → <code>D3FEND:Transceiver</code> (definition). A management write specifically addresses receiver_lock at the onboard owner without an authorization check.

<a id="unauthorized-change-to-rejected-command-count-command-acceptance"></a>

### Unauthorized change to rejected command count · Command acceptance

An unchecked management request may change the rejected command count.

Compare with Unauthorized change to accepted command count · Command acceptance. An unchecked management request may change the accepted command count.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Command acceptance](stencils-process.md#p-command-and-data-handling-receiving-commands) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = rejected_command_counter</code><br><code>graph.flow_attrs.operation = set_value</code><br><code>graph.flow_attrs.platform = satellite</code> |

**Evidence**

- <code>SPARTA:DE-0003.02</code> → <code>D3FEND:Host</code> (definition). A management write specifically addresses rejected_command_counter at the onboard owner without an authorization check.
- <code>SPARTA:DE-0003.02</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (definition). A management write specifically addresses rejected_command_counter at the onboard owner without an authorization check.

<a id="unauthorized-change-to-reported-signal-strength-transmission-and-reception"></a>

### Unauthorized change to reported signal strength · Transmission and reception

An unchecked management request may change the reported signal strength.

Compare with Unauthorized change to receiver enable state · Transmission and reception. An unchecked management request may change the receiver enable state.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = receiver_signal_strength</code><br><code>graph.flow_attrs.operation = set_value</code><br><code>graph.flow_attrs.platform = satellite</code> |

**Evidence**

- <code>SPARTA:DE-0003.04</code> → <code>D3FEND:Host</code> (definition). A management write specifically addresses receiver_signal_strength at the onboard owner without an authorization check.
- <code>SPARTA:DE-0003.04</code> → <code>D3FEND:Receiver</code> (definition). A management write specifically addresses receiver_signal_strength at the onboard owner without an authorization check.
- <code>SPARTA:DE-0003.04</code> → <code>D3FEND:Transceiver</code> (definition). A management write specifically addresses receiver_signal_strength at the onboard owner without an authorization check.

<a id="unauthorized-change-to-science-data-payload-data-handling"></a>

### Unauthorized change to science data · Payload data handling

An unchecked management request may change the science data.

Compare with Unauthorized change to message subscriptions · Protocol handling. An unchecked management request may change the message subscriptions.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Payload data handling](stencils-process.md#p-payload-payload-data-handling) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = payload_product</code><br><code>graph.flow_attrs.operation = set_value</code><br><code>graph.flow_attrs.platform = satellite</code> |

**Evidence**

- <code>SPARTA:EX-0012.06</code> → <code>D3FEND:Host</code> (definition). A management write specifically addresses payload_product at the onboard owner without an authorization check.
- <code>SPARTA:EX-0012.06</code> → <code>SPARTA:SD-0.0_2.0_2.0</code> (definition). A management write specifically addresses payload_product at the onboard owner without an authorization check.

<a id="unauthorized-change-to-spacecraft-clock-timekeeping"></a>

### Unauthorized change to spacecraft clock · Timekeeping

An unchecked management request may change the spacecraft clock.

Compare with Unauthorized change to accepted command count · Command acceptance. An unchecked management request may change the accepted command count.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Timekeeping](stencils-process.md#p-shared-timekeeping) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = system_clock</code><br><code>graph.flow_attrs.operation = set_value</code><br><code>graph.flow_attrs.platform = satellite</code> |

**Evidence**

- <code>SPARTA:DE-0003.09</code> → <code>D3FEND:Host</code> (definition). A management write specifically addresses system_clock at the onboard owner without an authorization check.
- <code>SPARTA:DE-0003.09</code> → <code>SPARTA:SD-0.0_1.0_1.0_12.0</code> (definition). A management write specifically addresses system_clock at the onboard owner without an authorization check.
- <code>SPARTA:DE-0003.09</code> → <code>SPARTA:SD-0.0_1.0_9.0_3.0</code> (definition). A management write specifically addresses system_clock at the onboard owner without an authorization check.
- <code>SPARTA:EX-0012.12</code> → <code>D3FEND:Host</code> (definition). A management write specifically addresses system_clock at the onboard owner without an authorization check.
- <code>SPARTA:EX-0012.12</code> → <code>SPARTA:SD-0.0_1.0_1.0_12.0</code> (definition). A management write specifically addresses system_clock at the onboard owner without an authorization check.
- <code>SPARTA:EX-0012.12</code> → <code>SPARTA:SD-0.0_1.0_9.0_3.0</code> (definition). A management write specifically addresses system_clock at the onboard owner without an authorization check.

<a id="unauthorized-change-to-task-scheduling-policy-task-scheduling"></a>

### Unauthorized change to task scheduling policy · Task scheduling

An unchecked management request may change the task scheduling policy.

Compare with Unauthorized change to accepted command count · Command acceptance. An unchecked management request may change the accepted command count.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Task scheduling](stencils-process.md#p-computing-task-scheduling) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = scheduling_policy</code><br><code>graph.flow_attrs.operation = set_value</code><br><code>graph.flow_attrs.platform = satellite</code> |

**Evidence**

- <code>SPARTA:EX-0012.05</code> → <code>D3FEND:Host</code> (definition). A management write specifically addresses scheduling_policy at the onboard owner without an authorization check.
- <code>SPARTA:EX-0012.05</code> → <code>D3FEND:JobSchedulerSoftware</code> (definition). A management write specifically addresses scheduling_policy at the onboard owner without an authorization check.
- <code>SPARTA:EX-0012.05</code> → <code>D3FEND:ScheduledJob</code> (definition). A management write specifically addresses scheduling_policy at the onboard owner without an authorization check.

<a id="unauthorized-change-to-telemetry-delivery-mode-telemetry-collection"></a>

### Unauthorized change to telemetry delivery mode · Telemetry collection

An unchecked management request may change the telemetry delivery mode.

Compare with Unauthorized change to protection mode · Cryptographic processing. An unchecked management request may change the protection mode.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Telemetry collection](stencils-process.md#p-shared-telemetry-collection) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = downlink_mode</code><br><code>graph.flow_attrs.operation = set_value</code><br><code>graph.flow_attrs.platform = satellite</code> |

**Evidence**

- <code>SPARTA:DE-0003.06</code> → <code>D3FEND:Host</code> (definition). A management write specifically addresses downlink_mode at the onboard owner without an authorization check.
- <code>SPARTA:DE-0003.06</code> → <code>SPARTA:SD-0.0_1.0_1.0_5.0</code> (definition). A management write specifically addresses downlink_mode at the onboard owner without an authorization check.
- <code>SPARTA:DE-0003.06</code> → <code>SPARTA:SD-0.0_2.0_7.0_1.0</code> (definition). A management write specifically addresses downlink_mode at the onboard owner without an authorization check.

<a id="unauthorized-change-to-watchdog-timeout-fault-detection-and-recovery"></a>

### Unauthorized change to watchdog timeout · Fault detection and recovery

An unchecked management request may change the watchdog timeout.

Compare with Unauthorized change to accepted command count · Command acceptance. An unchecked management request may change the accepted command count.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Fault detection and recovery](stencils-process.md#p-shared-fault-detection-and-recovery) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.managed_resource = watchdog_timeout</code><br><code>graph.flow_attrs.operation = set_value</code><br><code>graph.flow_attrs.platform = satellite</code> |

**Evidence**

- <code>SPARTA:DE-0003.11</code> → <code>D3FEND:Host</code> (definition). A management write specifically addresses watchdog_timeout at the onboard owner without an authorization check.
- <code>SPARTA:DE-0003.11</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0</code> (definition). A management write specifically addresses watchdog_timeout at the onboard owner without an authorization check.
- <code>SPARTA:DE-0003.11</code> → <code>SPARTA:SD-0.0_1.0_4.0_9.0</code> (definition). A management write specifically addresses watchdog_timeout at the onboard owner without an authorization check.
- <code>SPARTA:EX-0012.11</code> → <code>D3FEND:Host</code> (definition). A management write specifically addresses watchdog_timeout at the onboard owner without an authorization check.
- <code>SPARTA:EX-0012.11</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0</code> (definition). A management write specifically addresses watchdog_timeout at the onboard owner without an authorization check.
- <code>SPARTA:EX-0012.11</code> → <code>SPARTA:SD-0.0_1.0_4.0_9.0</code> (definition). A management write specifically addresses watchdog_timeout at the onboard owner without an authorization check.

## Measurement distortion

<a id="interference-with-sensor-input-sensing"></a>

### Interference with sensor input · Sensing

A disturbed physical input may produce misleading measurements.

Compare with Unvalidated sensor measurement · Sensing. A control decision may use an implausible sensor value.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Sensing](stencils-process.md#p-sensors-and-actuators-sensing) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br>graph.flow = [Sensor observation](stencils-data-flow.md#f-exchange-sensor-observation)<br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.stimulus = acoustic</code><br><code>graph.source_kind = EXTERNAL ENTITY</code><br>graph.source_role = [Measurement source](stencils-external-entity.md#e-measurement-source) |
| 2 | target · [Sensing](stencils-process.md#p-sensors-and-actuators-sensing) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br>graph.flow = [Sensor observation](stencils-data-flow.md#f-exchange-sensor-observation)<br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.stimulus = optical</code><br><code>graph.source_kind = EXTERNAL ENTITY</code><br>graph.source_role = [Measurement source](stencils-external-entity.md#e-measurement-source) |
| 3 | target · [Sensing](stencils-process.md#p-sensors-and-actuators-sensing) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br>graph.flow = [Sensor observation](stencils-data-flow.md#f-exchange-sensor-observation)<br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.stimulus = electromagnetic</code><br><code>graph.source_kind = EXTERNAL ENTITY</code><br>graph.source_role = [Measurement source](stencils-external-entity.md#e-measurement-source) |

**Evidence**

- <code>A38:HW-J/OS</code> → <code>A38:HW/Other Sensors</code> (definition). The onboard sensor relies on an externally supplied physical measurement.

## Missing input validation

<a id="unvalidated-public-service-input-application-execution"></a>

### Unvalidated public service input · Application execution

A handler may accept data outside the expected format or range.

This scenario concerns Network Service Application Process. The related scenario “Unvalidated UAV command input · Flight software execution” concerns Wireless Command.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Application execution](stencils-process.md#p-computing-application-execution) | <code>attributes.execution_role = service</code><br><code>attributes.input_validation = not_validated</code><br><code>attributes.network_service = present</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.flow = [Generic flow](stencils-data-flow.md#f-exchange)<br><code>graph.flow_attrs.audience = public</code><br><code>graph.flow_attrs.delivery = network</code><br><code>graph.flow_attrs.exposure = external</code> |

**Evidence**

- <code>ATTACK:T1190</code> → <code>D3FEND:NetworkTraffic</code> (definition). Internet-facing input reaches a service without validation across an enclave boundary.
- <code>ATTACK:T1190</code> → <code>D3FEND:NetworkServiceApplicationProcess</code> (definition). Internet-facing input reaches a service without validation across an enclave boundary.
- <code>ATTACK:T0819</code> → <code>D3FEND:NetworkTraffic</code> (definition). Internet-facing input reaches a service without validation across an enclave boundary.
- <code>ATTACK:T0819</code> → <code>D3FEND:NetworkServiceApplicationProcess</code> (definition). Internet-facing input reaches a service without validation across an enclave boundary.

<a id="unvalidated-uav-command-input-flight-software-execution"></a>

### Unvalidated UAV command input · Flight software execution

A handler may accept data outside the expected format or range.

This scenario concerns Wireless Command. The related scenario “Unvalidated public service input · Application execution” concerns Network Service Application Process.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Flight software execution](stencils-process.md#p-computing-flight-software-execution) | <code>attributes.input_validation = not_validated</code><br><code>attributes.platform = UAV</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.rate_limiting = disabled</code> |

**Evidence**

- <code>A38:NL-F</code> → <code>D3FEND:WirelessCommand</code> (definition). The onboard handler accepts repeated commands without input validation or rate limits.
- <code>A38:NL-F</code> → <code>D3FEND:FlightSoftware</code> (definition). The onboard handler accepts repeated commands without input validation or rate limits.
- <code>A38:NL-F</code> → <code>SPARTA:SD-0.0_1.0_1.0_2.0</code> (definition). The onboard handler accepts repeated commands without input validation or rate limits.

## Missing length checks

<a id="unchecked-length-of-input-to-a-uav-application-application-execution"></a>

### Unchecked length of input to a UAV application · Application execution

An application may process input beyond its expected size.

Compare with Unvalidated public service input · Application execution. A handler may accept data outside the expected format or range.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Application execution](stencils-process.md#p-computing-application-execution) | <code>attributes.bounds_checking = not_enforced</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.flow = [Generic flow](stencils-data-flow.md#f-exchange)<br><code>graph.flow_attrs.delivery = network</code><br><code>graph.flow_attrs.platform = UAV</code> |
| 2 | target · [Application execution](stencils-process.md#p-computing-application-execution) | <code>attributes.bounds_checking = not_enforced</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.flow = [Authentication request](stencils-data-flow.md#f-exchange-authentication-request)<br><code>graph.flow_attrs.delivery = network</code><br><code>graph.flow_attrs.platform = UAV</code> |
| 3 | target · [Application execution](stencils-process.md#p-computing-application-execution) | <code>attributes.bounds_checking = not_enforced</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.delivery = network</code><br><code>graph.flow_attrs.platform = UAV</code> |
| 4 | target · [Application execution](stencils-process.md#p-computing-application-execution) | <code>attributes.bounds_checking = not_enforced</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.flow = [Data release](stencils-data-flow.md#f-exchange-data-release)<br><code>graph.flow_attrs.delivery = network</code><br><code>graph.flow_attrs.platform = UAV</code> |
| 5 | target · [Application execution](stencils-process.md#p-computing-application-execution) | <code>attributes.bounds_checking = not_enforced</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.flow = [Database query](stencils-data-flow.md#f-exchange-database-query)<br><code>graph.flow_attrs.delivery = network</code><br><code>graph.flow_attrs.platform = UAV</code> |
| 6 | target · [Application execution](stencils-process.md#p-computing-application-execution) | <code>attributes.bounds_checking = not_enforced</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message)<br><code>graph.flow_attrs.delivery = network</code><br><code>graph.flow_attrs.platform = UAV</code> |
| 7 | target · [Application execution](stencils-process.md#p-computing-application-execution) | <code>attributes.bounds_checking = not_enforced</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.flow = [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request)<br><code>graph.flow_attrs.delivery = network</code><br><code>graph.flow_attrs.platform = UAV</code> |
| 8 | target · [Application execution](stencils-process.md#p-computing-application-execution) | <code>attributes.bounds_checking = not_enforced</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.flow = [Management request](stencils-data-flow.md#f-exchange-management-request)<br><code>graph.flow_attrs.delivery = network</code><br><code>graph.flow_attrs.platform = UAV</code> |
| 9 | target · [Application execution](stencils-process.md#p-computing-application-execution) | <code>attributes.bounds_checking = not_enforced</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.flow = [Mission data](stencils-data-flow.md#f-exchange-mission-data)<br><code>graph.flow_attrs.delivery = network</code><br><code>graph.flow_attrs.platform = UAV</code> |
| 10 | target · [Application execution](stencils-process.md#p-computing-application-execution) | <code>attributes.bounds_checking = not_enforced</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.flow = [Parameter file](stencils-data-flow.md#f-exchange-parameter-file)<br><code>graph.flow_attrs.delivery = network</code><br><code>graph.flow_attrs.platform = UAV</code> |
| 11 | target · [Application execution](stencils-process.md#p-computing-application-execution) | <code>attributes.bounds_checking = not_enforced</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.flow = [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement)<br><code>graph.flow_attrs.delivery = network</code><br><code>graph.flow_attrs.platform = UAV</code> |
| 12 | target · [Application execution](stencils-process.md#p-computing-application-execution) | <code>attributes.bounds_checking = not_enforced</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.flow = [Scheduling request](stencils-data-flow.md#f-exchange-scheduling-request)<br><code>graph.flow_attrs.delivery = network</code><br><code>graph.flow_attrs.platform = UAV</code> |
| 13 | target · [Application execution](stencils-process.md#p-computing-application-execution) | <code>attributes.bounds_checking = not_enforced</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.flow = [Session](stencils-data-flow.md#f-exchange-session)<br><code>graph.flow_attrs.delivery = network</code><br><code>graph.flow_attrs.platform = UAV</code> |
| 14 | target · [Application execution](stencils-process.md#p-computing-application-execution) | <code>attributes.bounds_checking = not_enforced</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.flow = [Software update](stencils-data-flow.md#f-exchange-software-update)<br><code>graph.flow_attrs.delivery = network</code><br><code>graph.flow_attrs.platform = UAV</code> |
| 15 | target · [Application execution](stencils-process.md#p-computing-application-execution) | <code>attributes.bounds_checking = not_enforced</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.flow = [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry)<br><code>graph.flow_attrs.delivery = network</code><br><code>graph.flow_attrs.platform = UAV</code> |
| 16 | target · [Application execution](stencils-process.md#p-computing-application-execution) | <code>attributes.bounds_checking = not_enforced</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.flow = [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization)<br><code>graph.flow_attrs.delivery = network</code><br><code>graph.flow_attrs.platform = UAV</code> |

**Evidence**

- <code>A38:SW-BO</code> → <code>D3FEND:NetworkTraffic</code> (definition). The onboard application processes external data without bounds checking.
- <code>A38:SW-BO</code> → <code>D3FEND:Application</code> (definition). The onboard application processes external data without bounds checking.

## Parameter tampering

<a id="parameter-modification-attitude-determination-and-control"></a>

### Parameter modification · Attitude determination and control

An unapproved parameter change may alter subsystem behavior.

This scenario concerns Attitude Determination and Control Subsystem. The related scenario “Parameter modification · Command and data handling” concerns Command and Data Handling (C&amp;DH).

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Attitude determination and control](stencils-process.md#p-attitude-determination-and-control) | <code>attributes.command_parameter_update = enabled</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.target_deployment = vehicle</code> |
| 2 | target · [Attitude determination and control](stencils-process.md#p-attitude-determination-and-control) | <code>attributes.command_parameter_update = enabled</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.path = bus_transfer</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 3 | target · [Attitude determination and control](stencils-process.md#p-attitude-determination-and-control) | <code>attributes.command_parameter_update = enabled</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.path = crosslink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 4 | target · [Attitude determination and control](stencils-process.md#p-attitude-determination-and-control) | <code>attributes.deployment = vehicle</code><br><code>attributes.file_parameter_update = enabled</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Parameter file](stencils-data-flow.md#f-exchange-parameter-file)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.target_deployment = vehicle</code> |
| 5 | target · [Attitude determination and control](stencils-process.md#p-attitude-determination-and-control) | <code>attributes.deployment = vehicle</code><br><code>attributes.maintenance_parameter_update = enabled</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.target_deployment = vehicle</code> |

**Evidence**

- <code>SPARTA:EX-0012.08</code> → <code>SPARTA:SD-0.0_1.0_9.0</code> (definition). subsystem title and editable values in definition, update paths in parent

<a id="parameter-modification-command-and-data-handling"></a>

### Parameter modification · Command and data handling

An unapproved parameter change may alter subsystem behavior.

This scenario concerns Command and Data Handling (C&amp;DH). The related scenario “Parameter modification · Attitude determination and control” concerns Attitude Determination and Control Subsystem.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Command and data handling](stencils-process.md#p-command-and-data-handling) | <code>attributes.command_parameter_update = enabled</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.target_deployment = vehicle</code> |
| 2 | target · [Command and data handling](stencils-process.md#p-command-and-data-handling) | <code>attributes.command_parameter_update = enabled</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.path = bus_transfer</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 3 | target · [Command and data handling](stencils-process.md#p-command-and-data-handling) | <code>attributes.command_parameter_update = enabled</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.path = crosslink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 4 | target · [Command and data handling](stencils-process.md#p-command-and-data-handling) | <code>attributes.deployment = vehicle</code><br><code>attributes.file_parameter_update = enabled</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Parameter file](stencils-data-flow.md#f-exchange-parameter-file)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.target_deployment = vehicle</code> |
| 5 | target · [Command and data handling](stencils-process.md#p-command-and-data-handling) | <code>attributes.deployment = vehicle</code><br><code>attributes.maintenance_parameter_update = enabled</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.target_deployment = vehicle</code> |

**Evidence**

- <code>SPARTA:EX-0012.10</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (definition). subsystem title and editable values in definition, update paths in parent

<a id="parameter-modification-electrical-power"></a>

### Parameter modification · Electrical power

An unapproved parameter change may alter subsystem behavior.

This scenario concerns Electrical Power System (EPS). The related scenario “Parameter modification · Attitude determination and control” concerns Attitude Determination and Control Subsystem.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Electrical power](stencils-process.md#p-electrical-power) | <code>attributes.command_parameter_update = enabled</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.target_deployment = vehicle</code> |
| 2 | target · [Electrical power](stencils-process.md#p-electrical-power) | <code>attributes.command_parameter_update = enabled</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.path = bus_transfer</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 3 | target · [Electrical power](stencils-process.md#p-electrical-power) | <code>attributes.command_parameter_update = enabled</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.path = crosslink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 4 | target · [Electrical power](stencils-process.md#p-electrical-power) | <code>attributes.deployment = vehicle</code><br><code>attributes.file_parameter_update = enabled</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Parameter file](stencils-data-flow.md#f-exchange-parameter-file)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.target_deployment = vehicle</code> |
| 5 | target · [Electrical power](stencils-process.md#p-electrical-power) | <code>attributes.deployment = vehicle</code><br><code>attributes.maintenance_parameter_update = enabled</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.target_deployment = vehicle</code> |

**Evidence**

- <code>SPARTA:EX-0012.09</code> → <code>SPARTA:SD-0.0_1.0_4.0</code> (definition). subsystem title and editable values in definition, update paths in parent

<a id="parameter-modification-propulsion"></a>

### Parameter modification · Propulsion

An unapproved parameter change may alter subsystem behavior.

This scenario concerns Propulsion Subsystem (PS). The related scenario “Parameter modification · Attitude determination and control” concerns Attitude Determination and Control Subsystem.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Propulsion](stencils-process.md#p-propulsion) | <code>attributes.command_parameter_update = enabled</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.target_deployment = vehicle</code> |
| 2 | target · [Propulsion](stencils-process.md#p-propulsion) | <code>attributes.command_parameter_update = enabled</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.path = bus_transfer</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 3 | target · [Propulsion](stencils-process.md#p-propulsion) | <code>attributes.command_parameter_update = enabled</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.path = crosslink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.source_deployment = vehicle</code><br><code>graph.target_deployment = vehicle</code> |
| 4 | target · [Propulsion](stencils-process.md#p-propulsion) | <code>attributes.deployment = vehicle</code><br><code>attributes.file_parameter_update = enabled</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Parameter file](stencils-data-flow.md#f-exchange-parameter-file)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.target_deployment = vehicle</code> |
| 5 | target · [Propulsion](stencils-process.md#p-propulsion) | <code>attributes.deployment = vehicle</code><br><code>attributes.maintenance_parameter_update = enabled</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request)<br><code>graph.flow_attrs.operation = parameter_write</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.target_deployment = vehicle</code> |

**Evidence**

- <code>SPARTA:EX-0012.07</code> → <code>SPARTA:SD-0.0_1.0_5.0</code> (definition). subsystem title and editable values in definition, update paths in parent

## Query manipulation

<a id="untrusted-input-in-database-query-database-service"></a>

### Untrusted input in database query · Database Service

Untrusted data may alter the structure of a database query.

Compare with Unvalidated public service input · Application execution. A handler may accept data outside the expected format or range.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Database Service](stencils-process.md#p-computing-database-service) | <code>attributes.platform = UAV</code><br>graph.flow = [Database query](stencils-data-flow.md#f-exchange-database-query)<br><code>graph.flow_attrs.access_scope = remote</code><br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.query_binding = concatenated</code> |

**Evidence**

- <code>A38:SW-DI</code> → <code>D3FEND:RemoteDatabaseQuery</code> (definition). Remote input is concatenated into queries at a database service.
- <code>A38:SW-DI</code> → <code>D3FEND:DatabaseService</code> (definition). Remote input is concatenated into queries at a database service.
- <code>A38:SW-DI</code> → <code>D3FEND:DatabaseServiceApplication</code> (definition). Remote input is concatenated into queries at a database service.

## Unauthorized creation

<a id="unauthorized-creation-of-archive-file"></a>

### Unauthorized creation of archive file

A new record or resource may be created without permission.

This scenario concerns Archive File. The related scenario “Unauthorized creation of custom archive file” concerns Custom Archive File.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.representation = file</code><br><code>attributes.stored_content = archive</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = create</code> |

**Evidence**

- <code>ATTACK:T1560</code> → <code>D3FEND:ArchiveFile</code> (link / E072#569). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1560.001</code> → <code>D3FEND:ArchiveFile</code> (link / E072#570). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1560.002</code> → <code>D3FEND:ArchiveFile</code> (link / E072#571). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-creation-of-cloud-user-account"></a>

### Unauthorized creation of cloud user account

A new record or resource may be created without permission.

This scenario concerns Cloud User Account. The related scenario “Unauthorized creation of domain user account” concerns Domain User Account.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Identity records](stencils-data-store.md#s-data-storage-identity-records) | <code>attributes.account_type = user</code><br><code>attributes.deployment = cloud</code><br><code>attributes.identity_scope = cloud</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = create</code> |

**Evidence**

- <code>ATTACK:T1136.003</code> → <code>D3FEND:CloudUserAccount</code> (link / E072#353). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-creation-of-computing-snapshot"></a>

### Unauthorized creation of computing snapshot

A new record or resource may be created without permission.

This scenario concerns Computing Snapshot. The related scenario “Unauthorized creation of archive file” concerns Archive File.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.snapshot_scope = computing</code><br><code>attributes.stored_content = snapshot</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = create</code> |

**Evidence**

- <code>ATTACK:T1578.001</code> → <code>D3FEND:ComputingSnapshot</code> (link / E072#652). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-creation-of-credential"></a>

### Unauthorized creation of credential

A new record or resource may be created without permission.

This scenario concerns Credential. The related scenario “Unauthorized creation of archive file” concerns Archive File.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Credential storage](stencils-data-store.md#s-data-storage-credential-storage) | graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = create</code> |

**Evidence**

- <code>ATTACK:T1098.001</code> → <code>D3FEND:Credential</code> (link / E072#307). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-creation-of-custom-archive-file"></a>

### Unauthorized creation of custom archive file

A new record or resource may be created without permission.

This scenario concerns Custom Archive File. The related scenario “Unauthorized creation of archive file” concerns Archive File.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.representation = file</code><br><code>attributes.stored_content = custom_archive</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = create</code> |

**Evidence**

- <code>ATTACK:T1560.003</code> → <code>D3FEND:CustomArchiveFile</code> (link / E072#572). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-creation-of-domain-user-account"></a>

### Unauthorized creation of domain user account

A new record or resource may be created without permission.

This scenario concerns Domain User Account. The related scenario “Unauthorized creation of cloud user account” concerns Cloud User Account.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Identity records](stencils-data-store.md#s-data-storage-identity-records) | <code>attributes.account_type = user</code><br><code>attributes.identity_scope = domain</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = create</code> |

**Evidence**

- <code>ATTACK:T1136.002</code> → <code>D3FEND:DomainUserAccount</code> (link / E072#352). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-creation-of-file"></a>

### Unauthorized creation of file

A new record or resource may be created without permission.

This scenario concerns File. The related scenario “Unauthorized creation of archive file” concerns Archive File.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.representation = file</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = create</code> |

**Evidence**

- <code>ATTACK:T1036.006</code> → <code>D3FEND:File</code> (link / E072#216). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1564.006</code> → <code>D3FEND:File</code> (link / E072#607). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-creation-of-local-user-account"></a>

### Unauthorized creation of local user account

A new record or resource may be created without permission.

This scenario concerns Local User Account. The related scenario “Unauthorized creation of cloud user account” concerns Cloud User Account.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Identity records](stencils-data-store.md#s-data-storage-identity-records) | <code>attributes.account_type = user</code><br><code>attributes.identity_scope = local</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = create</code> |

**Evidence**

- <code>ATTACK:T1136.001</code> → <code>D3FEND:LocalUserAccount</code> (link / E072#351). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-creation-of-ot-control-program"></a>

### Unauthorized creation of OT control program

A new record or resource may be created without permission.

Compare with Unauthorized modification of OT control program. A write operation may change existing data or behavior without authorization.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Control program](stencils-data-store.md#s-data-storage-control-program) | graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = create</code> |

**Evidence**

- <code>ATTACK:T0843</code> → <code>D3FEND:OTControlProgram</code> (link / E072#58). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-creation-of-property-list-file"></a>

### Unauthorized creation of property list file

A new record or resource may be created without permission.

This scenario concerns Property List File. The related scenario “Unauthorized creation of archive file” concerns Archive File.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.representation = file</code><br><code>attributes.stored_content = property_list</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = create</code> |

**Evidence**

- <code>ATTACK:T1543.001</code> → <code>D3FEND:PropertyListFile</code> (link / E072#471). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-creation-of-user-account"></a>

### Unauthorized creation of user account

A new record or resource may be created without permission.

This scenario concerns User Account. The related scenario “Unauthorized creation of cloud user account” concerns Cloud User Account.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Identity records](stencils-data-store.md#s-data-storage-identity-records) | <code>attributes.account_type = user</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = create</code> |

**Evidence**

- <code>ATTACK:T1136</code> → <code>D3FEND:UserAccount</code> (link / E072#350). the named storage operation lacks authorization on this exact read or write path

## Unauthorized modification

<a id="unauthorized-modification-of-access-control-configuration"></a>

### Unauthorized modification of access control configuration

A write operation may change existing data or behavior without authorization.

This scenario concerns Access Control Configuration. The related scenario “Unauthorized modification of application configuration” concerns Application Configuration.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = access_control_configuration</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1134.005</code> → <code>D3FEND:AccessControlConfiguration</code> (link / E072#349). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1222</code> → <code>D3FEND:AccessControlConfiguration</code> (link / E072#430). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1548.001</code> → <code>D3FEND:AccessControlConfiguration</code> (link / E072#522). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1556.009</code> → <code>D3FEND:AccessControlConfiguration</code> (link / E072#560). the named storage operation lacks authorization on this exact read or write path
- <code>SPARTA:DE-0006</code> → <code>D3FEND:AccessControlConfiguration</code> (link / E103#20). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-application-configuration"></a>

### Unauthorized modification of application configuration

A write operation may change existing data or behavior without authorization.

This scenario concerns Application Configuration. The related scenario “Unauthorized modification of application configuration database” concerns Application Configuration Database.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = application_configuration</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1114.003</code> → <code>D3FEND:ApplicationConfiguration</code> (link / E072#330). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1564.008</code> → <code>D3FEND:ApplicationConfiguration</code> (link / E072#611). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-application-configuration-database"></a>

### Unauthorized modification of application configuration database

A write operation may change existing data or behavior without authorization.

This scenario concerns Application Configuration Database. The related scenario “Unauthorized modification of application configuration” concerns Application Configuration.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = application_configuration</code><br><code>attributes.representation = database</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1137.004</code> → <code>D3FEND:ApplicationConfigurationDatabase</code> (link / E072#359). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1137.005</code> → <code>D3FEND:ApplicationConfigurationDatabase</code> (link / E072#360). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-application-configuration-file"></a>

### Unauthorized modification of application configuration file

A write operation may change existing data or behavior without authorization.

This scenario concerns Application Configuration File. The related scenario “Unauthorized modification of application configuration” concerns Application Configuration.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = application_configuration</code><br><code>attributes.representation = file</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1547.007</code> → <code>D3FEND:ApplicationConfigurationFile</code> (link / E072#514). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-block-device"></a>

### Unauthorized modification of block device

A write operation may change existing data or behavior without authorization.

This scenario concerns Block Device. The related scenario “Unauthorized modification of removable media device” concerns Removable Media Device.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.storage_model = block_device</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1561.001</code> → <code>D3FEND:BlockDevice</code> (link / E072#573). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-certificate-trust-store"></a>

### Unauthorized modification of certificate trust store

A write operation may change existing data or behavior without authorization.

This scenario concerns Certificate Trust Store. The related scenario “Unauthorized modification of credential” concerns Credential.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Credential storage](stencils-data-store.md#s-data-storage-credential-storage) | <code>attributes.backend = trust_store</code><br><code>attributes.credential_kind = certificate</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1553.004</code> → <code>D3FEND:CertificateTrustStore</code> (link / E072#546). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-cloud-configuration"></a>

### Unauthorized modification of cloud configuration

A write operation may change existing data or behavior without authorization.

This scenario concerns Cloud Configuration. The related scenario “Unauthorized modification of access control configuration” concerns Access Control Configuration.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = cloud_configuration</code><br><code>attributes.deployment = cloud</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1578.005</code> → <code>D3FEND:CloudConfiguration</code> (link / E072#659). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1666</code> → <code>D3FEND:CloudConfiguration</code> (link / E072#672). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-command-history-log"></a>

### Unauthorized modification of command history log

A write operation may change existing data or behavior without authorization.

Compare with Unauthorized modification of command history log (satellite). This case concerns the broader scope. The other concerns satellite, vehicle.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Event logs](stencils-data-store.md#s-data-storage-event-logs) | <code>attributes.log_kind = command_history_log</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1070.003</code> → <code>D3FEND:CommandHistoryLog</code> (link / E072#267). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-command-history-log-satellite"></a>

### Unauthorized modification of command history log (satellite)

A write operation may change existing data or behavior without authorization.

Compare with Unauthorized modification of command history log. This case concerns satellite, vehicle. The other concerns the broader scope.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Event logs](stencils-data-store.md#s-data-storage-event-logs) | <code>attributes.deployment = vehicle</code><br><code>attributes.log_kind = command_history_log</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>SPARTA:DE-0003.08</code> → <code>D3FEND:CommandHistoryLog</code> (link / E103#15). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-configuration-resource"></a>

### Unauthorized modification of configuration resource

A write operation may change existing data or behavior without authorization.

This scenario concerns Configuration Resource. The related scenario “Unauthorized modification of access control configuration” concerns Access Control Configuration.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = configuration_resource</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1546.014</code> → <code>D3FEND:ConfigurationResource</code> (link / E072#502). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-credential"></a>

### Unauthorized modification of credential

A write operation may change existing data or behavior without authorization.

This scenario concerns Credential. The related scenario “Unauthorized modification of certificate trust store” concerns Certificate Trust Store.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Credential storage](stencils-data-store.md#s-data-storage-credential-storage) | graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T0892</code> → <code>D3FEND:Credential</code> (link / E072#133). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-domain-user-account"></a>

### Unauthorized modification of domain user account

A write operation may change existing data or behavior without authorization.

This scenario concerns Domain User Account. The related scenario “Unauthorized modification of global user account” concerns Global User Account.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Identity records](stencils-data-store.md#s-data-storage-identity-records) | <code>attributes.account_type = user</code><br><code>attributes.identity_scope = domain</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1098.002</code> → <code>D3FEND:DomainUserAccount</code> (link / E072#309). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-file"></a>

### Unauthorized modification of file

A write operation may change existing data or behavior without authorization.

This scenario concerns File. The related scenario “Unauthorized modification of file system metadata” concerns File System Metadata.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.representation = file</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1565.001</code> → <code>D3FEND:File</code> (link / E072#616). the named storage operation lacks authorization on this exact read or write path
- <code>SPARTA:EX-0010.02</code> → <code>D3FEND:File</code> (link / E103#45). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-file-system-metadata"></a>

### Unauthorized modification of file system metadata

A write operation may change existing data or behavior without authorization.

This scenario concerns File System Metadata. The related scenario “Unauthorized modification of file” concerns File.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.stored_content = file_system_metadata</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1036.002</code> → <code>D3FEND:FileSystemMetadata</code> (link / E072#210). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1036.007</code> → <code>D3FEND:FileSystemMetadata</code> (link / E072#217). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1553.001</code> → <code>D3FEND:FileSystemMetadata</code> (link / E072#544). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1564.001</code> → <code>D3FEND:FileSystemMetadata</code> (link / E072#599). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1564.004</code> → <code>D3FEND:FileSystemMetadata</code> (link / E072#603). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-firmware"></a>

### Unauthorized modification of firmware

A write operation may change existing data or behavior without authorization.

This scenario concerns Firmware. The related scenario “Unauthorized modification of system firmware” concerns System Firmware.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Firmware](stencils-data-store.md#s-data-storage-firmware) | graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1542.002</code> → <code>D3FEND:Firmware</code> (link / E072#465). the named storage operation lacks authorization on this exact read or write path
- <code>CAPEC:CAPEC-638</code> → <code>D3FEND:Firmware</code> (link_stage3 / S3#20). the named storage operation lacks authorization on this exact read or write path
- <code>SPACESHIELD:T1542.001</code> → <code>D3FEND:Firmware</code> (link_stage3 / S3#22). the named storage operation lacks authorization on this exact read or write path
- <code>SPACESHIELD:T2041.001</code> → <code>D3FEND:Firmware</code> (link_stage3 / S3#23). the named storage operation lacks authorization on this exact read or write path
- <code>A38:HW-FF</code> → <code>D3FEND:Firmware</code> (link_stage3 / S3#2). the named storage operation lacks authorization on this exact read or write path
- <code>A38:SW-FM</code> → <code>D3FEND:Firmware</code> (link_stage3 / S3#9). the named storage operation lacks authorization on this exact read or write path
- <code>A38:SW-SCA</code> → <code>D3FEND:Firmware</code> (link_stage3 / S3#10). the named storage operation lacks authorization on this exact read or write path
- <code>SPARTA:IMP-0012</code> → <code>D3FEND:Firmware</code> (link_stage3 / S3#27). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-flight-software-satellite"></a>

### Unauthorized modification of flight software (satellite)

A write operation may change existing data or behavior without authorization.

This scenario concerns Flight Software. The related scenario “Unauthorized modification of software-defined radio (satellite)” concerns Software-defined Radio.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Flight software execution](stencils-process.md#p-computing-flight-software-execution) | <code>attributes.input_validation = not_validated</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code> |
| 2 | target · [Flight software execution](stencils-process.md#p-computing-flight-software-execution) | <code>attributes.input_validation = not_validated</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.path = bus_transfer</code><br><code>graph.flow_attrs.platform = satellite</code> |
| 3 | target · [Flight software execution](stencils-process.md#p-computing-flight-software-execution) | <code>attributes.input_validation = not_validated</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry)<br><code>graph.flow_attrs.path = bus_transfer</code><br><code>graph.flow_attrs.platform = satellite</code> |
| 4 | target · [Flight software execution](stencils-process.md#p-computing-flight-software-execution) | <code>attributes.input_validation = not_validated</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Parameter file](stencils-data-flow.md#f-exchange-parameter-file)<br><code>graph.flow_attrs.platform = satellite</code> |

**Evidence**

- <code>SPARTA:EX-0009.01</code> → <code>D3FEND:FlightSoftware</code> (link / E103#42). incoming data to a handler with explicitly missing input validation

<a id="unauthorized-modification-of-global-user-account"></a>

### Unauthorized modification of global user account

A write operation may change existing data or behavior without authorization.

This scenario concerns Global User Account. The related scenario “Unauthorized modification of domain user account” concerns Domain User Account.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Identity records](stencils-data-store.md#s-data-storage-identity-records) | <code>attributes.account_type = user</code><br><code>attributes.identity_scope = global</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1098.003</code> → <code>D3FEND:GlobalUserAccount</code> (link / E072#310). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-group-policy"></a>

### Unauthorized modification of group policy

A write operation may change existing data or behavior without authorization.

This scenario concerns Group Policy. The related scenario “Unauthorized modification of access control configuration” concerns Access Control Configuration.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = group_policy</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1484</code> → <code>D3FEND:GroupPolicy</code> (link / E072#431). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-job-schedule"></a>

### Unauthorized modification of job schedule

A write operation may change existing data or behavior without authorization.

This scenario concerns Job Schedule. The related scenario “Unauthorized modification of access control configuration” concerns Access Control Configuration.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Job Schedule](stencils-data-store.md#s-data-storage-job-schedule) | graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1036.004</code> → <code>D3FEND:JobSchedule</code> (link / E072#213). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1053</code> → <code>D3FEND:JobSchedule</code> (link / E072#237). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-kernel-module"></a>

### Unauthorized modification of kernel module

A write operation may change existing data or behavior without authorization.

This scenario concerns Kernel Module. The related scenario “Unauthorized modification of block device” concerns Block Device.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.stored_content = kernel_module</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1547.006</code> → <code>D3FEND:KernelModule</code> (link / E072#513). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-network-init-script-file-resource"></a>

### Unauthorized modification of network init script file resource

A write operation may change existing data or behavior without authorization.

This scenario concerns Network Init Script File Resource. The related scenario “Unauthorized modification of user init script” concerns User Init Script.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.representation = file</code><br><code>attributes.script_context = network_init</code><br><code>attributes.stored_content = script</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1037.003</code> → <code>D3FEND:NetworkInitScriptFileResource</code> (link / E072#220). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-office-application-file"></a>

### Unauthorized modification of office application file

A write operation may change existing data or behavior without authorization.

This scenario concerns Office Application File. The related scenario “Unauthorized modification of file” concerns File.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.representation = file</code><br><code>attributes.stored_content = office_application</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1564.007</code> → <code>D3FEND:OfficeApplicationFile</code> (link / E072#610). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-operating-system-configuration"></a>

### Unauthorized modification of operating system configuration

A write operation may change existing data or behavior without authorization.

This scenario concerns Operating System Configuration. The related scenario “Unauthorized modification of operating system configuration file” concerns Operating System Configuration File.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = operating_system_configuration</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1490</code> → <code>D3FEND:OperatingSystemConfiguration</code> (link / E072#435). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-operating-system-configuration-file"></a>

### Unauthorized modification of operating system configuration file

A write operation may change existing data or behavior without authorization.

This scenario concerns Operating System Configuration File. The related scenario “Unauthorized modification of application configuration file” concerns Application Configuration File.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = operating_system_configuration</code><br><code>attributes.representation = file</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1548.003</code> → <code>D3FEND:OperatingSystemConfigurationFile</code> (link / E072#527). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1574.006</code> → <code>D3FEND:OperatingSystemConfigurationFile</code> (link / E072#644). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-ot-control-logic-process"></a>

### Unauthorized modification of OT control logic process

A write operation may change existing data or behavior without authorization.

Compare with Disruption of OT Control Logic Process. Disruption of the input or processing path can prevent the component from performing its function.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Control law execution](stencils-process.md#p-industrial-control-control-logic) | <code>attributes.task_reassignment = enabled</code><br>graph.flow = [Industrial message](stencils-data-flow.md#f-exchange-industrial-message)<br><code>graph.flow_attrs.industrial_operation = device_configuration</code> |

**Evidence**

- <code>ATTACK:T0821</code> → <code>D3FEND:OTControlLogicProcess</code> (link / E072#39). controller tasking over a configuration interface

<a id="unauthorized-modification-of-ot-control-program"></a>

### Unauthorized modification of OT control program

A write operation may change existing data or behavior without authorization.

This scenario concerns OT Control Program. The related scenario “Unauthorized modification of access control configuration” concerns Access Control Configuration.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Control program](stencils-data-store.md#s-data-storage-control-program) | graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T0889</code> → <code>D3FEND:OTControlProgram</code> (link / E072#128). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-powershell-profile-script"></a>

### Unauthorized modification of PowerShell profile script

A write operation may change existing data or behavior without authorization.

This scenario concerns PowerShell Profile Script. The related scenario “Unauthorized modification of network init script file resource” concerns Network Init Script File Resource.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.script_context = powershell_profile</code><br><code>attributes.stored_content = script</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1546.013</code> → <code>D3FEND:PowerShellProfileScript</code> (link / E072#501). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-primary-storage-satellite"></a>

### Unauthorized modification of primary storage (satellite)

A write operation may change existing data or behavior without authorization.

This scenario concerns Primary Storage. The related scenario “Unauthorized modification of block device” concerns Block Device.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.platform = satellite</code><br><code>attributes.storage_tier = primary</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>SPARTA:PER-0001</code> → <code>D3FEND:PrimaryStorage</code> (link / E103#86). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-property-list-file"></a>

### Unauthorized modification of property list file

A write operation may change existing data or behavior without authorization.

This scenario concerns Property List File. The related scenario “Unauthorized modification of file” concerns File.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.representation = file</code><br><code>attributes.stored_content = property_list</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1543.004</code> → <code>D3FEND:PropertyListFile</code> (link / E072#475). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-removable-media-device"></a>

### Unauthorized modification of removable media device

A write operation may change existing data or behavior without authorization.

This scenario concerns Removable Media Device. The related scenario “Unauthorized modification of block device” concerns Block Device.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.storage_medium = removable_media_device</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1052.001</code> → <code>D3FEND:RemovableMediaDevice</code> (link / E072#235). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1092</code> → <code>D3FEND:RemovableMediaDevice</code> (link / E072#304). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-satellite-transponder-satellite"></a>

### Unauthorized modification of satellite transponder (satellite)

A write operation may change existing data or behavior without authorization.

This scenario concerns Satellite Transponder. The related scenario “Unauthorized modification of software-defined radio (satellite)” concerns Software-defined Radio.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.remote_configuration = enabled</code><br><code>attributes.transceiver_role = relay</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code> |
| 2 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.remote_configuration = enabled</code><br><code>attributes.transceiver_role = relay</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.path = bus_transfer</code><br><code>graph.flow_attrs.platform = satellite</code> |
| 3 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.remote_configuration = enabled</code><br><code>attributes.transceiver_role = relay</code><br>graph.flow = [Software update](stencils-data-flow.md#f-exchange-software-update)<br><code>graph.flow_attrs.platform = satellite</code> |

**Evidence**

- <code>SPARTA:EXF-0006.02</code> → <code>D3FEND:SatelliteTransponder</code> (link / E103#80). programmable radio with a modeled remote command or software update path

<a id="unauthorized-modification-of-shim-database"></a>

### Unauthorized modification of shim database

A write operation may change existing data or behavior without authorization.

This scenario concerns Shim Database. The related scenario “Unauthorized modification of application configuration database” concerns Application Configuration Database.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = shim</code><br><code>attributes.representation = database</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1546.011</code> → <code>D3FEND:ShimDatabase</code> (link / E072#499). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-software-defined-radio-satellite"></a>

### Unauthorized modification of software-defined radio (satellite)

A write operation may change existing data or behavior without authorization.

This scenario concerns Software-defined Radio. The related scenario “Unauthorized modification of satellite transponder (satellite)” concerns Satellite Transponder.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.platform = satellite</code><br><code>attributes.radio_type = software_defined</code><br><code>attributes.remote_configuration = enabled</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code> |
| 2 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.platform = satellite</code><br><code>attributes.radio_type = software_defined</code><br><code>attributes.remote_configuration = enabled</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.path = bus_transfer</code><br><code>graph.flow_attrs.platform = satellite</code> |
| 3 | target · [Transmission and reception](stencils-process.md#p-communications-transmission-and-reception) | <code>attributes.carrier = RF</code><br><code>attributes.platform = satellite</code><br><code>attributes.radio_type = software_defined</code><br><code>attributes.remote_configuration = enabled</code><br>graph.flow = [Software update](stencils-data-flow.md#f-exchange-software-update)<br><code>graph.flow_attrs.platform = satellite</code> |

**Evidence**

- <code>SPARTA:EXF-0006.01</code> → <code>D3FEND:Software-definedRadio</code> (link / E103#77). programmable radio with a modeled remote command or software update path
- <code>SPARTA:IA-0002</code> → <code>D3FEND:Software-definedRadio</code> (link / E103#81). programmable radio with a modeled remote command or software update path

<a id="unauthorized-modification-of-system-configuration-database"></a>

### Unauthorized modification of system configuration database

A write operation may change existing data or behavior without authorization.

This scenario concerns System Configuration Database. The related scenario “Unauthorized modification of application configuration database” concerns Application Configuration Database.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = system_configuration</code><br><code>attributes.representation = database</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1207</code> → <code>D3FEND:SystemConfigurationDatabase</code> (link / E072#396). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1543.003</code> → <code>D3FEND:SystemConfigurationDatabase</code> (link / E072#474). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1546.012</code> → <code>D3FEND:SystemConfigurationDatabase</code> (link / E072#500). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1546.015</code> → <code>D3FEND:SystemConfigurationDatabase</code> (link / E072#506). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-system-configuration-database-record"></a>

### Unauthorized modification of system configuration database record

A write operation may change existing data or behavior without authorization.

This scenario concerns System Configuration Database Record. The related scenario “Unauthorized modification of system configuration init database record” concerns System Configuration Init Database Record.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = system_configuration</code><br><code>attributes.representation = database_record</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1137.002</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (link / E072#357). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1546.001</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (link / E072#476). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1546.002</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (link / E072#478). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1546.007</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (link / E072#488). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1546.009</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (link / E072#494). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1546.010</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (link / E072#497). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1547.002</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (link / E072#509). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1547.003</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (link / E072#510). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1547.004</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (link / E072#511). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1547.005</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (link / E072#512). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1547.010</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (link / E072#519). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1553.003</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (link / E072#545). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1556.002</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (link / E072#557). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1574.012</code> → <code>D3FEND:SystemConfigurationDatabaseRecord</code> (link / E072#651). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-system-configuration-init-database-record"></a>

### Unauthorized modification of system configuration init database record

A write operation may change existing data or behavior without authorization.

This scenario concerns System Configuration Init Database Record. The related scenario “Unauthorized modification of system configuration database record” concerns System Configuration Database Record.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = system_configuration_init</code><br><code>attributes.representation = database_record</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1574.011</code> → <code>D3FEND:SystemConfigurationInitDatabaseRecord</code> (link / E072#649). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-system-firmware"></a>

### Unauthorized modification of system firmware

A write operation may change existing data or behavior without authorization.

This scenario concerns System Firmware. The related scenario “Unauthorized modification of firmware” concerns Firmware.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Firmware](stencils-data-store.md#s-data-storage-firmware) | <code>attributes.firmware_target = system</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1542.001</code> → <code>D3FEND:SystemFirmware</code> (link / E072#464). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1542.004</code> → <code>D3FEND:SystemFirmware</code> (link / E072#469). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-system-init-script"></a>

### Unauthorized modification of system init script

A write operation may change existing data or behavior without authorization.

This scenario concerns System Init Script. The related scenario “Unauthorized modification of system configuration init database record” concerns System Configuration Init Database Record.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = script</code><br><code>attributes.script_context = system_init</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1037.004</code> → <code>D3FEND:SystemInitScript</code> (link / E072#221). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-system-startup-directory"></a>

### Unauthorized modification of system startup directory

A write operation may change existing data or behavior without authorization.

This scenario concerns System Startup Directory. The related scenario “Unauthorized modification of access control configuration” concerns Access Control Configuration.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = system_startup</code><br><code>attributes.representation = directory</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1037.005</code> → <code>D3FEND:SystemStartupDirectory</code> (link / E072#222). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-user-account"></a>

### Unauthorized modification of user account

A write operation may change existing data or behavior without authorization.

This scenario concerns User Account. The related scenario “Unauthorized modification of domain user account” concerns Domain User Account.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Identity records](stencils-data-store.md#s-data-storage-identity-records) | <code>attributes.account_type = user</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1098</code> → <code>D3FEND:UserAccount</code> (link / E072#306). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1531</code> → <code>D3FEND:UserAccount</code> (link / E072#460). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-user-init-configuration-file"></a>

### Unauthorized modification of user init configuration file

A write operation may change existing data or behavior without authorization.

This scenario concerns User Init Configuration File. The related scenario “Unauthorized modification of application configuration file” concerns Application Configuration File.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = user_init_configuration</code><br><code>attributes.representation = file</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1546.004</code> → <code>D3FEND:UserInitConfigurationFile</code> (link / E072#481). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1564.002</code> → <code>D3FEND:UserInitConfigurationFile</code> (link / E072#600). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-user-init-script"></a>

### Unauthorized modification of user init script

A write operation may change existing data or behavior without authorization.

This scenario concerns User Init Script. The related scenario “Unauthorized modification of network init script file resource” concerns Network Init Script File Resource.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.script_context = user_init</code><br><code>attributes.stored_content = script</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1037.001</code> → <code>D3FEND:UserInitScript</code> (link / E072#218). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1037.002</code> → <code>D3FEND:UserInitScript</code> (link / E072#219). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-user-logon-init-resource"></a>

### Unauthorized modification of user logon init resource

A write operation may change existing data or behavior without authorization.

This scenario concerns User Logon Init Resource. The related scenario “Unauthorized modification of user init configuration file” concerns User Init Configuration File.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = user_logon_init_resource</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1547.015</code> → <code>D3FEND:UserLogonInitResource</code> (link / E072#521). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-modification-of-windows-registry"></a>

### Unauthorized modification of windows registry

A write operation may change existing data or behavior without authorization.

This scenario concerns Windows Registry. The related scenario “Unauthorized modification of access control configuration” concerns Access Control Configuration.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.backend = windows_registry</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = write</code> |

**Evidence**

- <code>ATTACK:T1112</code> → <code>D3FEND:WindowsRegistry</code> (link / E072#324). the named storage operation lacks authorization on this exact read or write path

## Unchecked measurements

<a id="unvalidated-sensor-measurement-sensing"></a>

### Unvalidated sensor measurement · Sensing

A control decision may use an implausible sensor value.

Compare with Interference with sensor input · Sensing. A disturbed physical input may produce misleading measurements.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Sensing](stencils-process.md#p-sensors-and-actuators-sensing) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = UAV</code><br>graph.flow = [Sensor observation](stencils-data-flow.md#f-exchange-sensor-observation)<br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.plausibility_check = absent</code><br><code>graph.source_kind = EXTERNAL ENTITY</code><br>graph.source_role = [Measurement source](stencils-external-entity.md#e-measurement-source) |

**Evidence**

- <code>A38:HW-S/OS</code> → <code>A38:HW/Other Sensors</code> (definition). An external measurement enters onboard sensing without a plausibility check.

## Update image tampering

<a id="unverified-onboard-software-update-secure-over-the-air-update"></a>

### Unverified onboard software update · Secure Over-the-Air Update

A modified software or firmware image may be installed without adequate verification.

This scenario concerns Patch and Update Management. The related scenario “Unverified UAV firmware delivery · Computing” concerns Device includes support for firmware/software updates.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Secure Over-the-Air Update](stencils-process.md#p-command-and-data-handling-secure-over-the-air-update) | <code>attributes.image_verification = not_enforced</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Software update](stencils-data-flow.md#f-exchange-software-update)<br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.target_deployment = vehicle</code> |

**Evidence**

- <code>SPARTA:IA-0007.01</code> → <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code> (definition). The on-orbit update handler accepts images without verifying them.
- <code>SPARTA:IA-0007.01</code> → <code>SPARTA:SD-0.0_1.0_1.0_3.0</code> (definition). The on-orbit update handler accepts images without verifying them.
- <code>AERO:SV-SP-9</code> → <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code> (definition). software delivery integrity
- <code>ATTACK:T1195.002</code> → <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code> (definition). software delivery integrity

<a id="unverified-uav-firmware-delivery-computing"></a>

### Unverified UAV firmware delivery · Computing

A modified software or firmware image may be installed without adequate verification.

This scenario concerns Device includes support for firmware/software updates. The related scenario “Unverified onboard software update · Secure Over-the-Air Update” concerns Patch and Update Management.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Computing](stencils-process.md#p-computing) | <code>attributes.deployment = vehicle</code><br><code>attributes.image_verification = not_enforced</code><br><code>attributes.platform = UAV</code><br><code>attributes.update_support = present</code><br>graph.flow = [Software update](stencils-data-flow.md#f-exchange-software-update)<br><code>graph.flow_attrs.platform = UAV</code> |

**Evidence**

- <code>A38:SW-SCA</code> → <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code> (definition). An onboard update-capable processor receives unverified software through the software delivery path.
- <code>A38:SW-SCA</code> → <code>SPARTA:SD-0.0_1.0_1.0_3.0</code> (definition). An onboard update-capable processor receives unverified software through the software delivery path.
- <code>A38:SW-SCA</code> → <code>EMB3D:PID-27</code> (definition). An onboard update-capable processor receives unverified software through the software delivery path.
