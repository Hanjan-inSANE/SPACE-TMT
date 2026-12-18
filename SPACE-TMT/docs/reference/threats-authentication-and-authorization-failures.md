# Authentication and authorization failures

[Index](README.md) · [Executable rules](../../web/kb/threat_catalog.json) · [Predicate semantics](../METHODOLOGY.md)

## Cross-tenant access

<a id="excessive-partner-scheduling-access-scheduling-api-access"></a>

### Excessive partner scheduling access · Scheduling API Access

A customer may act on resources assigned to another tenant.

Compare with External remote service access · Session. An external session may retain access after entering a more restricted zone.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Scheduling API Access](stencils-process.md#p-ground-station-as-a-service-scheduling-api-access) | <code>attributes.platform = satellite</code><br><code>attributes.tenant_authorization = not_enforced</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.flow = [Scheduling request](stencils-data-flow.md#f-exchange-scheduling-request)<br><code>graph.flow_attrs.credential_scope = shared</code><br><code>graph.flow_attrs.platform = satellite</code><br>graph.source_role = [Partner service](stencils-external-entity.md#e-partner-service) |

**Evidence**

- <code>SPARTA:IA-0009</code> → <code>AEROGND:GF:Access Scheduling Interface/Scheduling API Access</code> (definition). A partner uses a shared API credential across the provider boundary without tenant-specific checks.

## Cross-zone credential reuse

<a id="credential-reuse-across-trust-zones-session"></a>

### Credential reuse across trust zones · Session

Credentials accepted across a trust boundary can extend access into another zone.

Compare with External remote service access · Session. An external session may retain access after entering a more restricted zone.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.credential_reuse = shared</code><br><code>attributes.platform = satellite</code><br><code>attributes.protocol = ssh</code><br><code>attributes.reauthentication = not_required</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code> |
| 2 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.credential_reuse = shared</code><br><code>attributes.platform = satellite</code><br><code>attributes.protocol = rdp</code><br><code>attributes.reauthentication = not_required</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code> |
| 3 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.access_scope = remote</code><br><code>attributes.credential_reuse = shared</code><br><code>attributes.platform = satellite</code><br><code>attributes.reauthentication = not_required</code><br><code>attributes.session_kind = login</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code> |

**Evidence**

- <code>SPARTA:LM-0007</code> → <code>D3FEND:SSHSession</code> (definition). A remotely authenticated session enters another trust domain under shared credentials.
- <code>SPARTA:LM-0007</code> → <code>D3FEND:RDPSession</code> (definition). A remotely authenticated session enters another trust domain under shared credentials.
- <code>SPARTA:LM-0007</code> → <code>D3FEND:RemoteLoginSession</code> (definition). A remotely authenticated session enters another trust domain under shared credentials.

## Excessive OS privileges

<a id="unrestricted-onboard-os-service-access-operating-system-services"></a>

### Unrestricted onboard OS service access · Operating system services

A connected user may invoke operating system services beyond their assigned permissions.

Compare with External remote service access · Session. An external session may retain access after entering a more restricted zone.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Operating system services](stencils-process.md#p-computing-operating-system-services) | <code>attributes.deployment = vehicle</code><br><code>attributes.platform = satellite</code><br><code>attributes.privilege_enforcement = absent</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.flow = [Session](stencils-data-flow.md#f-exchange-session)<br><code>graph.flow_attrs.access_scope = remote</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.flow_attrs.session_kind = terminal</code> |

**Evidence**

- <code>SPARTA:EX-0009.02</code> → <code>D3FEND:RemoteTerminalSession</code> (definition). The onboard operating system accepts a remote terminal session without enforcing privilege separation.
- <code>SPARTA:EX-0009.02</code> → <code>SPARTA:SD-0.0_1.0_1.0_14.0</code> (definition). The onboard operating system accepts a remote terminal session without enforcing privilege separation.

## External session abuse

<a id="external-remote-service-access-session"></a>

### External remote service access · Session

An external session may retain access after entering a more restricted zone.

Compare with Third-party remote access · Session. Shared credentials may extend remote access beyond a partner’s intended scope.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.exposure = external</code><br><code>attributes.protocol = ssh</code><br><code>attributes.reauthentication = not_required</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code> |
| 2 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.exposure = external</code><br><code>attributes.protocol = rdp</code><br><code>attributes.reauthentication = not_required</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code> |
| 3 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.access_scope = remote</code><br><code>attributes.exposure = external</code><br><code>attributes.reauthentication = not_required</code><br><code>attributes.session_kind = login</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code> |

**Evidence**

- <code>ATTACK:T1133</code> → <code>D3FEND:SSHSession</code> (definition). An external remote session enters a controlled access zone without renewed verification.
- <code>ATTACK:T0886</code> → <code>D3FEND:SSHSession</code> (definition). An external remote session enters a controlled access zone without renewed verification.
- <code>ESTM:EST000038</code> → <code>D3FEND:SSHSession</code> (definition). An external remote session enters a controlled access zone without renewed verification.
- <code>ATTACK:T1133</code> → <code>D3FEND:RDPSession</code> (definition). An external remote session enters a controlled access zone without renewed verification.
- <code>ATTACK:T0886</code> → <code>D3FEND:RDPSession</code> (definition). An external remote session enters a controlled access zone without renewed verification.
- <code>ESTM:EST000038</code> → <code>D3FEND:RDPSession</code> (definition). An external remote session enters a controlled access zone without renewed verification.
- <code>ATTACK:T1133</code> → <code>D3FEND:RemoteLoginSession</code> (definition). An external remote session enters a controlled access zone without renewed verification.
- <code>ATTACK:T0886</code> → <code>D3FEND:RemoteLoginSession</code> (definition). An external remote session enters a controlled access zone without renewed verification.
- <code>ESTM:EST000038</code> → <code>D3FEND:RemoteLoginSession</code> (definition). An external remote session enters a controlled access zone without renewed verification.

## Missing command authorization

<a id="unauthorized-command-acceptance"></a>

### Unauthorized command acceptance

An identified sender may issue a command beyond its assigned privileges.

Compare with Unauthorized change to accepted command count · Command acceptance. An unchecked management request may change the accepted command count.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Command acceptance](stencils-process.md#p-command-and-data-handling-receiving-commands) | <code>attributes.command_authorization = not_enforced</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.flow_attrs.source_authentication = present</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |
| 2 | target · [Command and data handling](stencils-process.md#p-command-and-data-handling) | <code>attributes.command_authorization = not_enforced</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code><br><code>graph.flow_attrs.source_authentication = present</code><br><code>graph.source_deployment = ground</code><br><code>graph.target_deployment = vehicle</code> |

**Evidence**

- <code>SPARTA:IA-0007.02</code> → <code>D3FEND:WirelessCommand</code> (definition). A recognized ground origin does not authorize every command.
- <code>SPARTA:IA-0007.02</code> → <code>SPARTA:SD-0.0_2.0_7.0_4.0</code> (definition). A recognized ground origin does not authorize every command.
- <code>SPARTA:IA-0007.02</code> → <code>SPARTA:SD-0.0_1.0_1.0</code> (definition). A recognized ground origin does not authorize every command.

## Missing operation authorization

<a id="unchecked-operation"></a>

### Operation without authorization

A caller may perform the modeled operation without a permission check. No caller identity, data sensitivity or successful use is inferred.

Command acceptance concerns command authority at the receiver. This finding concerns the permission check on the particular exchange.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.release_authorization = not_enforced</code><br><code>graph.boundary = True</code><br><code>graph.crossing = out</code><br><code>graph.source_kind = PROCESS</code><br><code>graph.target_kind = EXTERNAL ENTITY</code> |
| 2 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = abort</code><br><code>graph.target_kind = PROCESS</code> |
| 3 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = change_control_program</code><br><code>graph.target_kind = PROCESS</code> |
| 4 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = change_data</code><br><code>graph.target_kind = PROCESS</code> |
| 5 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = control</code><br><code>graph.target_kind = PROCESS</code> |
| 6 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = create_data</code><br><code>graph.target_kind = PROCESS</code> |
| 7 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = create_new_control_program</code><br><code>graph.target_kind = PROCESS</code> |
| 8 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = delete_control_program</code><br><code>graph.target_kind = PROCESS</code> |
| 9 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = delete_data</code><br><code>graph.target_kind = PROCESS</code> |
| 10 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = download_control_program</code><br><code>graph.target_kind = PROCESS</code> |
| 11 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = modify_control_program</code><br><code>graph.target_kind = PROCESS</code> |
| 12 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = modify_device_configuration</code><br><code>graph.target_kind = PROCESS</code> |
| 13 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = modify_device_operating_mode</code><br><code>graph.target_kind = PROCESS</code> |
| 14 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = pause</code><br><code>graph.target_kind = PROCESS</code> |
| 15 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = read</code><br><code>graph.target_kind = PROCESS</code> |
| 16 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = read_device_configuration</code><br><code>graph.target_kind = PROCESS</code> |
| 17 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = read_file</code><br><code>graph.target_kind = PROCESS</code> |
| 18 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = read_time</code><br><code>graph.target_kind = PROCESS</code> |
| 19 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = read_value</code><br><code>graph.target_kind = PROCESS</code> |
| 20 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = run</code><br><code>graph.target_kind = PROCESS</code> |
| 21 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = set_time</code><br><code>graph.target_kind = PROCESS</code> |
| 22 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = stop</code><br><code>graph.target_kind = PROCESS</code> |
| 23 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.authorization = not_enforced</code><br><code>attributes.industrial_operation = write</code><br><code>graph.target_kind = PROCESS</code> |
| 24 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.authorization = not_enforced</code><br><code>attributes.operation = create</code><br><code>graph.target_kind = PROCESS</code> |
| 25 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.authorization = not_enforced</code><br><code>attributes.operation = delete</code><br><code>graph.target_kind = PROCESS</code> |
| 26 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.authorization = not_enforced</code><br><code>attributes.operation = read_value</code><br><code>graph.target_kind = PROCESS</code> |
| 27 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.authorization = not_enforced</code><br><code>attributes.operation = restart</code><br><code>graph.target_kind = PROCESS</code> |
| 28 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.authorization = not_enforced</code><br><code>attributes.operation = restore</code><br><code>graph.target_kind = PROCESS</code> |
| 29 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.authorization = not_enforced</code><br><code>attributes.operation = schedule</code><br><code>graph.target_kind = PROCESS</code> |
| 30 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.authorization = not_enforced</code><br><code>attributes.operation = set_value</code><br><code>graph.target_kind = PROCESS</code> |
| 31 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.authorization = not_enforced</code><br><code>attributes.operation = shutdown</code><br><code>graph.target_kind = PROCESS</code> |
| 32 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.authorization = not_enforced</code><br><code>attributes.operation = stop</code><br><code>graph.target_kind = PROCESS</code> |
| 33 | flow · [Store access](stencils-data-flow.md#f-exchange-store-access) | <code>attributes.authorization = not_enforced</code><br><code>attributes.operation = append</code><br><code>graph.source_kind = PROCESS</code><br><code>graph.target_kind = DATA STORE</code> |
| 34 | flow · [Store access](stencils-data-flow.md#f-exchange-store-access) | <code>attributes.authorization = not_enforced</code><br><code>attributes.operation = create</code><br><code>graph.source_kind = PROCESS</code><br><code>graph.target_kind = DATA STORE</code> |
| 35 | flow · [Store access](stencils-data-flow.md#f-exchange-store-access) | <code>attributes.authorization = not_enforced</code><br><code>attributes.operation = delete</code><br><code>graph.source_kind = PROCESS</code><br><code>graph.target_kind = DATA STORE</code> |
| 36 | flow · [Store access](stencils-data-flow.md#f-exchange-store-access) | <code>attributes.authorization = not_enforced</code><br><code>attributes.operation = enumerate</code><br><code>graph.source_kind = DATA STORE</code><br><code>graph.target_kind = PROCESS</code> |
| 37 | flow · [Store access](stencils-data-flow.md#f-exchange-store-access) | <code>attributes.authorization = not_enforced</code><br><code>attributes.operation = export</code><br><code>graph.source_kind = DATA STORE</code><br><code>graph.target_kind = PROCESS</code> |
| 38 | flow · [Store access](stencils-data-flow.md#f-exchange-store-access) | <code>attributes.authorization = not_enforced</code><br><code>attributes.operation = read</code><br><code>graph.source_kind = DATA STORE</code><br><code>graph.target_kind = PROCESS</code> |
| 39 | flow · [Store access](stencils-data-flow.md#f-exchange-store-access) | <code>attributes.authorization = not_enforced</code><br><code>attributes.operation = write</code><br><code>graph.source_kind = PROCESS</code><br><code>graph.target_kind = DATA STORE</code> |

**Evidence**

- <code>CAPEC:CAPEC-180</code> → <code>D3FEND:DigitalMessage</code> (definition). The model explicitly marks an operation as lacking authorization. This is a project interpretation of the access-control pattern using the missing check described by CWE-862.

## Partner access abuse

<a id="third-party-remote-access-session"></a>

### Third-party remote access · Session

Shared credentials may extend remote access beyond a partner’s intended scope.

Compare with External remote service access · Session. An external session may retain access after entering a more restricted zone.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.credential_reuse = shared</code><br><code>attributes.exposure = external</code><br><code>attributes.protocol = ssh</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.source_role = [Partner service](stencils-external-entity.md#e-partner-service) |
| 2 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.credential_reuse = shared</code><br><code>attributes.exposure = external</code><br><code>attributes.protocol = rdp</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.source_role = [Partner service](stencils-external-entity.md#e-partner-service) |
| 3 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.access_scope = remote</code><br><code>attributes.credential_reuse = shared</code><br><code>attributes.exposure = external</code><br><code>attributes.session_kind = login</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code><br>graph.source_role = [Partner service](stencils-external-entity.md#e-partner-service) |

**Evidence**

- <code>ATTACK:T1199</code> → <code>D3FEND:SSHSession</code> (definition). A partner initiates a shared-account session into a separate trust domain.
- <code>ATTACK:T1199</code> → <code>D3FEND:RDPSession</code> (definition). A partner initiates a shared-account session into a separate trust domain.
- <code>ATTACK:T1199</code> → <code>D3FEND:RemoteLoginSession</code> (definition). A partner initiates a shared-account session into a separate trust domain.

## Password spraying

<a id="password-spraying"></a>

### Password Spraying

A small set of passwords may be tried across many accounts without effective limits.

Compare with Password Guessing. Repeated password attempts against one account may succeed when attempts are unlimited.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Authentication](stencils-process.md#p-shared-authentication) | <code>attributes.account_count = multiple</code><br><code>attributes.attempt_limiting = disabled</code><br>graph.flow = [Authentication request](stencils-data-flow.md#f-exchange-authentication-request)<br><code>graph.flow_attrs.credential_type = password</code> |

**Evidence**

- <code>ATTACK:T1110.003</code> → <code>D3FEND:Password</code> (link / E072#320). password-bearing authentication requests with unrestricted attempts

## Reduced recovery checks

<a id="reduced-checks-during-recovery-safe-mode"></a>

### Reduced checks during recovery · Safe Mode

A command rejected in normal operation may be accepted during recovery.

Compare with Credential reuse across trust zones · Session. Credentials accepted across a trust boundary can extend access into another zone.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Safe Mode](stencils-process.md#p-command-and-data-handling-safe-mode) | <code>attributes.contingency_checks = reduced</code><br><code>attributes.platform = satellite</code><br>graph.flow = [Control command](stencils-data-flow.md#f-exchange-command)<br><code>graph.flow_attrs.path = uplink</code><br><code>graph.flow_attrs.platform = satellite</code> |

**Evidence**

- <code>SPARTA:DE-0005</code> → <code>D3FEND:WirelessCommand</code> (definition). The recovery handler accepts contingency commands with checks relaxed relative to nominal mode.
- <code>SPARTA:DE-0005</code> → <code>SPARTA:SD-0.0_1.0_1.0_7.0_6.0</code> (definition). The recovery handler accepts contingency commands with checks relaxed relative to nominal mode.

## Remote login abuse

<a id="unrestricted-remote-login-session"></a>

### Unrestricted remote login · Session

A remote login may retain access without renewed verification.

Compare with External remote service access · Session. An external session may retain access after entering a more restricted zone.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.credential_reuse = shared</code><br><code>attributes.protocol = ssh</code><br><code>attributes.reauthentication = not_required</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code> |
| 2 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.credential_reuse = shared</code><br><code>attributes.protocol = rdp</code><br><code>attributes.reauthentication = not_required</code><br><code>graph.boundary = True</code><br><code>graph.crossing = in</code> |

**Evidence**

- <code>ATTACK:T1021.004</code> → <code>D3FEND:SSHSession</code> (definition). A remote login can cross access enforcement under a shared account.
- <code>ATTACK:T1021.001</code> → <code>D3FEND:RDPSession</code> (definition). A remote login can cross access enforcement under a shared account.

## Single-account password guessing

<a id="password-guessing"></a>

### Password Guessing

Repeated password attempts against one account may succeed when attempts are unlimited.

Compare with Password Spraying. A small set of passwords may be tried across many accounts without effective limits.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | target · [Authentication](stencils-process.md#p-shared-authentication) | <code>attributes.account_count = single</code><br><code>attributes.attempt_limiting = disabled</code><br>graph.flow = [Authentication request](stencils-data-flow.md#f-exchange-authentication-request)<br><code>graph.flow_attrs.credential_type = password</code> |

**Evidence**

- <code>ATTACK:T1110.001</code> → <code>D3FEND:Password</code> (link / E072#316). password-bearing authentication requests with unrestricted attempts
- <code>A38:NL-PB</code> → <code>D3FEND:Password</code> (definition). guessing a password on a UAV authentication path
