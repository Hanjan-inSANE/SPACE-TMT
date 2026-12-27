# Process stencils

[Index](README.md) · [Runtime definitions](../../web/kb/catalog.json)

<a id="p-shared-access-control"></a>

## Access enforcement

<code>P.shared.access_control</code> · Function level

Access decision and attempted operation → Allowed request or denial

Used within Access management, Launch Integration &amp; Operations, Mission Operations Center. The same function can be part of any of these systems.

This step allows or blocks the operation after a permission decision has been made.

**Parents** · [Access management](stencils-process.md#p-access-management), [Launch Integration &amp; Operations](stencils-process.md#p-launch-integration-operations), [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Launch Security Services/Access Control</code>, <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code>, <code>D3FEND:AccessMediator</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_9.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GF:Launch Security Services/Access Control</code>, <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code>, <code>D3FEND:AccessMediator</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_9.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GF:Launch Security Services/Access Control</code>, <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-access-management"></a>

## Access management

<code>P.access_management</code> · System level

Identity claims, credentials and policy → Verified identity and access decision

System process. Expand its internal functions when the diagram needs to show how it handles identity claims, credentials and policy.

Access management → Verified identity and access decision. Cryptographic processing → Protected data or verification result.

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:AccessMediator</code>, <code>D3FEND:AuthenticationService</code>, <code>D3FEND:AuthenticationServiceApplication</code>, <code>D3FEND:AuthorizationService</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:LocalAuthenticationService</code>, <code>D3FEND:LocalAuthorizationService</code>, <code>D3FEND:RemoteAuthenticationService</code>, <code>D3FEND:RemoteAuthorizationService</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_12.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_9.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-security-operations-center-active-defense-execution"></a>

## Active Defense Execution

<code>P.ground_security_operations_center.active_defense_execution</code> · Function level

Threat observations and response policy → Defensive actions and containment status

Used within Ground Security Operations Center.

Active Defense Execution → Defensive actions and containment status. Adversary Deception Techniques → Simulated responses and deception alerts.

**Parents** · [Ground Security Operations Center](stencils-process.md#p-ground-security-operations-center)

**Role sources** · <code>AEROGND:GF:Defensive Cyber Ops (DCO)/Active Defense Execution</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Defensive Cyber Ops (DCO)/Active Defense Execution</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Defensive Cyber Ops (DCO)/Active Defense Execution</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-sensors-and-actuators-actuation"></a>

## Actuator drive

<code>P.sensors_and_actuators.actuation</code> · Function level

Set point and device feedback → Drive signal and actuator status

Used within Attitude determination and control, Sensors and actuators. The same function can be part of any of these systems.

Use this when the interface carries wheel speeds, motor drive signals or magnetic torquer settings. Use Thrust actuation for valve commands and firing times.

**Parents** · [Attitude determination and control](stencils-process.md#p-attitude-determination-and-control), [Sensors and actuators](stencils-process.md#p-sensors-and-actuators)

**Role sources** · <code>A38:HW/Actuator</code>, <code>D3FEND:Actuator</code>, <code>D3FEND:OTActuator</code>, <code>SPARTA:SD-0.0_1.0_7.0_4.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_7.0_4.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_7.0_4.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_2.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_2.0_3.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:HW/Actuator</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:Actuator</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:OTActuator</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_7.0_4.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_7.0_4.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_7.0_4.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_2.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_2.0_3.0</code>

### Actuation purpose · Source classification

<code>actuation_purpose</code> · Purpose of the movement, such as attitude control

| Allowed value | Source records |
|---|---|
| <code>attitude</code> | <code>SPARTA:SD-0.0_1.0_7.0_4.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_7.0_4.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_2.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_2.0_3.0</code> |

### Actuator type · Source classification

<code>actuator_type</code> · Device that converts the command into motion or force

| Allowed value | Source records |
|---|---|
| <code>gimbal_mechanism</code> | <code>SPARTA:SD-0.0_1.0_7.0_4.0_3.0</code> |
| <code>magnetic_torquer</code> | <code>SPARTA:SD-0.0_1.0_9.0_2.0_2.0_3.0</code> |
| <code>momentum_wheel</code> | <code>SPARTA:SD-0.0_1.0_7.0_4.0_2.0</code> |
| <code>reaction_wheel</code> | <code>SPARTA:SD-0.0_1.0_7.0_4.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_2.0_1.0</code> |

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Sector · Source classification

<code>sector</code> · Operational sector of the component

| Allowed value | Source records |
|---|---|
| <code>ot</code> | <code>D3FEND:OTActuator</code> |

<a id="p-ground-security-operations-center-adversary-deception-techniques"></a>

## Adversary Deception Techniques

<code>P.ground_security_operations_center.adversary_deception_techniques</code> · Function level

Decoy configuration and interactions → Simulated responses and deception alerts

Used within Ground Security Operations Center.

Adversary Deception Techniques → Simulated responses and deception alerts. Active Defense Execution → Defensive actions and containment status.

**Parents** · [Ground Security Operations Center](stencils-process.md#p-ground-security-operations-center)

**Role sources** · <code>AEROGND:GF:Deception and Decoy Services/Adversary Deception Techniques</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Deception and Decoy Services/Adversary Deception Techniques</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Deception and Decoy Services/Adversary Deception Techniques</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-station-air-to-cable"></a>

## Air to Cable

<code>P.ground_station.air_to_cable</code> · Function level

Signal received over the air → Signal on a guided medium

Used within Ground Station.

Air to Cable → Signal on a guided medium. Antenna coupling → Signal coupled to or from the radio chain.

**Parents** · [Ground Station](stencils-process.md#p-ground-station)

**Role sources** · <code>AEROGND:GF:Signal Conditioning/Air to Cable (Antenna Interface)</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Signal Conditioning/Air to Cable (Antenna Interface)</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Signal Conditioning/Air to Cable (Antenna Interface)</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-station-amplification"></a>

## Amplification

<code>P.ground_station.amplification</code> · Function level

Low-level input signal → Higher-power copy of the signal

Used within Ground Station.

Amplification → Higher-power copy of the signal. Frequency Conversion → Signal shifted to another band.

**Parents** · [Ground Station](stencils-process.md#p-ground-station)

**Role sources** · <code>AEROGND:GF:Signal Conditioning/Amplification (LNA/HPA)</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Signal Conditioning/Amplification (LNA/HPA)</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Signal Conditioning/Amplification (LNA/HPA)</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-anomaly-detection-and-trend-analysis"></a>

## Anomaly Detection and Trend Analysis

<code>P.mission_operations_center.anomaly_detection_and_trend_analysis</code> · Function level

Telemetry history and expected behavior → Trends and anomalous observations

Used within Mission Operations Center.

Anomaly Detection and Trend Analysis → Trends and anomalous observations. Rate Checkers → Rate check result.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Engineering Operations/Anomaly Detection and Trend Analysis</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Engineering Operations/Anomaly Detection and Trend Analysis</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Engineering Operations/Anomaly Detection and Trend Analysis</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-communications-antenna-coupling"></a>

## Antenna coupling

<code>P.communications.antenna_coupling</code> · Function level

Radio signal at the antenna interface → Signal coupled to or from the radio chain

Used within Communications.

Antenna coupling → Signal coupled to or from the radio chain. Air to Cable → Signal on a guided medium.

**Parents** · [Communications](stencils-process.md#p-communications)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_15.0_1.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_1.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-station-antenna-position-feedback"></a>

## Antenna position feedback

<code>P.ground_station.antenna_position_feedback</code> · Function level

Measured antenna orientation → Pointing feedback to the tracking loop

Used within Ground Station.

Antenna position feedback → Pointing feedback to the tracking loop. Auto-tracking → Antenna tracking corrections.

**Parents** · [Ground Station](stencils-process.md#p-ground-station)

**Role sources** · <code>AEROGND:GF:Antenna Control &amp; Management/Actuators &amp; Sensors</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Antenna Control &amp; Management/Actuators &amp; Sensors</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Antenna Control &amp; Management/Actuators &amp; Sensors</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-station-anti-jamming-systems"></a>

## Anti-jamming Systems

<code>P.ground_station.anti_jamming_systems</code> · Function level

Signal affected by interference → Signal with reduced interference

Used within Ground Station.

Anti-jamming Systems → Signal with reduced interference. Beam Pattern Calibration → Beam correction parameters.

**Parents** · [Ground Station](stencils-process.md#p-ground-station)

**Role sources** · <code>AEROGND:GF:Ground Station Defenses/Anti-jamming Systems</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Ground Station Defenses/Anti-jamming Systems</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Ground Station Defenses/Anti-jamming Systems</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-station-as-a-service-api-credential-and-token-management"></a>

## API Credential and Token Management

<code>P.ground_station_as_a_service.api_credential_and_token_management</code> · Function level

API client identity and credential policy → Issued, rotated or revoked credentials

Used within Ground station service.

API Credential and Token Management → Issued, rotated or revoked credentials. Scheduling API Access → Authorized scheduling operation or denial.

**Parents** · [Ground station service](stencils-process.md#p-ground-station-as-a-service)

**Role sources** · <code>AEROGND:GF:Access &amp; Credential Management/API Credential and Token Management</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Access &amp; Credential Management/API Credential and Token Management</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Access &amp; Credential Management/API Credential and Token Management</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-computing-application-execution"></a>

## Application execution

<code>P.computing.application_execution</code> · Function level

Application input and runtime state → Application response and updated state

Used within Computing.

Application execution → Application response and updated state. Operating system services → Operating system responses and allocations.

**Parents** · [Computing](stencils-process.md#p-computing)

**Role sources** · <code>A38:4.2.2</code>, <code>D3FEND:Application</code>, <code>D3FEND:ApplicationInstaller</code>, <code>D3FEND:ApplicationProcess</code>, <code>D3FEND:ApplicationShim</code>, <code>D3FEND:BSDProcess</code>, <code>D3FEND:Browser</code>, <code>D3FEND:BrowserExtension</code>, <code>D3FEND:BuildTool</code>, <code>D3FEND:BusinessCommunicationPlatformClient</code>, <code>D3FEND:ChatroomClient</code>, <code>D3FEND:ChildProcess</code>, <code>D3FEND:ClientApplication</code>, <code>D3FEND:Cloud-basedDatabaseApplication</code>, <code>D3FEND:CodeAnalyzer</code>, <code>D3FEND:CodecApplication</code>, <code>D3FEND:CollaborativeSoftware</code>, <code>D3FEND:Compiler</code>, <code>D3FEND:ContainerBuildTool</code>, <code>D3FEND:ContainerOrchestrationSoftware</code>, <code>D3FEND:ContainerProcess</code>, <code>D3FEND:ContainerRuntime</code>, <code>D3FEND:CredentialManagementSystem</code>, <code>D3FEND:DatabaseApplication</code>, <code>D3FEND:DecoderApplication</code>, <code>D3FEND:DeveloperApplication</code>, <code>D3FEND:DigitalSignalProcessingApplication</code>, <code>D3FEND:DynamicAnalysisTool</code>, <code>D3FEND:EmbeddedDatabaseApplication</code>, <code>D3FEND:EncoderApplication</code>, <code>D3FEND:InstantMessagingClient</code>, <code>D3FEND:IntegrationTestExecutionTool</code>, <code>D3FEND:LinuxProcess</code>, <code>D3FEND:NetworkServiceApplicationProcess</code>, <code>D3FEND:NetworkTrafficAnalysisSoftware</code>, <code>D3FEND:OTEngineeringSoftware</code>, <code>D3FEND:OfficeApplication</code>, <code>D3FEND:OperatingSystemPackagingTool</code>, <code>D3FEND:ParentProcess</code>, <code>D3FEND:PasswordManager</code>, <code>D3FEND:Process</code>, <code>D3FEND:ScriptApplicationProcess</code>, <code>D3FEND:ServiceApplication</code>, <code>D3FEND:ServiceApplicationProcess</code>, <code>D3FEND:Software</code>, <code>D3FEND:Software-definedRadioWaveformApplication</code>, <code>D3FEND:SoftwareDeploymentTool</code>, <code>D3FEND:SoftwarePackagingTool</code>, <code>D3FEND:SourceCodeAnalyzerTool</code>, <code>D3FEND:StaticAnalysisTool</code>, <code>D3FEND:TestExecutionTool</code>, <code>D3FEND:UnitTestExecutionTool</code>, <code>D3FEND:UserApplication</code>, <code>D3FEND:UserProcess</code>, <code>D3FEND:UtilitySoftware</code>, <code>D3FEND:VehicleControlSoftware</code>, <code>D3FEND:VehicleSoftware</code>, <code>D3FEND:VersionControlTool</code>, <code>D3FEND:VirtualizationSoftware</code>, <code>D3FEND:WebApplication</code>, <code>D3FEND:WebServerApplication</code>, <code>D3FEND:WindowsProcess</code>, <code>D3FEND:iOSProcess</code>, <code>D3FEND:macOSProcess</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:4.2.2</code>, <code>A38:SW-BO</code>, <code>AEROGND:GA:Ground Station</code>, <code>ATTACK:T0819</code>, <code>ATTACK:T1190</code>, <code>CWE:CWE-20</code>, <code>D3FEND:Application</code>, <code>D3FEND:ApplicationInstaller</code>, <code>D3FEND:ApplicationProcess</code>, <code>D3FEND:ApplicationShim</code>, <code>D3FEND:BSDProcess</code>, <code>D3FEND:Browser</code>, <code>D3FEND:BrowserExtension</code>, <code>D3FEND:BuildTool</code>, <code>D3FEND:BusinessCommunicationPlatformClient</code>, <code>D3FEND:ChatroomClient</code>, <code>D3FEND:ChildProcess</code>, <code>D3FEND:ClientApplication</code>, <code>D3FEND:Cloud-basedDatabaseApplication</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:CodeAnalyzer</code>, <code>D3FEND:CodecApplication</code>, <code>D3FEND:CollaborativeSoftware</code>, <code>D3FEND:Compiler</code>, <code>D3FEND:ContainerBuildTool</code>, <code>D3FEND:ContainerOrchestrationSoftware</code>, <code>D3FEND:ContainerProcess</code>, <code>D3FEND:ContainerRuntime</code>, <code>D3FEND:CredentialManagementSystem</code>, <code>D3FEND:DatabaseApplication</code>, <code>D3FEND:DecoderApplication</code>, <code>D3FEND:DeveloperApplication</code>, <code>D3FEND:DigitalSignalProcessingApplication</code>, <code>D3FEND:DynamicAnalysisTool</code>, <code>D3FEND:EmbeddedDatabaseApplication</code>, <code>D3FEND:EncoderApplication</code>, <code>D3FEND:InstantMessagingClient</code>, <code>D3FEND:IntegrationTestExecutionTool</code>, <code>D3FEND:LinuxProcess</code>, <code>D3FEND:NetworkServiceApplicationProcess</code>, <code>D3FEND:NetworkTrafficAnalysisSoftware</code>, <code>D3FEND:OTEngineeringSoftware</code>, <code>D3FEND:OfficeApplication</code>, <code>D3FEND:OperatingSystemPackagingTool</code>, <code>D3FEND:ParentProcess</code>, <code>D3FEND:PasswordManager</code>, <code>D3FEND:Process</code>, <code>D3FEND:ScriptApplicationProcess</code>, <code>D3FEND:ServiceApplication</code>, <code>D3FEND:ServiceApplicationProcess</code>, <code>D3FEND:Software</code>, <code>D3FEND:Software-definedRadioWaveformApplication</code>, <code>D3FEND:SoftwareDeploymentTool</code>, <code>D3FEND:SoftwarePackagingTool</code>, <code>D3FEND:SourceCodeAnalyzerTool</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:StaticAnalysisTool</code>, <code>D3FEND:TestExecutionTool</code>, <code>D3FEND:UnitTestExecutionTool</code>, <code>D3FEND:User</code>, <code>D3FEND:UserApplication</code>, <code>D3FEND:UserProcess</code>, <code>D3FEND:UtilitySoftware</code>, <code>D3FEND:VehicleControlSoftware</code>, <code>D3FEND:VehicleSoftware</code>, <code>D3FEND:VersionControlTool</code>, <code>D3FEND:VirtualizationSoftware</code>, <code>D3FEND:WebApplication</code>, <code>D3FEND:WebServerApplication</code>, <code>D3FEND:WindowsProcess</code>, <code>D3FEND:iOSProcess</code>, <code>D3FEND:macOSProcess</code>, <code>SPARTA:SD-0.0</code>

### Analysis mode · Source classification

<code>analysis_mode</code> · How observations are analyzed

| Allowed value | Source records |
|---|---|
| <code>dynamic</code> | <code>D3FEND:DynamicAnalysisTool</code> |
| <code>static</code> | <code>D3FEND:StaticAnalysisTool</code> |

### Application domain · Source classification

<code>application_domain</code> · Operational area served by the application

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>D3FEND:VehicleSoftware</code> |

### Application interface · Source classification

<code>application_interface</code> · How callers interact with the application

| Allowed value | Source records |
|---|---|
| <code>web</code> | <code>D3FEND:WebApplication</code> |

### Application kind · Source classification

<code>application_kind</code> · Type of application running here

| Allowed value | Source records |
|---|---|
| <code>analysis_tool</code> | <code>D3FEND:DynamicAnalysisTool</code>, <code>D3FEND:StaticAnalysisTool</code> |
| <code>application_installer</code> | <code>D3FEND:ApplicationInstaller</code> |
| <code>application_shim</code> | <code>D3FEND:ApplicationShim</code> |
| <code>browser</code> | <code>D3FEND:Browser</code> |
| <code>browser_extension</code> | <code>D3FEND:BrowserExtension</code> |
| <code>build_tool</code> | <code>D3FEND:BuildTool</code> |
| <code>business_communication_platform_client</code> | <code>D3FEND:BusinessCommunicationPlatformClient</code> |
| <code>chatroom_client</code> | <code>D3FEND:ChatroomClient</code> |
| <code>code_analyzer</code> | <code>D3FEND:CodeAnalyzer</code> |
| <code>codec_application</code> | <code>D3FEND:CodecApplication</code> |
| <code>collaborative_software</code> | <code>D3FEND:CollaborativeSoftware</code> |
| <code>compiler</code> | <code>D3FEND:Compiler</code> |
| <code>container_build_tool</code> | <code>D3FEND:ContainerBuildTool</code> |
| <code>container_orchestration_software</code> | <code>D3FEND:ContainerOrchestrationSoftware</code> |
| <code>container_runtime</code> | <code>D3FEND:ContainerRuntime</code> |
| <code>credential_management_system</code> | <code>D3FEND:CredentialManagementSystem</code> |
| <code>database_application</code> | <code>D3FEND:Cloud-basedDatabaseApplication</code>, <code>D3FEND:DatabaseApplication</code>, <code>D3FEND:EmbeddedDatabaseApplication</code> |
| <code>decoder_application</code> | <code>D3FEND:DecoderApplication</code> |
| <code>digital_signal_processing_application</code> | <code>D3FEND:DigitalSignalProcessingApplication</code> |
| <code>encoder_application</code> | <code>D3FEND:EncoderApplication</code> |
| <code>instant_messaging_client</code> | <code>D3FEND:InstantMessagingClient</code> |
| <code>network_traffic_analysis_software</code> | <code>D3FEND:NetworkTrafficAnalysisSoftware</code> |
| <code>office_application</code> | <code>D3FEND:OfficeApplication</code> |
| <code>operating_system_packaging_tool</code> | <code>D3FEND:OperatingSystemPackagingTool</code> |
| <code>ot_engineering_software</code> | <code>D3FEND:OTEngineeringSoftware</code> |
| <code>password_manager</code> | <code>D3FEND:PasswordManager</code> |
| <code>software_deployment_tool</code> | <code>D3FEND:SoftwareDeploymentTool</code> |
| <code>software_packaging_tool</code> | <code>D3FEND:SoftwarePackagingTool</code> |
| <code>source_code_analyzer_tool</code> | <code>D3FEND:SourceCodeAnalyzerTool</code> |
| <code>test_execution_tool</code> | <code>D3FEND:IntegrationTestExecutionTool</code>, <code>D3FEND:TestExecutionTool</code>, <code>D3FEND:UnitTestExecutionTool</code> |
| <code>utility_software</code> | <code>D3FEND:UtilitySoftware</code> |
| <code>vehicle_control_software</code> | <code>D3FEND:VehicleControlSoftware</code> |
| <code>version_control_tool</code> | <code>D3FEND:VersionControlTool</code> |
| <code>virtualization_software</code> | <code>D3FEND:VirtualizationSoftware</code> |
| <code>waveform_processing</code> | <code>D3FEND:Software-definedRadioWaveformApplication</code> |
| <code>web_server_application</code> | <code>D3FEND:WebServerApplication</code> |

### Bounds checking · Source classification

<code>bounds_checking</code> · Whether memory or input bounds are checked

| Allowed value | Source records |
|---|---|
| <code>enforced</code> | <code>A38:SW-BO</code> |
| <code>not_enforced</code> | <code>A38:SW-BO</code> |

### Database hosting · Source classification

<code>database_hosting</code> · Whether the component hosts a database

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:Cloud-basedDatabaseApplication</code> |
| <code>embedded</code> | <code>D3FEND:EmbeddedDatabaseApplication</code> |

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Execution format · Source classification

<code>execution_format</code> · Form in which instructions run

| Allowed value | Source records |
|---|---|
| <code>script</code> | <code>D3FEND:ScriptApplicationProcess</code> |

### Execution identity · Source classification

<code>execution_identity</code> · Identity under which code executes

| Allowed value | Source records |
|---|---|
| <code>user</code> | <code>D3FEND:UserApplication</code>, <code>D3FEND:UserProcess</code> |

### Execution role · Source classification

<code>execution_role</code> · Responsibility of this runtime component

| Allowed value | Source records |
|---|---|
| <code>application</code> | <code>D3FEND:ApplicationProcess</code> |
| <code>client</code> | <code>D3FEND:ClientApplication</code> |
| <code>service</code> | <code>D3FEND:NetworkServiceApplicationProcess</code>, <code>D3FEND:ServiceApplication</code>, <code>D3FEND:ServiceApplicationProcess</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>A38:SW-BO</code>, <code>ATTACK:T0819</code>, <code>ATTACK:T1190</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>A38:SW-BO</code>, <code>ATTACK:T0819</code>, <code>ATTACK:T1190</code>, <code>CWE:CWE-20</code> |

### Intended user · Source classification

<code>intended_user</code> · Person or service expected to use the interface

| Allowed value | Source records |
|---|---|
| <code>developer</code> | <code>D3FEND:DeveloperApplication</code> |

### Isolation · Source classification

<code>isolation</code> · Separation provided between execution environments

| Allowed value | Source records |
|---|---|
| <code>container</code> | <code>D3FEND:ContainerProcess</code> |

### Network service · Source classification

<code>network_service</code> · Network capability provided

| Allowed value | Source records |
|---|---|
| <code>present</code> | <code>D3FEND:NetworkServiceApplicationProcess</code> |

### Os family · Source classification

<code>os_family</code> · Operating system family in use

| Allowed value | Source records |
|---|---|
| <code>bsd</code> | <code>D3FEND:BSDProcess</code> |
| <code>ios</code> | <code>D3FEND:iOSProcess</code> |
| <code>linux</code> | <code>D3FEND:LinuxProcess</code> |
| <code>macos</code> | <code>D3FEND:macOSProcess</code> |
| <code>windows</code> | <code>D3FEND:WindowsProcess</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code>, <code>A38:4.2.2</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Process relation · Source classification

<code>process_relation</code> · Relationship between the participating processes

| Allowed value | Source records |
|---|---|
| <code>child</code> | <code>D3FEND:ChildProcess</code> |
| <code>parent</code> | <code>D3FEND:ParentProcess</code> |

### Test scope · Source classification

<code>test_scope</code> · Functions covered by the test

| Allowed value | Source records |
|---|---|
| <code>integration</code> | <code>D3FEND:IntegrationTestExecutionTool</code> |
| <code>unit</code> | <code>D3FEND:UnitTestExecutionTool</code> |

<a id="p-docking-approach-guidance"></a>

## Approach guidance

<code>P.docking.approach_guidance</code> · Function level

Relative motion and docking target → Approach trajectory and corrections

Used within Docking.

Guidance determines motion before contact. Capture and latching confirms mechanical engagement.

**Parents** · [Docking](stencils-process.md#p-docking)

**Role sources** · <code>SPARTA:SD-0.0_3.0_5.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_3.0_5.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-security-operations-center-asset-and-threat-telemetry-aggregation"></a>

## Asset and Threat Telemetry Aggregation

<code>P.ground_security_operations_center.asset_and_threat_telemetry_aggregation</code> · Function level

Asset observations and security events → Combined monitoring feed

Used within Ground Security Operations Center.

Asset and Threat Telemetry Aggregation → Combined monitoring feed. Threat Intelligence Correlation → Correlated security findings.

**Parents** · [Ground Security Operations Center](stencils-process.md#p-ground-security-operations-center)

**Role sources** · <code>AEROGND:GF:Mission Monitoring and Situational Awareness/Asset and Threat Telemetry Aggregation</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Mission Monitoring and Situational Awareness/Asset and Threat Telemetry Aggregation</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Mission Monitoring and Situational Awareness/Asset and Threat Telemetry Aggregation</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-computing-asset-inventory"></a>

## Asset inventory

<code>P.computing.asset_inventory</code> · Function level

Observed assets and identifiers → Inventory of known assets

Used within Computing.

Asset inventory → Inventory of known assets. Security event collection → Collected security events.

**Parents** · [Computing](stencils-process.md#p-computing)

**Role sources** · <code>D3FEND:AssetInventoryAgent</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:AssetInventoryAgent</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-asset-resource-modeling"></a>

## Asset Resource Modeling

<code>P.mission_operations_center.asset_resource_modeling</code> · Function level

Asset capabilities and constraints → Model of available resources

Used within Mission Operations Center.

Asset Resource Modeling → Model of available resources. Resource Estimation/Modeling and Allocation → Estimated needs and resource assignments.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Engineering Operations/Asset Resource Modeling</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Engineering Operations/Asset Resource Modeling</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Engineering Operations/Asset Resource Modeling</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-attitude-determination-and-control-attitude-control"></a>

## Attitude control

<code>P.attitude_determination_and_control.attitude_control</code> · Function level

Target attitude, estimated attitude and angular rate → Requested torque or other control demand

Used within Attitude determination and control.

Attitude determination estimates the current orientation. Control uses the error relative to a target to calculate the required torque. Actuator drive converts this demand into device commands.

**Parents** · [Attitude determination and control](stencils-process.md#p-attitude-determination-and-control)

**Role sources** · <code>SPARTA:SD-0.0_1.0_9.0_4.0_1.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_4.0_1.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-attitude-determination-and-control-attitude-determination"></a>

## Attitude determination

<code>P.attitude_determination_and_control.attitude_determination</code> · Function level

Attitude sensor observations and reference frame → Estimated orientation and angular rate

Used within Attitude determination and control.

Choose this for orientation in a reference frame. Position determination estimates spatial coordinates.

**Parents** · [Attitude determination and control](stencils-process.md#p-attitude-determination-and-control)

**Role sources** · <code>SPARTA:SD-0.0_1.0_9.0_2.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-attitude-determination-and-control"></a>

## Attitude determination and control

<code>P.attitude_determination_and_control</code> · System level

Vehicle observations and target orientation → Attitude estimate and control demands

System process. Expand its internal functions when the diagram needs to show how it handles vehicle observations and target orientation.

Use the system when the estimate and control loop are in scope together. Expand it to show where measurements become estimates, control demands and actuator settings.

**Role sources** · <code>SPARTA:SD-0.0_1.0_9.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:GNSSReceiver</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:EX-0012</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_7.0_4.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_7.0_4.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_9.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_2.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_2.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_4.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_4.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_4.0_3.0</code>

### Command parameter update · Modeling choice

<code>command_parameter_update</code> · Whether a command can change operating parameters

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>SPARTA:EX-0012</code> |
| <code>enabled</code> | <code>SPARTA:EX-0012</code> |

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### File parameter update · Modeling choice

<code>file_parameter_update</code> · Whether a file can change operating parameters

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>SPARTA:EX-0012</code> |
| <code>enabled</code> | <code>SPARTA:EX-0012</code> |

### Gnss receiver · Modeling choice

<code>gnss_receiver</code> · Whether satellite navigation signals are received

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>D3FEND:GNSSReceiver</code> |
| <code>present</code> | <code>D3FEND:GNSSReceiver</code> |

### Maintenance parameter update · Modeling choice

<code>maintenance_parameter_update</code> · Whether servicing can change operating parameters

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>SPARTA:EX-0012</code> |
| <code>enabled</code> | <code>SPARTA:EX-0012</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-audit-logging-centralized-log-management"></a>

## Audit Logging & Centralized Log Management

<code>P.mission_operations_center.audit_logging_centralized_log_management</code> · Function level

Audit events from multiple systems → Central audit records

Used within Mission Operations Center.

Audit Logging &amp; Centralized Log Management → Central audit records. Event Logging → Structured event record.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:MOC Security Services/Audit Logging &amp; Centralized Log Management</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:MOC Security Services/Audit Logging &amp; Centralized Log Management</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:MOC Security Services/Audit Logging &amp; Centralized Log Management</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-shared-authentication"></a>

## Authentication

<code>P.shared.authentication</code> · Function level

Claimed identity and proof → Verified identity or authentication failure

Used within Access management, Cryptographic processing. The same function can be part of any of these systems.

Authentication establishes identity. Authorization decides what that identity may do.

**Parents** · [Access management](stencils-process.md#p-access-management), [Cryptographic processing](stencils-process.md#p-cryptographic-processing)

**Role sources** · <code>D3FEND:AuthenticationService</code>, <code>D3FEND:AuthenticationServiceApplication</code>, <code>D3FEND:LocalAuthenticationService</code>, <code>D3FEND:RemoteAuthenticationService</code>, <code>SPARTA:SD-0.0_1.0_2.0_2.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>ATTACK:C0024</code>, <code>ATTACK:T1110.001</code>, <code>ATTACK:T1110.003</code>, <code>ATTACK:T1586.003</code>, <code>CAPEC:CAPEC-16</code>, <code>CAPEC:CAPEC-565</code>, <code>CWE:CWE-307</code>, <code>D3FEND:AuthenticationService</code>, <code>D3FEND:AuthenticationServiceApplication</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:LocalAuthenticationService</code>, <code>D3FEND:RemoteAuthenticationService</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>ESTM:EST000108</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_2.0_2.0</code>

### Access scope · Source classification

<code>access_scope</code> · Resources reachable through this access

| Allowed value | Source records |
|---|---|
| <code>local</code> | <code>D3FEND:LocalAuthenticationService</code> |
| <code>remote</code> | <code>D3FEND:RemoteAuthenticationService</code> |

### Account count · Modeling choice

<code>account_count</code> · Number of distinct accounts targeted by authentication attempts

| Allowed value | Source records |
|---|---|
| <code>multiple</code> | <code>ATTACK:C0024</code>, <code>ATTACK:T1110.001</code>, <code>ATTACK:T1110.003</code>, <code>ATTACK:T1586.003</code>, <code>CAPEC:CAPEC-16</code>, <code>CAPEC:CAPEC-565</code>, <code>ESTM:EST000108</code> |
| <code>single</code> | <code>ATTACK:C0024</code>, <code>ATTACK:T1110.001</code>, <code>ATTACK:T1110.003</code>, <code>ATTACK:T1586.003</code>, <code>CAPEC:CAPEC-16</code>, <code>CAPEC:CAPEC-565</code>, <code>ESTM:EST000108</code> |

### Attempt limiting · Modeling choice

<code>attempt_limiting</code> · Whether repeated authentication attempts are restricted

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>ATTACK:C0024</code>, <code>ATTACK:T1110.001</code>, <code>ATTACK:T1110.003</code>, <code>ATTACK:T1586.003</code>, <code>CAPEC:CAPEC-16</code>, <code>CAPEC:CAPEC-565</code>, <code>CWE:CWE-307</code>, <code>ESTM:EST000108</code> |
| <code>enabled</code> | <code>ATTACK:C0024</code>, <code>ATTACK:T1110.001</code>, <code>ATTACK:T1110.003</code>, <code>ATTACK:T1586.003</code>, <code>CAPEC:CAPEC-16</code>, <code>CAPEC:CAPEC-565</code>, <code>CWE:CWE-307</code>, <code>ESTM:EST000108</code> |

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Implementation · Source classification

<code>implementation</code> · Technology used to implement the role

| Allowed value | Source records |
|---|---|
| <code>application</code> | <code>D3FEND:AuthenticationServiceApplication</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-access-management-authorization"></a>

## Authorization

<code>P.access_management.authorization</code> · Function level

Verified principal, operation and policy → Permission decision

Used within Access management.

Authorization decides permission. Access enforcement applies that decision to an actual request.

**Parents** · [Access management](stencils-process.md#p-access-management)

**Role sources** · <code>D3FEND:AuthorizationService</code>, <code>D3FEND:LocalAuthorizationService</code>, <code>D3FEND:RemoteAuthorizationService</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:AuthorizationService</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:LocalAuthorizationService</code>, <code>D3FEND:RemoteAuthorizationService</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Access scope · Source classification

<code>access_scope</code> · Resources reachable through this access

| Allowed value | Source records |
|---|---|
| <code>local</code> | <code>D3FEND:LocalAuthorizationService</code> |
| <code>remote</code> | <code>D3FEND:RemoteAuthorizationService</code> |

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-station-auto-tracking"></a>

## Auto-tracking

<code>P.ground_station.auto_tracking</code> · Function level

Pointing error and target direction → Antenna tracking corrections

Used within Ground Station.

Auto-tracking → Antenna tracking corrections. Antenna position feedback → Pointing feedback to the tracking loop.

**Parents** · [Ground Station](stencils-process.md#p-ground-station)

**Role sources** · <code>AEROGND:GF:Antenna Control &amp; Management/Auto-tracking</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Antenna Control &amp; Management/Auto-tracking</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Antenna Control &amp; Management/Auto-tracking</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-shared-autonomous-command-processing"></a>

## Autonomous command processing

<code>P.shared.autonomous_command_processing</code> · Function level

Onboard state and autonomy rules → Locally generated commands

Used within Command and data handling.

Autonomous command processing → Locally generated commands. Command Execution → Requested state change and result.

**Parents** · [Command and data handling](stencils-process.md#p-command-and-data-handling)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_10.0</code>, <code>SPARTA:SD-0.0_2.0_7.0_5.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_10.0</code>, <code>SPARTA:SD-0.0_2.0_7.0_5.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-command-and-data-handling-autonomous-recovery"></a>

## Autonomous Recovery

<code>P.command_and_data_handling.autonomous_recovery</code> · Function level

Failure indication and recovery plan → Recovery action and resulting state

Used within Command and data handling.

Autonomous Recovery → Recovery action and resulting state. Redundancy Analysis → Availability and failover assessment.

**Parents** · [Command and data handling](stencils-process.md#p-command-and-data-handling)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_7.0_5.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_5.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-station-beam-pattern-calibration"></a>

## Beam Pattern Calibration

<code>P.ground_station.beam_pattern_calibration</code> · Function level

Measured antenna pattern and reference → Beam correction parameters

Used within Ground Station.

Beam Pattern Calibration → Beam correction parameters. Polarization Handling → Polarization-adjusted signal.

**Parents** · [Ground Station](stencils-process.md#p-ground-station)

**Role sources** · <code>AEROGND:GF:Antenna Control &amp; Management/Beam Pattern Calibration</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Antenna Control &amp; Management/Beam Pattern Calibration</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Antenna Control &amp; Management/Beam Pattern Calibration</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-computing-boot-loading"></a>

## Boot loading

<code>P.computing.boot_loading</code> · Function level

Boot configuration and image → Loaded executable and startup state

Used within Computing.

Boot loading → Loaded executable and startup state. Secure Boot and Firmware Verification → Boot authorization or rejection.

**Parents** · [Computing](stencils-process.md#p-computing)

**Role sources** · <code>D3FEND:BootLoader</code>, <code>D3FEND:First-stageBootLoader</code>, <code>D3FEND:Second-stageBootLoader</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:SW-SCA</code>, <code>AEROGND:GA:Ground Station</code>, <code>ATTACK:M1045</code>, <code>ATTACK:T1195.002</code>, <code>CWE:CWE-494</code>, <code>D3FEND:BootLoader</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:First-stageBootLoader</code>, <code>D3FEND:Second-stageBootLoader</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:EX-0010.04</code>, <code>SPARTA:IA-0007.01</code>, <code>SPARTA:SD-0.0</code>

### Boot stage · Source classification

<code>boot_stage</code> · Point in startup at which this component runs

| Allowed value | Source records |
|---|---|
| <code>first_stage_boot_loader</code> | <code>D3FEND:First-stageBootLoader</code> |
| <code>second_stage_boot_loader</code> | <code>D3FEND:Second-stageBootLoader</code> |

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Image verification · Source classification

<code>image_verification</code> · Whether the image is checked before use

| Allowed value | Source records |
|---|---|
| <code>enforced</code> | <code>A38:SW-SCA</code>, <code>ATTACK:M1045</code>, <code>ATTACK:T1195.002</code>, <code>CWE:CWE-494</code>, <code>SPARTA:EX-0010.04</code>, <code>SPARTA:IA-0007.01</code> |
| <code>not_enforced</code> | <code>A38:SW-SCA</code>, <code>ATTACK:M1045</code>, <code>ATTACK:T1195.002</code>, <code>CWE:CWE-494</code>, <code>SPARTA:EX-0010.04</code>, <code>SPARTA:IA-0007.01</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-networking-bootstrapping-protocols"></a>

## Bootstrapping protocols

<code>P.networking.bootstrapping_protocols</code> · Function level

Initial connection parameters → Negotiated startup session

Used within Networking.

Bootstrapping protocols → Negotiated startup session. DHCP Service → IP lease and network options.

**Parents** · [Networking](stencils-process.md#p-networking)

**Role sources** · <code>AEROGND:GF:Management Network/Bootstrapping Protocols</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Management Network/Bootstrapping Protocols</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Management Network/Bootstrapping Protocols</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-docking-capture-and-latching"></a>

## Capture and latching

<code>P.docking.capture_and_latching</code> · Function level

Contact state and capture request → Latch commands and coupling status

Used within Docking.

Capture starts at contact. The approach trajectory is calculated before contact.

**Parents** · [Docking](stencils-process.md#p-docking)

**Role sources** · <code>SPARTA:SD-0.0_3.0_1.0</code>, <code>SPARTA:SD-0.0_3.0_10.0</code>, <code>SPARTA:SD-0.0_3.0_2.0</code>, <code>SPARTA:SD-0.0_3.0_3.0</code>, <code>SPARTA:SD-0.0_3.0_7.0</code>, <code>SPARTA:SD-0.0_3.0_8.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_3.0_1.0</code>, <code>SPARTA:SD-0.0_3.0_10.0</code>, <code>SPARTA:SD-0.0_3.0_2.0</code>, <code>SPARTA:SD-0.0_3.0_3.0</code>, <code>SPARTA:SD-0.0_3.0_7.0</code>, <code>SPARTA:SD-0.0_3.0_8.0</code>

### Capture stage · Source classification

<code>capture_stage</code> · Phase of the mechanical capture sequence

| Allowed value | Source records |
|---|---|
| <code>hard_docking</code> | <code>SPARTA:SD-0.0_3.0_8.0</code> |
| <code>mechanical_alignment</code> | <code>SPARTA:SD-0.0_3.0_2.0</code> |
| <code>soft_capture</code> | <code>SPARTA:SD-0.0_3.0_10.0</code> |

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Interface kind · Source classification

<code>interface_kind</code> · Purpose of the connection

| Allowed value | Source records |
|---|---|
| <code>docking_port</code> | <code>SPARTA:SD-0.0_3.0_1.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-command-telemetry-dictionary-management"></a>

## Command & Telemetry Dictionary Management

<code>P.mission_operations_center.command_telemetry_dictionary_management</code> · Function level

Command definitions and telemetry fields → Versioned encoding and decoding dictionary

Used within Mission Operations Center.

Command &amp; Telemetry Dictionary Management → Versioned encoding and decoding dictionary. Command History Logging and Playback → Searchable history and playback.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Command and Control/Command &amp; Telemetry Dictionary Management</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Command and Control/Command &amp; Telemetry Dictionary Management</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Command and Control/Command &amp; Telemetry Dictionary Management</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-command-and-data-handling-receiving-commands"></a>

## Command acceptance

<code>P.command_and_data_handling.receiving_commands</code> · Function level

Incoming command and validation policy → Accepted command or rejection

Used within Command and data handling, Payload. The same function can be part of any of these systems.

Command acceptance → Accepted command or rejection. Command Execution → Requested state change and result.

**Parents** · [Command and data handling](stencils-process.md#p-command-and-data-handling), [Payload](stencils-process.md#p-payload)

**Role sources** · <code>SPARTA:SD-0.0_2.0_7.0_4.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:NL-CJ</code>, <code>ATTACK:M0801</code>, <code>CWE:CWE-862</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:IA-0007.02</code>, <code>SPARTA:IA-0008.01</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_4.0</code>, <code>SPARTA:SD-0.0_2.0_7.0_4.0</code>

### Command authorization · Source classification

<code>command_authorization</code> · Whether permission to execute the command is verified

| Allowed value | Source records |
|---|---|
| <code>enforced</code> | <code>A38:NL-CJ</code>, <code>ATTACK:M0801</code>, <code>CWE:CWE-862</code>, <code>SPARTA:IA-0007.02</code>, <code>SPARTA:IA-0008.01</code> |
| <code>not_enforced</code> | <code>A38:NL-CJ</code>, <code>ATTACK:M0801</code>, <code>CWE:CWE-862</code>, <code>SPARTA:IA-0007.02</code>, <code>SPARTA:IA-0008.01</code> |

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-command-and-data-handling"></a>

## Command and data handling

<code>P.command_and_data_handling</code> · System level

Commands, observations and onboard data → Execution results and processed data

System process. Expand its internal functions when the diagram needs to show how it handles commands, observations and onboard data.

Command and data handling → Execution results and processed data. Computing → Computed results and runtime state.

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:NL-CJ</code>, <code>ATTACK:M0801</code>, <code>CWE:CWE-862</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:EX-0012</code>, <code>SPARTA:IA-0007.02</code>, <code>SPARTA:IA-0008.01</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_12.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_13.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_9.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_8.0</code>, <code>SPARTA:SD-0.0_2.0_7.0_4.0</code>, <code>SPARTA:SD-0.0_2.0_7.0_5.0</code>

### Command authorization · Source classification

<code>command_authorization</code> · Whether permission to execute the command is verified

| Allowed value | Source records |
|---|---|
| <code>enforced</code> | <code>A38:NL-CJ</code>, <code>ATTACK:M0801</code>, <code>CWE:CWE-862</code>, <code>SPARTA:IA-0007.02</code>, <code>SPARTA:IA-0008.01</code> |
| <code>not_enforced</code> | <code>A38:NL-CJ</code>, <code>ATTACK:M0801</code>, <code>CWE:CWE-862</code>, <code>SPARTA:IA-0007.02</code>, <code>SPARTA:IA-0008.01</code> |

### Command parameter update · Modeling choice

<code>command_parameter_update</code> · Whether a command can change operating parameters

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>SPARTA:EX-0012</code> |
| <code>enabled</code> | <code>SPARTA:EX-0012</code> |

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### File parameter update · Modeling choice

<code>file_parameter_update</code> · Whether a file can change operating parameters

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>SPARTA:EX-0012</code> |
| <code>enabled</code> | <code>SPARTA:EX-0012</code> |

### Maintenance parameter update · Modeling choice

<code>maintenance_parameter_update</code> · Whether servicing can change operating parameters

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>SPARTA:EX-0012</code> |
| <code>enabled</code> | <code>SPARTA:EX-0012</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-command-and-data-handling-command-execution"></a>

## Command Execution

<code>P.command_and_data_handling.command_execution</code> · Function level

Accepted command and execution context → Requested state change and result

Used within Command and data handling.

Command Execution → Requested state change and result. Autonomous command processing → Locally generated commands.

**Parents** · [Command and data handling](stencils-process.md#p-command-and-data-handling)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_4.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_4.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-command-history-logging-and-playback"></a>

## Command History Logging and Playback

<code>P.mission_operations_center.command_history_logging_and_playback</code> · Function level

Executed commands and timestamps → Searchable history and playback

Used within Mission Operations Center.

Command History Logging and Playback → Searchable history and playback. Command &amp; Telemetry Dictionary Management → Versioned encoding and decoding dictionary.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Command and Control/Command History Logging and Playback</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Command and Control/Command History Logging and Playback</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Command and Control/Command History Logging and Playback</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-command-sequencing"></a>

## Command Sequencing

<code>P.mission_operations_center.command_sequencing</code> · Function level

Requested operations and constraints → Ordered command sequence

Used within Mission Operations Center.

Command Sequencing → Ordered command sequence. Interactive commanding → Command ready for immediate transmission.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Command and Control/Command Sequencing</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Command and Control/Command Sequencing</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Command and Control/Command Sequencing</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-station-as-a-service-command-uplink-gateway"></a>

## Command Uplink Gateway

<code>P.ground_station_as_a_service.command_uplink_gateway</code> · Function level

Ground commands and link configuration → Commands prepared for uplink

Used within Ground station service.

Command Uplink Gateway → Commands prepared for uplink. Telemetry Downlink Gateway → Telemetry delivered to ground processing.

**Parents** · [Ground station service](stencils-process.md#p-ground-station-as-a-service)

**Role sources** · <code>AEROGND:GF:Command and Telemetry Gateways/Command Uplink Gateway</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Command and Telemetry Gateways/Command Uplink Gateway</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Command Uplink Gateway</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-communications"></a>

## Communications

<code>P.communications</code> · System level

Outbound messages and received signals → Transmitted signals and decoded messages

System process. Expand its internal functions when the diagram needs to show how it handles outbound messages and received signals.

Communications → Transmitted signals and decoded messages. Ground Station → Received data and uplink transmissions.

**Role sources** · <code>D3FEND:DialUpModem</code>, <code>D3FEND:Modem</code>, <code>D3FEND:OpticalModem</code>, <code>D3FEND:RadioModem</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0</code>, <code>SPARTA:SD-0.0_2.0_3.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:HW/ADS-B, Remote ID</code>, <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GF:Signal Conditioning/Software Defined Radios (SDRs)</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:DialUpModem</code>, <code>D3FEND:Modem</code>, <code>D3FEND:OpticalModem</code>, <code>D3FEND:RadioModem</code>, <code>D3FEND:Receiver</code>, <code>D3FEND:SatelliteTransponder</code>, <code>D3FEND:Software-definedRadio</code>, <code>D3FEND:Software-definedRadioComputer</code>, <code>D3FEND:Software-definedRadioConfiguration</code>, <code>D3FEND:Software-definedRadioDevice</code>, <code>D3FEND:Software-definedRadioWaveformApplication</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:Transceiver</code>, <code>D3FEND:Transmitter</code>, <code>D3FEND:Transponder</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0_2.0</code>, <code>SPARTA:SD-0.0_2.0_3.0</code>

### Access method · Source classification

<code>access_method</code> · How the resource is accessed

| Allowed value | Source records |
|---|---|
| <code>dial_up</code> | <code>D3FEND:DialUpModem</code> |

### Carrier · Modeling choice

<code>carrier</code> · Physical carrier used by the transceiver

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>D3FEND:RadioModem</code> |
| <code>optical</code> | <code>D3FEND:OpticalModem</code> |

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Modem · Source classification

<code>modem</code> · Whether signal modulation and demodulation are available

| Allowed value | Source records |
|---|---|
| <code>present</code> | <code>D3FEND:DialUpModem</code>, <code>D3FEND:Modem</code>, <code>D3FEND:OpticalModem</code>, <code>D3FEND:RadioModem</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-computing"></a>

## Computing

<code>P.computing</code> · System level

Program instructions and input data → Computed results and runtime state

System process. Expand its internal functions when the diagram needs to show how it handles program instructions and input data.

Computing → Computed results and runtime state. Networking → Traffic delivered across network interfaces.

**Role sources** · <code>A38:4.2.5</code>, <code>ATTACK:A0001</code>, <code>ATTACK:A0007</code>, <code>ATTACK:A0008</code>, <code>ATTACK:A0012</code>, <code>D3FEND:AircraftComputer</code>, <code>D3FEND:ArtifactServer</code>, <code>D3FEND:AudioInputDevice</code>, <code>D3FEND:AuthenticationServer</code>, <code>D3FEND:AutomotiveElectronicControlUnit</code>, <code>D3FEND:BarcodeScannerInputDevice</code>, <code>D3FEND:BusNetworkNode</code>, <code>D3FEND:CentralProcessingUnit</code>, <code>D3FEND:ClientComputer</code>, <code>D3FEND:ComputerNetworkNode</code>, <code>D3FEND:ComputerPlatform</code>, <code>D3FEND:ComputingServer</code>, <code>D3FEND:ControlServer</code>, <code>D3FEND:DHCPServer</code>, <code>D3FEND:DNSServer</code>, <code>D3FEND:DataArtifactServer</code>, <code>D3FEND:DatabaseServer</code>, <code>D3FEND:DesktopComputer</code>, <code>D3FEND:DisplayAdapter</code>, <code>D3FEND:EmbeddedComputer</code>, <code>D3FEND:FileServer</code>, <code>D3FEND:FingerPrintScannerInputDevice</code>, <code>D3FEND:GraphicsProcessingUnit</code>, <code>D3FEND:HardwareDevice</code>, <code>D3FEND:Host</code>, <code>D3FEND:IPPhone</code>, <code>D3FEND:ImageScannerInputDevice</code>, <code>D3FEND:InputDevice</code>, <code>D3FEND:KeyboardInputDevice</code>, <code>D3FEND:KioskComputer</code>, <code>D3FEND:LaptopComputer</code>, <code>D3FEND:LegacySystem</code>, <code>D3FEND:MailServer</code>, <code>D3FEND:MediaServer</code>, <code>D3FEND:MemoryManagementUnit</code>, <code>D3FEND:MemoryProtectionUnit</code>, <code>D3FEND:MobilePhone</code>, <code>D3FEND:MouseInputDevice</code>, <code>D3FEND:NetworkInterfaceCard</code>, <code>D3FEND:NetworkPrinter</code>, <code>D3FEND:NetworkTimeServer</code>, <code>D3FEND:OTEmbeddedComputer</code>, <code>D3FEND:OTEngineeringWorkstation</code>, <code>D3FEND:OperationsCenterComputer</code>, <code>D3FEND:OrchestrationController</code>, <code>D3FEND:OrchestrationServer</code>, <code>D3FEND:OrchestrationWorker</code>, <code>D3FEND:OutputDevice</code>, <code>D3FEND:PersonalComputer</code>, <code>D3FEND:PrintServer</code>, <code>D3FEND:Processor</code>, <code>D3FEND:RTSPServer</code>, <code>D3FEND:Server</code>, <code>D3FEND:SharedComputer</code>, <code>D3FEND:SoftwareArtifactServer</code>, <code>D3FEND:SpacecraftComputer</code>, <code>D3FEND:TFTPServer</code>, <code>D3FEND:TabletComputer</code>, <code>D3FEND:ThinClientComputer</code>, <code>D3FEND:VehicleComputer</code>, <code>D3FEND:VideoInputDevice</code>, <code>D3FEND:WebApplicationServer</code>, <code>D3FEND:WebServer</code>, <code>D3FEND:WriteProtectSwitch</code>, <code>D3FEND:ZeroClientComputer</code>, <code>EMB3D:PID-11</code>, <code>EMB3D:PID-12</code>, <code>EMB3D:PID-121</code>, <code>EMB3D:PID-122</code>, <code>EMB3D:PID-123</code>, <code>EMB3D:PID-124</code>, <code>EMB3D:PID-1241</code>, <code>EMB3D:PID-13</code>, <code>EMB3D:PID-14</code>, <code>EMB3D:PID-15</code>, <code>EMB3D:PID-21</code>, <code>EMB3D:PID-22</code>, <code>EMB3D:PID-23</code>, <code>EMB3D:PID-231</code>, <code>EMB3D:PID-232</code>, <code>EMB3D:PID-2321</code>, <code>EMB3D:PID-2322</code>, <code>EMB3D:PID-23221</code>, <code>EMB3D:PID-23222</code>, <code>EMB3D:PID-24</code>, <code>EMB3D:PID-241</code>, <code>EMB3D:PID-242</code>, <code>EMB3D:PID-25</code>, <code>EMB3D:PID-251</code>, <code>EMB3D:PID-252</code>, <code>EMB3D:PID-26</code>, <code>EMB3D:PID-27</code>, <code>EMB3D:PID-271</code>, <code>EMB3D:PID-272</code>, <code>EMB3D:PID-2721</code>, <code>EMB3D:PID-2722</code>, <code>EMB3D:PID-273</code>, <code>EMB3D:PID-274</code>, <code>EMB3D:PID-275</code>, <code>EMB3D:PID-28</code>, <code>EMB3D:PID-31</code>, <code>EMB3D:PID-311</code>, <code>EMB3D:PID-312</code>, <code>EMB3D:PID-3121</code>, <code>EMB3D:PID-3122</code>, <code>EMB3D:PID-32</code>, <code>EMB3D:PID-321</code>, <code>EMB3D:PID-322</code>, <code>EMB3D:PID-323</code>, <code>EMB3D:PID-3231</code>, <code>EMB3D:PID-3232</code>, <code>EMB3D:PID-324</code>, <code>EMB3D:PID-33</code>, <code>EMB3D:PID-331</code>, <code>EMB3D:PID-332</code>, <code>EMB3D:PID-3321</code>, <code>EMB3D:PID-3322</code>, <code>EMB3D:PID-34</code>, <code>EMB3D:PID-41</code>, <code>EMB3D:PID-411</code>, <code>EMB3D:PID-4111</code>, <code>EMB3D:PID-4112</code>, <code>EMB3D:PID-4113</code>, <code>EMB3D:PID-42</code>, <code>SPARTA:SD-0.0_1.0_1.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_1.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_1.0_1.0_4.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:4.2.2</code>, <code>A38:4.2.5</code>, <code>A38:SW-BD</code>, <code>A38:SW-SCA</code>, <code>AEROGND:GA:Ground Station</code>, <code>ATTACK:A0001</code>, <code>ATTACK:A0007</code>, <code>ATTACK:A0008</code>, <code>ATTACK:A0012</code>, <code>ATTACK:M1045</code>, <code>ATTACK:T1195.002</code>, <code>CWE:CWE-400</code>, <code>CWE:CWE-494</code>, <code>D3FEND:AircraftComputer</code>, <code>D3FEND:Application</code>, <code>D3FEND:ApplicationInstaller</code>, <code>D3FEND:ApplicationProcess</code>, <code>D3FEND:ApplicationShim</code>, <code>D3FEND:ArtifactServer</code>, <code>D3FEND:AssetInventoryAgent</code>, <code>D3FEND:AtomicClock</code>, <code>D3FEND:AudioInputDevice</code>, <code>D3FEND:AuthenticationServer</code>, <code>D3FEND:AutomotiveElectronicControlUnit</code>, <code>D3FEND:BSDProcess</code>, <code>D3FEND:BarcodeScannerInputDevice</code>, <code>D3FEND:BootLoader</code>, <code>D3FEND:Browser</code>, <code>D3FEND:BrowserExtension</code>, <code>D3FEND:BuildTool</code>, <code>D3FEND:BusNetworkNode</code>, <code>D3FEND:BusinessCommunicationPlatformClient</code>, <code>D3FEND:CentralProcessingUnit</code>, <code>D3FEND:ChatroomClient</code>, <code>D3FEND:ChildProcess</code>, <code>D3FEND:ClientApplication</code>, <code>D3FEND:ClientComputer</code>, <code>D3FEND:Clock</code>, <code>D3FEND:Cloud-basedDatabaseApplication</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:CodeAnalyzer</code>, <code>D3FEND:CodecApplication</code>, <code>D3FEND:CollaborativeSoftware</code>, <code>D3FEND:CommandLineInterface</code>, <code>D3FEND:Compiler</code>, <code>D3FEND:ComputerNetworkNode</code>, <code>D3FEND:ComputerPlatform</code>, <code>D3FEND:ComputingServer</code>, <code>D3FEND:ContainerBuildTool</code>, <code>D3FEND:ContainerOrchestrationSoftware</code>, <code>D3FEND:ContainerProcess</code>, <code>D3FEND:ContainerRuntime</code>, <code>D3FEND:ControlServer</code>, <code>D3FEND:CredentialManagementSystem</code>, <code>D3FEND:DHCPServer</code>, <code>D3FEND:DHCPService</code>, <code>D3FEND:DHCPServiceApplication</code>, <code>D3FEND:DNSServer</code>, <code>D3FEND:DataArtifactServer</code>, <code>D3FEND:DatabaseApplication</code>, <code>D3FEND:DatabaseServer</code>, <code>D3FEND:DatabaseService</code>, <code>D3FEND:DatabaseServiceApplication</code>, <code>D3FEND:DecoderApplication</code>, <code>D3FEND:DesktopComputer</code>, <code>D3FEND:DeveloperApplication</code>, <code>D3FEND:DigitalSignalProcessingApplication</code>, <code>D3FEND:DirectoryService</code>, <code>D3FEND:DisplayAdapter</code>, <code>D3FEND:DisplayDeviceDriver</code>, <code>D3FEND:DisplayServer</code>, <code>D3FEND:DynamicAnalysisTool</code>, <code>D3FEND:EmbeddedComputer</code>, <code>D3FEND:EmbeddedDatabaseApplication</code>, <code>D3FEND:EncoderApplication</code>, <code>D3FEND:FileServer</code>, <code>D3FEND:FileShareService</code>, <code>D3FEND:FingerPrintScannerInputDevice</code>, <code>D3FEND:First-stageBootLoader</code>, <code>D3FEND:FlightSoftware</code>, <code>D3FEND:GraphicalUserInterface</code>, <code>D3FEND:GraphicsProcessingUnit</code>, <code>D3FEND:HardwareClock</code>, <code>D3FEND:HardwareClockDeviceDriver</code>, <code>D3FEND:HardwareDevice</code>, <code>D3FEND:HardwareDriver</code>, <code>D3FEND:HardwareTimerDeviceDriver</code>, <code>D3FEND:Host</code>, <code>D3FEND:IPPhone</code>, <code>D3FEND:ImageScannerInputDevice</code>, <code>D3FEND:InputDevice</code>, <code>D3FEND:InstantMessagingClient</code>, <code>D3FEND:IntegrationTestExecutionTool</code>, <code>D3FEND:IntrusionDetectionSystem</code>, <code>D3FEND:JobSchedulerSoftware</code>, <code>D3FEND:Kernel</code>, <code>D3FEND:KeyboardInputDevice</code>, <code>D3FEND:KioskComputer</code>, <code>D3FEND:LaptopComputer</code>, <code>D3FEND:LegacySystem</code>, <code>D3FEND:LinuxProcess</code>, <code>D3FEND:MailServer</code>, <code>D3FEND:MailService</code>, <code>D3FEND:MediaServer</code>, <code>D3FEND:MemoryManagementUnit</code>, <code>D3FEND:MemoryProtectionUnit</code>, <code>D3FEND:MobilePhone</code>, <code>D3FEND:MouseInputDevice</code>, <code>D3FEND:NetworkInterfaceCard</code>, <code>D3FEND:NetworkPrinter</code>, <code>D3FEND:NetworkServiceApplicationProcess</code>, <code>D3FEND:NetworkTimeServer</code>, <code>D3FEND:NetworkTrafficAnalysisSoftware</code>, <code>D3FEND:OTEmbeddedComputer</code>, <code>D3FEND:OTEngineeringSoftware</code>, <code>D3FEND:OTEngineeringWorkstation</code>, <code>D3FEND:OfficeApplication</code>, <code>D3FEND:OperatingSystem</code>, <code>D3FEND:OperatingSystemClock</code>, <code>D3FEND:OperatingSystemPackagingTool</code>, <code>D3FEND:OperatingSystemProcess</code>, <code>D3FEND:OperationsCenterComputer</code>, <code>D3FEND:OrchestrationController</code>, <code>D3FEND:OrchestrationServer</code>, <code>D3FEND:OrchestrationWorker</code>, <code>D3FEND:OutputDevice</code>, <code>D3FEND:ParentProcess</code>, <code>D3FEND:PasswordManager</code>, <code>D3FEND:PersonalComputer</code>, <code>D3FEND:PrintServer</code>, <code>D3FEND:Process</code>, <code>D3FEND:Processor</code>, <code>D3FEND:RTSPServer</code>, <code>D3FEND:Real-timeClock</code>, <code>D3FEND:Real-timeOperatingSystem</code>, <code>D3FEND:ScheduledJob</code>, <code>D3FEND:ScriptApplicationProcess</code>, <code>D3FEND:Second-stageBootLoader</code>, <code>D3FEND:Server</code>, <code>D3FEND:ServiceApplication</code>, <code>D3FEND:ServiceApplicationProcess</code>, <code>D3FEND:SharedComputer</code>, <code>D3FEND:Software</code>, <code>D3FEND:SoftwareArtifactServer</code>, <code>D3FEND:SoftwareClock</code>, <code>D3FEND:SoftwareDeploymentTool</code>, <code>D3FEND:SoftwarePackagingTool</code>, <code>D3FEND:SourceCodeAnalyzerTool</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:SpacecraftComputer</code>, <code>D3FEND:StaticAnalysisTool</code>, <code>D3FEND:SystemInitProcess</code>, <code>D3FEND:SystemServiceSoftware</code>, <code>D3FEND:SystemSoftware</code>, <code>D3FEND:SystemTimeApplication</code>, <code>D3FEND:TFTPServer</code>, <code>D3FEND:TabletComputer</code>, <code>D3FEND:TestExecutionTool</code>, <code>D3FEND:ThinClientComputer</code>, <code>D3FEND:UnitTestExecutionTool</code>, <code>D3FEND:User</code>, <code>D3FEND:UserApplication</code>, <code>D3FEND:UserInterface</code>, <code>D3FEND:UserProcess</code>, <code>D3FEND:UtilitySoftware</code>, <code>D3FEND:VehicleComputer</code>, <code>D3FEND:VehicleControlSoftware</code>, <code>D3FEND:VehicleSoftware</code>, <code>D3FEND:VersionControlTool</code>, <code>D3FEND:VideoInputDevice</code>, <code>D3FEND:VirtualizationSoftware</code>, <code>D3FEND:WebApplication</code>, <code>D3FEND:WebApplicationServer</code>, <code>D3FEND:WebServer</code>, <code>D3FEND:WebServerApplication</code>, <code>D3FEND:WindowsProcess</code>, <code>D3FEND:WriteProtectSwitch</code>, <code>D3FEND:ZeroClientComputer</code>, <code>D3FEND:iOSProcess</code>, <code>D3FEND:macOSProcess</code>, <code>EMB3D:PID-11</code>, <code>EMB3D:PID-12</code>, <code>EMB3D:PID-121</code>, <code>EMB3D:PID-122</code>, <code>EMB3D:PID-123</code>, <code>EMB3D:PID-124</code>, <code>EMB3D:PID-1241</code>, <code>EMB3D:PID-13</code>, <code>EMB3D:PID-14</code>, <code>EMB3D:PID-15</code>, <code>EMB3D:PID-21</code>, <code>EMB3D:PID-22</code>, <code>EMB3D:PID-23</code>, <code>EMB3D:PID-231</code>, <code>EMB3D:PID-232</code>, <code>EMB3D:PID-2321</code>, <code>EMB3D:PID-2322</code>, <code>EMB3D:PID-23221</code>, <code>EMB3D:PID-23222</code>, <code>EMB3D:PID-24</code>, <code>EMB3D:PID-241</code>, <code>EMB3D:PID-242</code>, <code>EMB3D:PID-25</code>, <code>EMB3D:PID-251</code>, <code>EMB3D:PID-252</code>, <code>EMB3D:PID-26</code>, <code>EMB3D:PID-27</code>, <code>EMB3D:PID-271</code>, <code>EMB3D:PID-272</code>, <code>EMB3D:PID-2721</code>, <code>EMB3D:PID-2722</code>, <code>EMB3D:PID-273</code>, <code>EMB3D:PID-274</code>, <code>EMB3D:PID-275</code>, <code>EMB3D:PID-28</code>, <code>EMB3D:PID-31</code>, <code>EMB3D:PID-311</code>, <code>EMB3D:PID-312</code>, <code>EMB3D:PID-3121</code>, <code>EMB3D:PID-3122</code>, <code>EMB3D:PID-32</code>, <code>EMB3D:PID-321</code>, <code>EMB3D:PID-322</code>, <code>EMB3D:PID-323</code>, <code>EMB3D:PID-3231</code>, <code>EMB3D:PID-3232</code>, <code>EMB3D:PID-324</code>, <code>EMB3D:PID-33</code>, <code>EMB3D:PID-331</code>, <code>EMB3D:PID-332</code>, <code>EMB3D:PID-3321</code>, <code>EMB3D:PID-3322</code>, <code>EMB3D:PID-34</code>, <code>EMB3D:PID-41</code>, <code>EMB3D:PID-411</code>, <code>EMB3D:PID-4111</code>, <code>EMB3D:PID-4112</code>, <code>EMB3D:PID-4113</code>, <code>EMB3D:PID-42</code>, <code>SPARTA:EX-0010.04</code>, <code>SPARTA:IA-0007.01</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_1.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_1.0_1.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_13.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_3.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_3.0_2.0</code>

### Accessible or mutable root of trust · Modeling choice

<code>accessible_or_mutable_root_of_trust</code> · Whether the trust anchor can be reached or changed

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-251</code> |
| <code>present</code> | <code>EMB3D:PID-251</code> |

### Application execution · Modeling choice

<code>application_execution</code> · Whether the system runs applications

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-31</code> |
| <code>present</code> | <code>EMB3D:PID-31</code> |

### Application logging · Modeling choice

<code>application_logging</code> · Whether application activity is recorded

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-34</code> |
| <code>present</code> | <code>EMB3D:PID-34</code> |

### Bootloader · Modeling choice

<code>bootloader</code> · Whether a loader starts the operating image

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-21</code> |
| <code>present</code> | <code>EMB3D:PID-21</code> |

### Client type · Source classification

<code>client_type</code> · Kind of client initiating the exchange

| Allowed value | Source records |
|---|---|
| <code>client</code> | <code>D3FEND:ClientComputer</code> |
| <code>thin_client</code> | <code>D3FEND:ThinClientComputer</code> |
| <code>zero_client</code> | <code>D3FEND:ZeroClientComputer</code> |

### Cluster role · Source classification

<code>cluster_role</code> · Responsibility within a group of hosts

| Allowed value | Source records |
|---|---|
| <code>controller</code> | <code>D3FEND:OrchestrationController</code> |
| <code>server</code> | <code>D3FEND:OrchestrationServer</code> |
| <code>worker</code> | <code>D3FEND:OrchestrationWorker</code> |

### Compute role · Source classification

<code>compute_role</code> · Work performed by this computing component

| Allowed value | Source records |
|---|---|
| <code>host</code> | <code>ATTACK:A0012</code>, <code>D3FEND:Host</code> |
| <code>server</code> | <code>ATTACK:A0007</code>, <code>ATTACK:A0008</code>, <code>D3FEND:ArtifactServer</code>, <code>D3FEND:AuthenticationServer</code>, <code>D3FEND:ComputingServer</code>, <code>D3FEND:ControlServer</code>, <code>D3FEND:DHCPServer</code>, <code>D3FEND:DNSServer</code>, <code>D3FEND:DataArtifactServer</code>, <code>D3FEND:DatabaseServer</code>, <code>D3FEND:FileServer</code>, <code>D3FEND:MailServer</code>, <code>D3FEND:MediaServer</code>, <code>D3FEND:NetworkTimeServer</code>, <code>D3FEND:PrintServer</code>, <code>D3FEND:Server</code>, <code>D3FEND:SoftwareArtifactServer</code>, <code>D3FEND:TFTPServer</code>, <code>D3FEND:WebApplicationServer</code>, <code>D3FEND:WebServer</code> |
| <code>workstation</code> | <code>ATTACK:A0001</code>, <code>D3FEND:OTEngineeringWorkstation</code> |

### Containers · Modeling choice

<code>containers</code> · Whether applications use container isolation

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-241</code> |
| <code>present</code> | <code>EMB3D:PID-241</code> |

### Cryptographic login · Modeling choice

<code>cryptographic_login</code> · Whether login uses cryptographic proof

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-3322</code> |
| <code>present</code> | <code>EMB3D:PID-3322</code> |

### Custom program deployment · Modeling choice

<code>custom_program_deployment</code> · Whether custom programs can be installed

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-32</code> |
| <code>present</code> | <code>EMB3D:PID-32</code> |

### Custom runtime · Modeling choice

<code>custom_runtime</code> · Whether a specialized execution environment is used

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-322</code> |
| <code>present</code> | <code>EMB3D:PID-322</code> |

### Ddr dram · Modeling choice

<code>ddr_dram</code> · Whether the device uses DDR memory

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-1241</code> |
| <code>present</code> | <code>EMB3D:PID-1241</code> |

### Debug port · Modeling choice

<code>debug_port</code> · Whether a debugging interface is available

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-22</code> |
| <code>present</code> | <code>EMB3D:PID-22</code> |

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>A38:4.2.5</code>, <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:AircraftComputer</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:SpacecraftComputer</code>, <code>D3FEND:VehicleComputer</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_1.0</code> |

### Engineering program deployment · Modeling choice

<code>engineering_program_deployment</code> · Whether engineering tools can install control logic

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-321</code> |
| <code>present</code> | <code>EMB3D:PID-321</code> |

### Executable formats · Modeling choice

<code>executable_formats</code> · Executable file formats supported by the platform

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-323</code> |
| <code>present</code> | <code>EMB3D:PID-323</code> |

### External memory · Modeling choice

<code>external_memory</code> · Whether the processor uses off-chip memory

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-12</code> |
| <code>present</code> | <code>EMB3D:PID-12</code> |

### External memory bus · Modeling choice

<code>external_memory_bus</code> · Connection between the processor and external memory

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-121</code> |
| <code>present</code> | <code>EMB3D:PID-121</code> |

### External peripheral bus · Modeling choice

<code>external_peripheral_bus</code> · Bus used to connect external devices

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-14</code> |
| <code>present</code> | <code>EMB3D:PID-14</code> |

### Firmware integrity · Modeling choice

<code>firmware_integrity</code> · How firmware integrity is established

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-271</code> |
| <code>present</code> | <code>EMB3D:PID-272</code> |

### Form factor · Source classification

<code>form_factor</code> · Physical packaging of the device

| Allowed value | Source records |
|---|---|
| <code>automotive_electronic_control_unit</code> | <code>D3FEND:AutomotiveElectronicControlUnit</code> |
| <code>desktop</code> | <code>D3FEND:DesktopComputer</code> |
| <code>embedded</code> | <code>D3FEND:EmbeddedComputer</code>, <code>D3FEND:OTEmbeddedComputer</code> |
| <code>ip_phone</code> | <code>D3FEND:IPPhone</code> |
| <code>kiosk</code> | <code>D3FEND:KioskComputer</code> |
| <code>laptop</code> | <code>D3FEND:LaptopComputer</code> |
| <code>mobile_phone</code> | <code>D3FEND:MobilePhone</code> |
| <code>tablet</code> | <code>D3FEND:TabletComputer</code> |

### Hardware port · Modeling choice

<code>hardware_port</code> · Physical connection available on the device

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-15</code> |
| <code>present</code> | <code>EMB3D:PID-15</code> |

### Hardware write protect · Modeling choice

<code>hardware_write_protect</code> · Whether hardware blocks writes

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>D3FEND:WriteProtectSwitch</code> |
| <code>present</code> | <code>D3FEND:WriteProtectSwitch</code> |

### Hypervisor · Modeling choice

<code>hypervisor</code> · Layer that manages virtual machines

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-242</code> |
| <code>present</code> | <code>EMB3D:PID-242</code> |

### Image verification · Source classification

<code>image_verification</code> · Whether the image is checked before use

| Allowed value | Source records |
|---|---|
| <code>enforced</code> | <code>A38:SW-SCA</code>, <code>ATTACK:M1045</code>, <code>ATTACK:T1195.002</code>, <code>CWE:CWE-494</code>, <code>SPARTA:EX-0010.04</code>, <code>SPARTA:IA-0007.01</code> |
| <code>not_enforced</code> | <code>A38:SW-SCA</code>, <code>ATTACK:M1045</code>, <code>ATTACK:T1195.002</code>, <code>CWE:CWE-494</code>, <code>SPARTA:EX-0010.04</code>, <code>SPARTA:IA-0007.01</code> |

### Immutable root of trust · Modeling choice

<code>immutable_root_of_trust</code> · Whether the trust anchor is protected against modification

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-252</code> |
| <code>present</code> | <code>EMB3D:PID-252</code> |

### Input device · Source classification

<code>input_device</code> · Device through which input is supplied

| Allowed value | Source records |
|---|---|
| <code>audio</code> | <code>D3FEND:AudioInputDevice</code> |
| <code>barcode_scanner</code> | <code>D3FEND:BarcodeScannerInputDevice</code> |
| <code>finger_print_scanner</code> | <code>D3FEND:FingerPrintScannerInputDevice</code> |
| <code>image_scanner</code> | <code>D3FEND:ImageScannerInputDevice</code> |
| <code>keyboard</code> | <code>D3FEND:KeyboardInputDevice</code> |
| <code>mouse</code> | <code>D3FEND:MouseInputDevice</code> |
| <code>video</code> | <code>D3FEND:VideoInputDevice</code> |

### Integrated peripheral bus · Modeling choice

<code>integrated_peripheral_bus</code> · Internal bus connecting integrated peripherals

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-13</code> |
| <code>present</code> | <code>EMB3D:PID-13</code> |

### Interactive services · Modeling choice

<code>interactive_services</code> · Whether the component supports interactive use

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-33</code> |
| <code>present</code> | <code>EMB3D:PID-33</code> |

### Lifecycle · Source classification

<code>lifecycle</code> · Stage in the operating life of the component

| Allowed value | Source records |
|---|---|
| <code>legacy</code> | <code>D3FEND:LegacySystem</code> |

### Loadable drivers · Modeling choice

<code>loadable_drivers</code> · Whether device drivers can be loaded at runtime

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-231</code> |
| <code>present</code> | <code>EMB3D:PID-231</code> |

### Manual memory management · Modeling choice

<code>manual_memory_management</code> · Whether code must manage memory explicitly

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-3122</code> |
| <code>present</code> | <code>EMB3D:PID-3122</code> |

### Memory access control · Modeling choice

<code>memory_access_control</code> · How reads and writes to memory are restricted

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-23222</code> |
| <code>present</code> | <code>EMB3D:PID-23222</code> |

### Message authentication · Modeling choice

<code>message_authentication</code> · How message authenticity is checked

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-4111</code> |
| <code>present</code> | <code>EMB3D:PID-4111</code> |

### Message encryption · Modeling choice

<code>message_encryption</code> · Whether message contents are encrypted

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-4112</code> |
| <code>present</code> | <code>EMB3D:PID-4112</code> |

### Microprocessor · Modeling choice

<code>microprocessor</code> · Processor used to execute instructions

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-11</code> |
| <code>present</code> | <code>EMB3D:PID-11</code> |

### Node type · Source classification

<code>node_type</code> · Role of a node in the network

| Allowed value | Source records |
|---|---|
| <code>bus_network_node</code> | <code>D3FEND:BusNetworkNode</code> |
| <code>computer_network_node</code> | <code>D3FEND:ComputerNetworkNode</code> |

### Object oriented runtime · Modeling choice

<code>object_oriented_runtime</code> · Whether the runtime supports object-oriented programs

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-3121</code> |
| <code>present</code> | <code>EMB3D:PID-3121</code> |

### Os account enforcement · Modeling choice

<code>os_account_enforcement</code> · Whether operating system account controls are applied

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-23221</code> |
| <code>present</code> | <code>EMB3D:PID-23221</code> |

### Os kernel · Modeling choice

<code>os_kernel</code> · Kernel used by the operating system

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-23</code> |
| <code>present</code> | <code>EMB3D:PID-23</code> |

### Os user isolation · Modeling choice

<code>os_user_isolation</code> · Whether different users are separated by the operating system

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-232</code> |
| <code>present</code> | <code>EMB3D:PID-232</code> |

### Packet forwarding · Modeling choice

<code>packet_forwarding</code> · Whether packets are passed to other nodes

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-42</code> |
| <code>present</code> | <code>EMB3D:PID-42</code> |

### Password login · Modeling choice

<code>password_login</code> · Whether passwords can be used for login

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-3321</code> |
| <code>present</code> | <code>EMB3D:PID-3321</code> |

### Peripheral · Source classification

<code>peripheral</code> · Attached hardware used by the system

| Allowed value | Source records |
|---|---|
| <code>display_adapter</code> | <code>D3FEND:DisplayAdapter</code> |
| <code>input_device</code> | <code>D3FEND:InputDevice</code> |
| <code>memory_management_unit</code> | <code>D3FEND:MemoryManagementUnit</code> |
| <code>memory_protection_unit</code> | <code>D3FEND:MemoryProtectionUnit</code> |
| <code>network_interface_card</code> | <code>D3FEND:NetworkInterfaceCard</code> |
| <code>network_printer</code> | <code>D3FEND:NetworkPrinter</code> |
| <code>output_device</code> | <code>D3FEND:OutputDevice</code> |

### Plaintext firmware update · Modeling choice

<code>plaintext_firmware_update</code> · Whether firmware may be transferred without encryption

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-273</code> |
| <code>present</code> | <code>EMB3D:PID-273</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Power source · Source classification

<code>power_source</code> · Source of electrical energy

| Allowed value | Source records |
|---|---|
| <code>battery</code> | <code>A38:SW-BD</code> |
| <code>external</code> | <code>A38:SW-BD</code> |

### Privilege enforcement · Modeling choice

<code>privilege_enforcement</code> · Whether assigned privileges are enforced

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-2321</code> |
| <code>present</code> | <code>EMB3D:PID-2322</code> |

### Processor type · Source classification

<code>processor_type</code> · Architecture or type of processing unit

| Allowed value | Source records |
|---|---|
| <code>central_processing_unit</code> | <code>D3FEND:CentralProcessingUnit</code> |
| <code>graphics_processing_unit</code> | <code>D3FEND:GraphicsProcessingUnit</code> |
| <code>processor</code> | <code>D3FEND:Processor</code> |

### Program retrieval · Modeling choice

<code>program_retrieval</code> · How a controller program can be retrieved

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-324</code> |
| <code>present</code> | <code>EMB3D:PID-324</code> |

### Programming libraries · Modeling choice

<code>programming_libraries</code> · Libraries available to running programs

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-312</code> |
| <code>present</code> | <code>EMB3D:PID-312</code> |

### Protocol · Source classification

<code>protocol</code> · Communication rules used by the endpoints

| Allowed value | Source records |
|---|---|
| <code>rtsp</code> | <code>D3FEND:RTSPServer</code> |

### Radiation hardening · Modeling choice

<code>radiation_hardening</code> · Protection against radiation effects

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>SPARTA:SD-0.0_1.0_1.0_1.0_1.0</code> |
| <code>present</code> | <code>SPARTA:SD-0.0_1.0_1.0_1.0_1.0</code> |

### Ram · Modeling choice

<code>ram</code> · Working memory used by the device

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-124</code> |
| <code>present</code> | <code>EMB3D:PID-124</code> |

### Redundancy · Modeling choice

<code>redundancy</code> · Availability of independent backup resources

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>SPARTA:SD-0.0_1.0_1.0_1.0_1.0_4.0</code> |
| <code>present</code> | <code>SPARTA:SD-0.0_1.0_1.0_1.0_1.0_4.0</code> |

### Remote services · Modeling choice

<code>remote_services</code> · Services reachable from another system

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-41</code> |
| <code>present</code> | <code>EMB3D:PID-41</code> |

### Remote update · Modeling choice

<code>remote_update</code> · Whether software can be updated remotely

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-275</code> |
| <code>present</code> | <code>EMB3D:PID-275</code> |

### Rom vram or removable storage · Modeling choice

<code>rom_vram_or_removable_storage</code> · Read-only, video or removable memory available

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-123</code> |
| <code>present</code> | <code>EMB3D:PID-123</code> |

### Root of trust · Modeling choice

<code>root_of_trust</code> · Trusted component on which verification depends

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-25</code> |
| <code>present</code> | <code>EMB3D:PID-25</code> |

### Sandboxed execution · Modeling choice

<code>sandboxed_execution</code> · Whether code executes in a restricted environment

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-3232</code> |
| <code>present</code> | <code>EMB3D:PID-3232</code> |

### Sector · Source classification

<code>sector</code> · Operational sector of the component

| Allowed value | Source records |
|---|---|
| <code>ot</code> | <code>D3FEND:OTEmbeddedComputer</code> |

### Sensitive data cryptography · Modeling choice

<code>sensitive_data_cryptography</code> · How cryptography protects sensitive data

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-4113</code> |
| <code>present</code> | <code>EMB3D:PID-4113</code> |

### Sensitive remote services · Modeling choice

<code>sensitive_remote_services</code> · Remote services exposing sensitive operations

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-411</code> |
| <code>present</code> | <code>EMB3D:PID-411</code> |

### Server role · Source classification

<code>server_role</code> · Function provided by the server

| Allowed value | Source records |
|---|---|
| <code>application</code> | <code>ATTACK:A0008</code> |
| <code>artifact</code> | <code>D3FEND:ArtifactServer</code> |
| <code>authentication</code> | <code>D3FEND:AuthenticationServer</code> |
| <code>control</code> | <code>ATTACK:A0007</code>, <code>D3FEND:ControlServer</code> |
| <code>data_artifact</code> | <code>D3FEND:DataArtifactServer</code> |
| <code>database</code> | <code>D3FEND:DatabaseServer</code> |
| <code>dhcp</code> | <code>D3FEND:DHCPServer</code> |
| <code>dns</code> | <code>D3FEND:DNSServer</code> |
| <code>file</code> | <code>D3FEND:FileServer</code> |
| <code>mail</code> | <code>D3FEND:MailServer</code> |
| <code>media</code> | <code>D3FEND:MediaServer</code> |
| <code>network_time</code> | <code>D3FEND:NetworkTimeServer</code> |
| <code>orchestration</code> | <code>D3FEND:OrchestrationController</code>, <code>D3FEND:OrchestrationServer</code>, <code>D3FEND:OrchestrationWorker</code> |
| <code>print</code> | <code>D3FEND:PrintServer</code> |
| <code>software_artifact</code> | <code>D3FEND:SoftwareArtifactServer</code> |
| <code>tftp</code> | <code>D3FEND:TFTPServer</code> |
| <code>web</code> | <code>D3FEND:WebServer</code> |
| <code>web_application</code> | <code>D3FEND:WebApplicationServer</code> |

### Service authentication · Modeling choice

<code>service_authentication</code> · Whether the service identity is verified

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-331</code> |
| <code>present</code> | <code>EMB3D:PID-332</code> |

### Shared key firmware verification · Modeling choice

<code>shared_key_firmware_verification</code> · Whether firmware is checked with a shared key

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-2721</code> |
| <code>present</code> | <code>EMB3D:PID-2721</code> |

### Shared physical memory · Modeling choice

<code>shared_physical_memory</code> · Whether execution contexts share physical memory

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-122</code> |
| <code>present</code> | <code>EMB3D:PID-122</code> |

### Signed firmware · Modeling choice

<code>signed_firmware</code> · Whether the firmware bears a digital signature

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-2722</code> |
| <code>present</code> | <code>EMB3D:PID-2722</code> |

### System logging · Modeling choice

<code>system_logging</code> · Whether operating system events are recorded

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-28</code> |
| <code>present</code> | <code>EMB3D:PID-28</code> |

### Unconfined native execution · Modeling choice

<code>unconfined_native_execution</code> · Whether native code can run without containment

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-3231</code> |
| <code>present</code> | <code>EMB3D:PID-3231</code> |

### Update support · Modeling choice

<code>update_support</code> · Update mechanisms supported by the component

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>A38:SW-SCA</code>, <code>EMB3D:PID-26</code> |
| <code>present</code> | <code>A38:SW-SCA</code>, <code>EMB3D:PID-27</code> |

### Usage scope · Source classification

<code>usage_scope</code> · Context in which the resource is used

| Allowed value | Source records |
|---|---|
| <code>personal</code> | <code>D3FEND:PersonalComputer</code> |
| <code>shared</code> | <code>D3FEND:SharedComputer</code> |

### Version selection · Modeling choice

<code>version_selection</code> · How the version to be used is chosen

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-274</code> |
| <code>present</code> | <code>EMB3D:PID-274</code> |

### Virtualization support · Modeling choice

<code>virtualization_support</code> · Whether the platform supports virtualized workloads

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-24</code> |
| <code>present</code> | <code>EMB3D:PID-24</code> |

### Web application · Modeling choice

<code>web_application</code> · Whether users can reach a web application

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>EMB3D:PID-311</code> |
| <code>present</code> | <code>EMB3D:PID-311</code> |

### Workload · Source classification

<code>workload</code> · Work requested from the system

| Allowed value | Source records |
|---|---|
| <code>engineering</code> | <code>D3FEND:OTEngineeringWorkstation</code> |
| <code>jump</code> | <code>ATTACK:A0012</code> |
| <code>operations_center</code> | <code>D3FEND:OperationsCenterComputer</code> |

### Workload limit · Source classification

<code>workload_limit</code> · Whether the amount of work per request is limited

| Allowed value | Source records |
|---|---|
| <code>enforced</code> | <code>A38:SW-BD</code>, <code>CWE:CWE-400</code> |
| <code>not_enforced</code> | <code>A38:SW-BD</code>, <code>CWE:CWE-400</code> |

<a id="p-industrial-control-control-logic"></a>

## Control law execution

<code>P.industrial_control.control_logic</code> · Function level

Process measurements and reference values → Calculated control output

Used within Industrial control.

This is the calculation of a control output. Industrial controller operation also manages operating modes and field devices.

**Parents** · [Industrial control](stencils-process.md#p-industrial-control)

**Role sources** · <code>D3FEND:OTControlLogicProcess</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>ATTACK:T0813</code>, <code>ATTACK:T0821</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:OTControlLogicProcess</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Recovery path · Source classification

<code>recovery_path</code> · Alternative used when the primary control path fails

| Allowed value | Source records |
|---|---|
| <code>redundant</code> | <code>ATTACK:T0813</code> |
| <code>single</code> | <code>ATTACK:T0813</code> |

### Task reassignment · Source classification

<code>task_reassignment</code> · Whether work can move to another execution unit

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>ATTACK:T0821</code> |
| <code>enabled</code> | <code>ATTACK:T0821</code> |

<a id="p-cryptographic-processing"></a>

## Cryptographic processing

<code>P.cryptographic_processing</code> · System level

Keys and input data → Protected data or verification result

System process. Expand its internal functions when the diagram needs to show how it handles keys and input data.

Cryptographic processing → Protected data or verification result. Access management → Verified identity and access decision.

**Role sources** · <code>SPARTA:SD-0.0_1.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_2.0_7.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_2.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_2.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_2.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_2.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_2.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_2.0_7.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Tamper resistance · Modeling choice

<code>tamper_resistance</code> · Protection against physical changes to the device

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>SPARTA:SD-0.0_1.0_2.0_7.0</code> |
| <code>present</code> | <code>SPARTA:SD-0.0_1.0_2.0_7.0</code> |

<a id="p-ground-security-operations-center-cyber-incident-coordination"></a>

## Cyber Incident Coordination

<code>P.ground_security_operations_center.cyber_incident_coordination</code> · Function level

Incident reports and response assignments → Coordinated response decisions

Used within Ground Security Operations Center.

Cyber Incident Coordination → Coordinated response decisions. SOC Automation &amp; Orchestration → Coordinated automated response tasks.

**Parents** · [Ground Security Operations Center](stencils-process.md#p-ground-security-operations-center)

**Role sources** · <code>AEROGND:GF:Incident Response &amp; Management/Cyber Incident Coordination</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Incident Response &amp; Management/Cyber Incident Coordination</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Incident Response &amp; Management/Cyber Incident Coordination</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-launch-integration-operations-cybersecurity-operations"></a>

## Cybersecurity Operations

<code>P.launch_integration_operations.cybersecurity_operations</code> · Function level

Security observations and operational policy → Security assessments and response actions

Used within Launch Integration &amp; Operations.

Cybersecurity Operations → Security assessments and response actions. Cyber Incident Coordination → Coordinated response decisions.

**Parents** · [Launch Integration &amp; Operations](stencils-process.md#p-launch-integration-operations)

**Role sources** · <code>AEROGND:GF:Launch Security Services/Cybersecurity Operations</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Launch Security Services/Cybersecurity Operations</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Launch Security Services/Cybersecurity Operations</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-sensors-and-actuators-data-acquisition"></a>

## Data acquisition

<code>P.sensors_and_actuators.data_acquisition</code> · Function level

Raw sensor signals and sampling schedule → Timestamped samples

Used within Sensors and actuators.

Data acquisition → Timestamped samples. Field input and output → Controller inputs and device commands.

**Parents** · [Sensors and actuators](stencils-process.md#p-sensors-and-actuators)

**Role sources** · <code>D3FEND:DataAcquisitionAgent</code>, <code>D3FEND:DataAcquisitionUnit</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:DataAcquisitionAgent</code>, <code>D3FEND:DataAcquisitionUnit</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Implementation · Source classification

<code>implementation</code> · Technology used to implement the role

| Allowed value | Source records |
|---|---|
| <code>hardware</code> | <code>D3FEND:DataAcquisitionUnit</code> |
| <code>software</code> | <code>D3FEND:DataAcquisitionAgent</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-launch-integration-operations-data-analysis"></a>

## Data Analysis

<code>P.launch_integration_operations.data_analysis</code> · Function level

Collected data and analysis criteria → Derived results and interpretations

Used within Launch Integration &amp; Operations.

Data Analysis → Derived results and interpretations. Test Management → Test results and coverage status.

**Parents** · [Launch Integration &amp; Operations](stencils-process.md#p-launch-integration-operations)

**Role sources** · <code>AEROGND:GF:Launch Integration Testing/Data Analysis</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Launch Integration Testing/Data Analysis</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Launch Integration Testing/Data Analysis</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-data-distribution-services"></a>

## Data Distribution Services

<code>P.mission_operations_center.data_distribution_services</code> · Function level

Information products and recipient list → Copies routed to subscribers

Used within Mission Operations Center.

Data Distribution Services → Copies routed to subscribers. Mission Data Processing → Processed mission products.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Data Processing/Data Distribution Services</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Data Processing/Data Distribution Services</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Data Processing/Data Distribution Services</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-station-data-mux-demux"></a>

## Data Mux / Demux

<code>P.ground_station.data_mux_demux</code> · Function level

Input streams or a multiplexed stream → Combined stream or individual channels

Used within Ground Station.

Data Mux / Demux → Combined stream or individual channels. Signal Processing &amp; Analog to Digital Conversion → Digitized signal samples.

**Parents** · [Ground Station](stencils-process.md#p-ground-station)

**Role sources** · <code>AEROGND:GF:Signal Conditioning/Data Mux / Demux</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Signal Conditioning/Data Mux / Demux</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Signal Conditioning/Data Mux / Demux</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-computing-database-service"></a>

## Database Service

<code>P.computing.database_service</code> · Function level

Database operation and stored state → Query result or updated records

Used within Computing.

Database Service → Query result or updated records. Directory Service → Matching entries or directory update.

**Parents** · [Computing](stencils-process.md#p-computing)

**Role sources** · <code>D3FEND:DatabaseService</code>, <code>D3FEND:DatabaseServiceApplication</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:DatabaseService</code>, <code>D3FEND:DatabaseServiceApplication</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-communications-demodulation"></a>

## Demodulation

<code>P.communications.demodulation</code> · Function level

Modulated carrier → Recovered symbols or baseband data

Used within Communications.

Demodulation → Recovered symbols or baseband data. Modulation → Modulated transmission signal.

**Parents** · [Communications](stencils-process.md#p-communications)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_15.0_3.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_3.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-computing-dhcp-service"></a>

## DHCP Service

<code>P.computing.dhcp_service</code> · Function level

Address request and network configuration → IP lease and network options

Used within Computing.

DHCP Service → IP lease and network options. Bootstrapping protocols → Negotiated startup session.

**Parents** · [Computing](stencils-process.md#p-computing)

**Role sources** · <code>D3FEND:DHCPService</code>, <code>D3FEND:DHCPServiceApplication</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:DHCPService</code>, <code>D3FEND:DHCPServiceApplication</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-command-and-data-handling-diagnostic-algorithms"></a>

## Diagnostic Algorithms

<code>P.command_and_data_handling.diagnostic_algorithms</code> · Function level

Symptoms and system observations → Diagnosis and probable cause

Used within Command and data handling.

Diagnostic Algorithms → Diagnosis and probable cause. Error Handling → Handled error or escalation.

**Parents** · [Command and data handling](stencils-process.md#p-command-and-data-handling)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_7.0_3.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_3.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-computing-directory-service"></a>

## Directory Service

<code>P.computing.directory_service</code> · Function level

Directory request and identity records → Matching entries or directory update

Used within Computing.

Directory Service → Matching entries or directory update. Database Service → Query result or updated records.

**Parents** · [Computing](stencils-process.md#p-computing)

**Role sources** · <code>D3FEND:DirectoryService</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:DirectoryService</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-docking"></a>

## Docking

<code>P.docking</code> · System level

Relative motion, contact state and docking request → Approach instructions and coupling status

System process. Expand its internal functions when the diagram needs to show how it handles relative motion, contact state and docking request.

Docking → Approach instructions and coupling status. Propulsion → Thrust commands and firing status.

**Role sources** · <code>SPARTA:SD-0.0_3.0</code>, <code>SPARTA:SD-0.0_3.0_6.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_3.0</code>, <code>SPARTA:SD-0.0_3.0_1.0</code>, <code>SPARTA:SD-0.0_3.0_10.0</code>, <code>SPARTA:SD-0.0_3.0_2.0</code>, <code>SPARTA:SD-0.0_3.0_3.0</code>, <code>SPARTA:SD-0.0_3.0_4.0</code>, <code>SPARTA:SD-0.0_3.0_5.0</code>, <code>SPARTA:SD-0.0_3.0_6.0</code>, <code>SPARTA:SD-0.0_3.0_7.0</code>, <code>SPARTA:SD-0.0_3.0_8.0</code>

### Control mode · Source classification

<code>control_mode</code> · How control decisions are made

| Allowed value | Source records |
|---|---|
| <code>manual_and_automatic</code> | <code>SPARTA:SD-0.0_3.0_6.0</code> |

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-electrical-power"></a>

## Electrical power

<code>P.electrical_power</code> · System level

Power demand and circuit measurements → Power control commands and electrical status

System process. Expand its internal functions when the diagram needs to show how it handles power demand and circuit measurements.

Electrical power → Power control commands and electrical status. Thermal control → Thermal state and regulation commands.

**Role sources** · <code>SPARTA:SD-0.0_1.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_4.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_4.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_4.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_4.0_4.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:OTPowerSupply</code>, <code>D3FEND:PowerSupply</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:EX-0012</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_4.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_4.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_4.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_4.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_4.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_4.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_4.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_4.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_4.0_9.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_1.0_3.0</code>, <code>SPARTA:SD-0.0_2.0_1.0</code>

### Command parameter update · Modeling choice

<code>command_parameter_update</code> · Whether a command can change operating parameters

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>SPARTA:EX-0012</code> |
| <code>enabled</code> | <code>SPARTA:EX-0012</code> |

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Energy storage · Source classification

<code>energy_storage</code> · How power is retained for later use

| Allowed value | Source records |
|---|---|
| <code>batteries</code> | <code>SPARTA:SD-0.0_1.0_4.0_3.0</code> |
| <code>capacitors</code> | <code>SPARTA:SD-0.0_1.0_4.0_4.0</code> |

### File parameter update · Modeling choice

<code>file_parameter_update</code> · Whether a file can change operating parameters

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>SPARTA:EX-0012</code> |
| <code>enabled</code> | <code>SPARTA:EX-0012</code> |

### Maintenance parameter update · Modeling choice

<code>maintenance_parameter_update</code> · Whether servicing can change operating parameters

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>SPARTA:EX-0012</code> |
| <code>enabled</code> | <code>SPARTA:EX-0012</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Power source · Source classification

<code>power_source</code> · Source of electrical energy

| Allowed value | Source records |
|---|---|
| <code>radioisotope_power_systems</code> | <code>SPARTA:SD-0.0_1.0_4.0_2.0</code> |
| <code>solar_arrays</code> | <code>SPARTA:SD-0.0_1.0_4.0_1.0</code> |

<a id="p-cryptographic-processing-encryption"></a>

## Encryption and decryption

<code>P.cryptographic_processing.encryption</code> · Function level

Plaintext or ciphertext and key material → Encrypted or decrypted data

Used within Cryptographic processing, Ground station service, Launch Integration &amp; Operations, Mission Operations Center, Networking. The same function can be part of any of these systems.

Encryption and decryption → Encrypted or decrypted data. VPN termination → Decapsulated traffic or protected tunnel packets.

**Parents** · [Cryptographic processing](stencils-process.md#p-cryptographic-processing), [Ground station service](stencils-process.md#p-ground-station-as-a-service), [Launch Integration &amp; Operations](stencils-process.md#p-launch-integration-operations), [Mission Operations Center](stencils-process.md#p-mission-operations-center), [Networking](stencils-process.md#p-networking)

**Role sources** · <code>AEROGND:GF:Encryption &amp; Network Security/GaaS Link Encryption</code>, <code>AEROGND:GF:Launch Security Services/Cryptographic Services</code>, <code>AEROGND:GF:MOC Security Services/Crypto Services</code>, <code>AEROGND:GF:Network Access Control Services/Transport/Network-Layer Encryption</code>, <code>SPARTA:SD-0.0_1.0_2.0_1.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GF:Encryption &amp; Network Security/GaaS Link Encryption</code>, <code>AEROGND:GF:Launch Security Services/Cryptographic Services</code>, <code>AEROGND:GF:MOC Security Services/Crypto Services</code>, <code>AEROGND:GF:Network Access Control Services/Transport/Network-Layer Encryption</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_2.0_1.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GF:Encryption &amp; Network Security/GaaS Link Encryption</code>, <code>AEROGND:GF:Launch Security Services/Cryptographic Services</code>, <code>AEROGND:GF:MOC Security Services/Crypto Services</code>, <code>AEROGND:GF:Network Access Control Services/Transport/Network-Layer Encryption</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Protection scope · Source classification

<code>protection_scope</code> · Part of the exchange covered by the protection

| Allowed value | Source records |
|---|---|
| <code>command_telemetry</code> | <code>AEROGND:GF:Launch Security Services/Cryptographic Services</code>, <code>AEROGND:GF:MOC Security Services/Crypto Services</code> |
| <code>customer_link</code> | <code>AEROGND:GF:Encryption &amp; Network Security/GaaS Link Encryption</code> |
| <code>network_transport</code> | <code>AEROGND:GF:Network Access Control Services/Transport/Network-Layer Encryption</code> |

<a id="p-networking-enterprise-it-integration"></a>

## Enterprise it integration

<code>P.networking.enterprise_it_integration</code> · Function level

Enterprise service request → Exchange with enterprise IT services

Used within Networking.

Enterprise it integration → Exchange with enterprise IT services. Mission partner integration → Mission information shared across organizations.

**Parents** · [Networking](stencils-process.md#p-networking)

**Role sources** · <code>AEROGND:GF:External Connectivity Services/Enterprise IT Integration</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:External Connectivity Services/Enterprise IT Integration</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:External Connectivity Services/Enterprise IT Integration</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-ephemeris-management"></a>

## Ephemeris Management

<code>P.mission_operations_center.ephemeris_management</code> · Function level

Orbital data and validity intervals → Maintained ephemeris records

Used within Mission Operations Center.

Ephemeris Management → Maintained ephemeris records. Orbit Determination → Estimated orbital state.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Data Processing/Ephemeris Management</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Data Processing/Ephemeris Management</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Data Processing/Ephemeris Management</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-command-and-data-handling-error-handling"></a>

## Error Handling

<code>P.command_and_data_handling.error_handling</code> · Function level

Runtime error and exception policy → Handled error or escalation

Used within Command and data handling.

Error Handling → Handled error or escalation. Diagnostic Algorithms → Diagnosis and probable cause.

**Parents** · [Command and data handling](stencils-process.md#p-command-and-data-handling)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_14.0_7.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_7.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-command-and-data-handling-event-logging"></a>

## Event Logging

<code>P.command_and_data_handling.event_logging</code> · Function level

Runtime event and context → Structured event record

Used within Command and data handling.

Event Logging → Structured event record. Audit Logging &amp; Centralized Log Management → Central audit records.

**Parents** · [Command and data handling](stencils-process.md#p-command-and-data-handling)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_7.0_7.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_7.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-shared-fault-detection-and-recovery"></a>

## Fault detection and recovery

<code>P.shared.fault_detection_and_recovery</code> · Function level

Health indicators and fault criteria → Detected fault and recovery decision

Used within Command and data handling, Electrical power. The same function can be part of any of these systems.

Fault detection and recovery → Detected fault and recovery decision. Autonomous Recovery → Recovery action and resulting state.

**Parents** · [Command and data handling](stencils-process.md#p-command-and-data-handling), [Electrical power](stencils-process.md#p-electrical-power)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_4.0_9.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_4.0_9.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-industrial-control-field-input-and-output"></a>

## Field input and output

<code>P.industrial_control.field_input_and_output</code> · Function level

Field device signals and output values → Controller inputs and device commands

Used within Industrial control.

Field input and output → Controller inputs and device commands. Data acquisition → Timestamped samples.

**Parents** · [Industrial control](stencils-process.md#p-industrial-control)

**Role sources** · <code>ATTACK:A0013</code>, <code>D3FEND:IOModule</code>, <code>D3FEND:OTIOModule</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>ATTACK:A0013</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:IOModule</code>, <code>D3FEND:OTIOModule</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-computing-file-share-service"></a>

## File Share Service

<code>P.computing.file_share_service</code> · Function level

Remote file operations and share policy → Shared file data or operation status

Used within Computing.

File Share Service → Shared file data or operation status. Database Service → Query result or updated records.

**Parents** · [Computing](stencils-process.md#p-computing)

**Role sources** · <code>D3FEND:FileShareService</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:FileShareService</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-computing-flight-software-execution"></a>

## Flight software execution

<code>P.computing.flight_software_execution</code> · Function level

Flight state, commands and onboard inputs → Flight decisions and execution status

Used within Computing.

Flight software execution → Flight decisions and execution status. Application execution → Application response and updated state.

**Parents** · [Computing](stencils-process.md#p-computing)

**Role sources** · <code>D3FEND:FlightSoftware</code>, <code>SPARTA:SD-0.0_1.0_1.0_2.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:NL-F</code>, <code>A38:SW-BO</code>, <code>CWE:CWE-20</code>, <code>D3FEND:FlightSoftware</code>, <code>D3FEND:GNSSReceiver</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:EX-0009.01</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_2.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Gnss receiver · Modeling choice

<code>gnss_receiver</code> · Whether satellite navigation signals are received

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>D3FEND:GNSSReceiver</code> |
| <code>present</code> | <code>D3FEND:GNSSReceiver</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>A38:NL-F</code>, <code>A38:SW-BO</code>, <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>A38:NL-F</code>, <code>A38:SW-BO</code>, <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-launch-integration-operations-flight-system-safety"></a>

## Flight System Safety

<code>P.launch_integration_operations.flight_system_safety</code> · Function level

Flight state and safety limits → Safety assessment and protective action

Used within Launch Integration &amp; Operations.

Flight System Safety → Safety assessment and protective action. Flight termination → Termination command and confirmation.

**Parents** · [Launch Integration &amp; Operations](stencils-process.md#p-launch-integration-operations)

**Role sources** · <code>AEROGND:GF:Launch Monitoring Systems/Flight System Safety</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Launch Monitoring Systems/Flight System Safety</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Launch Monitoring Systems/Flight System Safety</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-vehicle-flight-termination"></a>

## Flight termination

<code>P.vehicle.flight_termination</code> · Function level

Termination request and safety interlocks → Termination command and confirmation

Used within Vehicle.

Flight termination → Termination command and confirmation. Flight System Safety → Safety assessment and protective action.

**Parents** · [Vehicle](stencils-process.md#p-vehicle)

**Role sources** · <code>SPARTA:SD-0.0_1.0_3.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_3.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-station-frequency-conversion"></a>

## Frequency Conversion

<code>P.ground_station.frequency_conversion</code> · Function level

Signal in one frequency band → Signal shifted to another band

Used within Ground Station.

Frequency Conversion → Signal shifted to another band. Amplification → Higher-power copy of the signal.

**Parents** · [Ground Station](stencils-process.md#p-ground-station)

**Role sources** · <code>AEROGND:GF:Signal Conditioning/Frequency Conversion</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Signal Conditioning/Frequency Conversion</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Signal Conditioning/Frequency Conversion</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-networking-gateway"></a>

## Gateway

<code>P.networking.gateway</code> · Function level

Traffic at a network or protocol boundary → Translated or relayed traffic

Used within Networking.

Gateway → Translated or relayed traffic. Proxy forwarding → Request forwarded on behalf of a client.

**Parents** · [Networking](stencils-process.md#p-networking)

**Role sources** · <code>ATTACK:A0009</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>ATTACK:A0009</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-sensors-and-actuators-position-reception"></a>

## GNSS reception

<code>P.sensors_and_actuators.position_reception</code> · Function level

Satellite navigation signals → Timing and ranging observations

Used within Sensors and actuators.

GNSS reception → Timing and ranging observations. Actuator drive → Drive signal and actuator status.

**Parents** · [Sensors and actuators](stencils-process.md#p-sensors-and-actuators)

**Role sources** · <code>A38:HW/GPS</code>, <code>D3FEND:GNSSReceiver</code>, <code>SPARTA:SD-0.0_1.0_9.0_1.0_1.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:HW/GPS</code>, <code>D3FEND:GNSSReceiver</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_1.0_1.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Navigation source · <code>fixed</code>

<code>navigation_source</code> · Reference used for navigation

| Allowed value | Source records |
|---|---|
| <code>GNSS</code> | <code>A38:HW/GPS</code>, <code>D3FEND:GNSSReceiver</code>, <code>SPARTA:SD-0.0_1.0_9.0_1.0_1.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-control"></a>

## Ground control

<code>P.ground_control</code> · System level

Operator input and vehicle reports → Vehicle commands and operator feedback

System process. Expand its internal functions when the diagram needs to show how it handles operator input and vehicle reports.

This system closes the loop between the pilot and vehicle. Interactive commanding covers only the conversion of live input to commands.

**Role sources** · <code>A38:4.2.3</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:4.2.3</code>, <code>A38:GCS-FQA</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>A38:4.2.3</code>, <code>AEROGND:GA:Ground Station</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Recovery path · Source classification

<code>recovery_path</code> · Alternative used when the primary control path fails

| Allowed value | Source records |
|---|---|
| <code>redundant</code> | <code>A38:GCS-FQA</code> |
| <code>single</code> | <code>A38:GCS-FQA</code> |

<a id="p-mission-operations-center-payload-command-and-control"></a>

## Ground payload commanding

<code>P.mission_operations_center.payload_command_and_control</code> · Function level

Payload task request and operational constraints → Payload commands prepared on the ground

Used within Mission Operations Center.

Ground payload commanding → Payload commands prepared on the ground. Onboard payload command processing → Local payload instructions and response.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Command and Control/Payload Command and Control</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Command and Control/Payload Command and Control</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Command and Control/Payload Command and Control</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-security-operations-center"></a>

## Ground Security Operations Center

<code>P.ground_security_operations_center</code> · System level

Security telemetry from ground assets → Investigation and response decisions

System process. Expand its internal functions when the diagram needs to show how it handles security telemetry from ground assets.

Ground Security Operations Center → Investigation and response decisions. Mission Operations Center → Mission plans, commands and operational assessments.

**Role sources** · <code>AEROGND:GA:Ground Security Operations Center</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Security Operations Center</code>, <code>AEROGND:GF:Deception and Decoy Services/Adversary Deception Techniques</code>, <code>AEROGND:GF:Defensive Cyber Ops (DCO)/Active Defense Execution</code>, <code>AEROGND:GF:Defensive Cyber Ops (DCO)/Intrusion Detection / Anomaly Detection</code>, <code>AEROGND:GF:Defensive Cyber Ops (DCO)/SOC Automation &amp; Orchestration (SOAR)</code>, <code>AEROGND:GF:Defensive Cyber Ops (DCO)/Threat Intelligence Correlation</code>, <code>AEROGND:GF:Incident Response &amp; Management/Cyber Incident Coordination</code>, <code>AEROGND:GF:Incident Response &amp; Management/Malware and Artifact Analysis</code>, <code>AEROGND:GF:Mission Monitoring and Situational Awareness/Asset and Threat Telemetry Aggregation</code>, <code>AEROGND:GF:Mission Monitoring and Situational Awareness/Red Team Integration &amp; Adversary Emulation</code>, <code>AEROGND:GF:Mission Monitoring and Situational Awareness/Vulnerability Risk Management</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GA:Ground Security Operations Center</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-station"></a>

## Ground Station

<code>P.ground_station</code> · System level

Vehicle downlink and ground commands → Received data and uplink transmissions

System process. Expand its internal functions when the diagram needs to show how it handles vehicle downlink and ground commands.

The station terminates the physical link. Ground station service represents the service that allocates contact time to customers.

**Role sources** · <code>AEROGND:GA:Ground Station</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GF:Antenna Control &amp; Management/Actuators &amp; Sensors</code>, <code>AEROGND:GF:Antenna Control &amp; Management/Auto-tracking</code>, <code>AEROGND:GF:Antenna Control &amp; Management/Beam Pattern Calibration</code>, <code>AEROGND:GF:Antenna Control &amp; Management/Polarization Handling</code>, <code>AEROGND:GF:Antenna Control &amp; Management/Servo-driving</code>, <code>AEROGND:GF:Ground Station Defenses/Anti-jamming Systems</code>, <code>AEROGND:GF:Signal Conditioning/Air to Cable (Antenna Interface)</code>, <code>AEROGND:GF:Signal Conditioning/Amplification (LNA/HPA)</code>, <code>AEROGND:GF:Signal Conditioning/Data Mux / Demux</code>, <code>AEROGND:GF:Signal Conditioning/Frequency Conversion</code>, <code>AEROGND:GF:Signal Conditioning/Ranging / Doppler Measure</code>, <code>AEROGND:GF:Signal Conditioning/Signal Processing &amp; Analog to Digital Conversion (ADC)</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-station-as-a-service"></a>

## Ground station service

<code>P.ground_station_as_a_service</code> · System level

Customer requests and station capacity → Provisioned ground contact and data delivery

System process. Expand its internal functions when the diagram needs to show how it handles customer requests and station capacity.

This role manages customer access to station resources. Ground Station handles the physical link.

**Role sources** · <code>AEROGND:GA:Ground Station as a Service (GaaS)</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station as a Service (GaaS)</code>, <code>AEROGND:GF:Access &amp; Credential Management/API Credential and Token Management</code>, <code>AEROGND:GF:Access Scheduling Interface/Scheduling API Access</code>, <code>AEROGND:GF:Command and Telemetry Gateways/Command Uplink Gateway</code>, <code>AEROGND:GF:Command and Telemetry Gateways/Telemetry Downlink Gateway</code>, <code>AEROGND:GF:Encryption &amp; Network Security/GaaS Link Encryption</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-industrial-control-human-machine-interface"></a>

## Human machine interface

<code>P.industrial_control.human_machine_interface</code> · Function level

Process state and operator input → Displayed readings and operator commands

Used within Industrial control.

Human machine interface → Displayed readings and operator commands. Operator interface → User requests and displayed responses.

**Parents** · [Industrial control](stencils-process.md#p-industrial-control)

**Role sources** · <code>ATTACK:A0002</code>, <code>D3FEND:HMIApplication</code>, <code>D3FEND:HMIApplicationProcess</code>, <code>D3FEND:OTHumanMachineInterface</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>ATTACK:A0002</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:HMIApplication</code>, <code>D3FEND:HMIApplicationProcess</code>, <code>D3FEND:OTHumanMachineInterface</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-communications-identification-broadcast"></a>

## Identification broadcast processing

<code>P.communications.identification_broadcast</code> · Function level

Received identification messages → Decoded identity and reported position

Used within Communications.

Identification broadcast processing → Decoded identity and reported position. Routing advertisement → Route information announced to neighbors.

**Parents** · [Communications](stencils-process.md#p-communications)

**Role sources** · <code>A38:HW/ADS-B, Remote ID</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:HW-J/ADSB-ID</code>, <code>A38:HW/ADS-B, Remote ID</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Transceiver role · Source classification

<code>transceiver_role</code> · Whether this endpoint sends, receives or does both

| Allowed value | Source records |
|---|---|
| <code>bidirectional</code> | <code>A38:HW-J/ADSB-ID</code> |
| <code>receive</code> | <code>A38:HW-J/ADSB-ID</code> |
| <code>transmit</code> | <code>A38:HW-J/ADSB-ID</code> |

<a id="p-industrial-control"></a>

## Industrial control

<code>P.industrial_control</code> · System level

Field measurements, process goals and commands → Control outputs and process reports

System process. Expand its internal functions when the diagram needs to show how it handles field measurements, process goals and commands.

Industrial control → Control outputs and process reports. Sensors and actuators → Measurement data and actuator commands.

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>ATTACK:A0002</code>, <code>ATTACK:A0003</code>, <code>ATTACK:A0004</code>, <code>ATTACK:A0005</code>, <code>ATTACK:A0010</code>, <code>ATTACK:A0013</code>, <code>ATTACK:A0017</code>, <code>ATTACK:A0018</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:HMIApplication</code>, <code>D3FEND:HMIApplicationProcess</code>, <code>D3FEND:IOModule</code>, <code>D3FEND:OTControlLogicProcess</code>, <code>D3FEND:OTController</code>, <code>D3FEND:OTHumanMachineInterface</code>, <code>D3FEND:OTIOModule</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-industrial-control-process-control"></a>

## Industrial controller operation

<code>P.industrial_control.process_control</code> · Function level

Controller state and requested operating mode → Mode changes and field operation status

Used within Industrial control.

This function handles controller modes and field operations. Control law execution calculates the control output.

**Parents** · [Industrial control](stencils-process.md#p-industrial-control)

**Role sources** · <code>ATTACK:A0003</code>, <code>ATTACK:A0004</code>, <code>ATTACK:A0005</code>, <code>ATTACK:A0010</code>, <code>ATTACK:A0017</code>, <code>ATTACK:A0018</code>, <code>D3FEND:OTController</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>ATTACK:A0003</code>, <code>ATTACK:A0004</code>, <code>ATTACK:A0005</code>, <code>ATTACK:A0010</code>, <code>ATTACK:A0017</code>, <code>ATTACK:A0018</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:OTController</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Controller type · Source classification

<code>controller_type</code> · Kind of controller executing the logic

| Allowed value | Source records |
|---|---|
| <code>distributed_control_system_controller</code> | <code>ATTACK:A0017</code> |
| <code>intelligent_electronic_device</code> | <code>ATTACK:A0005</code> |
| <code>ot_controller</code> | <code>D3FEND:OTController</code> |
| <code>programmable_automation_controller</code> | <code>ATTACK:A0018</code> |
| <code>programmable_logic_controller</code> | <code>ATTACK:A0003</code> |
| <code>remote_terminal_unit</code> | <code>ATTACK:A0004</code> |
| <code>safety_controller</code> | <code>ATTACK:A0010</code> |

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-infrastructure-as-code-platform-as-code"></a>

## Infrastructure as Code / Platform as Code

<code>P.mission_operations_center.infrastructure_as_code_platform_as_code</code> · Function level

Declarative infrastructure definitions → Provisioned platform state

Used within Mission Operations Center.

Infrastructure as Code / Platform as Code → Provisioned platform state. Secure Configuration Management → Applied settings and compliance status.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Engineering Operations/Infrastructure as Code / Platform as Code</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Engineering Operations/Infrastructure as Code / Platform as Code</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Engineering Operations/Infrastructure as Code / Platform as Code</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-cryptographic-processing-integrity-check"></a>

## Integrity Check

<code>P.cryptographic_processing.integrity_check</code> · Function level

Content and expected integrity reference → Integrity verdict

Used within Cryptographic processing.

Integrity Check → Integrity verdict. Encryption and decryption → Encrypted or decrypted data.

**Parents** · [Cryptographic processing](stencils-process.md#p-cryptographic-processing)

**Role sources** · <code>SPARTA:SD-0.0_1.0_2.0_3.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_2.0_3.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-real-time-commanding-interface"></a>

## Interactive commanding

<code>P.mission_operations_center.real_time_commanding_interface</code> · Function level

Live operator action → Command ready for immediate transmission

Used within Ground control, Mission Operations Center. The same function can be part of any of these systems.

Interactive commanding → Command ready for immediate transmission. Command Sequencing → Ordered command sequence.

**Parents** · [Ground control](stencils-process.md#p-ground-control), [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Command and Control/Real-time Commanding Interface</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:4.2.3</code>, <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GF:Command and Control/Real-time Commanding Interface</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GF:Command and Control/Real-time Commanding Interface</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-shared-intrusion-detection"></a>

## Intrusion detection

<code>P.shared.intrusion_detection</code> · Function level

Observed events and detection criteria → Intrusion alerts

Used within Command and data handling, Computing, Ground Security Operations Center. The same function can be part of any of these systems.

Intrusion detection → Intrusion alerts. Security event collection → Collected security events.

**Parents** · [Command and data handling](stencils-process.md#p-command-and-data-handling), [Computing](stencils-process.md#p-computing), [Ground Security Operations Center](stencils-process.md#p-ground-security-operations-center)

**Role sources** · <code>AEROGND:GF:Defensive Cyber Ops (DCO)/Intrusion Detection / Anomaly Detection</code>, <code>D3FEND:IntrusionDetectionSystem</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_10.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GF:Defensive Cyber Ops (DCO)/Intrusion Detection / Anomaly Detection</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:IntrusionDetectionSystem</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_10.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GF:Defensive Cyber Ops (DCO)/Intrusion Detection / Anomaly Detection</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-networking-ips-and-dns"></a>

## IP address and DNS management

<code>P.networking.ips_and_dns</code> · Function level

Address assignments and name records → Managed address and DNS mappings

Used within Networking.

IP address and DNS management → Managed address and DNS mappings. DHCP Service → IP lease and network options.

**Parents** · [Networking](stencils-process.md#p-networking)

**Role sources** · <code>AEROGND:GF:IP Address &amp; Name Services/IPs and DNS</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:IP Address &amp; Name Services/IPs and DNS</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:IP Address &amp; Name Services/IPs and DNS</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-launch-integration-operations-launch-control"></a>

## Launch control

<code>P.launch_integration_operations.launch_control</code> · Function level

Launch sequence and readiness state → Launch decisions and sequence commands

Used within Launch Integration &amp; Operations.

Launch control → Launch decisions and sequence commands. Launch equipment control → Launch equipment drive instructions.

**Parents** · [Launch Integration &amp; Operations](stencils-process.md#p-launch-integration-operations)

**Role sources** · <code>AEROGND:GF:Launch Control Center/Launch Control Software</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Launch Control Center/Launch Control Software</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Launch Control Center/Launch Control Software</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-launch-integration-operations-launch-equipment-control"></a>

## Launch equipment control

<code>P.launch_integration_operations.launch_equipment_control</code> · Function level

Equipment status and ground commands → Launch equipment drive instructions

Used within Launch Integration &amp; Operations.

Launch equipment control → Launch equipment drive instructions. Launch control → Launch decisions and sequence commands.

**Parents** · [Launch Integration &amp; Operations](stencils-process.md#p-launch-integration-operations)

**Role sources** · <code>AEROGND:GF:Facility Management/Industrial Control Systems (ICS) / Operational Technology (OT)</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Facility Management/Industrial Control Systems (ICS) / Operational Technology (OT)</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Facility Management/Industrial Control Systems (ICS) / Operational Technology (OT)</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-launch-integration-operations"></a>

## Launch Integration & Operations

<code>P.launch_integration_operations</code> · System level

Launch plan and integrated system state → Coordinated launch actions and status

System process. Expand its internal functions when the diagram needs to show how it handles launch plan and integrated system state.

Launch Integration &amp; Operations → Coordinated launch actions and status. Mission Operations Center → Mission plans, commands and operational assessments.

**Role sources** · <code>AEROGND:GA:Launch Integration &amp; Operations</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Launch Integration &amp; Operations</code>, <code>AEROGND:GF:Facility Management/Industrial Control Systems (ICS) / Operational Technology (OT)</code>, <code>AEROGND:GF:Launch Control Center/Launch Control Software</code>, <code>AEROGND:GF:Launch Integration Testing/Data Analysis</code>, <code>AEROGND:GF:Launch Integration Testing/Test Management</code>, <code>AEROGND:GF:Launch Monitoring Systems/Flight System Safety</code>, <code>AEROGND:GF:Launch Monitoring Systems/Launch Visualization</code>, <code>AEROGND:GF:Launch Monitoring Systems/Telemetry Collection</code>, <code>AEROGND:GF:Launch Security Services/Access Control</code>, <code>AEROGND:GF:Launch Security Services/Cryptographic Services</code>, <code>AEROGND:GF:Launch Security Services/Cybersecurity Operations</code>, <code>AEROGND:GF:Spacecraft Communication/Telemetry and Commanding Relay</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GA:Launch Integration &amp; Operations</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-launch-integration-operations-launch-visualization"></a>

## Launch Visualization

<code>P.launch_integration_operations.launch_visualization</code> · Function level

Launch data and event timeline → Operator view of launch progress

Used within Launch Integration &amp; Operations.

Launch Visualization → Operator view of launch progress. Telemetry Trending and Visualization → Trends and visual summaries.

**Parents** · [Launch Integration &amp; Operations](stencils-process.md#p-launch-integration-operations)

**Role sources** · <code>AEROGND:GF:Launch Monitoring Systems/Launch Visualization</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Launch Monitoring Systems/Launch Visualization</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Launch Monitoring Systems/Launch Visualization</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-networking-mail-relay"></a>

## Mail relay

<code>P.networking.mail_relay</code> · Function level

Accepted email and routing information → Message forwarded to the next mail server

Used within Networking.

Mail relay → Message forwarded to the next mail server. Mail Service → Mail delivery and retrieval results.

**Parents** · [Networking](stencils-process.md#p-networking)

**Role sources** · <code>D3FEND:MessageTransferAgent</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:MessageTransferAgent</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-computing-mail-service"></a>

## Mail Service

<code>P.computing.mail_service</code> · Function level

Messages and mailbox operations → Mail delivery and retrieval results

Used within Computing.

Mail Service → Mail delivery and retrieval results. Mail relay → Message forwarded to the next mail server.

**Parents** · [Computing](stencils-process.md#p-computing)

**Role sources** · <code>D3FEND:MailService</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:MailService</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-security-operations-center-malware-and-artifact-analysis"></a>

## Malware and Artifact Analysis

<code>P.ground_security_operations_center.malware_and_artifact_analysis</code> · Function level

Suspicious files and runtime artifacts → Behavioral findings and indicators

Used within Ground Security Operations Center.

Malware and Artifact Analysis → Behavioral findings and indicators. Threat Intelligence Correlation → Correlated security findings.

**Parents** · [Ground Security Operations Center](stencils-process.md#p-ground-security-operations-center)

**Role sources** · <code>AEROGND:GF:Incident Response &amp; Management/Malware and Artifact Analysis</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Incident Response &amp; Management/Malware and Artifact Analysis</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Incident Response &amp; Management/Malware and Artifact Analysis</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-propulsion-maneuver-execution"></a>

## Maneuver execution

<code>P.propulsion.maneuver_execution</code> · Function level

Maneuver plan and current vehicle state → Timed maneuver commands and completion status

Used within Propulsion.

Maneuver execution → Timed maneuver commands and completion status. Thrust actuation → Thruster valve commands and firing status.

**Parents** · [Propulsion](stencils-process.md#p-propulsion)

**Role sources** · <code>SPARTA:SD-0.0_1.0_5.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_9.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_9.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Maneuver kind · Source classification

<code>maneuver_kind</code> · Intended change in vehicle motion

| Allowed value | Source records |
|---|---|
| <code>collision_avoidance_maneuvers</code> | <code>SPARTA:SD-0.0_1.0_5.0_10.0</code> |
| <code>deorbit_and_end_of_mission_maneuvers</code> | <code>SPARTA:SD-0.0_1.0_5.0_7.0</code> |
| <code>orbit_insertion</code> | <code>SPARTA:SD-0.0_1.0_5.0_3.0</code> |
| <code>orbit_lowering_maneuvers</code> | <code>SPARTA:SD-0.0_1.0_5.0_9.0</code> |
| <code>orbit_raising_maneuvers</code> | <code>SPARTA:SD-0.0_1.0_5.0_8.0</code> |
| <code>spin_up_spin_down_maneuvers</code> | <code>SPARTA:SD-0.0_1.0_5.0_11.0</code> |
| <code>station_keeping</code> | <code>SPARTA:SD-0.0_1.0_5.0_6.0</code> |
| <code>trajectory_corrections</code> | <code>SPARTA:SD-0.0_1.0_5.0_4.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-vehicle-mechanism-deployment"></a>

## Mechanism deployment

<code>P.vehicle.mechanism_deployment</code> · Function level

Deployment request and mechanism state → Release commands and deployment status

Used within Payload, Vehicle. The same function can be part of any of these systems.

Mechanism deployment → Release commands and deployment status. Capture and latching → Latch commands and coupling status.

**Parents** · [Payload](stencils-process.md#p-payload), [Vehicle](stencils-process.md#p-vehicle)

**Role sources** · <code>SPARTA:SD-0.0_1.0_7.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_7.0_2.0_1.0</code>, <code>SPARTA:SD-0.0_2.0_5.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_7.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_7.0_2.0_1.0</code>, <code>SPARTA:SD-0.0_2.0_5.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Deployment target · Source classification

<code>deployment_target</code> · Object being extended, released or positioned

| Allowed value | Source records |
|---|---|
| <code>payload</code> | <code>SPARTA:SD-0.0_2.0_5.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-mission-data-processing"></a>

## Mission Data Processing

<code>P.mission_operations_center.mission_data_processing</code> · Function level

Raw mission observations → Processed mission products

Used within Mission Operations Center.

Mission Data Processing → Processed mission products. Data Distribution Services → Copies routed to subscribers.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Data Processing/Mission Data Processing</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Data Processing/Mission Data Processing</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Data Processing/Mission Data Processing</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center"></a>

## Mission Operations Center

<code>P.mission_operations_center</code> · System level

Mission objectives and vehicle reports → Mission plans, commands and operational assessments

System process. Expand its internal functions when the diagram needs to show how it handles mission objectives and vehicle reports.

Mission Operations Center → Mission plans, commands and operational assessments. Ground control → Vehicle commands and operator feedback.

**Role sources** · <code>AEROGND:GA:Mission Operations Center</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Mission Operations Center</code>, <code>AEROGND:GF:Command and Control/Command &amp; Telemetry Dictionary Management</code>, <code>AEROGND:GF:Command and Control/Command History Logging and Playback</code>, <code>AEROGND:GF:Command and Control/Command Sequencing</code>, <code>AEROGND:GF:Command and Control/Payload Command and Control</code>, <code>AEROGND:GF:Command and Control/Real-time Commanding Interface</code>, <code>AEROGND:GF:Data Processing/Data Distribution Services</code>, <code>AEROGND:GF:Data Processing/Ephemeris Management</code>, <code>AEROGND:GF:Data Processing/Mission Data Processing</code>, <code>AEROGND:GF:Data Processing/Resource Estimation/Modeling and Allocation</code>, <code>AEROGND:GF:Data Processing/Telemetry Ingestion and Decoding</code>, <code>AEROGND:GF:Engineering Operations/Anomaly Detection and Trend Analysis</code>, <code>AEROGND:GF:Engineering Operations/Asset Resource Modeling</code>, <code>AEROGND:GF:Engineering Operations/Infrastructure as Code / Platform as Code</code>, <code>AEROGND:GF:Engineering Operations/Operator Console Management</code>, <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code>, <code>AEROGND:GF:Engineering Operations/Rate Checkers</code>, <code>AEROGND:GF:Engineering Operations/Spacecraft Performance Monitoring</code>, <code>AEROGND:GF:Engineering Operations/Telemetry Trending and Visualization</code>, <code>AEROGND:GF:Engineering Operations/Time Synchronization Services</code>, <code>AEROGND:GF:MOC Security Services/Audit Logging &amp; Centralized Log Management</code>, <code>AEROGND:GF:MOC Security Services/Crypto Services</code>, <code>AEROGND:GF:MOC Security Services/Cyber Access Control</code>, <code>AEROGND:GF:MOC Security Services/Host Monitoring</code>, <code>AEROGND:GF:MOC Security Services/Patch and Vulnerability Management</code>, <code>AEROGND:GF:MOC Security Services/Remote Access Security &amp; Session Management</code>, <code>AEROGND:GF:MOC Security Services/Secure Configuration Management</code>, <code>AEROGND:GF:Mission Management/Orbit Determination</code>, <code>AEROGND:GF:Mission Management/Orbit Propagation/Pass Predictions</code>, <code>AEROGND:GF:Mission Management/Planning</code>, <code>AEROGND:GF:Mission Management/Scheduling</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GA:Mission Operations Center</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-networking-mission-partner-integration"></a>

## Mission partner integration

<code>P.networking.mission_partner_integration</code> · Function level

Partner requests and exchange agreements → Mission information shared across organizations

Used within Networking.

Mission partner integration → Mission information shared across organizations. Enterprise it integration → Exchange with enterprise IT services.

**Parents** · [Networking](stencils-process.md#p-networking)

**Role sources** · <code>AEROGND:GF:External Connectivity Services/Mission Partner Integration</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:External Connectivity Services/Mission Partner Integration</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:External Connectivity Services/Mission Partner Integration</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-communications-modulation"></a>

## Modulation

<code>P.communications.modulation</code> · Function level

Symbols and carrier settings → Modulated transmission signal

Used within Communications.

Modulation → Modulated transmission signal. Transmission and reception → Transmitted signals and received data.

**Parents** · [Communications](stencils-process.md#p-communications)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_15.0_2.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_2.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-networking-network-reporting"></a>

## Network reporting

<code>P.networking.network_reporting</code> · Function level

Network measurements and events → Network status report

Used within Networking.

Network reporting → Network status report. Security event collection → Collected security events.

**Parents** · [Networking](stencils-process.md#p-networking)

**Role sources** · <code>D3FEND:NetworkAgent</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:NetworkAgent</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-networking"></a>

## Networking

<code>P.networking</code> · System level

Packets and network policy → Traffic delivered across network interfaces

System process. Expand its internal functions when the diagram needs to show how it handles packets and network policy.

Networking → Traffic delivered across network interfaces. Computing → Computed results and runtime state.

**Role sources** · <code>AEROGND:GA:Ground Networking Services</code>, <code>AEROGND:GF:Network Access Control Services/Routing and Switching Operations</code>, <code>D3FEND:NetworkNode</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Networking Services</code>, <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GF:External Connectivity Services/Enterprise IT Integration</code>, <code>AEROGND:GF:External Connectivity Services/Mission Partner Integration</code>, <code>AEROGND:GF:IP Address &amp; Name Services/IPs and DNS</code>, <code>AEROGND:GF:Management Network/Bootstrapping Protocols</code>, <code>AEROGND:GF:Management Network/Out-of-Band Access Control</code>, <code>AEROGND:GF:Network Access Control Services/Perimeter Enforcement</code>, <code>AEROGND:GF:Network Access Control Services/Protocol Stack Management</code>, <code>AEROGND:GF:Network Access Control Services/Routing and Switching Operations</code>, <code>AEROGND:GF:Network Access Control Services/Routing and Traffic Integrity</code>, <code>AEROGND:GF:Network Access Control Services/Transport/Network-Layer Encryption</code>, <code>AEROGND:GF:Network Monitoring and Visibility/Network Traffic Monitoring</code>, <code>AEROGND:GF:Network Time Services/Time Distribution Management</code>, <code>ATTACK:A0009</code>, <code>ATTACK:A0011</code>, <code>ATTACK:A0014</code>, <code>ATTACK:A0015</code>, <code>ATTACK:A0016</code>, <code>D3FEND:ApplicationLayerFirewall</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Firewall</code>, <code>D3FEND:ForwardProxyServer</code>, <code>D3FEND:Host-basedFirewall</code>, <code>D3FEND:IntrusionPreventionSystem</code>, <code>D3FEND:MessageTransferAgent</code>, <code>D3FEND:Network</code>, <code>D3FEND:NetworkAgent</code>, <code>D3FEND:NetworkNode</code>, <code>D3FEND:PhysicalDataDiode</code>, <code>D3FEND:ProxyServer</code>, <code>D3FEND:ReverseProxyServer</code>, <code>D3FEND:Router</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:Switch</code>, <code>D3FEND:User</code>, <code>D3FEND:VPNServer</code>, <code>D3FEND:WebApplicationFirewall</code>, <code>D3FEND:WirelessAccessPoint</code>, <code>D3FEND:WirelessRouter</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Networking Services</code>, <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GF:Network Access Control Services/Routing and Switching Operations</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Forwarding service · Source classification

<code>forwarding_service</code> · Network forwarding function provided

| Allowed value | Source records |
|---|---|
| <code>routing_and_switching</code> | <code>AEROGND:GF:Network Access Control Services/Routing and Switching Operations</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-command-and-data-handling-data-processing"></a>

## Onboard data processing

<code>P.command_and_data_handling.data_processing</code> · Function level

Raw onboard inputs and processing instructions → Processed onboard data

Used within Command and data handling.

Onboard data processing → Processed onboard data. Mission Data Processing → Processed mission products.

**Parents** · [Command and data handling](stencils-process.md#p-command-and-data-handling)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_8.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_8.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-payload-payload-command-processing"></a>

## Onboard payload command processing

<code>P.payload.payload_command_processing</code> · Function level

Received payload command and payload state → Local payload instructions and response

Used within Payload.

Onboard payload command processing → Local payload instructions and response. Ground payload commanding → Payload commands prepared on the ground.

**Parents** · [Payload](stencils-process.md#p-payload)

**Role sources** · <code>SPARTA:SD-0.0_2.0_6.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_2.0_6.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-networking-one-way-forwarding"></a>

## One-way forwarding

<code>P.networking.one_way_forwarding</code> · Function level

Traffic from the permitted side → Traffic delivered in one direction only

Used within Networking.

One-way forwarding → Traffic delivered in one direction only. Traffic filtering → Permitted packets and drop decisions.

**Parents** · [Networking](stencils-process.md#p-networking)

**Role sources** · <code>D3FEND:PhysicalDataDiode</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:PhysicalDataDiode</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-computing-operating-system-services"></a>

## Operating system services

<code>P.computing.operating_system_services</code> · Function level

System calls and resource requests → Operating system responses and allocations

Used within Computing.

Operating system services → Operating system responses and allocations. Application execution → Application response and updated state.

**Parents** · [Computing](stencils-process.md#p-computing)

**Role sources** · <code>D3FEND:DisplayDeviceDriver</code>, <code>D3FEND:HardwareClockDeviceDriver</code>, <code>D3FEND:HardwareDriver</code>, <code>D3FEND:HardwareTimerDeviceDriver</code>, <code>D3FEND:Kernel</code>, <code>D3FEND:OperatingSystem</code>, <code>D3FEND:OperatingSystemProcess</code>, <code>D3FEND:Real-timeOperatingSystem</code>, <code>D3FEND:SystemInitProcess</code>, <code>D3FEND:SystemServiceSoftware</code>, <code>D3FEND:SystemSoftware</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_13.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_8.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:DisplayDeviceDriver</code>, <code>D3FEND:HardwareClockDeviceDriver</code>, <code>D3FEND:HardwareDriver</code>, <code>D3FEND:HardwareTimerDeviceDriver</code>, <code>D3FEND:Kernel</code>, <code>D3FEND:OperatingSystem</code>, <code>D3FEND:OperatingSystemProcess</code>, <code>D3FEND:Real-timeOperatingSystem</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:SystemInitProcess</code>, <code>D3FEND:SystemServiceSoftware</code>, <code>D3FEND:SystemSoftware</code>, <code>D3FEND:User</code>, <code>SPARTA:EX-0009.02</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_13.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_8.0</code>

### Cpu allocation · Modeling choice

<code>cpu_allocation</code> · How processor time is assigned

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_1.0</code> |
| <code>present</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_1.0</code> |

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Device drivers · Modeling choice

<code>device_drivers</code> · Whether hardware is accessed through device drivers

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_5.0</code> |
| <code>present</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_5.0</code> |

### Driver type · Source classification

<code>driver_type</code> · Kind of driver handling the device

| Allowed value | Source records |
|---|---|
| <code>display_device_driver</code> | <code>D3FEND:DisplayDeviceDriver</code> |
| <code>hardware_clock_device_driver</code> | <code>D3FEND:HardwareClockDeviceDriver</code> |
| <code>hardware_timer_device_driver</code> | <code>D3FEND:HardwareTimerDeviceDriver</code> |

### Execution role · Source classification

<code>execution_role</code> · Responsibility of this runtime component

| Allowed value | Source records |
|---|---|
| <code>operating_system</code> | <code>D3FEND:OperatingSystemProcess</code> |
| <code>system_init</code> | <code>D3FEND:SystemInitProcess</code> |

### Fault tolerance · Modeling choice

<code>fault_tolerance</code> · How operation continues after a fault

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_8.0</code> |
| <code>present</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_8.0</code> |

### Input output operations · Modeling choice

<code>input_output_operations</code> · Operations available on device inputs and outputs

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_6.0</code> |
| <code>present</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_6.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Memory allocation · Modeling choice

<code>memory_allocation</code> · How memory is assigned

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_2.0</code> |
| <code>present</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_2.0</code> |

### Network stack · Modeling choice

<code>network_stack</code> · Communications software available on the host

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_10.0</code> |
| <code>present</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_10.0</code> |

### Os component · Source classification

<code>os_component</code> · Part of the operating system involved

| Allowed value | Source records |
|---|---|
| <code>hardware_driver</code> | <code>D3FEND:HardwareDriver</code> |
| <code>kernel</code> | <code>D3FEND:Kernel</code> |
| <code>system_service_software</code> | <code>D3FEND:SystemServiceSoftware</code> |
| <code>system_software</code> | <code>D3FEND:SystemSoftware</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Privilege enforcement · Modeling choice

<code>privilege_enforcement</code> · Whether assigned privileges are enforced

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>SPARTA:EX-0009.02</code> |
| <code>present</code> | <code>SPARTA:EX-0009.02</code> |

### Process isolation · Modeling choice

<code>process_isolation</code> · How running processes are separated

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_11.0</code> |
| <code>present</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_11.0</code> |

### Real time constraints · Modeling choice

<code>real_time_constraints</code> · Timing requirements for completing the operation

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_4.0</code> |
| <code>present</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_4.0</code> |

### Scheduling class · Source classification

<code>scheduling_class</code> · How the scheduler treats the task

| Allowed value | Source records |
|---|---|
| <code>real_time</code> | <code>D3FEND:Real-timeOperatingSystem</code> |

### Security hardenings · Modeling choice

<code>security_hardenings</code> · Additional protections applied to the system

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_13.0</code> |
| <code>present</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_13.0</code> |

### Task prioritization · Modeling choice

<code>task_prioritization</code> · How competing tasks are ordered

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_3.0</code> |
| <code>present</code> | <code>SPARTA:SD-0.0_1.0_1.0_14.0_3.0</code> |

<a id="p-mission-operations-center-operator-console-management"></a>

## Operator Console Management

<code>P.mission_operations_center.operator_console_management</code> · Function level

Operator profiles and console configuration → Configured workstations and sessions

Used within Mission Operations Center.

Operator Console Management → Configured workstations and sessions. Operator interface → User requests and displayed responses.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Engineering Operations/Operator Console Management</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Engineering Operations/Operator Console Management</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Engineering Operations/Operator Console Management</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-computing-operator-interface"></a>

## Operator interface

<code>P.computing.operator_interface</code> · Function level

User actions and system state → User requests and displayed responses

Used within Computing.

Operator interface → User requests and displayed responses. Operator Console Management → Configured workstations and sessions.

**Parents** · [Computing](stencils-process.md#p-computing)

**Role sources** · <code>D3FEND:CommandLineInterface</code>, <code>D3FEND:DisplayServer</code>, <code>D3FEND:GraphicalUserInterface</code>, <code>D3FEND:UserInterface</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:CommandLineInterface</code>, <code>D3FEND:DisplayServer</code>, <code>D3FEND:GraphicalUserInterface</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>D3FEND:UserInterface</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Interface type · Source classification

<code>interface_type</code> · Technology used by the interface

| Allowed value | Source records |
|---|---|
| <code>command_line_interface</code> | <code>D3FEND:CommandLineInterface</code> |
| <code>display_server</code> | <code>D3FEND:DisplayServer</code> |
| <code>generic</code> | <code>D3FEND:UserInterface</code> |
| <code>graphical_user_interface</code> | <code>D3FEND:GraphicalUserInterface</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-orbit-determination"></a>

## Orbit Determination

<code>P.mission_operations_center.orbit_determination</code> · Function level

Tracking observations and time tags → Estimated orbital state

Used within Mission Operations Center.

Orbit Determination → Estimated orbital state. Ephemeris Management → Maintained ephemeris records.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Mission Management/Orbit Determination</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Mission Management/Orbit Determination</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Mission Management/Orbit Determination</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-orbit-propagation-pass-predictions"></a>

## Orbit Propagation/Pass Predictions

<code>P.mission_operations_center.orbit_propagation_pass_predictions</code> · Function level

Current orbital state and time window → Predicted trajectory and contact windows

Used within Mission Operations Center.

Orbit Propagation/Pass Predictions → Predicted trajectory and contact windows. Orbit Determination → Estimated orbital state.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Mission Management/Orbit Propagation/Pass Predictions</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Mission Management/Orbit Propagation/Pass Predictions</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Mission Management/Orbit Propagation/Pass Predictions</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-networking-out-of-band-access-control"></a>

## Out of band access control

<code>P.networking.out_of_band_access_control</code> · Function level

Management connection and dedicated access policy → Accepted or blocked out-of-band session

Used within Networking.

Out of band access control → Accepted or blocked out-of-band session. Remote Access Security &amp; Session Management → Controlled remote session and audit events.

**Parents** · [Networking](stencils-process.md#p-networking)

**Role sources** · <code>AEROGND:GF:Management Network/Out-of-Band Access Control</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Management Network/Out-of-Band Access Control</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Management Network/Out-of-Band Access Control</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-shared-patch-management"></a>

## Patch management

<code>P.shared.patch_management</code> · Function level

Installed versions and approved patches → Patch deployment and status

Used within Mission Operations Center.

Patch management → Patch deployment and status. Secure Over-the-Air Update → Authorized installation and update status.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code>, <code>AEROGND:GF:MOC Security Services/Patch and Vulnerability Management</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code>, <code>AEROGND:GF:MOC Security Services/Patch and Vulnerability Management</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Engineering Operations/Patch and Update Management</code>, <code>AEROGND:GF:MOC Security Services/Patch and Vulnerability Management</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-payload"></a>

## Payload

<code>P.payload</code> · System level

Mission tasking and physical observations → Payload observations and status

System process. Expand its internal functions when the diagram needs to show how it handles mission tasking and physical observations.

Payload → Payload observations and status. Vehicle → Vehicle actions, status and mission data.

**Role sources** · <code>SPARTA:SD-0.0_2.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_2.0</code>, <code>SPARTA:SD-0.0_2.0_2.0</code>, <code>SPARTA:SD-0.0_2.0_5.0</code>, <code>SPARTA:SD-0.0_2.0_6.0</code>, <code>SPARTA:SD-0.0_2.0_7.0</code>, <code>SPARTA:SD-0.0_2.0_7.0_1.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-payload-payload-data-handling"></a>

## Payload data handling

<code>P.payload.payload_data_handling</code> · Function level

Payload samples and processing settings → Formatted payload products

Used within Payload.

Payload data handling → Formatted payload products. Mission Data Processing → Processed mission products.

**Parents** · [Payload](stencils-process.md#p-payload)

**Role sources** · <code>SPARTA:SD-0.0_2.0_2.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_2.0_2.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-payload-payload-telemetry-tracking-and-command"></a>

## Payload telemetry and command link

<code>P.payload.payload_telemetry_tracking_and_command</code> · Function level

Ground payload commands and return telemetry → Payload link traffic and delivery status

Used within Payload.

Payload telemetry and command link → Payload link traffic and delivery status. Onboard payload command processing → Local payload instructions and response.

**Parents** · [Payload](stencils-process.md#p-payload)

**Role sources** · <code>SPARTA:SD-0.0_2.0_7.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_2.0_7.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-networking-perimeter-enforcement"></a>

## Perimeter enforcement

<code>P.networking.perimeter_enforcement</code> · Function level

Traffic crossing the perimeter and access policy → Allowed or blocked boundary traffic

Used within Networking.

Perimeter enforcement → Allowed or blocked boundary traffic. Traffic filtering → Permitted packets and drop decisions.

**Parents** · [Networking](stencils-process.md#p-networking)

**Role sources** · <code>AEROGND:GF:Network Access Control Services/Perimeter Enforcement</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Network Access Control Services/Perimeter Enforcement</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Network Access Control Services/Perimeter Enforcement</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-planning"></a>

## Planning

<code>P.mission_operations_center.planning</code> · Function level

Mission goals and constraints → Proposed activities and dependencies

Used within Mission Operations Center.

Planning → Proposed activities and dependencies. Scheduling → Conflict-resolved timetable.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Mission Management/Planning</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Mission Management/Planning</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Mission Management/Planning</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-station-polarization-handling"></a>

## Polarization Handling

<code>P.ground_station.polarization_handling</code> · Function level

Received polarization and desired orientation → Polarization-adjusted signal

Used within Ground Station.

Polarization Handling → Polarization-adjusted signal. Beam Pattern Calibration → Beam correction parameters.

**Parents** · [Ground Station](stencils-process.md#p-ground-station)

**Role sources** · <code>AEROGND:GF:Antenna Control &amp; Management/Polarization Handling</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Antenna Control &amp; Management/Polarization Handling</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Antenna Control &amp; Management/Polarization Handling</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-attitude-determination-and-control-position-determination"></a>

## Position Determination

<code>P.attitude_determination_and_control.position_determination</code> · Function level

Position observations and time reference → Estimated spatial coordinates

Used within Attitude determination and control.

GNSS reception produces measurements. Position determination converts observations into coordinates.

**Parents** · [Attitude determination and control](stencils-process.md#p-attitude-determination-and-control)

**Role sources** · <code>SPARTA:SD-0.0_1.0_9.0_1.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_1.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-electrical-power-power-distribution"></a>

## Power distribution

<code>P.electrical_power.power_distribution</code> · Function level

Power allocation and circuit state → Branch switching commands and status

Used within Electrical power.

Power distribution → Branch switching commands and status. Power management → Power priorities and allocation decisions.

**Parents** · [Electrical power](stencils-process.md#p-electrical-power)

**Role sources** · <code>SPARTA:SD-0.0_1.0_4.0_6.0</code>, <code>SPARTA:SD-0.0_2.0_1.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_4.0_6.0</code>, <code>SPARTA:SD-0.0_2.0_1.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-electrical-power-power-management"></a>

## Power management

<code>P.electrical_power.power_management</code> · Function level

Power demand and available energy → Power priorities and allocation decisions

Used within Electrical power.

Power management → Power priorities and allocation decisions. Power distribution → Branch switching commands and status.

**Parents** · [Electrical power](stencils-process.md#p-electrical-power)

**Role sources** · <code>SPARTA:SD-0.0_1.0_4.0_10.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_4.0_10.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-electrical-power-power-monitoring"></a>

## Power monitoring

<code>P.electrical_power.power_monitoring</code> · Function level

Electrical measurements → Power status and limit warnings

Used within Electrical power.

Power monitoring → Power status and limit warnings. Power regulation → Regulator settings and feedback.

**Parents** · [Electrical power](stencils-process.md#p-electrical-power)

**Role sources** · <code>SPARTA:SD-0.0_1.0_4.0_8.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_4.0_8.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-electrical-power-power-regulation"></a>

## Power regulation

<code>P.electrical_power.power_regulation</code> · Function level

Measured voltage or current and reference → Regulator settings and feedback

Used within Electrical power.

Power regulation → Regulator settings and feedback. Power monitoring → Power status and limit warnings.

**Parents** · [Electrical power](stencils-process.md#p-electrical-power)

**Role sources** · <code>D3FEND:OTPowerSupply</code>, <code>D3FEND:PowerSupply</code>, <code>SPARTA:SD-0.0_1.0_4.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_1.0_3.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:OTPowerSupply</code>, <code>D3FEND:PowerSupply</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_4.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_1.0_3.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-access-management-privilege-management"></a>

## Privilege Management

<code>P.access_management.privilege_management</code> · Function level

Account roles and privilege policy → Assigned or revoked privileges

Used within Access management.

Privilege Management → Assigned or revoked privileges. Authorization → Permission decision.

**Parents** · [Access management](stencils-process.md#p-access-management)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_14.0_12.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_14.0_12.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-propulsion"></a>

## Propulsion

<code>P.propulsion</code> · System level

Maneuver demands and propulsion state → Thrust commands and firing status

System process. Expand its internal functions when the diagram needs to show how it handles maneuver demands and propulsion state.

Propulsion → Thrust commands and firing status. Docking → Approach instructions and coupling status.

**Role sources** · <code>SPARTA:SD-0.0_1.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_2.0_1.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:EX-0012</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_1.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_10.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_2.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_9.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_2.0_2.0</code>

### Command parameter update · Modeling choice

<code>command_parameter_update</code> · Whether a command can change operating parameters

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>SPARTA:EX-0012</code> |
| <code>enabled</code> | <code>SPARTA:EX-0012</code> |

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### File parameter update · Modeling choice

<code>file_parameter_update</code> · Whether a file can change operating parameters

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>SPARTA:EX-0012</code> |
| <code>enabled</code> | <code>SPARTA:EX-0012</code> |

### Maintenance parameter update · Modeling choice

<code>maintenance_parameter_update</code> · Whether servicing can change operating parameters

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>SPARTA:EX-0012</code> |
| <code>enabled</code> | <code>SPARTA:EX-0012</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Propulsion kind · Source classification

<code>propulsion_kind</code> · Method used to produce thrust

| Allowed value | Source records |
|---|---|
| <code>electric_propulsion</code> | <code>SPARTA:SD-0.0_1.0_5.0_1.0</code> |
| <code>nuclear_propulsion</code> | <code>SPARTA:SD-0.0_1.0_5.0_2.0</code> |
| <code>nuclear_thermal_propulsion</code> | <code>SPARTA:SD-0.0_1.0_5.0_2.0_1.0</code> |

<a id="p-command-and-data-handling-protocol-handling"></a>

## Protocol handling

<code>P.command_and_data_handling.protocol_handling</code> · Function level

Received protocol units and session state → Parsed messages and protocol responses

Used within Command and data handling.

Protocol handling → Parsed messages and protocol responses. Protocol stack management → Configured protocol stack.

**Parents** · [Command and data handling](stencils-process.md#p-command-and-data-handling)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_13.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_13.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-networking-protocol-stack-management"></a>

## Protocol stack management

<code>P.networking.protocol_stack_management</code> · Function level

Protocol configurations and layer state → Configured protocol stack

Used within Networking.

Protocol stack management → Configured protocol stack. Protocol handling → Parsed messages and protocol responses.

**Parents** · [Networking](stencils-process.md#p-networking)

**Role sources** · <code>AEROGND:GF:Network Access Control Services/Protocol Stack Management</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Network Access Control Services/Protocol Stack Management</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Network Access Control Services/Protocol Stack Management</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-docking-proximity-sensing"></a>

## Proximity sensing

<code>P.docking.proximity_sensing</code> · Function level

Relative distance and contact observations → Proximity and contact indications

Used within Docking.

This function measures proximity. Approach guidance uses those observations to calculate motion.

**Parents** · [Docking](stencils-process.md#p-docking)

**Role sources** · <code>SPARTA:SD-0.0_3.0_4.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_3.0_4.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-networking-proxy-forwarding"></a>

## Proxy forwarding

<code>P.networking.proxy_forwarding</code> · Function level

Client request and proxy policy → Request forwarded on behalf of a client

Used within Networking.

Proxy forwarding → Request forwarded on behalf of a client. Gateway → Translated or relayed traffic.

**Parents** · [Networking](stencils-process.md#p-networking)

**Role sources** · <code>D3FEND:ForwardProxyServer</code>, <code>D3FEND:ProxyServer</code>, <code>D3FEND:ReverseProxyServer</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:ForwardProxyServer</code>, <code>D3FEND:ProxyServer</code>, <code>D3FEND:ReverseProxyServer</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Proxy type · Source classification

<code>proxy_type</code> · Kind of intermediary forwarding the request

| Allowed value | Source records |
|---|---|
| <code>forward_proxy_server</code> | <code>D3FEND:ForwardProxyServer</code> |
| <code>proxy_server</code> | <code>D3FEND:ProxyServer</code> |
| <code>reverse_proxy_server</code> | <code>D3FEND:ReverseProxyServer</code> |

<a id="p-ground-station-ranging-doppler-measure"></a>

## Ranging / Doppler Measure

<code>P.ground_station.ranging_doppler_measure</code> · Function level

Signal delay and frequency shift → Range and range-rate measurements

Used within Ground Station.

Ranging / Doppler Measure → Range and range-rate measurements. Position Determination → Estimated spatial coordinates.

**Parents** · [Ground Station](stencils-process.md#p-ground-station)

**Role sources** · <code>AEROGND:GF:Signal Conditioning/Ranging / Doppler Measure</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Signal Conditioning/Ranging / Doppler Measure</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Signal Conditioning/Ranging / Doppler Measure</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-rate-checkers"></a>

## Rate Checkers

<code>P.mission_operations_center.rate_checkers</code> · Function level

Event count, time interval and limit → Rate check result

Used within Mission Operations Center.

Rate Checkers → Rate check result. Anomaly Detection and Trend Analysis → Trends and anomalous observations.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Engineering Operations/Rate Checkers</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Engineering Operations/Rate Checkers</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Engineering Operations/Rate Checkers</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-security-operations-center-red-team-integration-adversary-emulation"></a>

## Red Team Integration & Adversary Emulation

<code>P.ground_security_operations_center.red_team_integration_adversary_emulation</code> · Function level

Exercise objectives and simulated actions → Recorded control responses

Used within Ground Security Operations Center.

Red Team Integration &amp; Adversary Emulation → Recorded control responses. Adversary Deception Techniques → Simulated responses and deception alerts.

**Parents** · [Ground Security Operations Center](stencils-process.md#p-ground-security-operations-center)

**Role sources** · <code>AEROGND:GF:Mission Monitoring and Situational Awareness/Red Team Integration &amp; Adversary Emulation</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Mission Monitoring and Situational Awareness/Red Team Integration &amp; Adversary Emulation</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Mission Monitoring and Situational Awareness/Red Team Integration &amp; Adversary Emulation</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-command-and-data-handling-redundancy-analysis"></a>

## Redundancy Analysis

<code>P.command_and_data_handling.redundancy_analysis</code> · Function level

Component status and redundancy design → Availability and failover assessment

Used within Command and data handling.

Redundancy Analysis → Availability and failover assessment. Autonomous Recovery → Recovery action and resulting state.

**Parents** · [Command and data handling](stencils-process.md#p-command-and-data-handling)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_7.0_4.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_4.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-remote-access-security-session-management"></a>

## Remote Access Security & Session Management

<code>P.mission_operations_center.remote_access_security_session_management</code> · Function level

Connection request and session policy → Controlled remote session and audit events

Used within Mission Operations Center.

Remote Access Security &amp; Session Management → Controlled remote session and audit events. Out of band access control → Accepted or blocked out-of-band session.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:MOC Security Services/Remote Access Security &amp; Session Management</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:MOC Security Services/Remote Access Security &amp; Session Management</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:MOC Security Services/Remote Access Security &amp; Session Management</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-resource-estimation-modeling-and-allocation"></a>

## Resource Estimation/Modeling and Allocation

<code>P.mission_operations_center.resource_estimation_modeling_and_allocation</code> · Function level

Resource demand and supply model → Estimated needs and resource assignments

Used within Mission Operations Center.

Resource Estimation/Modeling and Allocation → Estimated needs and resource assignments. Asset Resource Modeling → Model of available resources.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Data Processing/Resource Estimation/Modeling and Allocation</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Data Processing/Resource Estimation/Modeling and Allocation</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Data Processing/Resource Estimation/Modeling and Allocation</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-networking-routing"></a>

## Routing

<code>P.networking.routing</code> · Function level

Destination and available routes → Selected next hop and forwarded packet

Used within Networking.

Routing → Selected next hop and forwarded packet. Routing and traffic integrity → Route and traffic integrity decisions.

**Parents** · [Networking](stencils-process.md#p-networking)

**Role sources** · <code>ATTACK:A0014</code>, <code>D3FEND:Router</code>, <code>D3FEND:WirelessRouter</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:NL-BH/GH</code>, <code>AEROGND:GA:Ground Station</code>, <code>ATTACK:A0014</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Router</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>D3FEND:WirelessRouter</code>, <code>SPARTA:SD-0.0</code>

### Access point · Modeling choice

<code>access_point</code> · Whether a wireless access point is present

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>D3FEND:WirelessRouter</code> |
| <code>present</code> | <code>D3FEND:WirelessRouter</code> |

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Forwarding · Source classification

<code>forwarding</code> · How traffic is passed to another interface

| Allowed value | Source records |
|---|---|
| <code>multipath</code> | <code>A38:NL-BH/GH</code> |
| <code>single_path</code> | <code>A38:NL-BH/GH</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-networking-routing-and-traffic-integrity"></a>

## Routing and traffic integrity

<code>P.networking.routing_and_traffic_integrity</code> · Function level

Route updates and expected paths → Route and traffic integrity decisions

Used within Networking.

Routing and traffic integrity → Route and traffic integrity decisions. Routing → Selected next hop and forwarded packet.

**Parents** · [Networking](stencils-process.md#p-networking)

**Role sources** · <code>AEROGND:GF:Network Access Control Services/Routing and Traffic Integrity</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Network Access Control Services/Routing and Traffic Integrity</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Network Access Control Services/Routing and Traffic Integrity</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-command-and-data-handling-safe-mode"></a>

## Safe Mode

<code>P.command_and_data_handling.safe_mode</code> · Function level

Critical fault and contingency policy → Reduced operating state and recovery status

Used within Command and data handling.

Safe Mode → Reduced operating state and recovery status. Autonomous Recovery → Recovery action and resulting state.

**Parents** · [Command and data handling](stencils-process.md#p-command-and-data-handling)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_7.0_6.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:DE-0005</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_6.0</code>

### Contingency checks · Source classification

<code>contingency_checks</code> · Checks applied during emergency or recovery operations

| Allowed value | Source records |
|---|---|
| <code>nominal</code> | <code>SPARTA:DE-0005</code> |
| <code>reduced</code> | <code>SPARTA:DE-0005</code> |

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-scheduling"></a>

## Scheduling

<code>P.mission_operations_center.scheduling</code> · Function level

Activity requests and available time slots → Conflict-resolved timetable

Used within Mission Operations Center.

Scheduling → Conflict-resolved timetable. Planning → Proposed activities and dependencies.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Mission Management/Scheduling</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Mission Management/Scheduling</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Mission Management/Scheduling</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-station-as-a-service-scheduling-api-access"></a>

## Scheduling API Access

<code>P.ground_station_as_a_service.scheduling_api_access</code> · Function level

API request and scheduling permissions → Authorized scheduling operation or denial

Used within Ground station service.

Scheduling API Access → Authorized scheduling operation or denial. API Credential and Token Management → Issued, rotated or revoked credentials.

**Parents** · [Ground station service](stencils-process.md#p-ground-station-as-a-service)

**Role sources** · <code>AEROGND:GF:Access Scheduling Interface/Scheduling API Access</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Access Scheduling Interface/Scheduling API Access</code>, <code>CWE:CWE-862</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:IA-0009</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Access Scheduling Interface/Scheduling API Access</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Tenant authorization · Source classification

<code>tenant_authorization</code> · Whether the caller may access this tenant’s resources

| Allowed value | Source records |
|---|---|
| <code>enforced</code> | <code>CWE:CWE-862</code>, <code>SPARTA:IA-0009</code> |
| <code>not_enforced</code> | <code>CWE:CWE-862</code>, <code>SPARTA:IA-0009</code> |

<a id="p-cryptographic-processing-secure-boot-and-firmware-verification"></a>

## Secure Boot and Firmware Verification

<code>P.cryptographic_processing.secure_boot_and_firmware_verification</code> · Function level

Boot image and trusted verification material → Boot authorization or rejection

Used within Cryptographic processing.

Secure Boot and Firmware Verification → Boot authorization or rejection. Boot loading → Loaded executable and startup state.

**Parents** · [Cryptographic processing](stencils-process.md#p-cryptographic-processing)

**Role sources** · <code>SPARTA:SD-0.0_1.0_2.0_5.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_2.0_5.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-secure-configuration-management"></a>

## Secure Configuration Management

<code>P.mission_operations_center.secure_configuration_management</code> · Function level

Configuration changes and approved baseline → Applied settings and compliance status

Used within Mission Operations Center.

Secure Configuration Management → Applied settings and compliance status. Infrastructure as Code / Platform as Code → Provisioned platform state.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:MOC Security Services/Secure Configuration Management</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:MOC Security Services/Secure Configuration Management</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:MOC Security Services/Secure Configuration Management</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-cryptographic-processing-secure-key-exchange-key-management"></a>

## Secure Key Exchange/Key Management

<code>P.cryptographic_processing.secure_key_exchange_key_management</code> · Function level

Key requests, identities and policy → Established, renewed or retired keys

Used within Cryptographic processing.

Secure Key Exchange/Key Management → Established, renewed or retired keys. Encryption and decryption → Encrypted or decrypted data.

**Parents** · [Cryptographic processing](stencils-process.md#p-cryptographic-processing)

**Role sources** · <code>SPARTA:SD-0.0_1.0_2.0_4.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_2.0_4.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-command-and-data-handling-secure-over-the-air-update"></a>

## Secure Over-the-Air Update

<code>P.command_and_data_handling.secure_over_the_air_update</code> · Function level

Received update and verification policy → Authorized installation and update status

Used within Command and data handling.

Secure Over-the-Air Update → Authorized installation and update status. Patch management → Patch deployment and status.

**Parents** · [Command and data handling](stencils-process.md#p-command-and-data-handling)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_3.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:SW-SCA</code>, <code>ATTACK:M1045</code>, <code>ATTACK:T1195.002</code>, <code>CWE:CWE-494</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:EX-0010.04</code>, <code>SPARTA:IA-0007.01</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_3.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Image verification · Source classification

<code>image_verification</code> · Whether the image is checked before use

| Allowed value | Source records |
|---|---|
| <code>enforced</code> | <code>A38:SW-SCA</code>, <code>ATTACK:M1045</code>, <code>ATTACK:T1195.002</code>, <code>CWE:CWE-494</code>, <code>SPARTA:EX-0010.04</code>, <code>SPARTA:IA-0007.01</code> |
| <code>not_enforced</code> | <code>A38:SW-SCA</code>, <code>ATTACK:M1045</code>, <code>ATTACK:T1195.002</code>, <code>CWE:CWE-494</code>, <code>SPARTA:EX-0010.04</code>, <code>SPARTA:IA-0007.01</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-computing-security-monitoring"></a>

## Security event collection

<code>P.computing.security_monitoring</code> · Function level

Security observations from hosts or networks → Collected security events

Used within Computing, Mission Operations Center, Networking. The same function can be part of any of these systems.

Security event collection → Collected security events. Asset inventory → Inventory of known assets.

**Parents** · [Computing](stencils-process.md#p-computing), [Mission Operations Center](stencils-process.md#p-mission-operations-center), [Networking](stencils-process.md#p-networking)

**Role sources** · <code>AEROGND:GF:MOC Security Services/Host Monitoring</code>, <code>AEROGND:GF:Network Monitoring and Visibility/Network Traffic Monitoring</code>, <code>D3FEND:ApplicationInventorySensor</code>, <code>D3FEND:CloudServiceSensor</code>, <code>D3FEND:CyberSensor</code>, <code>D3FEND:EndpointSensor</code>, <code>D3FEND:FileSystemSensor</code>, <code>D3FEND:FirmwareSensor</code>, <code>D3FEND:HostConfigurationSensor</code>, <code>D3FEND:KernelAPISensor</code>, <code>D3FEND:NetworkFlowSensor</code>, <code>D3FEND:NetworkProtocolAnalyzer</code>, <code>D3FEND:NetworkScanner</code>, <code>D3FEND:NetworkSensor</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:MOC Security Services/Host Monitoring</code>, <code>AEROGND:GF:Network Monitoring and Visibility/Network Traffic Monitoring</code>, <code>D3FEND:ApplicationInventorySensor</code>, <code>D3FEND:CloudServiceSensor</code>, <code>D3FEND:CyberSensor</code>, <code>D3FEND:EndpointSensor</code>, <code>D3FEND:FileSystemSensor</code>, <code>D3FEND:FirmwareSensor</code>, <code>D3FEND:HostConfigurationSensor</code>, <code>D3FEND:KernelAPISensor</code>, <code>D3FEND:NetworkFlowSensor</code>, <code>D3FEND:NetworkProtocolAnalyzer</code>, <code>D3FEND:NetworkScanner</code>, <code>D3FEND:NetworkSensor</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GF:MOC Security Services/Host Monitoring</code>, <code>AEROGND:GF:Network Monitoring and Visibility/Network Traffic Monitoring</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Monitoring method · Source classification

<code>monitoring_method</code> · How observations are collected

| Allowed value | Source records |
|---|---|
| <code>network_protocol_analyzer</code> | <code>D3FEND:NetworkProtocolAnalyzer</code> |
| <code>network_scanner</code> | <code>D3FEND:NetworkScanner</code> |

### Monitoring target · Source classification

<code>monitoring_target</code> · Activity or asset being monitored

| Allowed value | Source records |
|---|---|
| <code>application_inventory</code> | <code>D3FEND:ApplicationInventorySensor</code> |
| <code>cloud_service</code> | <code>D3FEND:CloudServiceSensor</code> |
| <code>cyber</code> | <code>D3FEND:CyberSensor</code> |
| <code>endpoint</code> | <code>D3FEND:EndpointSensor</code> |
| <code>file_system</code> | <code>D3FEND:FileSystemSensor</code> |
| <code>firmware</code> | <code>D3FEND:FirmwareSensor</code> |
| <code>host</code> | <code>AEROGND:GF:MOC Security Services/Host Monitoring</code> |
| <code>host_configuration</code> | <code>D3FEND:HostConfigurationSensor</code> |
| <code>kernel_api</code> | <code>D3FEND:KernelAPISensor</code> |
| <code>network</code> | <code>D3FEND:NetworkSensor</code> |
| <code>network_flow</code> | <code>D3FEND:NetworkFlowSensor</code> |
| <code>network_traffic</code> | <code>AEROGND:GF:Network Monitoring and Visibility/Network Traffic Monitoring</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-sensors-and-actuators-sensing"></a>

## Sensing

<code>P.sensors_and_actuators.sensing</code> · Function level

Physical quantity at a sensor → Measurement signal

Used within Sensors and actuators, Thermal control. The same function can be part of any of these systems.

Sensing converts a physical quantity into a signal. Data acquisition collects and timestamps samples.

**Parents** · [Sensors and actuators](stencils-process.md#p-sensors-and-actuators), [Thermal control](stencils-process.md#p-thermal-control)

**Role sources** · <code>A38:HW/Other Sensors</code>, <code>D3FEND:DigitalCamera</code>, <code>D3FEND:MotionDetector</code>, <code>D3FEND:OTSensor</code>, <code>D3FEND:ProximitySensor</code>, <code>D3FEND:Sensor</code>, <code>D3FEND:TransducerSensor</code>, <code>SPARTA:SD-0.0_1.0_8.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_7.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:HW/Other Sensors</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:DigitalCamera</code>, <code>D3FEND:MotionDetector</code>, <code>D3FEND:OTSensor</code>, <code>D3FEND:ProximitySensor</code>, <code>D3FEND:Sensor</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:TransducerSensor</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_8.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_7.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Measurand · Source classification

<code>measurand</code> · Physical quantity observed by the sensor

| Allowed value | Source records |
|---|---|
| <code>attitude</code> | <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0</code> |
| <code>motion</code> | <code>D3FEND:MotionDetector</code> |
| <code>proximity</code> | <code>D3FEND:ProximitySensor</code> |
| <code>temperature</code> | <code>SPARTA:SD-0.0_1.0_8.0_8.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Sector · Source classification

<code>sector</code> · Operational sector of the component

| Allowed value | Source records |
|---|---|
| <code>ot</code> | <code>D3FEND:OTSensor</code> |

### Sensing principle · Source classification

<code>sensing_principle</code> · Physical effect used to obtain the measurement

| Allowed value | Source records |
|---|---|
| <code>optical</code> | <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_7.0</code> |

### Sensor device · Source classification

<code>sensor_device</code> · Device taking the measurement

| Allowed value | Source records |
|---|---|
| <code>digital_camera</code> | <code>D3FEND:DigitalCamera</code> |
| <code>horizon_sensor</code> | <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_5.0</code> |
| <code>inertial_measurement_unit</code> | <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_1.0</code> |
| <code>magnetometer</code> | <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_4.0</code> |
| <code>star_tracker</code> | <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_3.0</code> |
| <code>sun_sensor</code> | <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_2.0</code> |
| <code>transducer_sensor</code> | <code>D3FEND:TransducerSensor</code> |

<a id="p-command-and-data-handling-sensor-data-analytics"></a>

## Sensor Data Analytics

<code>P.command_and_data_handling.sensor_data_analytics</code> · Function level

Samples and analysis criteria → Derived sensor features or findings

Used within Command and data handling.

Sensor Data Analytics → Derived sensor features or findings. Software Monitoring → Software status and anomaly reports.

**Parents** · [Command and data handling](stencils-process.md#p-command-and-data-handling)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_7.0_1.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_1.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-attitude-determination-and-control-sensor-fusion"></a>

## Sensor Fusion

<code>P.attitude_determination_and_control.sensor_fusion</code> · Function level

Time-aligned observations from multiple sensors → Combined state estimate

Used within Attitude determination and control.

Fusion combines multiple observations. Use attitude or position determination if a separate step estimates orientation or coordinates.

**Parents** · [Attitude determination and control](stencils-process.md#p-attitude-determination-and-control)

**Role sources** · <code>SPARTA:SD-0.0_1.0_9.0_4.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_4.0_3.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_4.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_4.0_3.0</code>

### Algorithm · Source classification

<code>algorithm</code> · Algorithm used to perform the operation

| Allowed value | Source records |
|---|---|
| <code>kalman</code> | <code>SPARTA:SD-0.0_1.0_9.0_4.0_3.0</code> |

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-sensors-and-actuators"></a>

## Sensors and actuators

<code>P.sensors_and_actuators</code> · System level

Physical observations and drive requests → Measurement data and actuator commands

System process. Expand its internal functions when the diagram needs to show how it handles physical observations and drive requests.

Sensors and actuators → Measurement data and actuator commands. Industrial control → Control outputs and process reports.

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:HW/Actuator</code>, <code>A38:HW/GPS</code>, <code>A38:HW/Other Sensors</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:Actuator</code>, <code>D3FEND:ApplicationInventorySensor</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:CloudServiceSensor</code>, <code>D3FEND:CyberSensor</code>, <code>D3FEND:DataAcquisitionAgent</code>, <code>D3FEND:DataAcquisitionUnit</code>, <code>D3FEND:DigitalCamera</code>, <code>D3FEND:EndpointSensor</code>, <code>D3FEND:FileSystemSensor</code>, <code>D3FEND:FirmwareSensor</code>, <code>D3FEND:GNSSReceiver</code>, <code>D3FEND:HostConfigurationSensor</code>, <code>D3FEND:KernelAPISensor</code>, <code>D3FEND:MotionDetector</code>, <code>D3FEND:NetworkFlowSensor</code>, <code>D3FEND:NetworkProtocolAnalyzer</code>, <code>D3FEND:NetworkScanner</code>, <code>D3FEND:NetworkSensor</code>, <code>D3FEND:OTActuator</code>, <code>D3FEND:OTSensor</code>, <code>D3FEND:ProximitySensor</code>, <code>D3FEND:Sensor</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:TransducerSensor</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_7.0_4.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_1.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_1.0_7.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_2.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Gnss receiver · Modeling choice

<code>gnss_receiver</code> · Whether satellite navigation signals are received

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>D3FEND:GNSSReceiver</code> |
| <code>present</code> | <code>D3FEND:GNSSReceiver</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-station-servo-driving"></a>

## Servo-driving

<code>P.ground_station.servo_driving</code> · Function level

Pointing demand and position feedback → Servo motor drive signal

Used within Ground Station.

Servo-driving → Servo motor drive signal. Auto-tracking → Antenna tracking corrections.

**Parents** · [Ground Station](stencils-process.md#p-ground-station)

**Role sources** · <code>AEROGND:GF:Antenna Control &amp; Management/Servo-driving</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Antenna Control &amp; Management/Servo-driving</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Antenna Control &amp; Management/Servo-driving</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-station-signal-processing-analog-to-digital-conversion"></a>

## Signal Processing & Analog to Digital Conversion

<code>P.ground_station.signal_processing_analog_to_digital_conversion</code> · Function level

Analog waveform and sampling parameters → Digitized signal samples

Used within Ground Station.

Signal Processing &amp; Analog to Digital Conversion → Digitized signal samples. Data Mux / Demux → Combined stream or individual channels.

**Parents** · [Ground Station](stencils-process.md#p-ground-station)

**Role sources** · <code>AEROGND:GF:Signal Conditioning/Signal Processing &amp; Analog to Digital Conversion (ADC)</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Signal Conditioning/Signal Processing &amp; Analog to Digital Conversion (ADC)</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Signal Conditioning/Signal Processing &amp; Analog to Digital Conversion (ADC)</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-security-operations-center-soc-automation-orchestration"></a>

## SOC Automation & Orchestration

<code>P.ground_security_operations_center.soc_automation_orchestration</code> · Function level

Security alerts and response playbooks → Coordinated automated response tasks

Used within Ground Security Operations Center.

SOC Automation &amp; Orchestration → Coordinated automated response tasks. Cyber Incident Coordination → Coordinated response decisions.

**Parents** · [Ground Security Operations Center](stencils-process.md#p-ground-security-operations-center)

**Role sources** · <code>AEROGND:GF:Defensive Cyber Ops (DCO)/SOC Automation &amp; Orchestration (SOAR)</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Defensive Cyber Ops (DCO)/SOC Automation &amp; Orchestration (SOAR)</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Defensive Cyber Ops (DCO)/SOC Automation &amp; Orchestration (SOAR)</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-command-and-data-handling-software-monitoring"></a>

## Software Monitoring

<code>P.command_and_data_handling.software_monitoring</code> · Function level

Software execution and health indicators → Software status and anomaly reports

Used within Command and data handling.

Software Monitoring → Software status and anomaly reports. Sensor Data Analytics → Derived sensor features or findings.

**Parents** · [Command and data handling](stencils-process.md#p-command-and-data-handling)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_7.0_2.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_2.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-spacecraft-performance-monitoring"></a>

## Spacecraft Performance Monitoring

<code>P.mission_operations_center.spacecraft_performance_monitoring</code> · Function level

Spacecraft performance measurements → Operational performance indicators

Used within Mission Operations Center.

Spacecraft Performance Monitoring → Operational performance indicators. Telemetry Trending and Visualization → Trends and visual summaries.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Engineering Operations/Spacecraft Performance Monitoring</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Engineering Operations/Spacecraft Performance Monitoring</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Engineering Operations/Spacecraft Performance Monitoring</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-networking-switching"></a>

## Switching

<code>P.networking.switching</code> · Function level

Link-layer frame and forwarding table → Frame delivered to the selected port

Used within Networking.

Switching → Frame delivered to the selected port. Routing → Selected next hop and forwarded packet.

**Parents** · [Networking](stencils-process.md#p-networking)

**Role sources** · <code>ATTACK:A0015</code>, <code>D3FEND:Switch</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>ATTACK:A0015</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:Switch</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-computing-task-scheduling"></a>

## Task scheduling

<code>P.computing.task_scheduling</code> · Function level

Runnable tasks and scheduling policy → Execution order and CPU assignments

Used within Computing.

Task scheduling → Execution order and CPU assignments. Scheduling → Conflict-resolved timetable.

**Parents** · [Computing](stencils-process.md#p-computing)

**Role sources** · <code>D3FEND:JobSchedulerSoftware</code>, <code>D3FEND:ScheduledJob</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:JobSchedulerSoftware</code>, <code>D3FEND:ScheduledJob</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-launch-integration-operations-telemetry-and-commanding-relay"></a>

## Telemetry and Commanding Relay

<code>P.launch_integration_operations.telemetry_and_commanding_relay</code> · Function level

Telemetry and command messages → Messages relayed between ground and vehicle

Used within Launch Integration &amp; Operations.

Telemetry and Commanding Relay → Messages relayed between ground and vehicle. Command Uplink Gateway → Commands prepared for uplink.

**Parents** · [Launch Integration &amp; Operations](stencils-process.md#p-launch-integration-operations)

**Role sources** · <code>AEROGND:GF:Spacecraft Communication/Telemetry and Commanding Relay</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Spacecraft Communication/Telemetry and Commanding Relay</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Spacecraft Communication/Telemetry and Commanding Relay</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-shared-telemetry-collection"></a>

## Telemetry collection

<code>P.shared.telemetry_collection</code> · Function level

Subsystem status and measurements → Assembled telemetry stream

Used within Command and data handling, Launch Integration &amp; Operations, Payload. The same function can be part of any of these systems.

Telemetry collection → Assembled telemetry stream. Telemetry Ingestion and Decoding → Decoded telemetry fields.

**Parents** · [Command and data handling](stencils-process.md#p-command-and-data-handling), [Launch Integration &amp; Operations](stencils-process.md#p-launch-integration-operations), [Payload](stencils-process.md#p-payload)

**Role sources** · <code>AEROGND:GF:Launch Monitoring Systems/Telemetry Collection</code>, <code>SPARTA:SD-0.0_1.0_1.0_5.0</code>, <code>SPARTA:SD-0.0_2.0_7.0_1.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GF:Launch Monitoring Systems/Telemetry Collection</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_5.0</code>, <code>SPARTA:SD-0.0_2.0_7.0_1.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GF:Launch Monitoring Systems/Telemetry Collection</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-station-as-a-service-telemetry-downlink-gateway"></a>

## Telemetry Downlink Gateway

<code>P.ground_station_as_a_service.telemetry_downlink_gateway</code> · Function level

Downlink frames and link state → Telemetry delivered to ground processing

Used within Ground station service.

Telemetry Downlink Gateway → Telemetry delivered to ground processing. Command Uplink Gateway → Commands prepared for uplink.

**Parents** · [Ground station service](stencils-process.md#p-ground-station-as-a-service)

**Role sources** · <code>AEROGND:GF:Command and Telemetry Gateways/Telemetry Downlink Gateway</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Command and Telemetry Gateways/Telemetry Downlink Gateway</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Command and Telemetry Gateways/Telemetry Downlink Gateway</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-telemetry-ingestion-and-decoding"></a>

## Telemetry Ingestion and Decoding

<code>P.mission_operations_center.telemetry_ingestion_and_decoding</code> · Function level

Encoded telemetry and dictionary → Decoded telemetry fields

Used within Mission Operations Center.

Telemetry Ingestion and Decoding → Decoded telemetry fields. Telemetry collection → Assembled telemetry stream.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Data Processing/Telemetry Ingestion and Decoding</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Data Processing/Telemetry Ingestion and Decoding</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Data Processing/Telemetry Ingestion and Decoding</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-telemetry-trending-and-visualization"></a>

## Telemetry Trending and Visualization

<code>P.mission_operations_center.telemetry_trending_and_visualization</code> · Function level

Time-series telemetry → Trends and visual summaries

Used within Mission Operations Center.

Telemetry Trending and Visualization → Trends and visual summaries. Spacecraft Performance Monitoring → Operational performance indicators.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Engineering Operations/Telemetry Trending and Visualization</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Engineering Operations/Telemetry Trending and Visualization</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Engineering Operations/Telemetry Trending and Visualization</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-thermal-control-temperature-regulation"></a>

## Temperature regulation

<code>P.thermal_control.temperature_regulation</code> · Function level

Temperature readings and target range → Heating or cooling commands

Used within Thermal control.

Temperature regulation → Heating or cooling commands. Sensing → Measurement signal.

**Parents** · [Thermal control](stencils-process.md#p-thermal-control)

**Role sources** · <code>SPARTA:SD-0.0_1.0_8.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_8.0_9.0</code>, <code>SPARTA:SD-0.0_2.0_4.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_8.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_8.0_9.0</code>, <code>SPARTA:SD-0.0_2.0_4.0</code>

### Actuation kind · Source classification

<code>actuation_kind</code> · Device that changes the physical environment

| Allowed value | Source records |
|---|---|
| <code>heater</code> | <code>SPARTA:SD-0.0_1.0_8.0_5.0</code> |

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-launch-integration-operations-test-management"></a>

## Test Management

<code>P.launch_integration_operations.test_management</code> · Function level

Test plans and execution records → Test results and coverage status

Used within Launch Integration &amp; Operations.

Test Management → Test results and coverage status. Data Analysis → Derived results and interpretations.

**Parents** · [Launch Integration &amp; Operations](stencils-process.md#p-launch-integration-operations)

**Role sources** · <code>AEROGND:GF:Launch Integration Testing/Test Management</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Launch Integration Testing/Test Management</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Launch Integration Testing/Test Management</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-thermal-control"></a>

## Thermal control

<code>P.thermal_control</code> · System level

Thermal measurements and operating limits → Thermal state and regulation commands

System process. Expand its internal functions when the diagram needs to show how it handles thermal measurements and operating limits.

Thermal control → Thermal state and regulation commands. Electrical power → Power control commands and electrical status.

**Role sources** · <code>SPARTA:SD-0.0_1.0_8.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_8.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_8.0_8.0</code>, <code>SPARTA:SD-0.0_1.0_8.0_9.0</code>, <code>SPARTA:SD-0.0_2.0_4.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-security-operations-center-threat-intelligence-correlation"></a>

## Threat Intelligence Correlation

<code>P.ground_security_operations_center.threat_intelligence_correlation</code> · Function level

Threat indicators and observed events → Correlated security findings

Used within Ground Security Operations Center.

Threat Intelligence Correlation → Correlated security findings. Asset and Threat Telemetry Aggregation → Combined monitoring feed.

**Parents** · [Ground Security Operations Center](stencils-process.md#p-ground-security-operations-center)

**Role sources** · <code>AEROGND:GF:Defensive Cyber Ops (DCO)/Threat Intelligence Correlation</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Defensive Cyber Ops (DCO)/Threat Intelligence Correlation</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Defensive Cyber Ops (DCO)/Threat Intelligence Correlation</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-propulsion-thrust-actuation"></a>

## Thrust actuation

<code>P.propulsion.thrust_actuation</code> · Function level

Thrust demand and firing duration → Thruster valve commands and firing status

Used within Attitude determination and control, Propulsion. The same function can be part of any of these systems.

Thrusters may change attitude or trajectory. Use this role for valve commands and firing feedback, even when attitude control requests the maneuver.

**Parents** · [Attitude determination and control](stencils-process.md#p-attitude-determination-and-control), [Propulsion](stencils-process.md#p-propulsion)

**Role sources** · <code>SPARTA:SD-0.0_1.0_5.0_1.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_2.0_2.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_1.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_5.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_2.0_2.0_2.0</code>

### Actuation purpose · Source classification

<code>actuation_purpose</code> · Purpose of the movement, such as attitude control

| Allowed value | Source records |
|---|---|
| <code>attitude</code> | <code>SPARTA:SD-0.0_1.0_5.0_5.0</code> |

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-networking-time-distribution-management"></a>

## Time distribution management

<code>P.networking.time_distribution_management</code> · Function level

Time source configuration and distribution policy → Managed clock distribution settings

Used within Networking.

Time distribution management → Managed clock distribution settings. Timekeeping → Maintained time reference.

**Parents** · [Networking](stencils-process.md#p-networking)

**Role sources** · <code>AEROGND:GF:Network Time Services/Time Distribution Management</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Network Time Services/Time Distribution Management</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Network Time Services/Time Distribution Management</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-mission-operations-center-time-synchronization-services"></a>

## Time Synchronization Services

<code>P.mission_operations_center.time_synchronization_services</code> · Function level

Local time and external time reference → Clock offset and synchronization corrections

Used within Mission Operations Center.

Time Synchronization Services → Clock offset and synchronization corrections. Timekeeping → Maintained time reference.

**Parents** · [Mission Operations Center](stencils-process.md#p-mission-operations-center)

**Role sources** · <code>AEROGND:GF:Engineering Operations/Time Synchronization Services</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Engineering Operations/Time Synchronization Services</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Engineering Operations/Time Synchronization Services</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-shared-timekeeping"></a>

## Timekeeping

<code>P.shared.timekeeping</code> · Function level

Clock ticks and correction data → Maintained time reference

Used within Attitude determination and control, Command and data handling, Computing. The same function can be part of any of these systems.

Timekeeping → Maintained time reference. Time Synchronization Services → Clock offset and synchronization corrections.

**Parents** · [Attitude determination and control](stencils-process.md#p-attitude-determination-and-control), [Command and data handling](stencils-process.md#p-command-and-data-handling), [Computing](stencils-process.md#p-computing)

**Role sources** · <code>D3FEND:AtomicClock</code>, <code>D3FEND:Clock</code>, <code>D3FEND:HardwareClock</code>, <code>D3FEND:OperatingSystemClock</code>, <code>D3FEND:Real-timeClock</code>, <code>D3FEND:SoftwareClock</code>, <code>D3FEND:SystemTimeApplication</code>, <code>SPARTA:SD-0.0_1.0_1.0_12.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_3.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_3.0_2.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:AtomicClock</code>, <code>D3FEND:Clock</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:HardwareClock</code>, <code>D3FEND:OperatingSystemClock</code>, <code>D3FEND:Real-timeClock</code>, <code>D3FEND:SoftwareClock</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:SystemTimeApplication</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_12.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_3.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_9.0_3.0_2.0</code>

### Clock location · Source classification

<code>clock_location</code> · Where the time reference is maintained

| Allowed value | Source records |
|---|---|
| <code>internal</code> | <code>SPARTA:SD-0.0_1.0_9.0_3.0_2.0</code> |

### Clock type · Source classification

<code>clock_type</code> · Clock technology or timing role

| Allowed value | Source records |
|---|---|
| <code>atomic</code> | <code>D3FEND:AtomicClock</code>, <code>SPARTA:SD-0.0_1.0_9.0_3.0_1.0</code> |
| <code>operating_system</code> | <code>D3FEND:OperatingSystemClock</code> |
| <code>real_time</code> | <code>D3FEND:Real-timeClock</code> |

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Implementation · Source classification

<code>implementation</code> · Technology used to implement the role

| Allowed value | Source records |
|---|---|
| <code>hardware</code> | <code>D3FEND:HardwareClock</code> |
| <code>software</code> | <code>D3FEND:SoftwareClock</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-networking-traffic-filtering"></a>

## Traffic filtering

<code>P.networking.traffic_filtering</code> · Function level

Packets and filter rules → Permitted packets and drop decisions

Used within Networking.

Traffic filtering → Permitted packets and drop decisions. Perimeter enforcement → Allowed or blocked boundary traffic.

**Parents** · [Networking](stencils-process.md#p-networking)

**Role sources** · <code>ATTACK:A0016</code>, <code>D3FEND:ApplicationLayerFirewall</code>, <code>D3FEND:Firewall</code>, <code>D3FEND:Host-basedFirewall</code>, <code>D3FEND:IntrusionPreventionSystem</code>, <code>D3FEND:WebApplicationFirewall</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>ATTACK:A0016</code>, <code>D3FEND:ApplicationLayerFirewall</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Firewall</code>, <code>D3FEND:Host-basedFirewall</code>, <code>D3FEND:IntrusionPreventionSystem</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>D3FEND:WebApplicationFirewall</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Filter scope · Source classification

<code>filter_scope</code> · Traffic covered by the filter

| Allowed value | Source records |
|---|---|
| <code>application_layer</code> | <code>D3FEND:ApplicationLayerFirewall</code> |
| <code>host</code> | <code>D3FEND:Host-basedFirewall</code> |
| <code>intrusion_prevention</code> | <code>D3FEND:IntrusionPreventionSystem</code> |
| <code>web_application</code> | <code>D3FEND:WebApplicationFirewall</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-communications-transmission-and-reception"></a>

## Transmission and reception

<code>P.communications.transmission_and_reception</code> · Function level

Outbound data and incoming signals → Transmitted signals and received data

Used within Communications.

Transmission and reception → Transmitted signals and received data. Modulation → Modulated transmission signal.

**Parents** · [Communications](stencils-process.md#p-communications)

**Role sources** · <code>AEROGND:GF:Signal Conditioning/Software Defined Radios (SDRs)</code>, <code>D3FEND:Receiver</code>, <code>D3FEND:SatelliteTransponder</code>, <code>D3FEND:Software-definedRadio</code>, <code>D3FEND:Software-definedRadioComputer</code>, <code>D3FEND:Software-definedRadioDevice</code>, <code>D3FEND:Transceiver</code>, <code>D3FEND:Transmitter</code>, <code>D3FEND:Transponder</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0_2.0</code>

**Supporting records** · <code>AEROGND:GF:Signal Conditioning/Software Defined Radios (SDRs)</code>, <code>D3FEND:Receiver</code>, <code>D3FEND:SatelliteTransponder</code>, <code>D3FEND:Software-definedRadio</code>, <code>D3FEND:Software-definedRadioComputer</code>, <code>D3FEND:Software-definedRadioDevice</code>, <code>D3FEND:Transceiver</code>, <code>D3FEND:Transmitter</code>, <code>D3FEND:Transponder</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0_2.0</code>

### Carrier · Modeling choice

<code>carrier</code> · Physical carrier used by the transceiver

| Allowed value | Source records |
|---|---|
| <code>RF</code> | <code>AEROGND:GF:Signal Conditioning/Software Defined Radios (SDRs)</code>, <code>D3FEND:Software-definedRadio</code>, <code>D3FEND:Software-definedRadioComputer</code>, <code>D3FEND:Software-definedRadioDevice</code> |
| <code>optical</code> | <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0_2.0</code> |

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Emitter · Source classification

<code>emitter</code> · Origin of a transmitted signal

| Allowed value | Source records |
|---|---|
| <code>laser</code> | <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0_1.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Radio type · Source classification

<code>radio_type</code> · Kind of radio on the link

| Allowed value | Source records |
|---|---|
| <code>software_defined</code> | <code>AEROGND:GF:Signal Conditioning/Software Defined Radios (SDRs)</code>, <code>D3FEND:Software-definedRadio</code>, <code>D3FEND:Software-definedRadioComputer</code>, <code>D3FEND:Software-definedRadioConfiguration</code>, <code>D3FEND:Software-definedRadioDevice</code>, <code>D3FEND:Software-definedRadioWaveformApplication</code> |

### Remote configuration · Source classification

<code>remote_configuration</code> · Whether settings can be changed remotely

| Allowed value | Source records |
|---|---|
| <code>disabled</code> | <code>SPARTA:EXF-0006.01</code>, <code>SPARTA:EXF-0006.02</code>, <code>SPARTA:IA-0002</code>, <code>SPARTA:PER-0002.02</code>, <code>SPARTA:RD-0001</code>, <code>SPARTA:RD-0001.01</code> |
| <code>enabled</code> | <code>SPARTA:EXF-0006.01</code>, <code>SPARTA:EXF-0006.02</code>, <code>SPARTA:IA-0002</code>, <code>SPARTA:PER-0002.02</code>, <code>SPARTA:RD-0001</code>, <code>SPARTA:RD-0001.01</code> |

### Transceiver role · Source classification

<code>transceiver_role</code> · Whether this endpoint sends, receives or does both

| Allowed value | Source records |
|---|---|
| <code>bidirectional</code> | <code>D3FEND:Transceiver</code> |
| <code>receive</code> | <code>D3FEND:Receiver</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_5.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0_2.0</code> |
| <code>relay</code> | <code>D3FEND:SatelliteTransponder</code>, <code>D3FEND:Transponder</code> |
| <code>transmit</code> | <code>D3FEND:Transmitter</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_4.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_15.0_6.0_1.0</code> |

<a id="p-vehicle"></a>

## Vehicle

<code>P.vehicle</code> · System level

Mission instructions and environmental inputs → Vehicle actions, status and mission data

System process. Expand its internal functions when the diagram needs to show how it handles mission instructions and environmental inputs.

Vehicle → Vehicle actions, status and mission data. Payload → Payload observations and status.

**Role sources** · <code>A38:4.2.1</code>, <code>D3FEND:Satellite</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:Vehicle</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:GNSSReceiver</code>, <code>D3FEND:Satellite</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:Vehicle</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0</code>, <code>SPARTA:SD-0.0_1.0_3.0</code>, <code>SPARTA:SD-0.0_1.0_7.0_2.0</code>, <code>SPARTA:SD-0.0_1.0_7.0_2.0_1.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Gnss receiver · Modeling choice

<code>gnss_receiver</code> · Whether satellite navigation signals are received

| Allowed value | Source records |
|---|---|
| <code>absent</code> | <code>D3FEND:GNSSReceiver</code> |
| <code>present</code> | <code>D3FEND:GNSSReceiver</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Satellite</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Vehicle part · Source classification

<code>vehicle_part</code> · Physical part of the vehicle involved

| Allowed value | Source records |
|---|---|
| <code>bus</code> | <code>SPARTA:SD-0.0_1.0</code> |

<a id="p-command-and-data-handling-health-monitoring-health-and-safety"></a>

## Vehicle health monitoring

<code>P.command_and_data_handling.health_monitoring_health_and_safety</code> · Function level

Subsystem readings and health criteria → Vehicle health assessment

Used within Command and data handling.

Vehicle health monitoring → Vehicle health assessment. Software Monitoring → Software status and anomaly reports.

**Parents** · [Command and data handling](stencils-process.md#p-command-and-data-handling)

**Role sources** · <code>SPARTA:SD-0.0_1.0_1.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_9.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_6.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_7.0_9.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |
| <code>validated</code> | <code>CWE:CWE-20</code>, <code>SPARTA:EX-0009.01</code> |

### Observation mode · Source classification

<code>observation_mode</code> · How measurements are taken over time

| Allowed value | Source records |
|---|---|
| <code>real_time</code> | <code>SPARTA:SD-0.0_1.0_1.0_7.0_9.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-networking-vpn-termination"></a>

## VPN termination

<code>P.networking.vpn_termination</code> · Function level

Tunnel traffic and security association → Decapsulated traffic or protected tunnel packets

Used within Networking.

VPN termination → Decapsulated traffic or protected tunnel packets. Encryption and decryption → Encrypted or decrypted data.

**Parents** · [Networking](stencils-process.md#p-networking)

**Role sources** · <code>ATTACK:A0011</code>, <code>D3FEND:VPNServer</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>ATTACK:A0011</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>D3FEND:VPNServer</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-ground-security-operations-center-vulnerability-risk-management"></a>

## Vulnerability Risk Management

<code>P.ground_security_operations_center.vulnerability_risk_management</code> · Function level

Asset inventory and vulnerability reports → Prioritized risk and remediation decisions

Used within Ground Security Operations Center.

Vulnerability Risk Management → Prioritized risk and remediation decisions. Patch management → Patch deployment and status.

**Parents** · [Ground Security Operations Center](stencils-process.md#p-ground-security-operations-center)

**Role sources** · <code>AEROGND:GF:Mission Monitoring and Situational Awareness/Vulnerability Risk Management</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GF:Mission Monitoring and Situational Awareness/Vulnerability Risk Management</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Deployment · <code>fixed</code>

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>ground</code> | <code>AEROGND:GF:Mission Monitoring and Situational Awareness/Vulnerability Risk Management</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="p-networking-wireless-access"></a>

## Wireless access

<code>P.networking.wireless_access</code> · Function level

Wireless connection request and access policy → Network association and connectivity

Used within Networking.

Wireless access → Network association and connectivity. Transmission and reception → Transmitted signals and received data.

**Parents** · [Networking](stencils-process.md#p-networking)

**Role sources** · <code>D3FEND:WirelessAccessPoint</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>D3FEND:WirelessAccessPoint</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Input validation · Modeling choice

<code>input_validation</code> · Whether received data is checked before use

| Allowed value | Source records |
|---|---|
| <code>not_validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |
| <code>validated</code> | <code>ATTACK:T1499.004</code>, <code>CAPEC:CAPEC-153</code>, <code>CWE:CWE-20</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |
