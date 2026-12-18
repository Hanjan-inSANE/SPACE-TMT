# External Entity stencils

[Index](README.md) · [Runtime definitions](../../web/kb/catalog.json)

<a id="e-participant"></a>

## External requester

<code>E.participant</code> · System level

User or organization outside the model → External requests and responses

An independent participant outside the modeled system. Show only the information that crosses its interface.

External requester → External requests and responses. Peer vehicle → Inter-vehicle exchanges.

**Role sources** · <code>D3FEND:Agent</code>, <code>D3FEND:Non-PersonEntity</code>, <code>D3FEND:Open-sourceDeveloper</code>, <code>D3FEND:Organization</code>, <code>D3FEND:Person</code>, <code>D3FEND:ProductDeveloper</code>, <code>D3FEND:User</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:Agent</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Non-PersonEntity</code>, <code>D3FEND:Open-sourceDeveloper</code>, <code>D3FEND:Organization</code>, <code>D3FEND:Person</code>, <code>D3FEND:ProductDeveloper</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Development context · Source classification

<code>development_context</code> · Context in which software is developed

| Allowed value | Source records |
|---|---|
| <code>open_source</code> | <code>D3FEND:Open-sourceDeveloper</code> |
| <code>product</code> | <code>D3FEND:ProductDeveloper</code> |

### Participant role · Source classification

<code>participant_role</code> · Responsibility of a participant in this exchange

| Allowed value | Source records |
|---|---|
| <code>agent</code> | <code>D3FEND:Agent</code> |
| <code>developer</code> | <code>D3FEND:Open-sourceDeveloper</code>, <code>D3FEND:ProductDeveloper</code> |
| <code>user</code> | <code>D3FEND:User</code> |

### Participant type · Source classification

<code>participant_type</code> · Kind of participant involved

| Allowed value | Source records |
|---|---|
| <code>non_person_entity</code> | <code>D3FEND:Non-PersonEntity</code> |
| <code>organization</code> | <code>D3FEND:Organization</code> |
| <code>person</code> | <code>D3FEND:Person</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="e-measurement-source"></a>

## Measurement source

<code>E.measurement_source</code> · System level

External physical environment or observed object → Stimulus observed by a sensor

An independent participant outside the modeled system. Show only the information that crosses its interface.

Measurement source → Stimulus observed by a sensor. Navigation source → Navigation references.

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>A38:HW/Other Sensors</code>, <code>D3FEND:Sensor</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="e-navigation-source"></a>

## Navigation source

<code>E.navigation_source</code> · System level

External positioning or timing provider → Navigation references

An independent participant outside the modeled system. Show only the information that crosses its interface.

Navigation source → Navigation references. Measurement source → Stimulus observed by a sensor.

**Role sources** · <code>D3FEND:GNSSSatellite</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:GNSSSatellite</code>, <code>D3FEND:GNSSSignal</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Navigation source · <code>fixed</code>

<code>navigation_source</code> · Reference used for navigation

| Allowed value | Source records |
|---|---|
| <code>GNSS</code> | <code>D3FEND:GNSSSatellite</code>, <code>D3FEND:GNSSSignal</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="e-partner-service"></a>

## Partner service

<code>E.partner_service</code> · System level

Independent partner system → Cross-organization service interactions

An independent participant outside the modeled system. Show only the information that crosses its interface.

Partner service → Cross-organization service interactions. Service provider → Services and responses supplied to the model.

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GF:External Connectivity Services/Mission Partner Integration</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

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

<a id="e-peer-vehicle"></a>

## Peer vehicle

<code>E.peer_vehicle</code> · System level

Other vehicle outside the model → Inter-vehicle exchanges

An independent participant outside the modeled system. Show only the information that crosses its interface.

Peer vehicle → Inter-vehicle exchanges. External requester → External requests and responses.

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_2.0_8.0</code>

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

<a id="e-service-provider"></a>

## Service provider

<code>E.service_provider</code> · System level

External service operator → Services and responses supplied to the model

An independent participant outside the modeled system. Show only the information that crosses its interface.

Service provider → Services and responses supplied to the model. Partner service → Cross-organization service interactions.

**Role sources** · <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Provider</code>, <code>D3FEND:ServiceProvider</code>, <code>D3FEND:Vendor</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GA:Ground Station as a Service (GaaS)</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Provider</code>, <code>D3FEND:ServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>D3FEND:Vendor</code>, <code>SPARTA:SD-0.0</code>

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

### Provider type · Source classification

<code>provider_type</code> · Kind of external service operator

| Allowed value | Source records |
|---|---|
| <code>vendor</code> | <code>D3FEND:Vendor</code> |

### Service domain · Source classification

<code>service_domain</code> · Operational area served by the provider

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground_station</code> | <code>AEROGND:GA:Ground Station as a Service (GaaS)</code> |
