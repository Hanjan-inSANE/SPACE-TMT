# Data Store stencils

[Index](README.md) · [Runtime definitions](../../web/kb/catalog.json)

<a id="s-data-storage-configuration"></a>

## Configuration

<code>S.data_storage.configuration</code> · Function level

Saved settings → Configuration available for later retrieval

A data store retains state between operations. Select it by the purpose of the stored records.

Configuration → Configuration available for later retrieval. Firmware → Image available for boot or update.

**Parents** · [Generic store](stencils-data-store.md#s-data-storage)

**Role sources** · <code>D3FEND:AccessControlConfiguration</code>, <code>D3FEND:AccessControlGroup</code>, <code>D3FEND:AccessControlList</code>, <code>D3FEND:ApplicationConfiguration</code>, <code>D3FEND:ApplicationConfigurationDatabase</code>, <code>D3FEND:ApplicationConfigurationDatabaseRecord</code>, <code>D3FEND:ApplicationConfigurationFile</code>, <code>D3FEND:ApplicationProcessConfiguration</code>, <code>D3FEND:ApplicationRule</code>, <code>D3FEND:CloudConfiguration</code>, <code>D3FEND:CloudInstanceMetadata</code>, <code>D3FEND:CompilerConfigurationFile</code>, <code>D3FEND:ConfigurationDatabase</code>, <code>D3FEND:ConfigurationDatabaseRecord</code>, <code>D3FEND:ConfigurationFile</code>, <code>D3FEND:ConfigurationManagementDatabase</code>, <code>D3FEND:ConfigurationResource</code>, <code>D3FEND:ContentPolicy</code>, <code>D3FEND:ControlFlowPolicy</code>, <code>D3FEND:EmailRule</code>, <code>D3FEND:GroupPolicy</code>, <code>D3FEND:HardwareDeviceConfiguration</code>, <code>D3FEND:HostGroup</code>, <code>D3FEND:OTModeSwitch</code>, <code>D3FEND:OperatingSystemConfiguration</code>, <code>D3FEND:OperatingSystemConfigurationComponent</code>, <code>D3FEND:OperatingSystemConfigurationFile</code>, <code>D3FEND:ProcessEnvironmentVariable</code>, <code>D3FEND:ShimDatabase</code>, <code>D3FEND:Software-definedRadioConfiguration</code>, <code>D3FEND:StartupDirectory</code>, <code>D3FEND:SystemConfigurationDatabase</code>, <code>D3FEND:SystemConfigurationDatabaseRecord</code>, <code>D3FEND:SystemConfigurationInitDatabaseRecord</code>, <code>D3FEND:SystemConfigurationInitResource</code>, <code>D3FEND:SystemFirewallConfiguration</code>, <code>D3FEND:SystemInitConfiguration</code>, <code>D3FEND:SystemInitScript</code>, <code>D3FEND:SystemStartupDirectory</code>, <code>D3FEND:UserGroup</code>, <code>D3FEND:UserInitConfigurationFile</code>, <code>D3FEND:UserLogonInitResource</code>, <code>D3FEND:UserProfile</code>, <code>D3FEND:UserStartupDirectory</code>, <code>D3FEND:WindowsRegistry</code>, <code>D3FEND:WindowsRegistryValue</code>, <code>SPARTA:SD-0.0_1.0_1.0_11.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:AccessControlConfiguration</code>, <code>D3FEND:AccessControlGroup</code>, <code>D3FEND:AccessControlList</code>, <code>D3FEND:ApplicationConfiguration</code>, <code>D3FEND:ApplicationConfigurationDatabase</code>, <code>D3FEND:ApplicationConfigurationDatabaseRecord</code>, <code>D3FEND:ApplicationConfigurationFile</code>, <code>D3FEND:ApplicationProcessConfiguration</code>, <code>D3FEND:ApplicationRule</code>, <code>D3FEND:CloudConfiguration</code>, <code>D3FEND:CloudInstanceMetadata</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:CompilerConfigurationFile</code>, <code>D3FEND:ConfigurationDatabase</code>, <code>D3FEND:ConfigurationDatabaseRecord</code>, <code>D3FEND:ConfigurationFile</code>, <code>D3FEND:ConfigurationManagementDatabase</code>, <code>D3FEND:ConfigurationResource</code>, <code>D3FEND:ContentPolicy</code>, <code>D3FEND:ControlFlowPolicy</code>, <code>D3FEND:EmailRule</code>, <code>D3FEND:GroupPolicy</code>, <code>D3FEND:HardwareDeviceConfiguration</code>, <code>D3FEND:HostGroup</code>, <code>D3FEND:OTModeSwitch</code>, <code>D3FEND:OperatingSystemConfiguration</code>, <code>D3FEND:OperatingSystemConfigurationComponent</code>, <code>D3FEND:OperatingSystemConfigurationFile</code>, <code>D3FEND:ProcessEnvironmentVariable</code>, <code>D3FEND:ShimDatabase</code>, <code>D3FEND:Software-definedRadioConfiguration</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:StartupDirectory</code>, <code>D3FEND:SystemConfigurationDatabase</code>, <code>D3FEND:SystemConfigurationDatabaseRecord</code>, <code>D3FEND:SystemConfigurationInitDatabaseRecord</code>, <code>D3FEND:SystemConfigurationInitResource</code>, <code>D3FEND:SystemFirewallConfiguration</code>, <code>D3FEND:SystemInitConfiguration</code>, <code>D3FEND:SystemInitScript</code>, <code>D3FEND:SystemStartupDirectory</code>, <code>D3FEND:User</code>, <code>D3FEND:UserGroup</code>, <code>D3FEND:UserInitConfigurationFile</code>, <code>D3FEND:UserLogonInitResource</code>, <code>D3FEND:UserProfile</code>, <code>D3FEND:UserStartupDirectory</code>, <code>D3FEND:WindowsRegistry</code>, <code>D3FEND:WindowsRegistryValue</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_11.0</code>

### Backend · Source classification

<code>backend</code> · Service that handles the request behind the interface

| Allowed value | Source records |
|---|---|
| <code>windows_registry</code> | <code>D3FEND:WindowsRegistry</code>, <code>D3FEND:WindowsRegistryValue</code> |

### Configuration kind · Source classification

<code>configuration_kind</code> · Settings controlled by this configuration

| Allowed value | Source records |
|---|---|
| <code>access_control_configuration</code> | <code>D3FEND:AccessControlConfiguration</code> |
| <code>access_control_group</code> | <code>D3FEND:AccessControlGroup</code> |
| <code>access_control_list</code> | <code>D3FEND:AccessControlList</code> |
| <code>application_configuration</code> | <code>D3FEND:ApplicationConfiguration</code>, <code>D3FEND:ApplicationConfigurationDatabase</code>, <code>D3FEND:ApplicationConfigurationDatabaseRecord</code>, <code>D3FEND:ApplicationConfigurationFile</code> |
| <code>application_process_configuration</code> | <code>D3FEND:ApplicationProcessConfiguration</code> |
| <code>application_rule</code> | <code>D3FEND:ApplicationRule</code> |
| <code>cloud_configuration</code> | <code>D3FEND:CloudConfiguration</code> |
| <code>cloud_metadata</code> | <code>D3FEND:CloudInstanceMetadata</code> |
| <code>compiler_configuration</code> | <code>D3FEND:CompilerConfigurationFile</code> |
| <code>configuration_management</code> | <code>D3FEND:ConfigurationManagementDatabase</code> |
| <code>configuration_resource</code> | <code>D3FEND:ConfigurationResource</code> |
| <code>content_policy</code> | <code>D3FEND:ContentPolicy</code> |
| <code>control_flow_policy</code> | <code>D3FEND:ControlFlowPolicy</code> |
| <code>email_rule</code> | <code>D3FEND:EmailRule</code> |
| <code>group_policy</code> | <code>D3FEND:GroupPolicy</code> |
| <code>hardware_device_configuration</code> | <code>D3FEND:HardwareDeviceConfiguration</code> |
| <code>host_group</code> | <code>D3FEND:HostGroup</code> |
| <code>limits</code> | <code>SPARTA:SD-0.0_1.0_1.0_11.0</code> |
| <code>operating_system_configuration</code> | <code>D3FEND:OperatingSystemConfiguration</code>, <code>D3FEND:OperatingSystemConfigurationFile</code> |
| <code>operating_system_configuration_component</code> | <code>D3FEND:OperatingSystemConfigurationComponent</code> |
| <code>ot_mode_switch</code> | <code>D3FEND:OTModeSwitch</code> |
| <code>process_environment_variable</code> | <code>D3FEND:ProcessEnvironmentVariable</code> |
| <code>script</code> | <code>D3FEND:SystemInitScript</code> |
| <code>shim</code> | <code>D3FEND:ShimDatabase</code> |
| <code>software_defined_radio</code> | <code>D3FEND:Software-definedRadioConfiguration</code> |
| <code>startup</code> | <code>D3FEND:StartupDirectory</code> |
| <code>system_configuration</code> | <code>D3FEND:SystemConfigurationDatabase</code>, <code>D3FEND:SystemConfigurationDatabaseRecord</code> |
| <code>system_configuration_init</code> | <code>D3FEND:SystemConfigurationInitDatabaseRecord</code> |
| <code>system_configuration_init_resource</code> | <code>D3FEND:SystemConfigurationInitResource</code> |
| <code>system_firewall_configuration</code> | <code>D3FEND:SystemFirewallConfiguration</code> |
| <code>system_init_configuration</code> | <code>D3FEND:SystemInitConfiguration</code> |
| <code>system_startup</code> | <code>D3FEND:SystemStartupDirectory</code> |
| <code>user_group</code> | <code>D3FEND:UserGroup</code> |
| <code>user_init_configuration</code> | <code>D3FEND:UserInitConfigurationFile</code> |
| <code>user_logon_init_resource</code> | <code>D3FEND:UserLogonInitResource</code> |
| <code>user_profile</code> | <code>D3FEND:UserProfile</code> |
| <code>user_startup</code> | <code>D3FEND:UserStartupDirectory</code> |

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

### Representation · Source classification

<code>representation</code> · Form in which the information is represented

| Allowed value | Source records |
|---|---|
| <code>database</code> | <code>D3FEND:ApplicationConfigurationDatabase</code>, <code>D3FEND:ConfigurationDatabase</code>, <code>D3FEND:ConfigurationManagementDatabase</code>, <code>D3FEND:ShimDatabase</code>, <code>D3FEND:SystemConfigurationDatabase</code> |
| <code>database_record</code> | <code>D3FEND:ApplicationConfigurationDatabaseRecord</code>, <code>D3FEND:ConfigurationDatabaseRecord</code>, <code>D3FEND:SystemConfigurationDatabaseRecord</code>, <code>D3FEND:SystemConfigurationInitDatabaseRecord</code> |
| <code>directory</code> | <code>D3FEND:StartupDirectory</code>, <code>D3FEND:SystemStartupDirectory</code>, <code>D3FEND:UserStartupDirectory</code> |
| <code>file</code> | <code>D3FEND:ApplicationConfigurationFile</code>, <code>D3FEND:CompilerConfigurationFile</code>, <code>D3FEND:ConfigurationFile</code>, <code>D3FEND:OperatingSystemConfigurationFile</code>, <code>D3FEND:UserInitConfigurationFile</code>, <code>SPARTA:SD-0.0_1.0_1.0_11.0</code> |
| <code>value</code> | <code>D3FEND:WindowsRegistryValue</code> |

### Script context · Source classification

<code>script_context</code> · Environment in which a script runs

| Allowed value | Source records |
|---|---|
| <code>system_init</code> | <code>D3FEND:SystemInitScript</code> |

<a id="s-data-storage-control-program"></a>

## Control program

<code>S.data_storage.control_program</code> · Function level

Controller logic written to storage → Program available for loading

A data store retains state between operations. Select it by the purpose of the stored records.

Control program → Program available for loading. Job Schedule → Scheduled jobs and triggers.

**Parents** · [Generic store](stencils-data-store.md#s-data-storage)

**Role sources** · <code>D3FEND:OTControlProgram</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:OTControlProgram</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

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

<a id="s-data-storage-credential-storage"></a>

## Credential storage

<code>S.data_storage.credential_storage</code> · Function level

Saved credentials or key material → Credentials available for authorized use

A data store retains state between operations. Select it by the purpose of the stored records.

Use this for secrets, keys and certificates. Account profiles and group memberships belong in Identity records.

**Parents** · [Generic store](stencils-data-store.md#s-data-storage)

**Role sources** · <code>D3FEND:AccessToken</code>, <code>D3FEND:AsymmetricKey</code>, <code>D3FEND:CACertificateFile</code>, <code>D3FEND:Certificate</code>, <code>D3FEND:CertificateFile</code>, <code>D3FEND:CertificateTrustStore</code>, <code>D3FEND:Credential</code>, <code>D3FEND:CryptographicKey</code>, <code>D3FEND:DigitalAccessBadge</code>, <code>D3FEND:EncryptedCredential</code>, <code>D3FEND:EncryptedPassword</code>, <code>D3FEND:In-memoryPasswordStore</code>, <code>D3FEND:KerberosTicket</code>, <code>D3FEND:KerberosTicketGrantingServiceTicket</code>, <code>D3FEND:KerberosTicketGrantingTicket</code>, <code>D3FEND:MacOSKeychain</code>, <code>D3FEND:Password</code>, <code>D3FEND:PasswordDatabase</code>, <code>D3FEND:PasswordFile</code>, <code>D3FEND:PasswordStore</code>, <code>D3FEND:PhysicalKey</code>, <code>D3FEND:PrivateKey</code>, <code>D3FEND:PublicKey</code>, <code>D3FEND:SecurityToken</code>, <code>D3FEND:SessionCookie</code>, <code>D3FEND:SessionToken</code>, <code>D3FEND:SymmetricKey</code>, <code>D3FEND:SystemPasswordDatabase</code>, <code>D3FEND:TicketGrantingTicket</code>, <code>D3FEND:TrustStore</code>, <code>D3FEND:WebAccessToken</code>, <code>D3FEND:WebIdentityToken</code>, <code>D3FEND:WindowsRegistryKey</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:AccessToken</code>, <code>D3FEND:AsymmetricKey</code>, <code>D3FEND:CACertificateFile</code>, <code>D3FEND:Certificate</code>, <code>D3FEND:CertificateFile</code>, <code>D3FEND:CertificateTrustStore</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Credential</code>, <code>D3FEND:CryptographicKey</code>, <code>D3FEND:DigitalAccessBadge</code>, <code>D3FEND:EncryptedCredential</code>, <code>D3FEND:EncryptedPassword</code>, <code>D3FEND:In-memoryPasswordStore</code>, <code>D3FEND:KerberosTicket</code>, <code>D3FEND:KerberosTicketGrantingServiceTicket</code>, <code>D3FEND:KerberosTicketGrantingTicket</code>, <code>D3FEND:MacOSKeychain</code>, <code>D3FEND:Password</code>, <code>D3FEND:PasswordDatabase</code>, <code>D3FEND:PasswordFile</code>, <code>D3FEND:PasswordStore</code>, <code>D3FEND:PhysicalKey</code>, <code>D3FEND:PrivateKey</code>, <code>D3FEND:PublicKey</code>, <code>D3FEND:SecurityToken</code>, <code>D3FEND:SessionCookie</code>, <code>D3FEND:SessionToken</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:SymmetricKey</code>, <code>D3FEND:SystemPasswordDatabase</code>, <code>D3FEND:TicketGrantingTicket</code>, <code>D3FEND:TrustStore</code>, <code>D3FEND:User</code>, <code>D3FEND:WebAccessToken</code>, <code>D3FEND:WebIdentityToken</code>, <code>D3FEND:WindowsRegistryKey</code>, <code>SPARTA:SD-0.0</code>

### Backend · Source classification

<code>backend</code> · Service that handles the request behind the interface

| Allowed value | Source records |
|---|---|
| <code>macos_keychain</code> | <code>D3FEND:MacOSKeychain</code> |
| <code>password_database</code> | <code>D3FEND:PasswordDatabase</code>, <code>D3FEND:SystemPasswordDatabase</code> |
| <code>password_store</code> | <code>D3FEND:In-memoryPasswordStore</code>, <code>D3FEND:PasswordStore</code> |
| <code>trust_store</code> | <code>D3FEND:CertificateTrustStore</code>, <code>D3FEND:TrustStore</code> |
| <code>windows_registry</code> | <code>D3FEND:WindowsRegistryKey</code> |

### Certificate role · Source classification

<code>certificate_role</code> · Purpose served by the certificate

| Allowed value | Source records |
|---|---|
| <code>ca</code> | <code>D3FEND:CACertificateFile</code> |

### Credential kind · Source classification

<code>credential_kind</code> · Form of credential retained in storage

| Allowed value | Source records |
|---|---|
| <code>access_token</code> | <code>D3FEND:AccessToken</code> |
| <code>certificate</code> | <code>D3FEND:CACertificateFile</code>, <code>D3FEND:Certificate</code>, <code>D3FEND:CertificateFile</code>, <code>D3FEND:CertificateTrustStore</code> |
| <code>cryptographic_key</code> | <code>D3FEND:AsymmetricKey</code>, <code>D3FEND:CryptographicKey</code>, <code>D3FEND:PrivateKey</code>, <code>D3FEND:PublicKey</code>, <code>D3FEND:SymmetricKey</code> |
| <code>digital_access_badge</code> | <code>D3FEND:DigitalAccessBadge</code> |
| <code>password</code> | <code>D3FEND:EncryptedPassword</code>, <code>D3FEND:In-memoryPasswordStore</code>, <code>D3FEND:Password</code>, <code>D3FEND:PasswordDatabase</code>, <code>D3FEND:PasswordFile</code>, <code>D3FEND:PasswordStore</code>, <code>D3FEND:SystemPasswordDatabase</code> |
| <code>physical_key</code> | <code>D3FEND:PhysicalKey</code> |
| <code>security_token</code> | <code>D3FEND:SecurityToken</code> |
| <code>session_cookie</code> | <code>D3FEND:SessionCookie</code> |
| <code>session_token</code> | <code>D3FEND:SessionToken</code> |
| <code>ticket</code> | <code>D3FEND:KerberosTicket</code> |
| <code>ticket_granting_service_ticket</code> | <code>D3FEND:KerberosTicketGrantingServiceTicket</code> |
| <code>ticket_granting_ticket</code> | <code>D3FEND:KerberosTicketGrantingTicket</code>, <code>D3FEND:TicketGrantingTicket</code> |
| <code>web_access_token</code> | <code>D3FEND:WebAccessToken</code> |
| <code>web_identity_token</code> | <code>D3FEND:WebIdentityToken</code> |

### Data protection · Source classification

<code>data_protection</code> · Protection applied to the stored information

| Allowed value | Source records |
|---|---|
| <code>encrypted</code> | <code>D3FEND:EncryptedCredential</code>, <code>D3FEND:EncryptedPassword</code> |

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Key family · Source classification

<code>key_family</code> · Cryptographic key category

| Allowed value | Source records |
|---|---|
| <code>asymmetric</code> | <code>D3FEND:AsymmetricKey</code>, <code>D3FEND:PrivateKey</code>, <code>D3FEND:PublicKey</code> |
| <code>symmetric</code> | <code>D3FEND:SymmetricKey</code> |

### Key role · Source classification

<code>key_role</code> · Operation for which the key is used

| Allowed value | Source records |
|---|---|
| <code>private</code> | <code>D3FEND:PrivateKey</code> |
| <code>public</code> | <code>D3FEND:PublicKey</code> |

### Owner scope · Source classification

<code>owner_scope</code> · Entity responsible for this resource

| Allowed value | Source records |
|---|---|
| <code>system</code> | <code>D3FEND:SystemPasswordDatabase</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Protocol · Source classification

<code>protocol</code> · Communication rules used by the endpoints

| Allowed value | Source records |
|---|---|
| <code>kerberos</code> | <code>D3FEND:KerberosTicket</code>, <code>D3FEND:KerberosTicketGrantingServiceTicket</code>, <code>D3FEND:KerberosTicketGrantingTicket</code> |

### Representation · Source classification

<code>representation</code> · Form in which the information is represented

| Allowed value | Source records |
|---|---|
| <code>file</code> | <code>D3FEND:CACertificateFile</code>, <code>D3FEND:CertificateFile</code>, <code>D3FEND:PasswordFile</code> |
| <code>key</code> | <code>D3FEND:WindowsRegistryKey</code> |

### Storage medium · Source classification

<code>storage_medium</code> · Physical medium holding the information

| Allowed value | Source records |
|---|---|
| <code>ram</code> | <code>D3FEND:In-memoryPasswordStore</code> |

<a id="s-data-storage-event-logs"></a>

## Event logs

<code>S.data_storage.event_logs</code> · Function level

Recorded events → Event history available for review

A data store retains state between operations. Select it by the purpose of the stored records.

Event logs → Event history available for review. Process history → Historical process records.

**Parents** · [Generic store](stencils-data-store.md#s-data-storage)

**Role sources** · <code>D3FEND:AuthenticationLog</code>, <code>D3FEND:AuthorizationLog</code>, <code>D3FEND:CommandHistoryLog</code>, <code>D3FEND:CommandHistoryLogFile</code>, <code>D3FEND:EventLog</code>, <code>D3FEND:Log</code>, <code>D3FEND:LogFile</code>, <code>D3FEND:OperatingSystemLogFile</code>, <code>D3FEND:PacketLog</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:AuthenticationLog</code>, <code>D3FEND:AuthorizationLog</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:CommandHistoryLog</code>, <code>D3FEND:CommandHistoryLogFile</code>, <code>D3FEND:EventLog</code>, <code>D3FEND:Log</code>, <code>D3FEND:LogFile</code>, <code>D3FEND:OperatingSystemLogFile</code>, <code>D3FEND:PacketLog</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:DE-0010</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Log kind · Source classification

<code>log_kind</code> · Events recorded in the log

| Allowed value | Source records |
|---|---|
| <code>authentication_log</code> | <code>D3FEND:AuthenticationLog</code> |
| <code>authorization_log</code> | <code>D3FEND:AuthorizationLog</code> |
| <code>command_history_log</code> | <code>D3FEND:CommandHistoryLog</code>, <code>D3FEND:CommandHistoryLogFile</code> |
| <code>event_log</code> | <code>D3FEND:EventLog</code> |
| <code>log</code> | <code>D3FEND:Log</code> |
| <code>operating_system_log</code> | <code>D3FEND:OperatingSystemLogFile</code> |
| <code>packet_log</code> | <code>D3FEND:PacketLog</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Representation · Source classification

<code>representation</code> · Form in which the information is represented

| Allowed value | Source records |
|---|---|
| <code>file</code> | <code>D3FEND:CommandHistoryLogFile</code>, <code>D3FEND:LogFile</code>, <code>D3FEND:OperatingSystemLogFile</code> |

### Retention · Modeling choice

<code>retention</code> · How long the information is kept

| Allowed value | Source records |
|---|---|
| <code>overwrite_oldest</code> | <code>SPARTA:DE-0010</code> |
| <code>stop_when_full</code> | <code>SPARTA:DE-0010</code> |

<a id="s-data-storage-repository"></a>

## File and volume repository

<code>S.data_storage.repository</code> · Function level

Persisted files or volumes → Retrievable file and volume contents

A data store retains state between operations. Select it by the purpose of the stored records.

Use this for object-level access when no dedicated storage purpose is known. Use Credential storage for a store dedicated to credentials.

**Parents** · [Generic store](stencils-data-store.md#s-data-storage)

**Role sources** · <code>D3FEND:AdobePDFFile1.3</code>, <code>D3FEND:Alias</code>, <code>D3FEND:ArchiveFile</code>, <code>D3FEND:BashScriptFile</code>, <code>D3FEND:BinaryLargeObject</code>, <code>D3FEND:BitmapImageFile</code>, <code>D3FEND:BlockDevice</code>, <code>D3FEND:BootROM</code>, <code>D3FEND:BootRecord</code>, <code>D3FEND:BootSector</code>, <code>D3FEND:CacheMemory</code>, <code>D3FEND:Clipboard</code>, <code>D3FEND:CloudStorage</code>, <code>D3FEND:CodeRepository</code>, <code>D3FEND:CodecLibrary</code>, <code>D3FEND:ComputingImage</code>, <code>D3FEND:ComputingSnapshot</code>, <code>D3FEND:ContainerImage</code>, <code>D3FEND:CustomArchiveFile</code>, <code>D3FEND:DNSRecord</code>, <code>D3FEND:Database</code>, <code>D3FEND:DatabaseFile</code>, <code>D3FEND:DatabaseRecord</code>, <code>D3FEND:DifferentialVolumeSnapshot</code>, <code>D3FEND:DigitalAudio</code>, <code>D3FEND:DigitalAudioVisualMedia</code>, <code>D3FEND:DigitalDocument</code>, <code>D3FEND:DigitalEventRecord</code>, <code>D3FEND:DigitalImage</code>, <code>D3FEND:DigitalMedia</code>, <code>D3FEND:DigitalMultimedia</code>, <code>D3FEND:DigitalText</code>, <code>D3FEND:DigitalVideo</code>, <code>D3FEND:Directory</code>, <code>D3FEND:DiskImage</code>, <code>D3FEND:DocumentFile</code>, <code>D3FEND:Email</code>, <code>D3FEND:EmailAttachment</code>, <code>D3FEND:ExecutableBinary</code>, <code>D3FEND:ExecutableFile</code>, <code>D3FEND:ExecutableScript</code>, <code>D3FEND:FPGABitstream</code>, <code>D3FEND:FastSymbolicLink</code>, <code>D3FEND:File</code>, <code>D3FEND:FileMetadata</code>, <code>D3FEND:FileSystem</code>, <code>D3FEND:FileSystemMetadata</code>, <code>D3FEND:FlashMemory</code>, <code>D3FEND:FullVolumeSnapshot</code>, <code>D3FEND:GNSSTimeRecord</code>, <code>D3FEND:HTMLFile</code>, <code>D3FEND:ImageFile</code>, <code>D3FEND:InitScript</code>, <code>D3FEND:JavaArchive</code>, <code>D3FEND:JavascriptFile</code>, <code>D3FEND:KernelModule</code>, <code>D3FEND:KernelProcessTable</code>, <code>D3FEND:LinuxELFFile32bit</code>, <code>D3FEND:LinuxELFFile64bit</code>, <code>D3FEND:LuaScriptFile</code>, <code>D3FEND:MSGEmailFile</code>, <code>D3FEND:MicrosoftHTMLApplication</code>, <code>D3FEND:MicrosoftWordDOCBFile</code>, <code>D3FEND:MicrosoftWordDOCFile</code>, <code>D3FEND:MicrosoftWordDOCMFile</code>, <code>D3FEND:MicrosoftWordDOCXFile</code>, <code>D3FEND:MicrosoftWordDOTFile</code>, <code>D3FEND:MicrosoftWordDOTMFile</code>, <code>D3FEND:MicrosoftWordDOTXFile</code>, <code>D3FEND:MicrosoftWordWBKFile</code>, <code>D3FEND:MultimediaDocumentFile</code>, <code>D3FEND:MultimediaFile</code>, <code>D3FEND:NTFSHardLink</code>, <code>D3FEND:NTFSJunctionPoint</code>, <code>D3FEND:NTFSLink</code>, <code>D3FEND:NTFSSymbolicLink</code>, <code>D3FEND:NetworkDirectoryResource</code>, <code>D3FEND:NetworkFileResource</code>, <code>D3FEND:NetworkFileShareResource</code>, <code>D3FEND:NetworkInitScriptFileResource</code>, <code>D3FEND:ObjectFile</code>, <code>D3FEND:OfficeApplicationFile</code>, <code>D3FEND:OperatingSystemExecutableFile</code>, <code>D3FEND:OperatingSystemFile</code>, <code>D3FEND:OperatingSystemSharedLibraryFile</code>, <code>D3FEND:OpticalDiscImage</code>, <code>D3FEND:PE32ExecutableFile</code>, <code>D3FEND:PE32PLUSExecutableFile</code>, <code>D3FEND:POSIXSymbolicLink</code>, <code>D3FEND:PacketCaptureFile</code>, <code>D3FEND:Partition</code>, <code>D3FEND:PartitionTable</code>, <code>D3FEND:PowerShellProfileScript</code>, <code>D3FEND:PowershellScriptFile</code>, <code>D3FEND:PrimaryStorage</code>, <code>D3FEND:ProcessImage</code>, <code>D3FEND:ProcessorRegister</code>, <code>D3FEND:PropertyListFile</code>, <code>D3FEND:PythonPackage</code>, <code>D3FEND:PythonScriptFile</code>, <code>D3FEND:RAM</code>, <code>D3FEND:ROM</code>, <code>D3FEND:RemovableMediaDevice</code>, <code>D3FEND:Repository</code>, <code>D3FEND:RubyScriptFile</code>, <code>D3FEND:SecondaryStorage</code>, <code>D3FEND:SharedLibraryFile</code>, <code>D3FEND:ShortcutFile</code>, <code>D3FEND:SlowSymbolicLink</code>, <code>D3FEND:SoftwareLibrary</code>, <code>D3FEND:SoftwareLibraryFile</code>, <code>D3FEND:SoftwarePackage</code>, <code>D3FEND:SoftwarePatch</code>, <code>D3FEND:SoftwareRepository</code>, <code>D3FEND:Storage</code>, <code>D3FEND:StorageImage</code>, <code>D3FEND:StorageSnapshot</code>, <code>D3FEND:SymbolicLink</code>, <code>D3FEND:SystemStateImage</code>, <code>D3FEND:SystemUtilizationRecord</code>, <code>D3FEND:TertiaryStorage</code>, <code>D3FEND:TimeRecord</code>, <code>D3FEND:TimeSeriesDatabase</code>, <code>D3FEND:UserInitScript</code>, <code>D3FEND:UserStartupScriptFile</code>, <code>D3FEND:VMImage</code>, <code>D3FEND:VectorImageFile</code>, <code>D3FEND:Volume</code>, <code>D3FEND:VolumeBootRecord</code>, <code>D3FEND:VolumeSnapshot</code>, <code>D3FEND:WebFileResource</code>, <code>D3FEND:WebScriptFile</code>, <code>D3FEND:WindowsBatchFile</code>, <code>D3FEND:WindowsShortcutFile</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:AdobePDFFile1.3</code>, <code>D3FEND:Alias</code>, <code>D3FEND:ArchiveFile</code>, <code>D3FEND:BashScriptFile</code>, <code>D3FEND:BinaryLargeObject</code>, <code>D3FEND:BitmapImageFile</code>, <code>D3FEND:BlockDevice</code>, <code>D3FEND:BootROM</code>, <code>D3FEND:BootRecord</code>, <code>D3FEND:BootSector</code>, <code>D3FEND:CacheMemory</code>, <code>D3FEND:Clipboard</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:CloudStorage</code>, <code>D3FEND:CodeRepository</code>, <code>D3FEND:CodecLibrary</code>, <code>D3FEND:ComputingImage</code>, <code>D3FEND:ComputingSnapshot</code>, <code>D3FEND:ContainerImage</code>, <code>D3FEND:CustomArchiveFile</code>, <code>D3FEND:DNSRecord</code>, <code>D3FEND:Database</code>, <code>D3FEND:DatabaseFile</code>, <code>D3FEND:DatabaseRecord</code>, <code>D3FEND:DifferentialVolumeSnapshot</code>, <code>D3FEND:DigitalAudio</code>, <code>D3FEND:DigitalAudioVisualMedia</code>, <code>D3FEND:DigitalDocument</code>, <code>D3FEND:DigitalEventRecord</code>, <code>D3FEND:DigitalImage</code>, <code>D3FEND:DigitalMedia</code>, <code>D3FEND:DigitalMultimedia</code>, <code>D3FEND:DigitalText</code>, <code>D3FEND:DigitalVideo</code>, <code>D3FEND:Directory</code>, <code>D3FEND:DiskImage</code>, <code>D3FEND:DocumentFile</code>, <code>D3FEND:Email</code>, <code>D3FEND:EmailAttachment</code>, <code>D3FEND:ExecutableBinary</code>, <code>D3FEND:ExecutableFile</code>, <code>D3FEND:ExecutableScript</code>, <code>D3FEND:FPGABitstream</code>, <code>D3FEND:FastSymbolicLink</code>, <code>D3FEND:File</code>, <code>D3FEND:FileMetadata</code>, <code>D3FEND:FileSystem</code>, <code>D3FEND:FileSystemMetadata</code>, <code>D3FEND:FlashMemory</code>, <code>D3FEND:FullVolumeSnapshot</code>, <code>D3FEND:GNSSTimeRecord</code>, <code>D3FEND:HTMLFile</code>, <code>D3FEND:ImageFile</code>, <code>D3FEND:InitScript</code>, <code>D3FEND:JavaArchive</code>, <code>D3FEND:JavascriptFile</code>, <code>D3FEND:KernelModule</code>, <code>D3FEND:KernelProcessTable</code>, <code>D3FEND:LinuxELFFile32bit</code>, <code>D3FEND:LinuxELFFile64bit</code>, <code>D3FEND:LuaScriptFile</code>, <code>D3FEND:MSGEmailFile</code>, <code>D3FEND:MicrosoftHTMLApplication</code>, <code>D3FEND:MicrosoftWordDOCBFile</code>, <code>D3FEND:MicrosoftWordDOCFile</code>, <code>D3FEND:MicrosoftWordDOCMFile</code>, <code>D3FEND:MicrosoftWordDOCXFile</code>, <code>D3FEND:MicrosoftWordDOTFile</code>, <code>D3FEND:MicrosoftWordDOTMFile</code>, <code>D3FEND:MicrosoftWordDOTXFile</code>, <code>D3FEND:MicrosoftWordWBKFile</code>, <code>D3FEND:MultimediaDocumentFile</code>, <code>D3FEND:MultimediaFile</code>, <code>D3FEND:NTFSHardLink</code>, <code>D3FEND:NTFSJunctionPoint</code>, <code>D3FEND:NTFSLink</code>, <code>D3FEND:NTFSSymbolicLink</code>, <code>D3FEND:NetworkDirectoryResource</code>, <code>D3FEND:NetworkFileResource</code>, <code>D3FEND:NetworkFileShareResource</code>, <code>D3FEND:NetworkInitScriptFileResource</code>, <code>D3FEND:ObjectFile</code>, <code>D3FEND:OfficeApplicationFile</code>, <code>D3FEND:OperatingSystemExecutableFile</code>, <code>D3FEND:OperatingSystemFile</code>, <code>D3FEND:OperatingSystemSharedLibraryFile</code>, <code>D3FEND:OpticalDiscImage</code>, <code>D3FEND:PE32ExecutableFile</code>, <code>D3FEND:PE32PLUSExecutableFile</code>, <code>D3FEND:POSIXSymbolicLink</code>, <code>D3FEND:PacketCaptureFile</code>, <code>D3FEND:Partition</code>, <code>D3FEND:PartitionTable</code>, <code>D3FEND:PowerShellProfileScript</code>, <code>D3FEND:PowershellScriptFile</code>, <code>D3FEND:PrimaryStorage</code>, <code>D3FEND:ProcessImage</code>, <code>D3FEND:ProcessorRegister</code>, <code>D3FEND:PropertyListFile</code>, <code>D3FEND:PythonPackage</code>, <code>D3FEND:PythonScriptFile</code>, <code>D3FEND:RAM</code>, <code>D3FEND:ROM</code>, <code>D3FEND:RemovableMediaDevice</code>, <code>D3FEND:Repository</code>, <code>D3FEND:RubyScriptFile</code>, <code>D3FEND:SecondaryStorage</code>, <code>D3FEND:SharedLibraryFile</code>, <code>D3FEND:ShortcutFile</code>, <code>D3FEND:SlowSymbolicLink</code>, <code>D3FEND:SoftwareLibrary</code>, <code>D3FEND:SoftwareLibraryFile</code>, <code>D3FEND:SoftwarePackage</code>, <code>D3FEND:SoftwarePatch</code>, <code>D3FEND:SoftwareRepository</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:Storage</code>, <code>D3FEND:StorageImage</code>, <code>D3FEND:StorageSnapshot</code>, <code>D3FEND:SymbolicLink</code>, <code>D3FEND:SystemStateImage</code>, <code>D3FEND:SystemUtilizationRecord</code>, <code>D3FEND:TertiaryStorage</code>, <code>D3FEND:TimeRecord</code>, <code>D3FEND:TimeSeriesDatabase</code>, <code>D3FEND:User</code>, <code>D3FEND:UserInitScript</code>, <code>D3FEND:UserStartupScriptFile</code>, <code>D3FEND:VMImage</code>, <code>D3FEND:VectorImageFile</code>, <code>D3FEND:Volume</code>, <code>D3FEND:VolumeBootRecord</code>, <code>D3FEND:VolumeSnapshot</code>, <code>D3FEND:WebFileResource</code>, <code>D3FEND:WebScriptFile</code>, <code>D3FEND:WindowsBatchFile</code>, <code>D3FEND:WindowsShortcutFile</code>, <code>SPARTA:SD-0.0</code>

### Access scope · Source classification

<code>access_scope</code> · Resources reachable through this access

| Allowed value | Source records |
|---|---|
| <code>network</code> | <code>D3FEND:NetworkFileResource</code>, <code>D3FEND:NetworkFileShareResource</code> |
| <code>web</code> | <code>D3FEND:WebFileResource</code> |

### Data model · Source classification

<code>data_model</code> · How data is organized

| Allowed value | Source records |
|---|---|
| <code>time_series</code> | <code>D3FEND:TimeSeriesDatabase</code> |

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:CloudStorage</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Filesystem · Source classification

<code>filesystem</code> · File system used to organize stored data

| Allowed value | Source records |
|---|---|
| <code>ntfs</code> | <code>D3FEND:NTFSHardLink</code>, <code>D3FEND:NTFSJunctionPoint</code>, <code>D3FEND:NTFSLink</code>, <code>D3FEND:NTFSSymbolicLink</code> |
| <code>posix</code> | <code>D3FEND:POSIXSymbolicLink</code> |

### Image encoding · Source classification

<code>image_encoding</code> · How the software image is represented

| Allowed value | Source records |
|---|---|
| <code>bitmap</code> | <code>D3FEND:BitmapImageFile</code> |
| <code>vector</code> | <code>D3FEND:VectorImageFile</code> |

### Language · Source classification

<code>language</code> · Programming language used by the component

| Allowed value | Source records |
|---|---|
| <code>python</code> | <code>D3FEND:PythonScriptFile</code> |

### Link resolution · Source classification

<code>link_resolution</code> · How a symbolic link stores and resolves its target

| Allowed value | Source records |
|---|---|
| <code>fast</code> | <code>D3FEND:FastSymbolicLink</code> |
| <code>slow</code> | <code>D3FEND:SlowSymbolicLink</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Representation · Source classification

<code>representation</code> · Form in which the information is represented

| Allowed value | Source records |
|---|---|
| <code>database_record</code> | <code>D3FEND:DatabaseRecord</code> |
| <code>directory</code> | <code>D3FEND:Directory</code> |
| <code>file</code> | <code>D3FEND:AdobePDFFile1.3</code>, <code>D3FEND:ArchiveFile</code>, <code>D3FEND:BitmapImageFile</code>, <code>D3FEND:CustomArchiveFile</code>, <code>D3FEND:DatabaseFile</code>, <code>D3FEND:DocumentFile</code>, <code>D3FEND:ExecutableFile</code>, <code>D3FEND:File</code>, <code>D3FEND:HTMLFile</code>, <code>D3FEND:ImageFile</code>, <code>D3FEND:MicrosoftWordDOCBFile</code>, <code>D3FEND:MicrosoftWordDOCFile</code>, <code>D3FEND:MicrosoftWordDOCMFile</code>, <code>D3FEND:MicrosoftWordDOCXFile</code>, <code>D3FEND:MicrosoftWordDOTFile</code>, <code>D3FEND:MicrosoftWordDOTMFile</code>, <code>D3FEND:MicrosoftWordDOTXFile</code>, <code>D3FEND:MicrosoftWordWBKFile</code>, <code>D3FEND:MultimediaDocumentFile</code>, <code>D3FEND:MultimediaFile</code>, <code>D3FEND:NetworkFileResource</code>, <code>D3FEND:NetworkInitScriptFileResource</code>, <code>D3FEND:ObjectFile</code>, <code>D3FEND:OfficeApplicationFile</code>, <code>D3FEND:OperatingSystemExecutableFile</code>, <code>D3FEND:OperatingSystemFile</code>, <code>D3FEND:OperatingSystemSharedLibraryFile</code>, <code>D3FEND:PacketCaptureFile</code>, <code>D3FEND:PropertyListFile</code>, <code>D3FEND:PythonScriptFile</code>, <code>D3FEND:SharedLibraryFile</code>, <code>D3FEND:ShortcutFile</code>, <code>D3FEND:SoftwareLibraryFile</code>, <code>D3FEND:UserStartupScriptFile</code>, <code>D3FEND:VectorImageFile</code>, <code>D3FEND:WebFileResource</code>, <code>D3FEND:WebScriptFile</code>, <code>D3FEND:WindowsShortcutFile</code> |
| <code>record</code> | <code>D3FEND:BootRecord</code>, <code>D3FEND:DNSRecord</code>, <code>D3FEND:DigitalEventRecord</code>, <code>D3FEND:GNSSTimeRecord</code>, <code>D3FEND:SystemUtilizationRecord</code>, <code>D3FEND:TimeRecord</code>, <code>D3FEND:VolumeBootRecord</code> |

### Script context · Source classification

<code>script_context</code> · Environment in which a script runs

| Allowed value | Source records |
|---|---|
| <code>executable</code> | <code>D3FEND:BashScriptFile</code>, <code>D3FEND:ExecutableScript</code>, <code>D3FEND:JavascriptFile</code>, <code>D3FEND:LuaScriptFile</code>, <code>D3FEND:PowershellScriptFile</code>, <code>D3FEND:RubyScriptFile</code>, <code>D3FEND:WindowsBatchFile</code> |
| <code>init</code> | <code>D3FEND:InitScript</code> |
| <code>network_init</code> | <code>D3FEND:NetworkInitScriptFileResource</code> |
| <code>powershell_profile</code> | <code>D3FEND:PowerShellProfileScript</code> |
| <code>user_init</code> | <code>D3FEND:UserInitScript</code> |
| <code>user_startup</code> | <code>D3FEND:UserStartupScriptFile</code> |
| <code>web</code> | <code>D3FEND:WebScriptFile</code> |

### Snapshot mode · Source classification

<code>snapshot_mode</code> · How a point-in-time copy is taken

| Allowed value | Source records |
|---|---|
| <code>differential</code> | <code>D3FEND:DifferentialVolumeSnapshot</code> |
| <code>full</code> | <code>D3FEND:FullVolumeSnapshot</code> |

### Snapshot scope · Source classification

<code>snapshot_scope</code> · Resources included in a point-in-time copy

| Allowed value | Source records |
|---|---|
| <code>computing</code> | <code>D3FEND:ComputingSnapshot</code> |
| <code>volume</code> | <code>D3FEND:DifferentialVolumeSnapshot</code>, <code>D3FEND:FullVolumeSnapshot</code>, <code>D3FEND:VolumeSnapshot</code> |

### Storage medium · Source classification

<code>storage_medium</code> · Physical medium holding the information

| Allowed value | Source records |
|---|---|
| <code>boot_rom</code> | <code>D3FEND:BootROM</code> |
| <code>flash_memory</code> | <code>D3FEND:FlashMemory</code> |
| <code>processor_cache_memory</code> | <code>D3FEND:CacheMemory</code> |
| <code>processor_register</code> | <code>D3FEND:ProcessorRegister</code> |
| <code>ram</code> | <code>D3FEND:RAM</code> |
| <code>removable_media_device</code> | <code>D3FEND:RemovableMediaDevice</code> |
| <code>rom</code> | <code>D3FEND:ROM</code> |

### Storage model · Source classification

<code>storage_model</code> · How the storage service organizes access

| Allowed value | Source records |
|---|---|
| <code>block_device</code> | <code>D3FEND:BlockDevice</code> |
| <code>database</code> | <code>D3FEND:Database</code>, <code>D3FEND:TimeSeriesDatabase</code> |
| <code>file_share</code> | <code>D3FEND:NetworkFileShareResource</code> |
| <code>file_system</code> | <code>D3FEND:FileSystem</code> |
| <code>partition</code> | <code>D3FEND:Partition</code> |
| <code>volume</code> | <code>D3FEND:Volume</code> |

### Storage tier · Source classification

<code>storage_tier</code> · Storage layer used for this data

| Allowed value | Source records |
|---|---|
| <code>primary</code> | <code>D3FEND:PrimaryStorage</code> |
| <code>secondary</code> | <code>D3FEND:SecondaryStorage</code> |
| <code>tertiary</code> | <code>D3FEND:TertiaryStorage</code> |

### Stored content · Source classification

<code>stored_content</code> · Type of record or object retained

| Allowed value | Source records |
|---|---|
| <code>alias</code> | <code>D3FEND:Alias</code> |
| <code>archive</code> | <code>D3FEND:ArchiveFile</code> |
| <code>binary_large_object</code> | <code>D3FEND:BinaryLargeObject</code> |
| <code>boot</code> | <code>D3FEND:BootRecord</code> |
| <code>boot_sector</code> | <code>D3FEND:BootSector</code> |
| <code>clipboard</code> | <code>D3FEND:Clipboard</code> |
| <code>code</code> | <code>D3FEND:CodeRepository</code> |
| <code>codec_library</code> | <code>D3FEND:CodecLibrary</code> |
| <code>computing_image</code> | <code>D3FEND:ComputingImage</code> |
| <code>container_image</code> | <code>D3FEND:ContainerImage</code> |
| <code>custom_archive</code> | <code>D3FEND:CustomArchiveFile</code> |
| <code>database</code> | <code>D3FEND:DatabaseFile</code> |
| <code>digital_audio</code> | <code>D3FEND:DigitalAudio</code> |
| <code>digital_audio_visual_media</code> | <code>D3FEND:DigitalAudioVisualMedia</code> |
| <code>digital_document</code> | <code>D3FEND:DigitalDocument</code> |
| <code>digital_event</code> | <code>D3FEND:DigitalEventRecord</code> |
| <code>digital_media</code> | <code>D3FEND:DigitalMedia</code> |
| <code>digital_multimedia</code> | <code>D3FEND:DigitalMultimedia</code> |
| <code>digital_text</code> | <code>D3FEND:DigitalText</code> |
| <code>digital_video</code> | <code>D3FEND:DigitalVideo</code> |
| <code>disk_image</code> | <code>D3FEND:DiskImage</code> |
| <code>dns</code> | <code>D3FEND:DNSRecord</code> |
| <code>document</code> | <code>D3FEND:AdobePDFFile1.3</code>, <code>D3FEND:DocumentFile</code>, <code>D3FEND:MicrosoftWordDOCBFile</code>, <code>D3FEND:MicrosoftWordDOCFile</code>, <code>D3FEND:MicrosoftWordDOCMFile</code>, <code>D3FEND:MicrosoftWordDOCXFile</code>, <code>D3FEND:MicrosoftWordDOTFile</code>, <code>D3FEND:MicrosoftWordDOTMFile</code>, <code>D3FEND:MicrosoftWordDOTXFile</code>, <code>D3FEND:MicrosoftWordWBKFile</code> |
| <code>email</code> | <code>D3FEND:Email</code>, <code>D3FEND:MSGEmailFile</code> |
| <code>email_attachment</code> | <code>D3FEND:EmailAttachment</code> |
| <code>executable</code> | <code>D3FEND:ExecutableFile</code> |
| <code>executable_binary</code> | <code>D3FEND:ExecutableBinary</code>, <code>D3FEND:LinuxELFFile32bit</code>, <code>D3FEND:LinuxELFFile64bit</code>, <code>D3FEND:PE32ExecutableFile</code>, <code>D3FEND:PE32PLUSExecutableFile</code> |
| <code>file_metadata</code> | <code>D3FEND:FileMetadata</code> |
| <code>file_system_metadata</code> | <code>D3FEND:FileSystemMetadata</code> |
| <code>fpga_bitstream</code> | <code>D3FEND:FPGABitstream</code> |
| <code>gnss_time</code> | <code>D3FEND:GNSSTimeRecord</code> |
| <code>hard_link</code> | <code>D3FEND:NTFSHardLink</code> |
| <code>html</code> | <code>D3FEND:HTMLFile</code> |
| <code>image</code> | <code>D3FEND:BitmapImageFile</code>, <code>D3FEND:DigitalImage</code>, <code>D3FEND:ImageFile</code>, <code>D3FEND:VectorImageFile</code> |
| <code>java_archive</code> | <code>D3FEND:JavaArchive</code> |
| <code>junction_point</code> | <code>D3FEND:NTFSJunctionPoint</code> |
| <code>kernel_module</code> | <code>D3FEND:KernelModule</code> |
| <code>kernel_process_table</code> | <code>D3FEND:KernelProcessTable</code> |
| <code>link</code> | <code>D3FEND:NTFSLink</code> |
| <code>microsoft_html_application</code> | <code>D3FEND:MicrosoftHTMLApplication</code> |
| <code>multimedia</code> | <code>D3FEND:MultimediaFile</code> |
| <code>multimedia_document</code> | <code>D3FEND:MultimediaDocumentFile</code> |
| <code>network_directory_resource</code> | <code>D3FEND:NetworkDirectoryResource</code> |
| <code>object</code> | <code>D3FEND:ObjectFile</code> |
| <code>office_application</code> | <code>D3FEND:OfficeApplicationFile</code> |
| <code>operating_system</code> | <code>D3FEND:OperatingSystemFile</code> |
| <code>operating_system_executable</code> | <code>D3FEND:OperatingSystemExecutableFile</code> |
| <code>operating_system_shared_library</code> | <code>D3FEND:OperatingSystemSharedLibraryFile</code> |
| <code>optical_disc_image</code> | <code>D3FEND:OpticalDiscImage</code> |
| <code>packet_capture</code> | <code>D3FEND:PacketCaptureFile</code> |
| <code>partition_table</code> | <code>D3FEND:PartitionTable</code> |
| <code>process_image</code> | <code>D3FEND:ProcessImage</code> |
| <code>property_list</code> | <code>D3FEND:PropertyListFile</code> |
| <code>python_package</code> | <code>D3FEND:PythonPackage</code> |
| <code>script</code> | <code>D3FEND:BashScriptFile</code>, <code>D3FEND:ExecutableScript</code>, <code>D3FEND:InitScript</code>, <code>D3FEND:JavascriptFile</code>, <code>D3FEND:LuaScriptFile</code>, <code>D3FEND:NetworkInitScriptFileResource</code>, <code>D3FEND:PowerShellProfileScript</code>, <code>D3FEND:PowershellScriptFile</code>, <code>D3FEND:PythonScriptFile</code>, <code>D3FEND:RubyScriptFile</code>, <code>D3FEND:UserInitScript</code>, <code>D3FEND:UserStartupScriptFile</code>, <code>D3FEND:WebScriptFile</code>, <code>D3FEND:WindowsBatchFile</code> |
| <code>shared_library</code> | <code>D3FEND:SharedLibraryFile</code> |
| <code>shortcut</code> | <code>D3FEND:ShortcutFile</code> |
| <code>snapshot</code> | <code>D3FEND:ComputingSnapshot</code>, <code>D3FEND:DifferentialVolumeSnapshot</code>, <code>D3FEND:FullVolumeSnapshot</code>, <code>D3FEND:StorageSnapshot</code>, <code>D3FEND:VolumeSnapshot</code> |
| <code>software</code> | <code>D3FEND:SoftwareRepository</code> |
| <code>software_library</code> | <code>D3FEND:SoftwareLibrary</code>, <code>D3FEND:SoftwareLibraryFile</code> |
| <code>software_package</code> | <code>D3FEND:SoftwarePackage</code> |
| <code>software_patch</code> | <code>D3FEND:SoftwarePatch</code> |
| <code>storage_image</code> | <code>D3FEND:StorageImage</code> |
| <code>symbolic_link</code> | <code>D3FEND:FastSymbolicLink</code>, <code>D3FEND:NTFSSymbolicLink</code>, <code>D3FEND:POSIXSymbolicLink</code>, <code>D3FEND:SlowSymbolicLink</code>, <code>D3FEND:SymbolicLink</code> |
| <code>system_state_image</code> | <code>D3FEND:SystemStateImage</code> |
| <code>system_utilization</code> | <code>D3FEND:SystemUtilizationRecord</code> |
| <code>time</code> | <code>D3FEND:TimeRecord</code> |
| <code>virtual_machine_image</code> | <code>D3FEND:VMImage</code> |
| <code>volume_boot</code> | <code>D3FEND:VolumeBootRecord</code> |
| <code>windows_shortcut</code> | <code>D3FEND:WindowsShortcutFile</code> |

<a id="s-data-storage-firmware"></a>

## Firmware

<code>S.data_storage.firmware</code> · Function level

Firmware image written to storage → Image available for boot or update

A data store retains state between operations. Select it by the purpose of the stored records.

Firmware → Image available for boot or update. Configuration → Configuration available for later retrieval.

**Parents** · [Generic store](stencils-data-store.md#s-data-storage)

**Role sources** · <code>D3FEND:Firmware</code>, <code>D3FEND:GraphicsCardFirmware</code>, <code>D3FEND:HardDiskFirmware</code>, <code>D3FEND:HumanInputDeviceFirmware</code>, <code>D3FEND:NetworkCardFirmware</code>, <code>D3FEND:PeripheralFirmware</code>, <code>D3FEND:PeripheralHubFirmware</code>, <code>D3FEND:SystemFirmware</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Firmware</code>, <code>D3FEND:GraphicsCardFirmware</code>, <code>D3FEND:HardDiskFirmware</code>, <code>D3FEND:HumanInputDeviceFirmware</code>, <code>D3FEND:NetworkCardFirmware</code>, <code>D3FEND:PeripheralFirmware</code>, <code>D3FEND:PeripheralHubFirmware</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:SystemFirmware</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Firmware target · Source classification

<code>firmware_target</code> · Device or component that receives the firmware

| Allowed value | Source records |
|---|---|
| <code>graphics_card</code> | <code>D3FEND:GraphicsCardFirmware</code> |
| <code>hard_disk</code> | <code>D3FEND:HardDiskFirmware</code> |
| <code>human_input_device</code> | <code>D3FEND:HumanInputDeviceFirmware</code> |
| <code>network_card</code> | <code>D3FEND:NetworkCardFirmware</code> |
| <code>peripheral</code> | <code>D3FEND:PeripheralFirmware</code> |
| <code>peripheral_hub</code> | <code>D3FEND:PeripheralHubFirmware</code> |
| <code>system</code> | <code>D3FEND:SystemFirmware</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="s-data-storage"></a>

## Generic store

<code>S.data_storage</code> · Generic level

Data written for later use → Data retained for retrieval or update

A data store retains state between operations. Select it by the purpose of the stored records.

Choose a specific store when you know what it retains. A file format alone does not establish the purpose of the store.

**Role sources** · Derived from the supporting records below.

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GF:Data Processing/Telemetry &amp; Mission Data Archival</code>, <code>AEROGND:GF:Network Storage Services/Mission Storage Services (e.g., NAS/SAN)</code>, <code>ATTACK:A0006</code>, <code>D3FEND:AccessControlConfiguration</code>, <code>D3FEND:AccessControlGroup</code>, <code>D3FEND:AccessControlList</code>, <code>D3FEND:AccessToken</code>, <code>D3FEND:AdobePDFFile1.3</code>, <code>D3FEND:Alias</code>, <code>D3FEND:ApplicationConfiguration</code>, <code>D3FEND:ApplicationConfigurationDatabase</code>, <code>D3FEND:ApplicationConfigurationDatabaseRecord</code>, <code>D3FEND:ApplicationConfigurationFile</code>, <code>D3FEND:ApplicationProcessConfiguration</code>, <code>D3FEND:ApplicationRule</code>, <code>D3FEND:ArchiveFile</code>, <code>D3FEND:AsymmetricKey</code>, <code>D3FEND:AuthenticationLog</code>, <code>D3FEND:AuthorizationLog</code>, <code>D3FEND:BashScriptFile</code>, <code>D3FEND:BinaryLargeObject</code>, <code>D3FEND:BitmapImageFile</code>, <code>D3FEND:BlockDevice</code>, <code>D3FEND:BootROM</code>, <code>D3FEND:BootRecord</code>, <code>D3FEND:BootSector</code>, <code>D3FEND:CACertificateFile</code>, <code>D3FEND:CacheMemory</code>, <code>D3FEND:Certificate</code>, <code>D3FEND:CertificateFile</code>, <code>D3FEND:CertificateTrustStore</code>, <code>D3FEND:Clipboard</code>, <code>D3FEND:CloudConfiguration</code>, <code>D3FEND:CloudInstanceMetadata</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:CloudStorage</code>, <code>D3FEND:CloudUserAccount</code>, <code>D3FEND:CodeRepository</code>, <code>D3FEND:CodecLibrary</code>, <code>D3FEND:CommandHistoryLog</code>, <code>D3FEND:CommandHistoryLogFile</code>, <code>D3FEND:CompilerConfigurationFile</code>, <code>D3FEND:ComputingImage</code>, <code>D3FEND:ComputingSnapshot</code>, <code>D3FEND:ConfigurationDatabase</code>, <code>D3FEND:ConfigurationDatabaseRecord</code>, <code>D3FEND:ConfigurationFile</code>, <code>D3FEND:ConfigurationManagementDatabase</code>, <code>D3FEND:ConfigurationResource</code>, <code>D3FEND:ContainerImage</code>, <code>D3FEND:ContentPolicy</code>, <code>D3FEND:ControlFlowPolicy</code>, <code>D3FEND:Credential</code>, <code>D3FEND:CryptographicKey</code>, <code>D3FEND:CustomArchiveFile</code>, <code>D3FEND:DNSRecord</code>, <code>D3FEND:Database</code>, <code>D3FEND:DatabaseFile</code>, <code>D3FEND:DatabaseRecord</code>, <code>D3FEND:DefaultUserAccount</code>, <code>D3FEND:DifferentialVolumeSnapshot</code>, <code>D3FEND:DigitalAccessBadge</code>, <code>D3FEND:DigitalAudio</code>, <code>D3FEND:DigitalAudioVisualMedia</code>, <code>D3FEND:DigitalDocument</code>, <code>D3FEND:DigitalEventRecord</code>, <code>D3FEND:DigitalIdentity</code>, <code>D3FEND:DigitalImage</code>, <code>D3FEND:DigitalMedia</code>, <code>D3FEND:DigitalMultimedia</code>, <code>D3FEND:DigitalText</code>, <code>D3FEND:DigitalVideo</code>, <code>D3FEND:Directory</code>, <code>D3FEND:DiskImage</code>, <code>D3FEND:DocumentFile</code>, <code>D3FEND:DomainUserAccount</code>, <code>D3FEND:Email</code>, <code>D3FEND:EmailAttachment</code>, <code>D3FEND:EmailRule</code>, <code>D3FEND:EncryptedCredential</code>, <code>D3FEND:EncryptedPassword</code>, <code>D3FEND:EventLog</code>, <code>D3FEND:ExecutableBinary</code>, <code>D3FEND:ExecutableFile</code>, <code>D3FEND:ExecutableScript</code>, <code>D3FEND:FPGABitstream</code>, <code>D3FEND:FastSymbolicLink</code>, <code>D3FEND:File</code>, <code>D3FEND:FileMetadata</code>, <code>D3FEND:FileSystem</code>, <code>D3FEND:FileSystemMetadata</code>, <code>D3FEND:Firmware</code>, <code>D3FEND:FlashMemory</code>, <code>D3FEND:FullVolumeSnapshot</code>, <code>D3FEND:GNSSTimeRecord</code>, <code>D3FEND:GlobalUserAccount</code>, <code>D3FEND:GraphicsCardFirmware</code>, <code>D3FEND:GroupPolicy</code>, <code>D3FEND:HTMLFile</code>, <code>D3FEND:HardDiskFirmware</code>, <code>D3FEND:HardwareDeviceConfiguration</code>, <code>D3FEND:HostGroup</code>, <code>D3FEND:HumanInputDeviceFirmware</code>, <code>D3FEND:ImageFile</code>, <code>D3FEND:In-memoryPasswordStore</code>, <code>D3FEND:InitScript</code>, <code>D3FEND:JavaArchive</code>, <code>D3FEND:JavascriptFile</code>, <code>D3FEND:JobSchedule</code>, <code>D3FEND:KerberosTicket</code>, <code>D3FEND:KerberosTicketGrantingServiceTicket</code>, <code>D3FEND:KerberosTicketGrantingTicket</code>, <code>D3FEND:KerberosTicketGrantingTicketAccount</code>, <code>D3FEND:KernelModule</code>, <code>D3FEND:KernelProcessTable</code>, <code>D3FEND:LDIFRecord</code>, <code>D3FEND:LinuxELFFile32bit</code>, <code>D3FEND:LinuxELFFile64bit</code>, <code>D3FEND:LocalUserAccount</code>, <code>D3FEND:Log</code>, <code>D3FEND:LogFile</code>, <code>D3FEND:LuaScriptFile</code>, <code>D3FEND:MSGEmailFile</code>, <code>D3FEND:MacOSKeychain</code>, <code>D3FEND:MicrosoftHTMLApplication</code>, <code>D3FEND:MicrosoftWordDOCBFile</code>, <code>D3FEND:MicrosoftWordDOCFile</code>, <code>D3FEND:MicrosoftWordDOCMFile</code>, <code>D3FEND:MicrosoftWordDOCXFile</code>, <code>D3FEND:MicrosoftWordDOTFile</code>, <code>D3FEND:MicrosoftWordDOTMFile</code>, <code>D3FEND:MicrosoftWordDOTXFile</code>, <code>D3FEND:MicrosoftWordWBKFile</code>, <code>D3FEND:MultimediaDocumentFile</code>, <code>D3FEND:MultimediaFile</code>, <code>D3FEND:NTFSHardLink</code>, <code>D3FEND:NTFSJunctionPoint</code>, <code>D3FEND:NTFSLink</code>, <code>D3FEND:NTFSSymbolicLink</code>, <code>D3FEND:NetworkCardFirmware</code>, <code>D3FEND:NetworkDirectoryResource</code>, <code>D3FEND:NetworkFileResource</code>, <code>D3FEND:NetworkFileShareResource</code>, <code>D3FEND:NetworkInitScriptFileResource</code>, <code>D3FEND:OTControlProgram</code>, <code>D3FEND:OTModeSwitch</code>, <code>D3FEND:OTProcessDataHistorian</code>, <code>D3FEND:ObjectFile</code>, <code>D3FEND:OfficeApplicationFile</code>, <code>D3FEND:OperatingSystemConfiguration</code>, <code>D3FEND:OperatingSystemConfigurationComponent</code>, <code>D3FEND:OperatingSystemConfigurationFile</code>, <code>D3FEND:OperatingSystemExecutableFile</code>, <code>D3FEND:OperatingSystemFile</code>, <code>D3FEND:OperatingSystemLogFile</code>, <code>D3FEND:OperatingSystemSharedLibraryFile</code>, <code>D3FEND:OpticalDiscImage</code>, <code>D3FEND:PE32ExecutableFile</code>, <code>D3FEND:PE32PLUSExecutableFile</code>, <code>D3FEND:POSIXSymbolicLink</code>, <code>D3FEND:PacketCaptureFile</code>, <code>D3FEND:PacketLog</code>, <code>D3FEND:Partition</code>, <code>D3FEND:PartitionTable</code>, <code>D3FEND:Password</code>, <code>D3FEND:PasswordDatabase</code>, <code>D3FEND:PasswordFile</code>, <code>D3FEND:PasswordStore</code>, <code>D3FEND:PeripheralFirmware</code>, <code>D3FEND:PeripheralHubFirmware</code>, <code>D3FEND:PhysicalKey</code>, <code>D3FEND:PowerShellProfileScript</code>, <code>D3FEND:PowershellScriptFile</code>, <code>D3FEND:PrimaryStorage</code>, <code>D3FEND:PrivateKey</code>, <code>D3FEND:PrivilegedUserAccount</code>, <code>D3FEND:ProcessEnvironmentVariable</code>, <code>D3FEND:ProcessImage</code>, <code>D3FEND:ProcessorRegister</code>, <code>D3FEND:PropertyListFile</code>, <code>D3FEND:PublicKey</code>, <code>D3FEND:PythonPackage</code>, <code>D3FEND:PythonScriptFile</code>, <code>D3FEND:RAM</code>, <code>D3FEND:ROM</code>, <code>D3FEND:RemovableMediaDevice</code>, <code>D3FEND:Repository</code>, <code>D3FEND:RubyScriptFile</code>, <code>D3FEND:SecondaryStorage</code>, <code>D3FEND:SecurityToken</code>, <code>D3FEND:ServiceAccount</code>, <code>D3FEND:SessionCookie</code>, <code>D3FEND:SessionToken</code>, <code>D3FEND:SharedLibraryFile</code>, <code>D3FEND:ShimDatabase</code>, <code>D3FEND:ShortcutFile</code>, <code>D3FEND:SlowSymbolicLink</code>, <code>D3FEND:SoftwareLibrary</code>, <code>D3FEND:SoftwareLibraryFile</code>, <code>D3FEND:SoftwarePackage</code>, <code>D3FEND:SoftwarePatch</code>, <code>D3FEND:SoftwareRepository</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:StartupDirectory</code>, <code>D3FEND:Storage</code>, <code>D3FEND:StorageImage</code>, <code>D3FEND:StorageSnapshot</code>, <code>D3FEND:SymbolicLink</code>, <code>D3FEND:SymmetricKey</code>, <code>D3FEND:SystemConfigurationDatabase</code>, <code>D3FEND:SystemConfigurationDatabaseRecord</code>, <code>D3FEND:SystemConfigurationInitDatabaseRecord</code>, <code>D3FEND:SystemConfigurationInitResource</code>, <code>D3FEND:SystemFirewallConfiguration</code>, <code>D3FEND:SystemFirmware</code>, <code>D3FEND:SystemInitConfiguration</code>, <code>D3FEND:SystemInitScript</code>, <code>D3FEND:SystemPasswordDatabase</code>, <code>D3FEND:SystemStartupDirectory</code>, <code>D3FEND:SystemStateImage</code>, <code>D3FEND:SystemUtilizationRecord</code>, <code>D3FEND:TertiaryStorage</code>, <code>D3FEND:TicketGrantingTicket</code>, <code>D3FEND:TimeRecord</code>, <code>D3FEND:TimeSeriesDatabase</code>, <code>D3FEND:TrustStore</code>, <code>D3FEND:User</code>, <code>D3FEND:UserAccount</code>, <code>D3FEND:UserGroup</code>, <code>D3FEND:UserInitConfigurationFile</code>, <code>D3FEND:UserInitScript</code>, <code>D3FEND:UserLogonInitResource</code>, <code>D3FEND:UserProfile</code>, <code>D3FEND:UserStartupDirectory</code>, <code>D3FEND:UserStartupScriptFile</code>, <code>D3FEND:VMImage</code>, <code>D3FEND:VectorImageFile</code>, <code>D3FEND:Volume</code>, <code>D3FEND:VolumeBootRecord</code>, <code>D3FEND:VolumeSnapshot</code>, <code>D3FEND:WebAccessToken</code>, <code>D3FEND:WebFileResource</code>, <code>D3FEND:WebIdentityToken</code>, <code>D3FEND:WebScriptFile</code>, <code>D3FEND:WindowsBatchFile</code>, <code>D3FEND:WindowsRegistry</code>, <code>D3FEND:WindowsRegistryKey</code>, <code>D3FEND:WindowsRegistryValue</code>, <code>D3FEND:WindowsShortcutFile</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_11.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_9.0</code>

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

<a id="s-data-storage-identity-records"></a>

## Identity records

<code>S.data_storage.identity_records</code> · Function level

Stored account and identity data → Identity attributes available to services

A data store retains state between operations. Select it by the purpose of the stored records.

This store holds identity and membership records. Use Credential storage for the material that proves identity.

**Parents** · [Generic store](stencils-data-store.md#s-data-storage)

**Role sources** · <code>D3FEND:CloudUserAccount</code>, <code>D3FEND:DefaultUserAccount</code>, <code>D3FEND:DigitalIdentity</code>, <code>D3FEND:DomainUserAccount</code>, <code>D3FEND:GlobalUserAccount</code>, <code>D3FEND:KerberosTicketGrantingTicketAccount</code>, <code>D3FEND:LDIFRecord</code>, <code>D3FEND:LocalUserAccount</code>, <code>D3FEND:PrivilegedUserAccount</code>, <code>D3FEND:ServiceAccount</code>, <code>D3FEND:UserAccount</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:CloudUserAccount</code>, <code>D3FEND:DefaultUserAccount</code>, <code>D3FEND:DigitalIdentity</code>, <code>D3FEND:DomainUserAccount</code>, <code>D3FEND:GlobalUserAccount</code>, <code>D3FEND:KerberosTicketGrantingTicketAccount</code>, <code>D3FEND:LDIFRecord</code>, <code>D3FEND:LocalUserAccount</code>, <code>D3FEND:PrivilegedUserAccount</code>, <code>D3FEND:ServiceAccount</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>D3FEND:UserAccount</code>, <code>SPARTA:SD-0.0</code>

### Account privilege · Source classification

<code>account_privilege</code> · Privileges granted to the account

| Allowed value | Source records |
|---|---|
| <code>privileged</code> | <code>D3FEND:PrivilegedUserAccount</code> |

### Account type · Source classification

<code>account_type</code> · Class of identity represented by the account

| Allowed value | Source records |
|---|---|
| <code>digital_identity</code> | <code>D3FEND:DigitalIdentity</code> |
| <code>kerberos_ticket_granting_ticket</code> | <code>D3FEND:KerberosTicketGrantingTicketAccount</code> |
| <code>service</code> | <code>D3FEND:ServiceAccount</code> |
| <code>user</code> | <code>D3FEND:CloudUserAccount</code>, <code>D3FEND:DefaultUserAccount</code>, <code>D3FEND:DomainUserAccount</code>, <code>D3FEND:GlobalUserAccount</code>, <code>D3FEND:LDIFRecord</code>, <code>D3FEND:LocalUserAccount</code>, <code>D3FEND:PrivilegedUserAccount</code>, <code>D3FEND:UserAccount</code> |

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Identity scope · Source classification

<code>identity_scope</code> · Domain in which the identity is recognized

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudUserAccount</code> |
| <code>domain</code> | <code>D3FEND:DomainUserAccount</code> |
| <code>global</code> | <code>D3FEND:GlobalUserAccount</code> |
| <code>local</code> | <code>D3FEND:LocalUserAccount</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Provisioning · Source classification

<code>provisioning</code> · How the resource is made available

| Allowed value | Source records |
|---|---|
| <code>default</code> | <code>D3FEND:DefaultUserAccount</code> |

<a id="s-data-storage-job-schedule"></a>

## Job Schedule

<code>S.data_storage.job_schedule</code> · Function level

Job definitions and timing requirements → Scheduled jobs and triggers

A data store retains state between operations. Select it by the purpose of the stored records.

Job Schedule → Scheduled jobs and triggers. Control program → Program available for loading.

**Parents** · [Generic store](stencils-data-store.md#s-data-storage)

**Role sources** · <code>D3FEND:JobSchedule</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:JobSchedule</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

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

<a id="s-data-storage-mission-archive"></a>

## Mission archive

<code>S.data_storage.mission_archive</code> · Function level

Stored mission products → Historical products available for retrieval

A data store retains state between operations. Select it by the purpose of the stored records.

Mission archive → Historical products available for retrieval. Process history → Historical process records.

**Parents** · [Generic store](stencils-data-store.md#s-data-storage)

**Role sources** · <code>AEROGND:GF:Data Processing/Telemetry &amp; Mission Data Archival</code>, <code>AEROGND:GF:Network Storage Services/Mission Storage Services (e.g., NAS/SAN)</code>, <code>SPARTA:SD-0.0_1.0_1.0_9.0</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GF:Data Processing/Telemetry &amp; Mission Data Archival</code>, <code>AEROGND:GF:Network Storage Services/Mission Storage Services (e.g., NAS/SAN)</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>, <code>SPARTA:SD-0.0_1.0_1.0_9.0</code>

### Deployment · Modeling choice

<code>deployment</code> · Where this component operates

| Allowed value | Source records |
|---|---|
| <code>cloud</code> | <code>D3FEND:CloudServiceProvider</code> |
| <code>ground</code> | <code>AEROGND:GA:Ground Station</code>, <code>AEROGND:GF:Data Processing/Telemetry &amp; Mission Data Archival</code>, <code>AEROGND:GF:Network Storage Services/Mission Storage Services (e.g., NAS/SAN)</code> |
| <code>user_site</code> | <code>D3FEND:User</code> |
| <code>vehicle</code> | <code>A38:4.2.1</code>, <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

### Platform · Modeling choice

<code>platform</code> · Vehicle family to which this element applies

| Allowed value | Source records |
|---|---|
| <code>UAV</code> | <code>A38:4.2.1</code> |
| <code>satellite</code> | <code>D3FEND:Spacecraft</code>, <code>SPARTA:SD-0.0</code> |

<a id="s-data-storage-process-history"></a>

## Process history

<code>S.data_storage.process_history</code> · Function level

Persisted industrial measurements → Historical process records

A data store retains state between operations. Select it by the purpose of the stored records.

Process history → Historical process records. Mission archive → Historical products available for retrieval.

**Parents** · [Generic store](stencils-data-store.md#s-data-storage)

**Role sources** · <code>ATTACK:A0006</code>, <code>D3FEND:OTProcessDataHistorian</code>

**Supporting records** · <code>A38:4.2.1</code>, <code>AEROGND:GA:Ground Station</code>, <code>ATTACK:A0006</code>, <code>D3FEND:CloudServiceProvider</code>, <code>D3FEND:OTProcessDataHistorian</code>, <code>D3FEND:Spacecraft</code>, <code>D3FEND:User</code>, <code>SPARTA:SD-0.0</code>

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
