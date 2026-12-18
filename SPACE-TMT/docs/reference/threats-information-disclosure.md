# Information disclosure

[Index](README.md) · [Executable rules](../../web/kb/threat_catalog.json) · [Predicate semantics](../METHODOLOGY.md)

## Content disclosure

<a id="unauthorized-access-to-access-token"></a>

### Unauthorized access to access token

Data can reach a reader without an authorization check.

This scenario concerns Access Token. The related scenario “Unauthorized access to certificate file” concerns Certificate File.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Credential storage](stencils-data-store.md#s-data-storage-credential-storage) | <code>attributes.credential_kind = access_token</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1528</code> → <code>D3FEND:AccessToken</code> (link / E072#459). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-certificate-file"></a>

### Unauthorized access to certificate file

Data can reach a reader without an authorization check.

This scenario concerns Certificate File. The related scenario “Unauthorized access to password file” concerns Password File.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Credential storage](stencils-data-store.md#s-data-storage-credential-storage) | <code>attributes.credential_kind = certificate</code><br><code>attributes.representation = file</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1649</code> → <code>D3FEND:CertificateFile</code> (link / E072#669). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-cloud-instance-metadata"></a>

### Unauthorized access to cloud instance metadata

Data can reach a reader without an authorization check.

This scenario concerns Cloud Instance Metadata. The related scenario “Unauthorized access to group policy” concerns Group Policy.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = cloud_metadata</code><br><code>attributes.deployment = cloud</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1552.005</code> → <code>D3FEND:CloudInstanceMetadata</code> (link / E072#542). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-cloud-storage"></a>

### Unauthorized access to cloud storage

Data can reach a reader without an authorization check.

This scenario concerns Cloud Storage. The related scenario “Unauthorized access to directory” concerns Directory.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.deployment = cloud</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1619</code> → <code>D3FEND:CloudStorage</code> (link / E072#665). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-command-history-log-file"></a>

### Unauthorized access to command history log file

Data can reach a reader without an authorization check.

Compare with Unauthorized modification of command history log. A write operation may change existing data or behavior without authorization.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Event logs](stencils-data-store.md#s-data-storage-event-logs) | <code>attributes.log_kind = command_history_log</code><br><code>attributes.representation = file</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1552.003</code> → <code>D3FEND:CommandHistoryLogFile</code> (link / E072#540). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-credential"></a>

### Unauthorized access to credential

Data can reach a reader without an authorization check.

This scenario concerns Credential. The related scenario “Unauthorized access to encrypted credential” concerns Encrypted Credential.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Credential storage](stencils-data-store.md#s-data-storage-credential-storage) | graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1552</code> → <code>D3FEND:Credential</code> (link / E072#537). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-directory"></a>

### Unauthorized access to directory

Data can reach a reader without an authorization check.

This scenario concerns Directory. The related scenario “Unauthorized access to cloud storage” concerns Cloud Storage.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.representation = directory</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1083</code> → <code>D3FEND:Directory</code> (link / E072#294). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-encrypted-credential"></a>

### Unauthorized access to encrypted credential

Data can reach a reader without an authorization check.

This scenario concerns Encrypted Credential. The related scenario “Unauthorized access to credential” concerns Credential.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Credential storage](stencils-data-store.md#s-data-storage-credential-storage) | <code>attributes.data_protection = encrypted</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1003.003</code> → <code>D3FEND:EncryptedCredential</code> (link / E072#155). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1003.005</code> → <code>D3FEND:EncryptedCredential</code> (link / E072#158). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1003.008</code> → <code>D3FEND:EncryptedCredential</code> (link / E072#164). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-group-policy"></a>

### Unauthorized access to group policy

Data can reach a reader without an authorization check.

This scenario concerns Group Policy. The related scenario “Unauthorized access to cloud instance metadata” concerns Cloud Instance Metadata.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = group_policy</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1552.006</code> → <code>D3FEND:GroupPolicy</code> (link / E072#543). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1615</code> → <code>D3FEND:GroupPolicy</code> (link / E072#664). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-in-memory-password-store"></a>

### Unauthorized access to in-memory password store

Data can reach a reader without an authorization check.

This scenario concerns In-memory Password Store. The related scenario “Unauthorized access to password store” concerns Password Store.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Credential storage](stencils-data-store.md#s-data-storage-credential-storage) | <code>attributes.backend = password_store</code><br><code>attributes.credential_kind = password</code><br><code>attributes.storage_medium = ram</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1555.002</code> → <code>D3FEND:In-memoryPasswordStore</code> (link / E072#551). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-macos-keychain"></a>

### Unauthorized access to macOS keychain

Data can reach a reader without an authorization check.

This scenario concerns MacOS Keychain. The related scenario “Unauthorized access to access token” concerns Access Token.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Credential storage](stencils-data-store.md#s-data-storage-credential-storage) | <code>attributes.backend = macos_keychain</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1555.001</code> → <code>D3FEND:MacOSKeychain</code> (link / E072#550). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-network-file-share-resource"></a>

### Unauthorized access to network file share resource

Data can reach a reader without an authorization check.

This scenario concerns Network File Share Resource. The related scenario “Unauthorized access to web file resource” concerns Web File Resource.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.access_scope = network</code><br><code>attributes.storage_model = file_share</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1039</code> → <code>D3FEND:NetworkFileShareResource</code> (link / E072#223). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-operating-system-file"></a>

### Unauthorized access to operating system file

Data can reach a reader without an authorization check.

Compare with Unauthorized file read. A process may read a file from a repository that does not check permission on the read operation.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.representation = file</code><br><code>attributes.stored_content = operating_system</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1003.007</code> → <code>D3FEND:OperatingSystemFile</code> (link / E072#162). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-ot-process-data-historian"></a>

### Unauthorized access to OT process data historian

Data can reach a reader without an authorization check.

This scenario concerns OT Process Data Historian. The related scenario “Unauthorized access to access token” concerns Access Token.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Process history](stencils-data-store.md#s-data-storage-process-history) | graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T0811</code> → <code>D3FEND:OTProcessDataHistorian</code> (link / E072#24). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-password-file"></a>

### Unauthorized access to password file

Data can reach a reader without an authorization check.

This scenario concerns Password File. The related scenario “Unauthorized access to certificate file” concerns Certificate File.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Credential storage](stencils-data-store.md#s-data-storage-credential-storage) | <code>attributes.credential_kind = password</code><br><code>attributes.representation = file</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1003.008</code> → <code>D3FEND:PasswordFile</code> (link / E072#165). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-password-store"></a>

### Unauthorized access to password store

Data can reach a reader without an authorization check.

This scenario concerns Password Store. The related scenario “Unauthorized access to in-memory password store” concerns In-memory Password Store.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Credential storage](stencils-data-store.md#s-data-storage-credential-storage) | <code>attributes.backend = password_store</code><br><code>attributes.credential_kind = password</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1555</code> → <code>D3FEND:PasswordStore</code> (link / E072#549). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-private-key"></a>

### Unauthorized access to private key

Data can reach a reader without an authorization check.

This scenario concerns Private Key. The related scenario “Unauthorized access to access token” concerns Access Token.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Credential storage](stencils-data-store.md#s-data-storage-credential-storage) | <code>attributes.credential_kind = cryptographic_key</code><br><code>attributes.key_family = asymmetric</code><br><code>attributes.key_role = private</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1552.004</code> → <code>D3FEND:PrivateKey</code> (link / E072#541). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-removable-media-device"></a>

### Unauthorized access to removable media device

Data can reach a reader without an authorization check.

This scenario concerns Removable Media Device. The related scenario “Unauthorized access to cloud storage” concerns Cloud Storage.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.storage_medium = removable_media_device</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1025</code> → <code>D3FEND:RemovableMediaDevice</code> (link / E072#195). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-session-cookie"></a>

### Unauthorized access to session cookie

Data can reach a reader without an authorization check.

This scenario concerns Session Cookie. The related scenario “Unauthorized access to access token” concerns Access Token.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Credential storage](stencils-data-store.md#s-data-storage-credential-storage) | <code>attributes.credential_kind = session_cookie</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1539</code> → <code>D3FEND:SessionCookie</code> (link / E072#463). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-system-configuration-database"></a>

### Unauthorized access to system configuration database

Data can reach a reader without an authorization check.

This scenario concerns System Configuration Database. The related scenario “Unauthorized access to cloud instance metadata” concerns Cloud Instance Metadata.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = system_configuration</code><br><code>attributes.representation = database</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1012</code> → <code>D3FEND:SystemConfigurationDatabase</code> (link / E072#176). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1552.002</code> → <code>D3FEND:SystemConfigurationDatabase</code> (link / E072#539). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-volume"></a>

### Unauthorized access to volume

Data can reach a reader without an authorization check.

This scenario concerns Volume. The related scenario “Unauthorized access to cloud storage” concerns Cloud Storage.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.storage_model = volume</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1006</code> → <code>D3FEND:Volume</code> (link / E072#168). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-access-to-web-file-resource"></a>

### Unauthorized access to web file resource

Data can reach a reader without an authorization check.

This scenario concerns Web File Resource. The related scenario “Unauthorized access to network file share resource” concerns Network File Share Resource.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.access_scope = web</code><br><code>attributes.representation = file</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1213.001</code> → <code>D3FEND:WebFileResource</code> (link / E072#408). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1213.002</code> → <code>D3FEND:WebFileResource</code> (link / E072#409). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-file-read"></a>

### Unauthorized file read

A process may read a file from a repository that does not check permission on the read operation.

Compare with Unauthorized access to network file share resource. Data can reach a reader without an authorization check.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.representation = file</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1005</code> → <code>D3FEND:File</code> (link / E072#166). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1083</code> → <code>D3FEND:File</code> (link / E072#295). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1119</code> → <code>D3FEND:File</code> (link / E072#332). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1552.001</code> → <code>D3FEND:File</code> (link / E072#538). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-reading-of-clipboard"></a>

### Unauthorized reading of clipboard

Data can reach a reader without an authorization check.

This scenario concerns Clipboard. The related scenario “Unauthorized reading of code repository” concerns Code Repository.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.stored_content = clipboard</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1115</code> → <code>D3FEND:Clipboard</code> (link / E072#331). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-reading-of-cloud-configuration"></a>

### Unauthorized reading of cloud configuration

Data can reach a reader without an authorization check.

This scenario concerns Cloud Configuration. The related scenario “Unauthorized access to cloud instance metadata” concerns Cloud Instance Metadata.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Configuration](stencils-data-store.md#s-data-storage-configuration) | <code>attributes.configuration_kind = cloud_configuration</code><br><code>attributes.deployment = cloud</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1526</code> → <code>D3FEND:CloudConfiguration</code> (link / E072#458). the named storage operation lacks authorization on this exact read or write path
- <code>ATTACK:T1538</code> → <code>D3FEND:CloudConfiguration</code> (link / E072#462). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-reading-of-code-repository"></a>

### Unauthorized reading of code repository

Data can reach a reader without an authorization check.

This scenario concerns Code Repository. The related scenario “Unauthorized reading of clipboard” concerns Clipboard.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.stored_content = code</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1213.003</code> → <code>D3FEND:CodeRepository</code> (link / E072#410). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-reading-of-email"></a>

### Unauthorized reading of email

Data can reach a reader without an authorization check.

This scenario concerns Email. The related scenario “Unauthorized reading of clipboard” concerns Clipboard.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [File and volume repository](stencils-data-store.md#s-data-storage-repository) | <code>attributes.stored_content = email</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T1114.001</code> → <code>D3FEND:Email</code> (link / E072#328). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-reading-of-ot-control-program"></a>

### Unauthorized reading of OT control program

Data can reach a reader without an authorization check.

Compare with Unauthorized creation of OT control program. A new record or resource may be created without permission.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Control program](stencils-data-store.md#s-data-storage-control-program) | graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = read</code> |

**Evidence**

- <code>ATTACK:T0845</code> → <code>D3FEND:OTControlProgram</code> (link / E072#60). the named storage operation lacks authorization on this exact read or write path

## Credential exposure

<a id="readable-ground-station-password-credential-storage"></a>

### Readable ground station password · Credential storage

A receiving process can obtain an unprotected password.

Compare with Unauthorized access to credential. Data can reach a reader without an authorization check.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Credential storage](stencils-data-store.md#s-data-storage-credential-storage) | <code>attributes.credential_kind = password</code><br><code>attributes.deployment = ground</code><br><code>attributes.platform = UAV</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.data_protection = plaintext</code><br><code>graph.flow_attrs.operation = read</code><br>graph.target_role = [Ground control](stencils-process.md#p-ground-control) |

**Evidence**

- <code>A38:GCS-PB</code> → <code>D3FEND:ReadFile</code> (definition). The ground station reads unprotected passwords from a local store.
- <code>A38:GCS-PB</code> → <code>D3FEND:Password</code> (definition). The ground station reads unprotected passwords from a local store.

## Resource enumeration

<a id="unauthorized-enumeration-of-cloud-user-account"></a>

### Unauthorized enumeration of cloud user account

A requester may discover which objects exist without permission to list them.

This scenario concerns Cloud User Account. The related scenario “Unauthorized enumeration of domain user account” concerns Domain User Account.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Identity records](stencils-data-store.md#s-data-storage-identity-records) | <code>attributes.account_type = user</code><br><code>attributes.deployment = cloud</code><br><code>attributes.identity_scope = cloud</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = enumerate</code> |

**Evidence**

- <code>ATTACK:T1087.004</code> → <code>D3FEND:CloudUserAccount</code> (link / E072#298). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-enumeration-of-domain-user-account"></a>

### Unauthorized enumeration of domain user account

A requester may discover which objects exist without permission to list them.

This scenario concerns Domain User Account. The related scenario “Unauthorized enumeration of cloud user account” concerns Cloud User Account.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Identity records](stencils-data-store.md#s-data-storage-identity-records) | <code>attributes.account_type = user</code><br><code>attributes.identity_scope = domain</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = enumerate</code> |

**Evidence**

- <code>ATTACK:T1087.002</code> → <code>D3FEND:DomainUserAccount</code> (link / E072#297). the named storage operation lacks authorization on this exact read or write path

<a id="unauthorized-enumeration-of-local-user-account"></a>

### Unauthorized enumeration of local user account

A requester may discover which objects exist without permission to list them.

This scenario concerns Local User Account. The related scenario “Unauthorized enumeration of cloud user account” concerns Cloud User Account.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Identity records](stencils-data-store.md#s-data-storage-identity-records) | <code>attributes.account_type = user</code><br><code>attributes.identity_scope = local</code><br>graph.flow = [Store access](stencils-data-flow.md#f-exchange-store-access)<br><code>graph.flow_attrs.authorization = not_enforced</code><br><code>graph.flow_attrs.operation = enumerate</code> |

**Evidence**

- <code>ATTACK:T1087.001</code> → <code>D3FEND:LocalUserAccount</code> (link / E072#296). the named storage operation lacks authorization on this exact read or write path

## Traffic interception

<a id="capture-of-unencrypted-traffic-network-traffic"></a>

### Capture of unencrypted traffic · Network traffic

An observer on this path may obtain the contents of the exchange.

This scenario concerns Network Traffic. The related scenario “Capture of unencrypted wireless traffic · Network communication” concerns Wireless Link.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code> |
| 2 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code> |
| 3 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code> |
| 4 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code> |
| 5 | flow · [Database query](stencils-data-flow.md#f-exchange-database-query) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code> |
| 6 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code> |
| 7 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code> |
| 8 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code> |
| 9 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code> |
| 10 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code> |
| 11 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code> |
| 12 | flow · [Scheduling request](stencils-data-flow.md#f-exchange-scheduling-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code> |
| 13 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code> |
| 14 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code> |
| 15 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code> |
| 16 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code> |

**Evidence**

- <code>ATTACK:T1040</code> → <code>D3FEND:NetworkTraffic</code> (definition). The modeled network traffic can be read without decryption.
- <code>ATTACK:T0842</code> → <code>D3FEND:NetworkTraffic</code> (definition). The modeled network traffic can be read without decryption.
- <code>A38:NL-PS/A</code> → <code>D3FEND:NetworkTraffic</code> (definition). capture of readable UAV traffic

<a id="capture-of-unencrypted-wireless-traffic-network-communication"></a>

### Capture of unencrypted wireless traffic · Network communication

An observer on this path may obtain the contents of the exchange.

This scenario concerns Wireless Link. The related scenario “Capture of unencrypted traffic · Network traffic” concerns Network Traffic.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code><br><code>attributes.medium = RF</code> |
| 2 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code><br><code>attributes.medium = RF</code> |
| 3 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code><br><code>attributes.medium = RF</code> |
| 4 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code><br><code>attributes.medium = RF</code> |
| 5 | flow · [Database query](stencils-data-flow.md#f-exchange-database-query) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code><br><code>attributes.medium = RF</code> |
| 6 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code><br><code>attributes.medium = RF</code> |
| 7 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code><br><code>attributes.medium = RF</code> |
| 8 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code><br><code>attributes.medium = RF</code> |
| 9 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code><br><code>attributes.medium = RF</code> |
| 10 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code><br><code>attributes.medium = RF</code> |
| 11 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code><br><code>attributes.medium = RF</code> |
| 12 | flow · [Scheduling request](stencils-data-flow.md#f-exchange-scheduling-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code><br><code>attributes.medium = RF</code> |
| 13 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code><br><code>attributes.medium = RF</code> |
| 14 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code><br><code>attributes.medium = RF</code> |
| 15 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code><br><code>attributes.medium = RF</code> |
| 16 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.delivery = network</code><br><code>attributes.medium = RF</code> |

**Evidence**

- <code>ATTACK:T0887</code> → <code>D3FEND:WirelessLink</code> (definition). An RF communication path carries unencrypted data.

<a id="interception-across-organizations-mission-data"></a>

### Interception across organizations · Mission data

An observer on this path may obtain the contents of the exchange.

This scenario concerns Mission Partner Integration. The related scenario “Interception of unencrypted mission traffic” concerns Wireless Command.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.platform = satellite</code><br><code>graph.boundary = True</code><br>graph.party = [Partner service](stencils-external-entity.md#e-partner-service) |

**Evidence**

- <code>SPARTA:EXF-0009</code> → <code>AEROGND:GF:External Connectivity Services/Mission Partner Integration</code> (definition). explicit partner-to-operations communication across organizations

<a id="interception-of-unencrypted-mission-traffic"></a>

### Interception of unencrypted mission traffic

An observer on this path may obtain the contents of the exchange.

This scenario concerns Wireless Command. The related scenario “Capture of unencrypted traffic · Network traffic” concerns Network Traffic.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 2 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 3 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 4 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 5 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 6 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 7 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 8 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 9 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 10 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 11 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 12 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 13 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 14 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 15 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 16 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 17 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 18 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 19 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 20 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 21 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 22 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 23 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 24 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = uplink</code><br><code>attributes.platform = satellite</code> |
| 25 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 26 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 27 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 28 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 29 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 30 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 31 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 32 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 33 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 34 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 35 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 36 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 37 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 38 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 39 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 40 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 41 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 42 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 43 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 44 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = downlink</code><br><code>attributes.platform = satellite</code> |
| 45 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 46 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 47 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 48 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 49 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 50 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 51 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 52 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 53 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 54 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 55 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 56 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 57 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 58 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = RF</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 59 | flow · [Generic flow](stencils-data-flow.md#f-exchange) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 60 | flow · [Authentication request](stencils-data-flow.md#f-exchange-authentication-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 61 | flow · [Control command](stencils-data-flow.md#f-exchange-command) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 62 | flow · [Data release](stencils-data-flow.md#f-exchange-data-release) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 63 | flow · [Industrial message](stencils-data-flow.md#f-exchange-industrial-message) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 64 | flow · [Maintenance request](stencils-data-flow.md#f-exchange-maintenance-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 65 | flow · [Management request](stencils-data-flow.md#f-exchange-management-request) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 66 | flow · [Mission data](stencils-data-flow.md#f-exchange-mission-data) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 67 | flow · [Parameter file](stencils-data-flow.md#f-exchange-parameter-file) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 68 | flow · [Routing advertisement](stencils-data-flow.md#f-exchange-routing-advertisement) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 69 | flow · [Session](stencils-data-flow.md#f-exchange-session) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 70 | flow · [Software update](stencils-data-flow.md#f-exchange-software-update) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 71 | flow · [Vehicle telemetry](stencils-data-flow.md#f-exchange-telemetry) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |
| 72 | flow · [Time synchronization](stencils-data-flow.md#f-exchange-time-synchronization) | <code>attributes.confidentiality = plaintext</code><br><code>attributes.medium = optical</code><br><code>attributes.path = crosslink</code><br><code>attributes.platform = satellite</code> |

**Evidence**

- <code>SPARTA:EXF-0003</code> → <code>D3FEND:WirelessCommand</code> (definition). The observed space link carries readable mission traffic.
- <code>AERO:SV-CF-2</code> → <code>D3FEND:WirelessCommand</code> (definition). space-link interception
- <code>SPARTA:EXF-0003</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (definition). The observed space link carries readable mission traffic.
- <code>AERO:SV-CF-2</code> → <code>SPARTA:SD-0.0_2.0_7.0_2.0</code> (definition). space-link interception
- <code>SPARTA:EXF-0003</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (definition). The observed space link carries readable mission traffic.
- <code>SPARTA:EXF-0003</code> → <code>SPARTA:SD-0.0_3.0_9.0</code> (definition). The observed space link carries readable mission traffic.
- <code>AERO:SV-CF-2</code> → <code>SPARTA:SD-0.0_2.0_8.0</code> (definition). space-link interception

## Uncontrolled disclosure

<a id="ground-station-data-disclosure-ground-control"></a>

### Ground station data disclosure · Ground control

Information may leave its intended audience without a release decision.

Compare with Loss of control after application failure · Ground control. A failed control component may leave the operator without a working alternative.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Ground control](stencils-process.md#p-ground-control) | <code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = out</code><br>graph.flow = [Data release](stencils-data-flow.md#f-exchange-data-release)<br><code>graph.flow_attrs.data_class = camera_feed</code><br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.release_authorization = not_enforced</code><br><code>graph.target_kind = EXTERNAL ENTITY</code> |
| 2 | source · [Ground control](stencils-process.md#p-ground-control) | <code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = out</code><br>graph.flow = [Data release](stencils-data-flow.md#f-exchange-data-release)<br><code>graph.flow_attrs.data_class = vehicle_location</code><br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.release_authorization = not_enforced</code><br><code>graph.target_kind = EXTERNAL ENTITY</code> |
| 3 | source · [Ground control](stencils-process.md#p-ground-control) | <code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = out</code><br>graph.flow = [Data release](stencils-data-flow.md#f-exchange-data-release)<br><code>graph.flow_attrs.data_class = pilot_identity</code><br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.release_authorization = not_enforced</code><br><code>graph.target_kind = EXTERNAL ENTITY</code> |

**Evidence**

- <code>A38:GCS-DE</code> → <code>A38:4.2.5</code> (definition). Sensitive ground station data exits the controlled network to an external recipient.
- <code>A38:GCS-DE</code> → <code>A38:4.2.3</code> (definition). Sensitive ground station data exits the controlled network to an external recipient.

<a id="unauthorized-release-of-camera-feed-computing"></a>

### Unauthorized release of camera feed · Computing

Information may leave its intended audience without a release decision.

Compare with Unauthorized release of pilot identity · Computing. This case concerns camera feed. The other concerns pilot identity.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Computing](stencils-process.md#p-computing) | <code>attributes.deployment = cloud</code><br><code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = out</code><br>graph.flow = [Data release](stencils-data-flow.md#f-exchange-data-release)<br><code>graph.flow_attrs.data_class = camera_feed</code><br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.release_authorization = not_enforced</code><br><code>graph.target_kind = EXTERNAL ENTITY</code> |

**Evidence**

- <code>A38:SRV-DL</code> → <code>A38:4.2.5</code> (definition). The cloud service releases this data class to an external consumer across a trust boundary.

<a id="unauthorized-release-of-pilot-identity-computing"></a>

### Unauthorized release of pilot identity · Computing

Information may leave its intended audience without a release decision.

Compare with Unauthorized release of camera feed · Computing. This case concerns pilot identity. The other concerns camera feed.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Computing](stencils-process.md#p-computing) | <code>attributes.deployment = cloud</code><br><code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = out</code><br>graph.flow = [Data release](stencils-data-flow.md#f-exchange-data-release)<br><code>graph.flow_attrs.data_class = pilot_identity</code><br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.release_authorization = not_enforced</code><br><code>graph.target_kind = EXTERNAL ENTITY</code> |

**Evidence**

- <code>A38:SRV-PIL</code> → <code>A38:4.2.5</code> (definition). The cloud service releases this data class to an external consumer across a trust boundary.

<a id="unauthorized-release-of-vehicle-location-computing"></a>

### Unauthorized release of vehicle location · Computing

Information may leave its intended audience without a release decision.

Compare with Unauthorized release of camera feed · Computing. This case concerns vehicle location. The other concerns camera feed.

| Alternative | Affected role | Required observations |
|---:|---|---|
| 1 | source · [Computing](stencils-process.md#p-computing) | <code>attributes.deployment = cloud</code><br><code>attributes.platform = UAV</code><br><code>graph.boundary = True</code><br><code>graph.crossing = out</code><br>graph.flow = [Data release](stencils-data-flow.md#f-exchange-data-release)<br><code>graph.flow_attrs.data_class = vehicle_location</code><br><code>graph.flow_attrs.platform = UAV</code><br><code>graph.flow_attrs.release_authorization = not_enforced</code><br><code>graph.target_kind = EXTERNAL ENTITY</code> |

**Evidence**

- <code>A38:SRV-LL</code> → <code>A38:4.2.5</code> (definition). The cloud service releases this data class to an external consumer across a trust boundary.
