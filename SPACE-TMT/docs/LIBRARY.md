# Library and rules

This document explains the stencils, properties and threats of the SPACE-TMT library, their sources in the knowledge bases (KBs), and the evaluation of a diagram.

[User guide](USER_GUIDE.md) · [Library reference](reference/) · [Evidence guide](EVIDENCE.md) · [Build scripts](../research/scripts/kb_rebuild/)

## 1. Knowledge base objects

**Library → KB objects** in the editor lists every object of the 24 KBs with its class and its relationships.

| Class | Meaning | Use in the editor |
|---|---|---|
| Asset | Hardware, software, data, communication link or function to protect | Source of a stencil or a property |
| TTP (tactic, technique or procedure) | Action of an attacker | Source of a threat and its attack paths |
| Vulnerability | Weakness or flaw that an attack uses | Listed with the threats of its TTPs |
| Mitigation | Protection or other response | Listed with the threats of its TTPs |
| Threat actor | Person or group behind an attack | Listed with the threats of its TTPs |

The library holds 18,634 objects from 24 KBs and 123,641 relationships. Each relationship has one meaning from a closed list, such as *targets*, *mitigates*, *part of* or *corresponds to*, and a grade that states its origin.

A TTP reaches an asset in one of three ways, in this order.

1. **Published relationship.** A KB states the link. `ATTACK:T1005` *accesses* `D3FEND:File`.
2. **Common object.** Two objects refer to the same third object. SPARTA and D3FEND both refer to ATT&CK, which connects a SPARTA technique to a D3FEND artifact. A narrower technique without a target of its own takes the target of its broader technique in the same way.
3. **Source text.** The definition of the TTP names the target. The [readings](../research/scripts/kb_rebuild/readings.tsv) record the target and the action for each such TTP. The readings come from an automated annotation pass, followed by a second automated pass over the action and the target of every technique. Agreement with experts is part of a separate evaluation.

## 2. Stencils and properties

### From assets to stencils

Each asset is described by its data flow diagram (DFD) kind, function, input and output. Assets with the same description share one stencil.

- **Same function, input and output.** A difference in platform, deployment, medium, representation or protection becomes a property of that stencil.
- **Different function, input or output.** The asset has its own stencil.

*Attitude determination* turns observations into an orientation estimate. *Attitude control* turns the estimate and a target into a control demand. Their inputs and outputs differ, so each has a stencil. The reaction wheel and the magnetic torquer both receive a drive signal, so the choice between them is a property of *Actuator drive*. The [evidence guide](EVIDENCE.md#3-from-an-asset-to-a-stencil) traces these stencils to their source records.

Of the 1,855 assets, 233 support a stencil, 728 support a property value and 894 describe context, such as an observation or a group heading. Every asset keeps its decision and its reason in the [asset decisions](../research/outputs/kb_rebuild/current/assets.json).

### Stencil levels

A **system** stencil names the role that a system offers to its surroundings. A **function** stencil names one transformation within that role. A diagram at system level shows the overall structure, and a diagram at function level refines the systems that need detail.

| DFD kind | System | Function or specialization | Generic | Use |
|---|---:|---:|---:|---|
| Process | 21 | 150 | 0 | One responsibility or one transformation |
| Data Store | 0 | 10 | 1 | State that is kept, chosen by its purpose |
| External Entity | 6 | 0 | 0 | Participant outside the modeled scope |
| Data Flow | 0 | 20 | 1 | Information that moves, chosen by content or operation |
| Trust Boundary | 0 | 0 | 1 | Perimeter of one trust domain |
| **Total** | **27** | **180** | **3** | **210 stencils with 202 parent relationships** |

A function that serves several systems has one stencil and several parents.

### Properties

A property answers one question about one stencil. For a *Control command*, the path states whether it travels by uplink or onboard bus, the medium states the physical transmission, and separate properties state the protections. The [stencil catalog](../web/kb/catalog.json) holds 863 properties with 2,151 values, their meanings and the KB objects behind each value.

An empty property means **unknown**. A **fixed** property, such as onboard deployment of flight software, is part of the stencil.

## 3. Threats

A **threat** is one action on one stencil. *Unauthorized modification of flight software execution* is the action `modifies` on `P.computing.flight_software_execution`.

| Family | Action | Threats |
|---|---|---:|
| Loss of integrity | `modifies` | 79 |
| Information disclosure | `discloses` | 65 |
| Loss of availability | `disrupts` | 63 |
| Deception and impersonation | `impersonates` | 58 |
| Authentication and authorization failures | `misuses` | 62 |

The 327 threats hold 1,010 attack paths from 2,159 TTPs.

### Action and target

A TTP supports a threat when its definition confirms both the action and the target. The following rules apply to every KB.

- **Action.** The definition of the TTP decides the action. A published verb decides it where no reading exists.
- **Target.** The target is the object that the attacker acts on. A tool of the attacker and an artifact that merely records the attack are outside the pair. The [target exclusions](../research/scripts/kb_rebuild/target_exclusions.tsv) list the published pairs that the definition contradicts, each with a reason.
- **Credentials.** A forged or stolen credential takes effect at the function that accepts it, so the threat belongs to *Authentication*. Reading or changing a stored credential belongs to *Credential storage*.
- **Broad lists.** Some publishers attach a list of techniques to a whole subsystem or function group. A technique from such a list applies to the subsystem or function that its own text names, and otherwise to the ground system that holds the group.
- **Preparation.** A TTP that takes place outside the modeled system, such as buying infrastructure or searching public sources, gives no threat. The editor lists it with that reason.
- **Withdrawn TTPs.** A deprecated, revoked or obsolete TTP stays in the object list with a `deprecated` tag and supports no path.

TTPs of several KBs with the same action on the same stencil join one threat, and each stays listed as a source.

### Attack methods

The name of a TTP, or the start of its definition when the name does not say, places it in one or more of 17 attack methods, such as *input*, *injection*, *path*, *flood* or *replay*. A finding lists the methods and the TTPs of the paths that the model satisfies.

### Identification conditions

Each attack path is a set of conditions that a DFD can show.

| Condition | Example |
|---|---|
| Stencil and property values | A repository with `representation=file` |
| Kind, direction and operation of a flow | A store access with `operation=read` that leaves the store |
| Trust transition | A flow that enters the domain of its target |
| Vehicle | A satellite for a TTP of a spacecraft KB, a UAV for a TTP of a UAV KB |
| Place | `deployment=vehicle` for a TTP whose definition acts on the spacecraft itself, listed in the [onboard techniques](../research/scripts/kb_rebuild/onboard_techniques.tsv) |

A **protection**, such as authorization or encryption, is recorded apart from the conditions. The conditions decide whether a path applies, and the protections decide its status. [threats.py](../research/scripts/kb_rebuild/threats.py) assigns the protections of a path from the action, the stencil and the wording of the TTP. In this release, 591 of the 1,010 paths have a protection.

### Threats of related stencils

A path is stored once, on the stencil of its asset. Two fields apply it to related stencils.

| Field | Meaning |
|---|---|
| `from` | The threat also takes the paths of the named threats. It has evidence of its own, or it combines several threatened functions of one system. |
| `covers` | The threat also applies to the named stencils, which have no evidence of their own for this action. |

| `via` | Relation between the stencils |
|---|---|
| `kind` | A specific flow, such as *Control command*, is a kind of data exchange. |
| `system` | A function receives the flows that enter its system from outside. |
| `part` | A system contains its functions, and a generic store stands for its specific kinds. A condition that the broader stencil leaves open is shown as an assumption. |
| `component` | A system takes the threats of the parts that it contains, such as the computer and the operating system of a modem. The [system parts](../research/scripts/kb_rebuild/system_parts.tsv) list each part with the KB objects that place it there. |
| `software` | A function that runs as software takes the attacks that arrive in its input, such as an injection or an oversized message. The [software functions](../research/scripts/kb_rebuild/software_functions.tsv) list these functions with the KB objects behind the decision. |
| `access` | A software function that opens a store takes the attacks that work through a path or a command in its input, such as a path traversal. The diagram must contain the flow between the function and the store. |

The network of a system is that of its trust domain. A network attack that needs an entry from outside therefore reaches every system in the domain that the flow enters.

A stencil that no confirmed TTP reaches has no threat.

## 4. Evaluation of a diagram

The editor checks every attack path of every threat against the diagram.

1. Find the elements that use the stencil of the path and have its property values. An empty property of an element is unknown, so the path stays one to check. A flow needs the stated value.
2. Find the flows with the required kind, direction, endpoints and trust transition.
3. Leave out a path when a stated value contradicts a precondition of the TTP, or when the element belongs to another vehicle.
4. Read the protections of the path and set the status.
5. Report one finding for each threat and element with at least one remaining path.

The conditions of one path combine with **AND**. The paths of one threat combine with **OR**. A protection that is in place closes its path. A finding lists only the paths that the model satisfies, with their TTPs and mitigations.

| Status | Meaning |
|---|---|
| **Unprotected** | The model meets the conditions of an attack path, and every protection of the path is set as absent. |
| **Check protection** | The model meets the conditions of an attack path, and a protection or a property of the element is unknown. A value is open, the path has no protection property, or the system stencil has no property for a condition of its function. |

All conditions of a path refer to the same flow and the same element. A read with authorization and a separate write without authorization stay two separate cases. A radio medium or a vehicle link implies a wireless link, and a wireless link implies network delivery. A stated value takes precedence over these inferences.

A finding means that the modeled interaction meets the conditions of a known attack. The analyst confirms the protection, the consequence and the applicability in the real system.

### Valid exchanges

Every flow has two different endpoints and at least one process. The [rule engine](../web/kb_match.mjs) evaluates only valid flows.

| Exchange | Requirement |
|---|---|
| Store access | Read, enumerate and export go from store to process. Write, create, delete and append go from process to store. |
| Uplink | From ground or user site to vehicle |
| Downlink | From vehicle to ground or user site |
| Onboard bus or crosslink | Both endpoints are on a vehicle. A bus has a wired local medium. |
| Navigation signal | From an external GNSS source to a vehicle process with a GNSS receiver |
| Radio communication | Consistent carrier, medium, radio network and transceiver role |

### Trust boundaries

A trust boundary marks a change of control. An element belongs to a boundary that encloses its complete rectangle. For a flow from **S** to **R**, a boundary that holds only S gives an **exit**, and a boundary that holds only R gives an **entry**. Nested boundaries can give several transitions. The checker reports elements that cross a perimeter and boundaries that intersect. Names and colors have no effect.

### Refinement

A function diagram refines a system diagram. The checker compares the external peers, flow directions, content, properties and trust transitions of the two diagrams and requires a distinct matching flow for each interface of the system. The [examples](../examples/) contain linked pairs.

## 5. Updates and tests

[The update procedure](../research/scripts/kb_rebuild/UPDATES.md) rebuilds the library for a changed KB. A withdrawn object affects every stencil and threat that depended on it. Two isolated runs must agree before installation, and each revision keeps a copy that can be restored.

The [evidence guide](EVIDENCE.md#6-what-the-tests-establish) lists the tests and their results. They cover the library build and the execution of the rules. Precision, missed threats and agreement among experts are subjects for a separate evaluation.
