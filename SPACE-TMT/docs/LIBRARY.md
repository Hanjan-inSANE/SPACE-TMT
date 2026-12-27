# Library and rules

This document explains the stencils, properties and threats that the editor offers, and how it checks a diagram.

[User guide](USER_GUIDE.md) · [Library reference](reference/) · [Examples](../examples/)

## 1. Stencils and properties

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

A property answers one question about one stencil. For a *Control command*, the path states whether it travels by uplink or onboard bus, the medium states the physical transmission, and separate properties state the protections. The [stencil catalog](../web/kb/catalog.json) holds 983 properties with 2,391 values, their meanings and the KB objects behind each value.

An empty property means **unknown**. A **fixed** property, such as onboard deployment of flight software, is part of the stencil.

## 2. Threats

A **threat** is one action on one stencil. *Unauthorized modification of flight software execution* is the action `modifies` on `P.computing.flight_software_execution`.

| Family | Action | Threats |
|---|---|---:|
| Loss of integrity | `modifies` | 79 |
| Information disclosure | `discloses` | 65 |
| Loss of availability | `disrupts` | 63 |
| Deception and impersonation | `impersonates` | 58 |
| Authentication and authorization failures | `misuses` | 62 |

The 327 threats hold 1,022 attack paths from 2,159 TTPs.

Each threat lists the TTPs (tactics, techniques and procedures), mitigations, vulnerabilities and threat actors behind it. **Library → KB objects** in the editor lists every object of the 24 knowledge bases (KBs) with its class and its relationships. A withdrawn object carries a `deprecated` tag.

### Attack methods

A finding names the attack methods of its TTPs, such as *input*, *injection*, *path*, *flood* or *replay*.

### Identification conditions

A threat applies through attack paths. Each path is a set of conditions that a DFD can show.

| Condition | Example |
|---|---|
| Stencil and property values | A repository with `representation=file` |
| Kind, direction and operation of a flow | A store access with `operation=read` that leaves the store |
| Trust transition | A flow that enters the domain of its target |
| Vehicle | A satellite for a TTP of a spacecraft KB, a UAV for a TTP of a UAV KB |
| Place | `deployment=vehicle` for a TTP whose definition acts on the spacecraft itself |

A **protection**, such as authorization, encryption or input validation, decides the status of a path. An injection, an oversized message or a path traversal stops at a function with `input_validation=validated`.

### Threats of related stencils

| Relation | Result |
|---|---|
| Specific flow | A *Control command* is a kind of data exchange, so it takes the threats of every exchange. |
| System and its functions | A system takes the threats of its functions. A function receives the threats of its system for flows that enter from outside. |
| Parts of a system | A system takes the threats of the parts that it contains, such as its computer and operating system. |
| Software function | A function that runs as software takes the attacks that arrive in its input, such as an injection or an oversized message. |
| Function that opens a store | The function takes the attacks that use a path or a command in its input, such as a path traversal. |

A network attack that needs an entry from outside reaches every system in the trust domain that the flow enters.

## 3. Check of a diagram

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
