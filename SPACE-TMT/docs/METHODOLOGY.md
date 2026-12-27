# Methodology

This document describes the algorithm that derives stencils and threat identification rules from knowledge bases (KBs), and the decisions made in this release.

[Evidence guide](EVIDENCE.md) · [User guide](USER_GUIDE.md) · [Library reference](reference/) · [Implementation](../research/scripts/kb_rebuild/)

## 1. The algorithm

The input is a set of KBs **K**. The output is the set of stencils **S** with their properties **P**, the set of threats **T**, the attack paths **B** of each threat and the conditions **C** of each path.

```text
 1  O ← objects in K,  E ← relationships published in K
 2  A ← assets in O,  Q ← TTPs in O,  E′ ← E
 3  for each (q, a) in Q × A with (q, a) not in E
 4      if some object o has (q, o) in E and (o, a) in E
 5          add (q, a) to E′
 6      else if the source text of q names a as its target
 7          add (q, a) to E′
 8  S ← ∅,  T ← ∅
 9  for each asset a
10      if a stencil s has the same function, input and output as a
11          add the difference between a and s to P(s)
12      else
13          create the stencil s from a and add it to S
14      stencil(a) ← s
15  for each (q, a) in E′
16      if the definitions of q and a confirm the action and the target
17          t ← (action(q), stencil(a)),  add t to T
18          for each attack path b of q
19              C(b) ← the preconditions of b as DFD conditions
20              add b to B(t)
21  return S, P, T, B, C
```

| Lines | Step | Implementation | Recorded decisions |
|---|---|---|---|
| 1–2 | Collect and classify the objects | [prepare.py](../research/scripts/kb_rebuild/prepare.py), [enrich.py](../research/scripts/kb_rebuild/enrich.py) | [Object table](../research/M3_elements/element.tsv) |
| 3–7 | Connect TTPs and assets | [relations.py](../research/scripts/kb_rebuild/relations.py), [threats.py](../research/scripts/kb_rebuild/threats.py) | [Readings](../research/scripts/kb_rebuild/readings.tsv), [subsystem terms](../research/scripts/kb_rebuild/subsystems.tsv), [group targets](../research/scripts/kb_rebuild/group_targets.tsv) |
| 8–14 | Derive the stencils and properties | [generate.py](../research/scripts/kb_rebuild/generate.py), [taxonomy.py](../research/scripts/kb_rebuild/taxonomy.py), [semantics.py](../research/scripts/kb_rebuild/semantics.py) | [Asset decisions](../research/outputs/kb_rebuild/current/assets.json) |
| 15–20 | Derive the threats and conditions | [threats.py](../research/scripts/kb_rebuild/threats.py) | [Target exclusions](../research/scripts/kb_rebuild/target_exclusions.tsv), [onboard techniques](../research/scripts/kb_rebuild/onboard_techniques.tsv), [threat catalog](../web/kb/threat_catalog.json) |

### What the algorithm fixes and what it leaves open

The algorithm fixes the order of the decisions, the inputs that each decision may use and the record that it leaves. The criteria for classifying an object, for comparing two assets and for reading a definition belong to the team that applies the algorithm. This release records its own criteria in the files above. A team with other KBs or other criteria replaces those files and runs the same steps. Two runs with the same files give identical output.

## 2. Build the attack library (lines 1–7)

The attack library holds every KB object, its class and its relationships.

| Class | Meaning | Role in the algorithm |
|---|---|---|
| Asset | Hardware, software, data, communication link or function to protect | Gives a stencil or a property |
| TTP | Action of an attacker | Gives a threat and its attack paths |
| Vulnerability | Weakness or flaw that an attack uses | Listed with the threats of its TTPs |
| Mitigation | Protection or other response | Listed with the threats of its TTPs |
| Threat actor | Person or group behind an attack | Listed with the threats of its TTPs |

This release holds 18,634 objects from 24 KBs and 123,641 relationships. Each relationship has one meaning from a closed list, such as *targets*, *mitigates*, *part of* or *corresponds to*, and a grade that states its origin.

A TTP reaches an asset in one of three ways, in this order.

1. **Published relationship (line 1).** A KB states the link. `ATTACK:T1005` *accesses* `D3FEND:File`.
2. **Common object (lines 4–5).** Two objects refer to the same third object. SPARTA and D3FEND both refer to ATT&CK, which connects a SPARTA technique to a D3FEND artifact. A narrower technique without a target of its own takes the target of its broader technique in the same way.
3. **Source text (lines 6–7).** The definition of the TTP names the target. The [readings](../research/scripts/kb_rebuild/readings.tsv) record the target and the action for each such TTP. The readings come from an automated annotation pass, followed by a second automated pass over the action and the target of every technique. Agreement with experts is part of a separate evaluation.

## 3. Derive the stencils and properties (lines 8–14)

### Compare the assets

Each asset is described by its DFD kind, function, input and output. Two assets with the same description are the same component.

- **Same function, input and output (line 11).** The assets share a stencil. A difference in platform, deployment, medium, representation or protection becomes a property of that stencil.
- **Different function, input or output (line 13).** The asset gives its own stencil.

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

## 4. Derive the threats and conditions (lines 15–20)

A **threat** is one action on one stencil. *Unauthorized modification of flight software execution* is the action `modifies` on `P.computing.flight_software_execution`.

| Family | Action | Threats |
|---|---|---:|
| Loss of integrity | `modifies` | 77 |
| Information disclosure | `discloses` | 64 |
| Loss of availability | `disrupts` | 62 |
| Deception and impersonation | `impersonates` | 56 |
| Authentication and authorization failures | `misuses` | 61 |

The 320 threats hold 1,008 attack paths from 2,159 TTPs.

### Confirm the action and the target (line 16)

A pair of a TTP and an asset gives a threat when the definition of the TTP confirms both the action and the target. The following rules apply to every KB.

- **Action.** The definition of the TTP decides the action. A published verb decides it where no reading exists.
- **Target.** The target is the object that the attacker acts on. A tool of the attacker and an artifact that merely records the attack are outside the pair. The [target exclusions](../research/scripts/kb_rebuild/target_exclusions.tsv) list the published pairs that the definition contradicts, each with a reason.
- **Credentials.** A forged or stolen credential takes effect at the function that accepts it, so the threat belongs to *Authentication*. Reading or changing a stored credential belongs to *Credential storage*.
- **Broad lists.** Some publishers attach a list of techniques to a whole subsystem or function group. A technique from such a list applies to the subsystem or function that its own text names, and otherwise to the ground system that holds the group.
- **Preparation.** A TTP that takes place outside the modeled system, such as buying infrastructure or searching public sources, gives no threat. The editor lists it with that reason.
- **Withdrawn TTPs.** A deprecated, revoked or obsolete TTP stays in the object list with a `deprecated` tag and supports no path.

TTPs of several KBs with the same action on the same stencil join one threat, and each stays listed as a source.

### Translate the preconditions (line 19)

Each attack path is a set of conditions that a DFD can show.

| Condition | Example |
|---|---|
| Stencil and property values | A repository with `representation=file` |
| Kind, direction and operation of a flow | A store access with `operation=read` that leaves the store |
| Trust transition | A flow that enters the domain of its target |
| Vehicle | A satellite for a TTP of a spacecraft KB, a UAV for a TTP of a UAV KB |
| Place | `deployment=vehicle` for a TTP whose definition acts on the spacecraft itself, listed in the [onboard techniques](../research/scripts/kb_rebuild/onboard_techniques.tsv) |

A **protection**, such as authorization or encryption, is recorded apart from the conditions. The conditions decide whether a path applies, and the protections decide its status.

### Relate threats along the stencil hierarchy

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

A stencil that no confirmed TTP reaches has no threat.

## 5. Evaluate a diagram

```text
for each threat and each of its paths
    for each element with the stencil of the path
        require the property values of the path
        for each flow that the path refers to
            require its kind, direction, endpoints and trust transition
            skip a value that contradicts a precondition of the TTP
            skip an element on another vehicle
            skip the path if a protection is in place
            mark the path unprotected if every protection is stated as absent
report one finding for each threat and element with at least one path
```

The conditions of one path combine with **AND**. The paths of one threat combine with **OR**. A finding lists only the paths that the model satisfies, with their TTPs and mitigations.

| Status | Meaning |
|---|---|
| **Unprotected** | The model states that the protection is absent. |
| **Check protection** | The model leaves the protection open, or the TTP names none. |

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

## 6. Change and verify the library

[The update procedure](../research/scripts/kb_rebuild/UPDATES.md) applies the algorithm to a changed KB. It rebuilds the complete result, so a withdrawn object affects every decision that depended on it. Two isolated runs must agree before installation, and each revision keeps a copy that can be restored.

The [evidence guide](EVIDENCE.md#6-what-the-tests-establish) lists the tests and their results. They establish reproducibility and correct execution of the rules. Precision, missed threats and agreement among experts are subjects for a separate evaluation.
