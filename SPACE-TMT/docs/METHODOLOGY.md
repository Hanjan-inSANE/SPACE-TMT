# How SPACE-TMT derives stencils and identifies threats

[Evidence and worked examples](EVIDENCE.md) · [Editor guide](USER_GUIDE.md) · [Executable rules](../web/kb/threat_catalog.json) · [Matcher](../web/kb_match.mjs)

SPACE-TMT imitates the diagram-based workflow of the [Microsoft Threat Modeling Tool](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-getting-started). It has its own catalog, research assumptions and matching engine. This document describes the method implemented in this release.

A finding means that a modeled interaction meets a specific set of conditions. It does not establish that an incident occurred, that a vulnerability is exploitable in a particular product, or that the list of threats is exhaustive. An empty result can mean that the model leaves a required fact unknown, an exchange is invalid, or the library has no applicable rule.

## 1. Identify the evidence

The **Attack Library** is the collection of versioned knowledge-base objects, relationships and supporting descriptions. Its normalized graph describes knowledge about systems and attacks. A data flow diagram (DFD) describes a particular design. The compiler translates selected facts from the first graph into tests that can be evaluated on the second.

Keep three kinds of assertion distinct.

1. **Source statement.** A publisher defines a component, action, weakness or control. Retain the object ID, source version, status and definition.
2. **Relationship.** An explicit directed link or a reviewed mapping connects objects. Retain the source table, link ID, direction, predicate and evidence. A reference and a directed action have different meanings.
3. **Modeling decision.** The project chooses a DFD representation, an observable proxy or a set of allowed values. A modeler then records the facts known about a particular architecture. The decision to offer a property and the value selected on an instance have separate justifications.

| Object class | What it can supply | Inference to avoid |
|---|---|---|
| Asset | Responsibility, interface, retained state, participant, exchange or property | Creating one stencil for every asset or importing the source hierarchy unchanged |
| Tactic, technique or procedure (TTP) | Action, affected object, mechanism, scope and prerequisites | Treating an association with an asset as evidence of an applicable action |
| Vulnerability | A weakness and the configuration that would make it relevant | Assuming a weakness exists because a reference points to a CWE or CVE |
| Mitigation | A checkable protection or other response | Assuming deployment, effectiveness or absence from the existence of a recommendation |
| Threat actor | Context about capabilities, access and observed behavior | Automatically placing an actor on the DFD as an external participant |

[Preparation](../research/scripts/kb_rebuild/prepare.py) resolves source objects and retains eligible relationships. [Enrichment](../research/scripts/kb_rebuild/enrich.py) joins definitions and classification data. A record with a missing description, a withdrawn status or inadequate evidence can remain useful for auditing without supplying a new executable rule. See the [evidence inventory](EVIDENCE.md#1-corpus-and-counting-units) for the actual denominators.

## 2. Decide what belongs in the stencil library

Apply the same decision order across publishers. Classification requires domain judgment. [The generator](../research/scripts/kb_rebuild/generate.py), [taxonomy](../research/scripts/kb_rebuild/taxonomy.py) and [semantic definitions](../research/scripts/kb_rebuild/semantics.py) encode project decisions using typed source objects, curated vocabulary, definitions, relationships and role-specific rules. A rebuild reproduces those decisions. It does not independently discover a unique domain ontology.

### Role, property or context

1. **Identify the interface.** State the input, transformation and output, or the state retained, information conveyed or independent role at the scope boundary. A physical part can support a process when its information interface is known. A part name alone does not define that interface.
2. **Compare the responsibility.** Compare DFD kind, external responsibility, input and output semantics and direction. Reuse an existing role when substituting it preserves that contract. Check provenance before accepting an alias. A common word or ancestor is insufficient.
3. **Locate the difference.** If changing the platform, deployment, medium, representation or protection leaves the interface intact, record a property on the entity that actually owns it. Reuse the existing question and extend its allowed values where appropriate. Represent independent facts separately.
4. **Introduce a distinct role when the contract changes.** Give an independently modeled responsibility a system role. Assign a narrower transformation to the systems whose responsibilities it performs. A shared function has one ID and a list of allowed parents.
5. **Record context when no DFD role follows.** An observation, internal implementation detail, taxonomy grouping or unsupported mapping can remain in the decision ledger. Preserve the reason and original ID for later review.

For example, *Attitude determination* produces an estimate from observations. *Attitude control* calculates a demand from a target and an estimate. *Actuator drive* converts a set point and device feedback to a drive signal and status. A diagram may show all three transformations, with a directed exchange between them. The choice of reaction wheel or magnetic torquer is a property of the drive. [Trace the distinction to the source records](EVIDENCE.md#3-from-an-asset-to-a-stencil).

### The hierarchy used by the reference release

| DFD kind | System roles | Functions or specializations | Generic roles | Interpretation |
|---|---:|---:|---:|---|
| Process | 21 | 150 | 0 | Decompose a responsibility into distinct transformations. |
| Data Store | 0 | 10 | 1 | Choose by the purpose of the retained state. Use the generic store when the purpose is unknown. |
| External Entity | 6 | 0 | 0 | Represent a participant outside the modeled scope. Its implementation stays outside the diagram. |
| Data Flow | 0 | 20 | 1 | Choose by information content or operation. Record path and medium separately. |
| Trust Boundary | 0 | 0 | 1 | Use as many instances of the single Generic Trust Boundary as the trust assumptions require. |
| **Total** | **27** | **180** | **3** | **210 distinct stencils and 202 parent relationships** |

The catalog uses `level: function` for process functions and store or flow specializations. A store specialization is still a store. A process parent can have several process functions, and a shared function can appear under several parents. Count unique stencil IDs when measuring the library. The editor keeps all roles in one palette.

A system and a function are different choices of abstraction for a process. Neither label creates an automatic security perimeter, grants privileges or triggers a threat. The diagram may include stores, flows, boundaries and external participants alongside those processes.

### Property semantics

A property answers one question on a specific role. A *Control command* identifies the content. The path can be an uplink or an onboard bus. The medium identifies physical transmission, and a separate property describes any relevant protection. A radio link alone does not identify the payload. A command alone does not establish how it travels.

The [stencil catalog](../web/kb/catalog.json) records allowed values in `attributes`, constraints in `fixed`, question meanings in `property_info` and per-value sources in `attribute_evidence`. The reference snapshot has 863 owner–property pairs, 2,151 owner–property–value combinations and 123 fixed owner–property pairs. Repeated uses of a property on different roles count separately. The common free-text `product` field is outside these controlled-domain counts. Product hints and CVE search results do not satisfy graph predicates.

A blank optional field means **unknown**. For example, omitting authorization does not establish `not_enforced`. A fixed choice such as onboard deployment is part of the role contract. It must survive import and refinement. Values that a source permits still require a model-specific justification before selection.

## 3. Construct a valid, balanced DFD

### Exchanges

Every applicable exchange has two different endpoints and at least one process. A boundary cannot send or receive data. The validator checks the flow type, both endpoint types, allowed values, fixed constraints, platform compatibility and direction. The editor also reports a process with a missing input or output. A reviewer must decide whether the proposed output can reasonably follow from the inputs.

| Exchange | What must be true |
|---|---|
| Store access | Read, enumerate and export go from store to process. Write, create, delete and append go from process to store. Select the operation explicitly. An arrow for a returned file represents the file data. |
| Uplink | Sender deployment is ground or user site. Recipient deployment is vehicle. |
| Downlink | Sender deployment is vehicle. Recipient deployment is ground or user site. |
| Onboard bus or crosslink | Both endpoints have vehicle deployment. Bus traffic cannot also use wireless RF or network delivery. |
| Navigation signal | An external GNSS source sends to a vehicle process with GNSS reception capability. |
| Radio communication | Carrier, medium, radio network and transmitter or receiver direction must agree when specified. |

These are the implemented checks in `flowIssue` and `attributeIssue` in the [matcher](../web/kb_match.mjs). A valid connection is only a prerequisite. A rule still has to match. An invalid flow is excluded from matching. An unrelated diagram warning does not suppress all valid interactions elsewhere.

### Trust membership and crossings

A trust boundary represents a change in control or trust assumptions. The single boundary stencil is a project design choice. Record who controls the enclosed participants and why the assumption changes at the perimeter. Give the boundary a useful name for human readers.

For each endpoint, compute the set of boundary boxes that contain its complete bounding rectangle. For a flow from sender **S** to receiver **R**, use the following set differences.

- **Exit** means a boundary in the membership of S only.
- **Entry** means a boundary in the membership of R only.
- **No transition** applies to a boundary containing both endpoints or neither. An arrow passing through a third box does not establish membership.

A partially enclosed element, coincident boundaries or intersecting boundaries without nesting can create ambiguous membership. The checker reports the geometry problem. A flow with an ambiguous endpoint cannot satisfy a required crossing. Proper nesting can produce more than one transition on one flow. Names, colors and enclosure alone supply no evidence of authentication or authorization.

### Refinement

For a single process, record its external peers, flow directions, content, known properties and trust transitions. Draw its internal functions, stores and exchanges. Compare the resulting interfaces with the parent. The checker pairs peers by instance ID or an unambiguous name and matching role. It requires an allowed child process, compatible known facts and a distinct matching exchange for each parent interface. It does not prove that several split messages are semantically equivalent to a single aggregate message.

The [linked example](../examples/2-502-ice/) also exercises whole-model refinement. Each child process names the parent instance it implements. Preserved counterparts and trust domains retain references to the coarse diagram. The comparison checks the declared system set, parent roles, membership, endpoints, attributes and direction of each preserved interface. Internal flows connect functions within the relevant responsibility. Keep the native SPACE-TMT JSON files for these cross-model relationships.

## 4. Derive an executable threat

The hierarchy is **family → mechanism → named threat**. A named threat can have several alternative branches. This release contains five families, 52 distinct family–mechanism pairs, 185 threat definitions and 850 branches. A branch describes one way to satisfy a threat. A finding is a match on a particular model instance.

| Family | Threat definitions |
|---|---:|
| Loss of integrity | 90 |
| Information disclosure | 40 |
| Loss of availability | 26 |
| Deception and impersonation | 18 |
| Authentication and authorization failures | 11 |

1. Establish the action, affected object, scope and required interaction. Follow a supported directed relation or a documented interpretation of source definitions. Broad references and neighboring mitigations remain context.
2. Select the role or flow whose instance would be affected. Specify whether the affected object is the sender, receiver or exchange itself. The DFD direction follows the data, independently of the subject and object in the knowledge graph.
3. Bind every prerequisite to a fact on that instance, the same directed flow, its endpoints or a justified trust transition. Require only the facts supported by the interpretation. An unobservable prerequisite cannot be silently replaced by a convenient property.
4. Preserve alternative supported paths as separate branches. Combine the requirements within each branch with **AND** and evaluate the branches for the same threat with **OR**. Preserve the supporting records and the reason for the interpretation.
5. Validate the compiled property names, allowed values, source pairs, target roles and graph constraints before publication. [English projection](../research/scripts/kb_rebuild/compile_release.py) preserves the base predicates. [The interaction rules](../research/scripts/kb_rebuild/interactions.py) add the two cross-cutting cases described in the evidence guide.

### What the matcher evaluates

```text
for each valid directed exchange:
    index it by sender and receiver
for each threat and each alternative branch:
    select the exact stencil and the required anchor role
    require all anchor properties on that instance
    for each compatible incident exchange, or the anchored flow itself:
        require the complete graph predicate on that exchange and its endpoints
        require any specified adjacent legs to join the same directed path
        record the threat, instance, branch and supporting flow IDs
resolve strictly more specific and fallback matches on their own exchanges
group remaining matches by threat and affected instance
```

The released branches use 604 flow anchors, 207 target anchors and 39 source anchors. Forty branches explicitly require a boundary transition. The engine supports joined prior and subsequent legs, although the reference release has no branch using those optional leg predicates. The matcher compares exact stencil IDs. Parent membership alone cannot satisfy a child or parent predicate.

For a target branch, only an incoming exchange to that very instance qualifies. Two arrows cannot lend each other missing facts. For example, a read with authorization enforced and a separate write without authorization do not establish a read without authorization. Likewise, a crossing on an unrelated edge cannot satisfy the current edge.

### Multiple matches

When two predicates refer to the same affected instance, exchange, action, mechanism, anchor role and graph constraints, one may require a strict superset of the other's asset properties. The matcher then keeps the more specific result on that exchange and retains the broader evidence in `coveredThreats`. Incomparable constraints or different mechanisms can yield independent results. Separate fallback handling covers generic radio and authorization results when a specialized result already explains that exchange. Supporting flow IDs remain available when multiple branches identify the same threat on one instance.

## 5. Change and verify the library

[The update procedure](../research/scripts/kb_rebuild/update.py) starts with the active normalized snapshot and a change set, or a fresh normalization of the source tables. It checks IDs, hierarchy cycles, references, source status and supported action evidence. For new direct action links, the English evidence checks use a controlled vocabulary, target names and aliases. They cannot establish the full meaning of arbitrary prose. Supply an explicit input and output for a new function if the adapter cannot reliably derive the interface.

The compiler recomputes the complete graph so that withdrawals affect every dependent decision. Two isolated runs must agree. Classification runs before the editor and native export prototypes are introduced. The candidate then goes through checks of references, property domains, branch behavior, example diagrams and native export. Installation records a revision and a recoverable copy of the synchronized files. Confirm the intended changes before replacing a working library. A new publisher format, action meaning or DFD predicate may require a reviewed extension.

The [evidence guide](EVIDENCE.md#6-what-the-tests-establish) describes the tests, the measured outcomes and the limits of the findings. In particular, the same source diagram at two abstraction levels supplies a consistency test. Measuring false positives, missed threats and agreement among domain experts requires an independent evaluation.
