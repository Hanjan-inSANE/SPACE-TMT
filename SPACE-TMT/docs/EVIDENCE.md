# Evidence guide and worked examples

[Methodology](METHODOLOGY.md) · [Stencil catalog](../web/kb/catalog.json) · [Threat catalog](../web/kb/threat_catalog.json) · [Example models](../examples/2-502-ice/)

Use this guide to answer three different questions. **Why does this role exist?** Follow the role's source objects. **Why is a value offered?** Follow its property evidence. **Why did this diagram produce a finding?** Read the relevant rule's evidence, then verify its required facts on the diagram. A source can justify asking about a control while the actual control state remains unknown.

## 1. Corpus and counting units

The reference snapshot contains **18,634 object records across 24 KB identifiers**. The identifiers below are the values of the normalized `kb` field. The table describes this collection, including reference records and withdrawn entries. It is neither a count of complete upstream catalogs nor a count of independently verified threats. A zero indicates that the snapshot has no objects in that classification for that KB.

| KB | Asset | TTP | Vulnerability | Mitigation | Threat actor | Total |
|---|---:|---:|---:|---:|---:|---:|
| A38 | 9 | 43 | 0 | 48 | 0 | 100 |
| AERO | 0 | 44 | 0 | 0 | 0 | 44 |
| AEROGND | 120 | 0 | 0 | 78 | 0 | 198 |
| ATTACK | 183 | 2,271 | 0 | 3,562 | 197 | 6,213 |
| BSI | 0 | 0 | 0 | 58 | 0 | 58 |
| CAPEC | 0 | 615 | 0 | 877 | 0 | 1,492 |
| CAR | 0 | 0 | 0 | 89 | 0 | 89 |
| CSF | 0 | 0 | 0 | 106 | 0 | 106 |
| CVE | 0 | 0 | 2,697 | 0 | 0 | 2,697 |
| CWE | 0 | 0 | 1,478 | 0 | 0 | 1,478 |
| CWETAX | 0 | 0 | 640 | 297 | 0 | 937 |
| D3FEND | 1,299 | 0 | 0 | 695 | 11 | 2,005 |
| EMB3D | 59 | 0 | 84 | 89 | 0 | 232 |
| ESTM | 0 | 231 | 0 | 0 | 0 | 231 |
| IEC62443 | 0 | 0 | 0 | 77 | 0 | 77 |
| ISO27001 | 0 | 0 | 0 | 121 | 0 | 121 |
| MITRE-OG0067 | 0 | 0 | 0 | 10 | 0 | 10 |
| NASA-UAM | 0 | 4 | 0 | 4 | 0 | 8 |
| NASABPG | 0 | 0 | 0 | 14 | 0 | 14 |
| NIST160 | 0 | 0 | 0 | 43 | 0 | 43 |
| NIST53 | 0 | 0 | 0 | 836 | 0 | 836 |
| NISTMTC | 0 | 73 | 0 | 0 | 0 | 73 |
| SPACESHIELD | 0 | 184 | 0 | 86 | 0 | 270 |
| SPARTA | 185 | 235 | 0 | 882 | 0 | 1,302 |
| **Total** | **1,855** | **3,700** | **4,899** | **7,972** | **208** | **18,634** |

The normalized statuses are `current` (12,282), `catalog not received` (5,040), `deprecated` (520), `not stated` (442), `revoked` (219), `obsolete` (99) and `not found` (32). A referenced identifier can be present even when the original catalog or definition was unavailable to the project. Preserve that status when citing the record. For source editions, use the individual object's `kb_version`, `definition_source` and `definition_record` where available.

### Relationship selection

The [M3 tables](../research/M3_elements/) retain the wider evidence set. The [preparation code](../research/scripts/kb_rebuild/prepare.py) uses a narrower graph for classification.

| Relation table | Input rows | Retained edges | What the rows represent |
|---|---:|---:|---|
| `link` | 912,227 | 68,522 | Initial crosswalk, including source relationships and indirect paths |
| `link_stage2` | 29,644 | 648 | Additional mappings using structured fields, names, definitions and correspondences |
| `link_stage3` | 27 | 27 | Reviewed action–target mappings supported by source descriptions |
| **Total** | **941,898** | **69,197** | **Rows and directed edges, before grouping into findings** |

The projection excludes rows with an unresolved endpoint and rows marked as indirect by `ext_via` or `ext_link_1`. It retains direct connections involving a TTP and selected asset pairs with `skos:exactMatch`, `d3f:exactly` or `skos:closeMatch`. The 1,342 asset parent pairs are maintained separately. An edge that survives selection can still provide only context.

The generator can use an exact correspondence to fill an eligible missing role. A close match alone does not establish identity. A supported directed action from a TTP to an asset can contribute to a rule. Reversing that action changes its meaning. Stage 2 relationships do not independently authorize a positive action predicate. A Stage 3 mapping records a project interpretation, even when both endpoint definitions come from established publishers.

## 2. Files and fields for an audit

| Question | File | Look up |
|---|---|---|
| Which original object is this? | [Normalized graph](../research/outputs/kb_rebuild/current/input.json) | `objects[object_id]` for the name, type, source edition, status, definition and aliases |
| Which relationship was used? | [Normalized graph](../research/outputs/kb_rebuild/current/input.json) | Match both the table and link ID in `edges`. The seven fields are table, link ID, subject, predicate, object, source location and detail. |
| How was an asset classified? | [Asset decisions](../research/outputs/kb_rebuild/current/assets.json) | The exact object ID, then `decision`, `stencil`, `attributes` and `reason` |
| What happened to a TTP? | [Base TTP audit](../research/outputs/kb_rebuild/current/ttp_audit.json) | The exact TTP ID, then `interpretation`, `reasons`, `rules` and `context` |
| Which role and properties did the release publish? | [Stencil catalog](../web/kb/catalog.json) | Match `stencil_id` in `stencils`. Consult `role_sources`, `parents`, `basis`, `fixed`, `property_info` and `attribute_evidence`. |
| Why is this threat present? | [Threat catalog](../web/kb/threat_catalog.json) | Match `threat_id` or `name` in `threats`. Compare `basis`, each `evidence` row, `related_context` and all `conditions`. |
| How do I verify the snapshot? | [Base manifest](../research/outputs/kb_rebuild/current/clean_build.json) and [editor build](../build.json) | Compare hashes at the correct stage. Base and released catalogs have different purposes. |

**Read the evidence row as a unit.** `basis` presents a representative TTP and asset. The `evidence` list contains the actual pairs. Avoid combining every source TTP with every target asset. A row with `table: definition` and an empty link identifies a definition-based inference. Consult its `reason` and source objects. A `related_context` entry supplies background about an actor, weakness or mitigation. It does not satisfy an executable condition.

**Use publication-stage IDs when querying the editor.** The base classification keeps internal references. The release uses descriptive threat IDs. To follow a decision across stages, join the source TTP and affected asset through the evidence rows. A source may support several threats and several sources may support one threat.

### How to account for all assets and TTPs

Every one of the 1,855 assets has a primary decision. **233** support a stencil role, **728** support a property choice, and **894** supply context. Many objects can support one role. The compiler can also infer an exchange or participant from an interface described by another object. The number of assets assigned a role therefore differs from the number of published stencils.

For example, `ATTACK:DC0001` describes *Scheduled Job Creation*. The ledger records this observation as context. It does not by itself define a processing responsibility with inputs and outputs. In contrast, `D3FEND:File` maps to a representation value on a persistent repository.

The base TTP audit accounts for all 3,700 entries.

| Interpretation | Records | Meaning |
|---|---:|---|
| `rule_evidence` | 260 | Contributes evidence to one or more base rules |
| `no_verified_asset_path` | 1,685 | No eligible target path in the base classifier |
| `software_campaign_or_tactic_context` | 1,108 | Context such as software, campaign or tactic |
| `source_unavailable_or_withdrawn` | 407 | Record status prevents use in this stage |
| `unproven_interaction` | 234 | A relationship exists, but a supported interaction was not established |
| `no_publisher_mechanism` | 6 | No sufficient mechanism description in the source record |

[Base counts](../research/outputs/kb_rebuild/current/counts.json) cover 183 threat definitions and 795 branches. [The release compiler](../research/scripts/kb_rebuild/compile_release.py) and [two additional interaction rules](../research/scripts/kb_rebuild/interactions.py) produce the 185 definitions and 850 branches used in the editor. The release references 261 distinct source TTPs. In particular, `CAPEC:CAPEC-180` gains a definition-based interpretation during the interaction stage. Its base audit still records the absence of a verified asset path at that earlier stage.

## 3. From an asset to a stencil

### One flight software role, two platform choices

Start with `D3FEND:FlightSoftware` and `SPARTA:SD-0.0_1.0_1.0_2.0`. The first describes software running on embedded avionics. The second places flight software in the spacecraft command and data handling context. The project represents the shared execution responsibility as **Process → Computing → Flight software execution**, with ID `P.computing.flight_software_execution`. Its input is flight state, commands and onboard inputs. Its output is flight decisions and execution status.

| Property | Allowed values | Evidence and interpretation |
|---|---|---|
| `deployment` | `vehicle` (fixed) | The role models onboard execution. Ground planning is a different responsibility. |
| `platform` | `UAV`, `satellite` | `A38:4.2.1` supplies the UAV context. `D3FEND:Spacecraft` and `SPARTA:SD-0.0` supply the satellite context. Extending the shared role to both is a modeling decision. |
| `gnss_receiver` | `present`, `absent` | `D3FEND:GNSSReceiver` motivates the capability question. Select it from the design. |
| `input_validation` | `validated`, `not_validated` | The evidence includes `CWE:CWE-20`, `A38:NL-F`, `A38:SW-BO` and `SPARTA:EX-0009.01`. These justify examining validation. They do not assign its state. |

The same receiver can participate in different rules. For the **satellite** uplink branch of *Unauthorized modification of flight software (satellite)*, the receiver and command flow must both specify `platform=satellite`. The receiver has `input_validation=not_validated`. The incoming control command has `path=uplink`. The source evidence is `SPARTA:EX-0009.01` linked by `E103#42` to `D3FEND:FlightSoftware`. The link describes modification. The use of unvalidated input as an architectural indicator is the project's interpretation. This threat also has three other branches.

For *Unvalidated UAV command input · Flight software execution*, the receiver and incoming command instead have `platform=UAV`. In addition to missing input validation and an uplink path, the command requires `rate_limiting=disabled`. The project derives this case from `A38:NL-F` and the named target definitions. Removing the rate-limit value leaves that prerequisite unknown. The branch no longer matches. Changing only the platform on the receiver can make the connection inconsistent with the flow.

### Distinguishing functions by their outputs

| Published role | Source example | Why the function is distinct |
|---|---|---|
| Attitude determination | `SPARTA:SD-0.0_1.0_9.0_2.0` | Converts observations and a reference frame into an orientation and angular-rate estimate. |
| Attitude control | `SPARTA:SD-0.0_1.0_9.0_4.0_1.0` | Uses the estimate and target to compute a torque or control demand. |
| Actuator drive | `A38:HW/Actuator`, `D3FEND:Actuator`, `D3FEND:OTActuator` | Accepts a set point and feedback, then issues a drive signal and reports status. Both *Attitude determination and control* and *Sensors and actuators* can use this function. |
| Approach guidance | `SPARTA:SD-0.0_3.0_5.0` | Uses relative motion and the docking target to compute a trajectory and corrections. |
| Capture and latching | `SPARTA:SD-0.0_3.0_1.0` and other docking component records | Uses contact state and a capture request to issue latch commands and report coupling status. |

These summaries state the modeled interfaces. An individual source record may describe only one component of the resulting function. Use `role_sources` for its full set of contributing assets and `source_objects` for the wider supporting set.

## 4. From a source relationship to a finding

### File read with missing authorization

Follow the path `ATTACK:T1005` → `d3f:accesses` → `D3FEND:File` in table `link`, record `E072#166`. The source location is an OWL restriction. The project maps the file to **File and volume repository**, with `representation=file`. The affected instance is the store sending the contents. The project adds an authorization test to distinguish a potentially exposed read from ordinary file access.

The published *Unauthorized file read* condition is reproduced below. The flow's source must be that same repository.

```json
{
  "anchor_role": "source",
  "stencil_id": "S.data_storage.repository",
  "attributes": {"representation": "file"},
  "graph": {
    "flow": "F.exchange.store_access",
    "flow_attrs": {"operation": "read", "authorization": "not_enforced"}
  }
}
```

The recipient must be a process for this flow to pass validation. An enforced or unset authorization value prevents this branch from matching. Reversing the arrow makes the read invalid. A separate insecure write cannot complete a read predicate. The rule also preserves evidence from `ATTACK:T1083`, `ATTACK:T1119` and `ATTACK:T1552.001`. These sources do not create four separate findings for the same read.

### When a boundary matters

*Interception across organizations · Mission data* uses the source definition for `SPARTA:EXF-0009` and the mission partner integration record `AEROGND:GF:External Connectivity Services/Mission Partner Integration`. Its single branch requires a satellite **Mission data** exchange, a **Partner service** endpoint and a transition between trust domains. The predicate accepts either direction. A line passing through a box with both endpoints outside does not meet this condition.

By contrast, *Parameter modification · Propulsion* uses the subsystem definition `SPARTA:EX-0012.07`, the parent technique `SPARTA:EX-0012` and asset `SPARTA:SD-0.0_1.0_5.0`. One of five branches requires an onboard satellite **Propulsion** receiver with `command_parameter_update=enabled` and an incoming satellite **Control command** with `path=uplink` and `operation=parameter_write`. An arbitrary command is insufficient. A trust crossing is not required for this branch. The ordinary uplink endpoint checks still apply.

### Reviewed mappings and cross-cutting controls

- **Radio link interference.** The reviewed row `link_stage3` / `S3#15` maps `CAPEC:CAPEC-601` to `D3FEND:WirelessLink` through `d3f:jams`. Sixteen compatible flow roles support the two required values `link_medium=wireless` and `medium=RF`. The branch does not require a perimeter. A more specific Wi-Fi result takes precedence on the corresponding exchange.
- **Operation without authorization.** The project combines the access-control concept in `CAPEC:CAPEC-180` with the missing-check concept in `CWE:CWE-862`. This is a documented interpretation. The evidence does not assert a publisher-provided link between those objects. Thirty-nine branches use eligible operations with an explicitly missing authorization check. More specific findings can cover this general case on the same exchange.

## 5. Inspect the data locally

The following Python example uses only the standard library. Run it with the **SPACE-TMT application directory** as the working directory, where `web/` and `research/` are siblings. The tables are read into memory. The script makes no network requests and writes no files.

```python
import json
from pathlib import Path

def read(path):
    return json.loads(Path(path).read_bytes())

base = Path("research/outputs/kb_rebuild/current")
graph = read(base / "input.json")
assets = read(base / "assets.json")
catalog = read("web/kb/catalog.json")
threats = read("web/kb/threat_catalog.json")["threats"]
roles = {row["stencil_id"]: row for row in catalog["stencils"]}
links = {(row[0], row[1]): row for row in graph["edges"]}

decision = assets["D3FEND:File"]
role = roles[decision["stencil"]]
print(role["name"], decision["attributes"])
for key, value in decision["attributes"].items():
    refs = role["attribute_evidence"][key]["values"][value]
    assert "D3FEND:File" in refs

rule = next(t for t in threats if t["threat_id"] == "unauthorized-file-read")
for evidence in rule["evidence"]:
    source = graph["objects"][evidence["ttp"]]
    asset = graph["objects"][evidence["asset"]]
    print(source["name"], source["kb_version"], asset["name"])
    if evidence["link"]:
        edge = links[evidence["table"], evidence["link"]]
        print(edge[2], edge[3], edge[4])
    print(evidence["reason"])
print(json.dumps(rule["conditions"], indent=2))
```

Expected first output line is `File and volume repository {'representation': 'file'}`. To investigate a different threat, replace the descriptive ID and inspect its actual target assets. A definition-based row may have no link to print.

## 6. What the tests establish

The following observations apply to the reference snapshot and the supplied test fixtures.

| Check | Result | Interpretation |
|---|---|---|
| Isolated rebuild | Nine base output files and both published catalogs reproduced byte for byte after the ground-role classification correction | The correction preserves this baseline. |
| Structural checks | 210 distinct stencils, 202 parent relationships, 863 controlled properties, 2,151 value combinations | These counts concern the published schema. |
| Matcher checks | 850 branches, 1,114 positive checks, 14,053 negative checks and 8,887 alternative-value checks | The checks exercise the implementation and mutations of its inputs. They are not independent incident samples. |
| Linked example | 11 system processes, 28 functions, 61 preserved flows, 20 internal flows and 11 trust domains | The two diagrams represent the same example at different levels. Each produces 12 matches across two threat types under the supplied assumptions. |
| One added M3 asset | A new firmware target value appeared with the same number of threats | A new variant does not automatically justify an action. |
| Seven synthetic objects and two links | 212 stencils, 186 threats and 851 branches in the temporary build | Two aliases or equivalent labels reuse the existing flight software role, two new functions remain distinct and the new weakness supplies context. |
| Edit, withdraw and restore | Removing the test action link removed its threat. Retiring the radio source removed 16 branches. Withdrawing a corroborating navigation link preserved the independently supported threat. Restoring the release recovered the seven synchronized files byte for byte. | Applicability follows remaining evidence. The test objects are absent from the installed release. |

To repeat the editor checks, run `python -B tests/check.py` from the application directory with Python and Node.js available. Inspect [the test sources](../tests/) for the fixture definitions. Separate architecture checks from semantic review. A repeated build can expose unintended changes. A test generated from a rule can expose a matcher defect. Neither measures the accuracy of the researcher's rule in a new system. For that, independently establish the system facts, obtain expert judgments without first disclosing the expected findings, and record disputed cases and omitted threats alongside accepted ones.
