# Evidence guide

This guide follows the decisions of the algorithm from a knowledge base (KB) object to a stencil, a threat and a finding.

[Methodology](METHODOLOGY.md) · [User guide](USER_GUIDE.md) · [Stencil catalog](../web/kb/catalog.json) · [Threat catalog](../web/kb/threat_catalog.json) · [Object map](../web/kb/object_map.json)

| Question | Where the answer is |
|---|---|
| Why does this stencil exist? | The source objects of its role, section [3](#3-from-an-asset-to-a-stencil) |
| Why is this property value offered? | The property evidence, section [3](#3-from-an-asset-to-a-stencil) |
| Why did this diagram produce a finding? | The evidence of the attack path and the values in the diagram, section [4](#4-from-a-ttp-to-a-finding) |

## 1. Input objects and relationships

The snapshot holds **18,634 objects from 24 KBs**. The counts include reference records and withdrawn entries, and zero marks a class without objects in the snapshot of that KB.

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

The publishers mark 12,282 objects as current, 520 as deprecated, 219 as revoked and 99 as obsolete. The remaining 5,514 objects have no stated status or are known through a reference in another KB (`catalog not received` 5,040, `not stated` 442, `not found` 32). The fields `kb_version`, `definition_source` and `definition_record` of an object give its edition.

### Relationships for the stencils

The [normalized tables](../research/M3_elements/) keep the complete set of links. The [preparation step](../research/scripts/kb_rebuild/prepare.py) selects the direct links that the asset classification uses.

| Relation table | Input rows | Retained edges | What the rows represent |
|---|---:|---:|---|
| `link` | 912,227 | 68,522 | Initial crosswalk, including source relationships and indirect paths |
| `link_stage2` | 29,644 | 648 | Additional mappings using structured fields, names, definitions and correspondences |
| `link_stage3` | 27 | 27 | Reviewed action–target mappings supported by source descriptions |
| **Total** | **941,898** | **69,197** | **Rows and directed edges, before grouping into findings** |

The selection keeps direct links of a TTP and the asset pairs marked `skos:exactMatch`, `d3f:exactly` or `skos:closeMatch`. The 1,342 parent pairs of assets are kept separately.

### Relationships for the threats

The [relationship step](../research/scripts/kb_rebuild/relations.py) gives each published link one meaning and one grade. The result has 123,641 relationships.

| Grade | Relationships | Origin of the meaning |
|---|---:|---|
| `stated` | 61,292 | The wording of the publisher |
| `typed` | 60,848 | The classes of the two objects |
| `matched` | 1,501 | A comparison made in this work |

## 2. Files and fields

| Question | File | Look up |
|---|---|---|
| Which original object is this? | [Normalized graph](../research/outputs/kb_rebuild/current/input.json) | `objects[object_id]` for the name, class, edition, status and definition |
| Which relationship was used? | [Relationships](../research/outputs/kb_rebuild/current/relations.tsv.gz) | The two object IDs, the meaning, the grade and the source record |
| How was an asset classified? | [Asset decisions](../research/outputs/kb_rebuild/current/assets.json) | `decision`, `stencil`, `attributes` and `reason` of the object ID |
| Which action and target does a definition state? | [Readings](../research/scripts/kb_rebuild/readings.tsv) | `target_objects`, `action` and `basis` of the object ID |
| Which stencils and properties did the release publish? | [Stencil catalog](../web/kb/catalog.json) | `stencil_id`, then `role_sources`, `parents`, `fixed`, `property_info` and `attribute_evidence` |
| Why is this threat present? | [Threat catalog](../web/kb/threat_catalog.json) | `threat_id` or `name`, then `attributes`, `graph`, `expects`, `guards` and `evidence` of each row in `conditions`. `from` and `covers` name the related threats and stencils. |
| Where did an object arrive? | [Object map](../web/kb/object_map.json) | The route of the object to its stencils and threats |

Each row of `evidence` names a TTP, the asset that it targets and the origin of that link. Read the three fields together. Mitigations, vulnerabilities and threat actors reach the threat through its TTPs.

### Account for every asset and TTP

Of the **1,855 assets**, 233 support a stencil, 728 support a property value and 894 describe context. Several assets can support one stencil. An example of context is `ATTACK:DC0001` *Scheduled Job Creation*, which describes an observation in a log.

Of the **3,700 TTPs**, 2,578 are techniques. The others are tactics, software and campaigns, which reach a threat through the techniques that they use.

| Result of the techniques | Techniques |
|---|---:|
| Reach a stencil and support a threat | 2,159 |
| Reach a stencil and are withdrawn by their publisher | 310 |
| Prepare the attack outside the modeled system | 101 |
| State no action or target in the snapshot | 8 |
| **Total** | **2,578** |

The asset classification also keeps a first [TTP audit](../research/outputs/kb_rebuild/current/ttp_audit.json). Its 183 reviewed rules supply preconditions to [the threat step](../research/scripts/kb_rebuild/threats.py).

## 3. From an asset to a stencil

### One flight software stencil for two platforms

`D3FEND:FlightSoftware` describes software on embedded avionics. `SPARTA:SD-0.0_1.0_1.0_2.0` places flight software in the command and data handling of a spacecraft. Both take flight state, commands and onboard inputs and give flight decisions and execution status. They share the stencil **Flight software execution** (`P.computing.flight_software_execution`).

| Property | Values | Evidence |
|---|---|---|
| `deployment` | `vehicle` (fixed) | The function runs onboard. |
| `platform` | `UAV`, `satellite` | `A38:4.2.1` describes the UAV. `D3FEND:Spacecraft` and `SPARTA:SD-0.0` describe the satellite. |
| `gnss_receiver` | `present`, `absent` | `D3FEND:GNSSReceiver` gives the choice. |
| `input_validation` | `validated`, `not_validated` | `CWE:CWE-20`, `A38:NL-F`, `A38:SW-BO` and `SPARTA:EX-0009.01` give the choice. |

The KB objects give the values that a property can take. The design of the modeled system decides which value applies.

### Functions with different outputs

| Stencil | Source | Output |
|---|---|---|
| Attitude determination | `SPARTA:SD-0.0_1.0_9.0_2.0` | Orientation and angular rate estimate |
| Attitude control | `SPARTA:SD-0.0_1.0_9.0_4.0_1.0` | Torque or control demand |
| Actuator drive | `A38:HW/Actuator`, `D3FEND:Actuator`, `D3FEND:OTActuator` | Drive signal and status |
| Approach guidance | `SPARTA:SD-0.0_3.0_5.0` | Trajectory and corrections |
| Capture and latching | `SPARTA:SD-0.0_3.0_1.0` and other docking components | Latch commands and coupling status |

`role_sources` in the catalog lists the assets that define a stencil, and `source_objects` lists the wider supporting set.

## 4. From a TTP to a finding

### Reading a file

1. `ATTACK:T1005` *Data from Local System* `d3f:accesses` `D3FEND:File`. The link is record `E072#166` of table `link`.
2. The definition of the TTP confirms the action `discloses`.
3. `D3FEND:File` belongs to **File and volume repository** with `representation=file`.
4. The threat is *Information disclosure from file and volume repository*, with the following path.

```json
{
  "anchor_role": "source",
  "stencil_id": "S.data_storage.repository",
  "attributes": {"representation": "file"},
  "graph": {
    "flow": "F.exchange.store_access",
    "flow_attrs": {"operation": ["read", "enumerate", "export"]}
  },
  "guards": [{"on": "flow", "key": "authorization", "weak": "not_enforced"}]
}
```

The affected element is the store that sends the contents. An open authorization gives **Check protection**, `not_enforced` gives **Unprotected** and `enforced` closes the path. Other TTPs that read files, such as `ATTACK:T1083` and `ATTACK:T1119`, are listed on the same path.

### A precondition from the definition

`SPARTA:EX-0012.07` modifies the parameters of the propulsion subsystem, `SPARTA:SD-0.0_1.0_5.0`. The threat is *Unauthorized modification of propulsion*. The path expects a command, a maintenance request or a parameter file with `operation=parameter_write`. Another stated operation rules the path out, and an open operation keeps it as one to check.

### One stencil on two vehicles

`SPARTA:EX-0009.01` exploits flaws in the flight software of a spacecraft, and `A38:NL-F` sends generated messages to a UAV until one has a physical effect. The first gives *Unauthorized modification of flight software execution* on a satellite. The second gives *Disruption of flight software execution* on a UAV. The platform of the element decides which one applies, and `input_validation` protects against both.

### Radio links

`CAPEC:CAPEC-601` *Jamming* reaches `D3FEND:WirelessLink` through `d3f:jams`. The threat is *Interruption of data exchange*, and specific flows such as *Control command* take the path as well. `CAPEC:CAPEC-604` *Wi-Fi Jamming* expects a Wi-Fi network, so a stated cellular network rules it out.

### A decision that removes a pair

`ATTACK:T1190` *Exploit Public-Facing Application* `d3f:produces` inbound network traffic, and its definition targets a weakness in the application. The [target exclusions](../research/scripts/kb_rebuild/target_exclusions.tsv) record the pair with the traffic, and the [readings](../research/scripts/kb_rebuild/readings.tsv) record the application as the target.

## 5. Inspect the data locally

The following example uses only the Python standard library. Run it in the directory that contains `web/` and `research/`.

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

rule = next(t for t in threats if t["threat_id"] == "information-disclosure-from-file-and-volume-repository")
for path in rule["conditions"]:
    print(path["attributes"], path["graph"], path["guards"])
    for technique, asset, how in path["evidence"]:
        print("  ", graph["objects"][technique]["name"], "->", graph["objects"][asset]["name"], "|", how)
```

The first output line is `File and volume repository {'representation': 'file'}`. Replace the threat ID to inspect another threat. The last field of a printed line gives the origin of the target, which is a published relation, a published list, the source text or a common object.

## 6. What the tests establish

| Check | Result |
|---|---|
| Rebuild | Two isolated runs reproduce the nine classification files and the published catalogs byte for byte. |
| Structure | 210 stencils, 202 parent relationships, 863 properties and 2,151 values are consistent. |
| Rule engine | 3,039 attack paths, with those shared between related stencils, are evaluated. 3,481 matching cases, 25,592 cases without a match and 12,350 alternative values give the recorded result. |
| Linked diagrams | 11 systems, 28 functions, 61 kept flows, 20 internal flows and 11 trust domains agree. The system diagram has 329 findings of 21 threats and the function diagram 473 of 27. |
| Added objects | Seven synthetic objects and two links give 212 stencils, 320 threats and 1,009 paths. Two equivalent labels reuse an existing stencil, and two new functions give two stencils that take the threats of their system. |
| Withdrawn objects | Removing the action link of the test technique removes its path. Revoking the radio jamming technique removes its path. A spoofing technique that loses its published target takes the targets of its broader technique. Every affected threat keeps the paths of its other TTPs. |
| Restored release | Restoring the release recovers the synchronized files byte for byte. |

Run `python -B tests/check.py` with Python and Node.js to repeat the editor checks. The [test sources](../tests/) define the cases.

These tests establish reproducibility and correct execution of the rules. To measure precision and missed threats, model an independent system, collect expert judgments before showing the findings, and record the disputed and omitted threats with the accepted ones.
