# Source notes

The editor ships a snapshot of the modeling library. Its classifications, comparisons, example models and executable conditions are project interpretations. Open a stencil or threat and expand **Classification and comparison** to inspect the underlying records.

| Reference prefix | Source |
| --- | --- |
| SPARTA | The Aerospace Corporation, Space Attack Research and Tactic Analysis |
| AERO, AEROGND | Aerospace vehicle and ground-segment asset and function records |
| A38 | FAA ASSURE A38, UAS cybersecurity literature review |
| ATTACK, D3FEND, EMB3D | MITRE ATT&CK, MITRE D3FEND and MITRE EMB3D |
| CWE, CAPEC, CVE | Common Weakness Enumeration, Common Attack Pattern Enumeration and Classification, and Common Vulnerabilities and Exposures |
| NIST53 | NIST Special Publication 800-53 control references |
| SPACESHIELD, ESTM | SPACE-SHIELD and ESTM attack-pattern records |

A record can support an element definition, a property choice or a threat. A related vulnerability, mitigation or actor provides context. A relationship alone does not establish a match.

The base classification produced 183 threat types and 795 branches. Two cross-cutting interpretations use the same vocabulary. The resulting library contains 185 types and 850 branches.

- Radio link interference follows the reviewed CAPEC-601 jamming relationship to D3FEND Wireless Link. It requires a wireless radio medium. A more specific radio interference finding on the same exchange takes precedence.
- Operation without authorization uses CAPEC-180 as the attack pattern and CWE-862 as the definition of a missing check. This pairing is a research interpretation. The sources do not assert a direct catalog link. The model must explicitly state that authorization is unenforced on a supported operation. A specific finding on the same operation takes precedence.

The free-text Product field is editor metadata for CVE retrieval. It is separate from the 863 controlled property assignments. A product string, a search result or a missing property cannot by itself establish any of the above findings.

The library retains official source identifiers for traceability. Some upstream records provide only a reference. These are labeled as such and show the referring technique. The source index contains no invented titles for those records.

Source excerpts and third-party material remain subject to their respective terms. This repository does not grant a separate license to those materials. Microsoft Threat Modeling Tool is referenced for interoperability. No Microsoft executables or assemblies are bundled.
