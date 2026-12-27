# Threat coverage evaluation

This evaluation counts the published attack techniques that SPACE-TMT, SecOpsTM and OWASP pytm identify in six attacks on space systems.

[Published techniques](ground_truth.json) · [System descriptions](systems/) · [Models](models/) · [Results](results/score.json) · [Library and rules](../docs/LIBRARY.md) · [User guide](../docs/USER_GUIDE.md)

## Cases

| Case | Published analysis | System description | SPACE-TMT model | Steps | Compared |
|---|---|---|---|---:|---:|
| Viasat KA-SAT network, 2022 | [Space Security Info](https://www.spacesecurity.info/en/an-analysis-of-the-viasat-cyber-attack-with-the-mitre-attck-framework/) | [viasat](systems/viasat.json) | [system](models/space_tmt/viasat/system.space.json), [function](models/space_tmt/viasat/function.space.json) | 28 | 24 |
| Memory manipulation, DEF CON 30 | [The Aerospace Corporation](https://sparta.aerospace.org/resources/OTR-2023-00989_SPARTA_DefCon2023.pdf) | [defcon30](systems/defcon30.json) | [system](models/space_tmt/defcon30/system.space.json), [function](models/space_tmt/defcon30/function.space.json) | 7 | 5 |
| OPS-SAT, CYSAT 2023 | [Space Security Info](https://www.spacesecurity.info/en/mapping-the-thales-satellite-hacking-demo-using-sparta-ttps-and-pwnsat-attck-flow-builder-fork/) | [opssat](systems/opssat.json) | [system](models/space_tmt/opssat/system.space.json), [function](models/space_tmt/opssat/function.space.json) | 13 | 10 |
| ROSAT ground network, 1998 | [Ear et al., attack 79](https://arxiv.org/abs/2512.02414) | [rosat](systems/rosat.json) | [system](models/space_tmt/rosat/system.space.json), [function](models/space_tmt/rosat/function.space.json) | 11 | 11 |
| Command replay, DEF CON 28 | [The Aerospace Corporation](https://sparta.aerospace.org/resources/OTR-2023-00989_SPARTA_DefCon2023.pdf) | [defcon28](systems/defcon28.json) | [system](models/space_tmt/defcon28/system.space.json), [function](models/space_tmt/defcon28/function.space.json) | 7 | 6 |
| Satellite communication testbed | [Ear et al., SCRM](https://arxiv.org/abs/2610.03970) | [satcom_testbed](systems/satcom_testbed.json) | [system](models/space_tmt/satcom_testbed/system.space.json), [function](models/space_tmt/satcom_testbed/function.space.json) | 13 | 13 |

The ten steps that the attacker performs outside the system, such as obtaining tools, are listed in the ground truth and left out of the comparison.

Open a model in the editor with **Open model** and choose **Identified threats → Entire model** to inspect its threats.

## Results

The results were produced with the library of commit `a115969`.

Published techniques identified at their element:

| Case | Compared | SPACE-TMT, system | SPACE-TMT, function | SecOpsTM | pytm |
|---|---:|---:|---:|---:|---:|
| Viasat KA-SAT | 24 | 24 | 20 | 20 | 4 |
| DEF CON 30 | 5 | 4 | 4 | 4 | 1 |
| OPS-SAT | 10 | 9 | 9 | 7 | 2 |
| ROSAT | 11 | 9 | 8 | 8 | 1 |
| DEF CON 28 | 6 | 5 | 5 | 5 | 1 |
| Satellite communication testbed | 13 | 11 | 8 | 8 | 3 |
| **Total** | **69** | **62 (90%)** | **54 (78%)** | **52 (75%)** | **12 (17%)** |

Reported results, where one technique at one element or flow counts once:

| Case | SPACE-TMT, system | SPACE-TMT, function | SecOpsTM | pytm |
|---|---:|---:|---:|---:|
| Viasat KA-SAT | 3,580 | 2,131 | 211 | 232 |
| DEF CON 30 | 1,472 | 937 | 202 | 86 |
| OPS-SAT | 4,484 | 2,604 | 771 | 324 |
| ROSAT | 5,381 | 2,463 | 989 | 348 |
| DEF CON 28 | 3,299 | 1,736 | 750 | 280 |
| Satellite communication testbed | 3,664 | 2,167 | 865 | 310 |
| **Total** | **21,880** | **12,038** | **3,788** | **1,580** |

The SecOpsTM project [states](https://github.com/ellipse2v/SecOpsTM/blob/main/docs/evaluations/2026-12-12-spacesec26-benchmark.md) that it wrote rules with the Viasat and DEF CON 30 cases. In the other four cases, SPACE-TMT identifies 34 of 40 techniques at the system level and 30 at the function level, SecOpsTM 28 and pytm 7.

## Method

1. The published techniques were recorded in [ground_truth.json](ground_truth.json) before the tools ran. The element or flow of each step was assigned by the project from the text or figure of the publication.
2. The [system descriptions](systems/) list the elements, stores, flows and controls that public sources document, with the source of each entry. A value without a source stays empty.
3. The [models](models/) of all three tools were made from the same descriptions without the ground truth. The decisions are recorded for [SPACE-TMT](models/space_tmt/DECISIONS.md), [SecOpsTM](models/secopstm/DECISIONS.md) and [pytm](models/pytm/DECISIONS.md).
4. For the four cases with a model published by SecOpsTM, the tool ran on that model and on the model of this evaluation. The table shows the better result, which is the published model for Viasat.
5. A step counts as identified when the tool reports the same parent technique at the element, at one of its stores or at a connected flow. For a flow, its two ends count as well.
6. pytm reports CAPEC patterns. The links that CAPEC and SPARTA publish convert them to ATT&CK and SPARTA techniques.
7. The deprecated SPARTA Impact techniques IMP-0001 to IMP-0006 are left out for every tool.

Two changes followed the first scoring. A tool that reports a revoked ATT&CK ID now matches the technique that replaced it, for every tool. SPACE-TMT now treats an empty property of an element as unknown and marks the threat **Check protection**. With the rule engine of commit `d821830`, the function level identifies 50 of 69 techniques. The four additional techniques belong to the Viasat case.

## Reproduce

Use SecOpsTM 1.3.0 at commit `21c120fb33d78db86faef48335096bf60dcb829a`, pytm 1.4.0 and openpyxl. Set `PYTHONUTF8=1` on Windows. Run the commands from this directory.

```sh
node run/space_tmt.mjs .. models/space_tmt results viasat defcon30 opssat rosat defcon28 satcom_testbed
python run/pytm_run.py models/pytm/viasat.py ../research/M0_inputs/capec/stix-capec.json results/pytm_viasat.json viasat
python run/score.py
```

Repeat `pytm_run.py` for the other five cases. Run [secopstm_run.py](run/secopstm_run.py) from the SecOpsTM directory with `PYTHONPATH=.`, one case at a time. `EVALUATION` is the path of this directory:

```sh
python EVALUATION/run/secopstm_run.py EVALUATION/models/secopstm/viasat/model.md EVALUATION/results/secopstm_viasat.json viasat
```

For the models that SecOpsTM publishes, use these templates and write to `results/secopstm_published_CASE.json`:

| Template in `threatModel_Template` | Case |
|---|---|
| `Satellite_Broadband_Network` | `viasat` |
| `Spacecraft_Flight_Software` | `defcon30` |
| `OPS_SAT_Hosted_Payload` | `opssat` |
| `ROSAT_Ground_Intrusion` | `rosat` |
