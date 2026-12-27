# Implementation of the algorithm

The scripts in this directory implement the [algorithm](../../../docs/METHODOLOGY.md#1-the-algorithm) and rebuild the SPACE-TMT library from the packaged source tables.

[Methodology](../../../docs/METHODOLOGY.md) · [Evidence guide](../../../docs/EVIDENCE.md) · [Update procedure](UPDATES.md) · [Research workspace](../../README.md)

## Rebuild the release

Run `python unpack.py` in the research directory once. Then run the following command there with Python 3.11 or newer and Node.js 20 or newer.

```sh
python -I -B -X utf8 scripts/kb_rebuild/release.py
```

| Option | Effect |
|---|---|
| None | Builds the snapshot twice and compares it with the installed library |
| `--install` | Also replaces the catalogs, the object map and the build manifest after the staged tests pass |
| `--cached` | Verifies the hashes of inputs, scripts and outputs against the saved manifests |

## Steps

| Lines of the algorithm | Script | Work |
|---|---|---|
| 1–2 | [prepare.py](prepare.py), [enrich.py](enrich.py) | Read the normalized tables and the source extracts, and classify the objects |
| 3–7 | [relations.py](relations.py) | Give every published link one meaning from a closed list, and grade it as stated by the publisher, typed from the two object classes, or matched in this work |
| 8–14 | [generate.py](generate.py), [taxonomy.py](taxonomy.py), [semantics.py](semantics.py) | Compare the assets by function, input and output, and derive the stencils and properties |
| | [interactions.py](interactions.py), [publish.py](publish.py), [compile_release.py](compile_release.py) | Collect the preconditions of the reviewed rules and compile the English stencil catalog |
| 15–20 | [threats.py](threats.py) | Confirm the action and the target of every technique, and derive the threats, the attack paths and their conditions |
| 21 | [trace_kb.py](trace_kb.py), [object_map.py](object_map.py) | Pass all 18,634 objects through the algorithm, record where each one arrives, and write the threat catalog and the object map |

Run `python -X utf8 -I -B scripts/kb_rebuild/object_map.py --check` to compare the object map and the threat catalog with their sources.

## Decision files

These files hold the criteria of this release. A team with other criteria edits them and runs the same steps.

| File | Decision |
|---|---|
| [roles.en.txt](roles.en.txt) | Function, input and output of each stencil |
| [attributes.en.txt](attributes.en.txt) | Meaning of each property |
| [english.json](english.json) | Display names and descriptions |
| [readings.tsv](readings.tsv) | Target and action that the definition of an object states |
| [subsystems.tsv](subsystems.tsv) | Terms that name a spacecraft subsystem. A SPARTA technique applies to a subsystem of its published list when its own text names it. |
| [group_targets.tsv](group_targets.tsv) | Function of a ground function group that a technique acts on, for the techniques that the publisher lists for the whole group |
| [target_exclusions.tsv](target_exclusions.tsv) | Published pairs of a technique and an asset that the definition of the technique contradicts, with the reason |
| [onboard_techniques.tsv](onboard_techniques.tsv) | Techniques whose definition acts on the spacecraft itself, with the words that say so. Their paths apply to elements deployed on the vehicle. |

The readings come from an automated annotation pass, followed by a second automated pass over the action and the target of every technique.

## Verification

| Script | Check |
|---|---|
| [clean_build.py](clean_build.py) | Each build starts in an empty directory with the source data and the classification scripts. The [base manifest](../../outputs/kb_rebuild/current/clean_build.json) records the inputs and hashes. |
| [replay.py](replay.py) | Changed input order, removed evidence, added objects and restored input |
| [release_checks.py](release_checks.py) | Withdrawn links, revoked sources and corrupted evidence. The [release manifest](../../outputs/kb_rebuild/current/release/manifest.json) records the hashes. |
| [Editor tests](../../../tests/) | A case for every attack path, and fixed examples |
| [Example verifier](../../../examples/2-502-ice/verify.mjs) | Source connections, trust domains, interfaces and the effect of controls |
| [editor_smoke.py](editor_smoke.py) | Pointer operations and downloads in a headless browser with Playwright and Chromium |

The build reads the KB data and the decision files. The example models serve as tests of the finished library.
