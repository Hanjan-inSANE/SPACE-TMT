# Research workspace

This directory holds the input data, the implementation of the algorithm and the records needed to reproduce the library or apply the algorithm to a changed knowledge base (KB).

[Methodology](../docs/METHODOLOGY.md) · [Evidence guide](../docs/EVIDENCE.md) · [Library reference](../docs/reference/) · [Implementation](scripts/kb_rebuild/) · [Update procedure](scripts/kb_rebuild/UPDATES.md)

## Contents

| Location | Contents | Use |
|---|---|---|
| [M0_inputs](M0_inputs/) | 30 source files with origin, version and hash | Find the original source of an object |
| [M3_crosswalk](M3_crosswalk/) | Crosswalk workbooks and graph in JSON, SVG and PDF | See how publishers relate their concepts |
| [M3_elements](M3_elements/) | Object, field and link tables, and an [offline explorer](M3_elements/kb_explorer.html) | Search the objects by name or identifier |
| [Implementation](scripts/kb_rebuild/) | Scripts and decision files of the algorithm | Follow or replace a decision |
| [Classification records](outputs/kb_rebuild/current/) | Merged input, asset decisions, relationships and TTP audit | Look up the decision for an object ID |
| [Release records](outputs/kb_rebuild/current/release/) | Compiled catalogs, manifests and verification output | Compare a clean build with the installed library |
| [Published catalogs](../web/kb/) | Stencils, threats and object map | Data that the editor reads. The [build manifest](../build.json) records the hashes. |

The snapshot holds 18,634 objects from 24 KBs. One source file can supply several KBs, and one KB can use several files. The tables hold 941,898 link rows. The stencil step uses 69,197 of them, and the threat step uses 123,641 typed relationships. The [evidence guide](../docs/EVIDENCE.md#1-input-objects-and-relationships) explains the counts.

## Trace an example

1. Open [Information disclosure from file and volume repository](../docs/reference/threats-information-disclosure.md#information-disclosure-from-file-and-volume-repository) in the library reference. Read the affected role, the conditions and the protection of each path.
2. Search for `information-disclosure-from-file-and-volume-repository` in the [threat catalog](../web/kb/threat_catalog.json). Each `evidence` row names the TTP, the asset and the origin of the link.
3. Search for the asset in the [asset decisions](outputs/kb_rebuild/current/assets.json) and for the TTP in the [readings](scripts/kb_rebuild/readings.tsv) or the [object table](M3_elements/element.tsv).
4. Repeat the [file exchange exercise](../docs/USER_GUIDE.md#draw-a-two-way-file-exchange) and change one value at a time.

## Reproduce the release

Run the commands in this directory. Use Python 3.11 or newer and Node.js 20 or newer. The editor itself needs only Python.

```sh
python -m venv .venv
```

Activate the environment with `.venv\Scripts\Activate.ps1` in PowerShell or `source .venv/bin/activate` in a POSIX shell. Then run the following commands.

```sh
python -m pip install -r requirements.txt
python -B unpack.py
python -B scripts/m0_verify.py
python -I -B -X utf8 scripts/kb_rebuild/release.py
```

| Command | Result |
|---|---|
| `unpack.py` | Expands the [first link table](M3_elements/link.tsv.gz) to about 166 MiB and verifies its hash |
| `m0_verify.py` | Prints **OK 30/30** when all source files are intact |
| `release.py` | Builds the library twice in temporary directories, tests withdrawal and restoration, compares the result with the manifest and runs the editor and example checks. `--cached` verifies the hashes and the staged files only. |

The release starts from the packaged M0 and M3 files. The scripts in [scripts](scripts/) that collected and compared the sources document how these files were made. Some of them need external sites, spreadsheet tools or local embedding models.

## Apply the algorithm to a changed KB

Follow the [update procedure](scripts/kb_rebuild/UPDATES.md). It previews the difference before installation. After an installation, run `python -B reference.py` to regenerate the library reference.

To apply other classification criteria, edit the [decision files](scripts/kb_rebuild/README.md#decision-files) and run the same steps.

## Test the update procedure

```sh
python -B scripts/kb_rebuild/test_update_input.py -v
python -B scripts/kb_rebuild/test_update_sources.py
python -B scripts/kb_rebuild/test_update_flow.py
python -B scripts/kb_rebuild/test_update_native.py
python -B reference.py --check
```

The tests install synthetic additions in temporary copies. For the browser tests, install Playwright with `python -m pip install playwright` and `python -m playwright install chromium`, then run `python -B scripts/kb_rebuild/editor_smoke.py` or add `--editor` to the flow test. `test_update_native.py --microsoft` checks the files with an installed MS-TMT. Set `MS_TMT_HOME` to the directory with its assemblies.

| Record | Subject |
|---|---|
| [rebuild.json](outputs/kb_rebuild/current/release/rebuild.json) | Clean rebuild and example checks |
| [replay.json](outputs/kb_rebuild/current/replay.json) | Reordered input, withdrawn links and restoration |
| [update_sources_verified.json](outputs/kb_rebuild/update_sources_verified.json) | Change of a source table and restoration |
| [update_flow_verified.json](outputs/kb_rebuild/update_flow_verified.json) | Combined change, rejected evidence and restoration |
