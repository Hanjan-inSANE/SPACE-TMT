# Research data and reproducible build

The [editor](../README.md) works with the published catalogs. This directory lets you trace a decision, reproduce the catalog from the collected knowledge bases (KBs), or test a change in isolation.

[English library reference](../docs/reference/) · [Evidence guide](../docs/EVIDENCE.md) · [Methodology](../docs/METHODOLOGY.md) · [Update instructions](scripts/kb_rebuild/UPDATES.md)

## Start with the data

| Location | What it contains | How to use it |
|---|---|---|
| [M0_inputs](M0_inputs/) | 30 source artifacts with origin, versions and hashes | Use the inventory to find the original source for a record. Some packages are stored compressed. |
| [M3_crosswalk](M3_crosswalk/) | Crosswalk workbooks and a graph in JSON, SVG and PDF | Review how publishers relate concepts across taxonomies. |
| [M3_elements](M3_elements/) | Normalized objects, fields, link tables, UAS records, audit results and [offline explorer](M3_elements/kb_explorer.html) | Open the explorer from a local checkout. Search by source name or identifier. |
| [Compiler snapshot](outputs/kb_rebuild/current/) | Merged input, role decisions, evidence, conversions, review tables and TTP audit | Search by original object ID. [input.json](outputs/kb_rebuild/current/input.json) can be read locally even if too large for GitHub's preview. |
| [Runtime catalogs](../web/kb/) | English stencils, source references and executable threats | These are the files used by the editor. [The build manifest](../build.json) records their hashes. |
| [Release records](outputs/kb_rebuild/current/release/) | Compiled English catalogs, manifests and verification output | Compare the result of a clean build with the installed application. |

The research snapshot contains 18,634 objects across 24 KB identifiers. The number of KB identifiers differs from the number of files. One source can provide several taxonomies and one taxonomy can use several source files. The original 941,898 relationship rows include indirect and cross-reference evidence. The compiler retains 69,197 normalized relationships for classification. See the [counting conventions](../docs/EVIDENCE.md) before using these figures.

### Evidence and language

The user guide, worked model, methodology, release library and [complete reference](../docs/reference/) are in English. The original research records retain source identifiers, quoted text, Korean annotations and the Korean intermediate classification vocabulary where those are part of the recorded evidence or compiler inputs. The [English dictionary](scripts/kb_rebuild/english.json) and [release compiler](scripts/kb_rebuild/compile_release.py) produce the user-facing vocabulary. The earlier intermediate tables carry internal keys. Use the descriptive identifiers in the published catalogs for current models.

### Trace an example

1. Find [Unauthorized file read](../docs/reference/threats-information-disclosure.md#unauthorized-file-read) in the English reference. Identify the affected **source**, the required store format, the read operation and the explicit authorization value.
2. Search for `unauthorized-file-read` in [the rule data](../web/kb/threat_catalog.json). Follow the evidence pairs and link IDs. Match the stencil's property keys in [the role data](../web/kb/catalog.json).
3. Search for the referenced records in [the normalized objects](M3_elements/element.tsv), [asset decisions](outputs/kb_rebuild/current/assets.json) and [TTP audit](outputs/kb_rebuild/current/ttp_audit.json). Look up links by table and link ID. Some rules explicitly cite a definition instead of a relationship.
4. Repeat the [two-way exchange exercise](../docs/USER_GUIDE.md#draw-a-two-way-file-exchange). Change one property at a time and compare the result with the recorded alternatives. A supporting vulnerability or actor record does not itself trigger the finding.

## Reproduce the release

Run all commands in this section from **SPACE-TMT/research**, next to this README. Use Python 3.11 or newer, Node.js 20 or newer and the Python package `openpyxl`. A virtual environment is recommended. Use `python3` on systems that do not provide the `python` command. The application itself has no dependency on this environment.

```sh
python -m venv .venv
```

Activate the environment using `.venv\Scripts\Activate.ps1` in PowerShell or `source .venv/bin/activate` in a POSIX shell. Then run the following.

```sh
python -m pip install -r requirements.txt
python -B unpack.py
python -B scripts/m0_verify.py
python -I -B -X utf8 scripts/kb_rebuild/release.py
```

The [first-stage relationship table](M3_elements/link.tsv.gz) occupies about 166 MiB when expanded. The unpacker verifies its SHA-256 digest and refuses to overwrite a changed local file. It is safe to run again. The source check should print **OK 30/30**. The release command reads the frozen source snapshot, compiles twice in temporary directories, tests withdrawal and restoration, compares the results to the manifest and runs the editor and example checks. It writes verification records locally. Use `--cached` for hash verification and staged checks without the two fresh builds. A modified baseline should be evaluated with the update procedure.

The release process starts from the bundled M3 tables and supporting M0 material. The earlier extraction and crosswalk scripts in [scripts](scripts/) document how the tables were assembled. Re-running every historical scraper is unnecessary. Some acquisition and exploratory scripts depend on external sites, specialized Python packages, spreadsheet tools or local embedding models. They are outside the offline release command.

## Check and update the library

```sh
python -B scripts/kb_rebuild/test_update_input.py -v
python -B scripts/kb_rebuild/test_update_sources.py
python -B scripts/kb_rebuild/test_update_flow.py
python -B scripts/kb_rebuild/test_update_native.py
python -B reference.py --check
```

The integration tests install synthetic additions in temporary copies. For actual pointer, export and reload tests, install Playwright with `python -m pip install playwright` and `python -m playwright install chromium`. Then run `python -B scripts/kb_rebuild/editor_smoke.py` or add `--editor` to the flow test. The optional Windows serialization check requires Microsoft TMT installed separately and `MS_TMT_HOME` set to the folder containing its assemblies. Use `test_update_native.py --microsoft` for that test.

For a reviewed change, follow [the update contract](scripts/kb_rebuild/UPDATES.md). Preview first. After publishing, run `python -B reference.py` to regenerate the English Markdown pages and review the resulting diff. Keep the seven synchronized files listed by [the updater](scripts/kb_rebuild/update.py) together, and retain the local update archive for restoration. The original input snapshot stays available.

## Results and scope

- [Clean rebuild and example checks](outputs/kb_rebuild/current/release/rebuild.json)
- [Reordered input, withdrawn links and restoration](outputs/kb_rebuild/current/replay.json)
- [Source-table change and restoration](outputs/kb_rebuild/update_sources_verified.json)
- [Combined change, rejected evidence, editor behavior and rollback](outputs/kb_rebuild/update_flow_verified.json)

These artifacts test reproducibility and software behavior. A separate assessment is required to estimate accuracy on independently modeled systems. The worked diagrams are two views of one case. Treat their shared findings as related observations.
