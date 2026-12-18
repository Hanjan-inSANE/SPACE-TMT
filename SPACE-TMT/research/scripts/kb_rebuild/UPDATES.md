# Updating the SPACE TMT library

Run from the SPACE-TMT/research directory after running python unpack.py with Python 3.11 or later, Node.js 20 or later and the dependencies used to prepare the sources. Keep the reference snapshot and the revision archive together. The standalone editor only needs the published files.

| Operation | Command |
|---|---|
| Rebuild from the current M0/M3 source tables and inspect the differences | `python -B scripts/kb_rebuild/update.py --from-sources` |
| Install the complete source snapshot | `python -B scripts/kb_rebuild/update.py --from-sources --install` |
| Preview a change against the installed snapshot | `python -B scripts/kb_rebuild/update.py --delta change.json` |
| Validate again, archive and install | `python -B scripts/kb_rebuild/update.py --delta change.json --install` |
| Restore the reference release | `python -B scripts/kb_rebuild/update.py --restore base --install` |

A full source refresh replaces the active input, including any earlier local additions absent from M3. Pass a delta alongside `--from-sources` to include local changes. A delta alone starts from the installed snapshot. For a prior revision substitute its full revision key for `base`. The CLI prints additions, removals, edited definitions and changes to value domains. Reload the editor after publication. Save any open models before retiring roles or values they use. The updater does not rewrite user diagrams.

## Input contract

The following record illustrates a new mission function. It is synthetic. Supply the publisher's identity, version, status, definition and source relationships. An analyst or classifier may provide explicit input and output descriptions.

```json
{
  "objects": [{
    "element_id": "EXAMPLE:contact-planning",
    "kb": "EXAMPLE",
    "kb_version": "1",
    "local_id": "contact-planning",
    "type": "asset",
    "item_kind": "gnd_func",
    "status": "current",
    "name": "Contact conflict resolution",
    "definition": "Resolves overlapping station bookings into a conflict-free contact plan.",
    "input": "Overlapping station bookings",
    "output": "Conflict-free contact plan",
    "groups": ["AEROGND:GFG:Mission Management"]
  }]
}
```

- Existing objects accept partial edits keyed by `element_id`. An explicit `same_as` must refer to an active compatible asset. The classifier retains original names and definitions for publication. Context-only assets remain traceable in the audit.
- Each `edges` row contains seven strings in order — table, link ID, subject, predicate, object, source location and detail. A new direct action needs source support for both the action and its target. The input guard uses the English phrases and aliases in [update_input.py](update_input.py). It is a conservative consistency check, not a general semantic entailment model.
- `remove_edges` contains pairs of table and link ID. `parents` and `remove_parents` contain child and parent asset IDs. `remove_objects` drops named objects and their incident links and parent pairs. Use a status edit for a publisher revocation. Unresolved group, alias and replacement references block publication.
- Independently meaningful functions need a parent and a supported interface. The adapter recognizes a small set of explicit English transformations. Otherwise supply both `input` and `output`. New property meanings can be supplied as `property_meaning`. A new source format, DFD predicate or mechanism outside the compiler vocabulary requires an adapter or a reviewed compiler change. A source relationship alone never authorizes an invented condition.

## Release invariants

The build checks the input against the frozen snapshot, derives the classification twice in isolated directories, checks evidence and compares the outputs. The editor and native prototypes enter after classification. A single property domain feeds the web library, TB7 template and TM7 knowledge base. Tests exercise the staged editor, affected references, positive and negative branches, model exports and both linked example diagrams.

Installing creates verified revisions in `outputs/kb_rebuild/updates/` with the normalized input, asset decisions, TTP audit, provenance and seven synchronized files. The installer checks the active files again before replacement and restores previously replaced files on a caught failure. Keep a single publisher and avoid exporting during the brief file replacement window. Each file is replaced individually. The revision archive is local to the research workspace.

## Reproduce the trials

Run these tests with the reference library installed. The integration trials install only in temporary copies.

```sh
python -B scripts/kb_rebuild/test_update_input.py -v
python -B scripts/kb_rebuild/test_update_sources.py
python -B scripts/kb_rebuild/test_update_flow.py --editor
python -B scripts/kb_rebuild/test_update_native.py --microsoft
```

The editor trial uses headless Chromium through Playwright. The optional Microsoft check requires the installed Windows MS-TMT assemblies. Set MS_TMT_HOME to the installation directory containing ThreatModeling.Model.dll. The native check verifies serialization of the library and models. The SPACE matching engine evaluates the detection predicates.
