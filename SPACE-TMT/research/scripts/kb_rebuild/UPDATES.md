# Update procedure

This procedure applies the algorithm to a changed knowledge base (KB), shows the difference and installs the new library.

[Implementation](README.md) · [Methodology](../../../docs/METHODOLOGY.md) · [Research workspace](../../README.md)

Run the commands in the research directory after `python unpack.py`, with Python 3.11 or newer, Node.js 20 or newer and the packages in [requirements.txt](../../requirements.txt).

| Operation | Command |
|---|---|
| Rebuild from the M0 and M3 tables and show the difference | `python -B scripts/kb_rebuild/update.py --from-sources` |
| Install the complete source snapshot | `python -B scripts/kb_rebuild/update.py --from-sources --install` |
| Preview a change to the installed snapshot | `python -B scripts/kb_rebuild/update.py --delta change.json` |
| Validate, archive and install the change | `python -B scripts/kb_rebuild/update.py --delta change.json --install` |
| Restore the reference release | `python -B scripts/kb_rebuild/update.py --restore base --install` |

A rebuild from the sources replaces the active input. To keep local additions, pass their delta together with `--from-sources`. To restore another revision, use its key in place of `base`. The command prints the added, removed and changed stencils, threats and values. Save open models before an installation and reload the editor after it.

## Describe a change

The following synthetic record adds a mission function. Supply the identity, version, status, definition and relationships of the publisher. `input` and `output` describe the interface that the stencil step compares.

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

| Field | Content |
|---|---|
| `objects` | New objects, or partial edits keyed by `element_id`. `same_as` names an equivalent active asset. `property_meaning` describes a new property. |
| `edges` | Seven strings in order, namely table, link ID, subject, predicate, object, source location and detail |
| `remove_edges` | Pairs of table and link ID |
| `parents`, `remove_parents` | Pairs of child and parent asset ID |
| `remove_objects` | Object IDs to delete with their links. For a revocation by the publisher, edit `status` instead. |

A new action link needs a source text that supports the action and the target. [update_input.py](update_input.py) checks this with the English terms and aliases of the two objects. A new function needs a parent, an input and an output. A reference to an unknown object stops the update. A new source format or a new kind of DFD condition needs a change to the scripts.

## Installation

The build derives the library twice in isolated directories, compares the results and runs the staged tests of the editor, the exports and the example diagrams. One property list feeds the editor, the TB7 template and the TM7 files.

An installation creates a revision in `outputs/kb_rebuild/updates/` with the input, the asset decisions, the TTP audit and the synchronized files. The archive is local to the research workspace. If a replacement fails, the installer restores the previous files. Run one installation at a time and pause exports while it replaces the files.

## Test the procedure

```sh
python -B scripts/kb_rebuild/test_update_input.py -v
python -B scripts/kb_rebuild/test_update_sources.py
python -B scripts/kb_rebuild/test_update_flow.py --editor
python -B scripts/kb_rebuild/test_update_native.py --microsoft
```

The tests use temporary copies of the installed reference library. `--editor` needs Playwright with Chromium. `--microsoft` needs an installed MS-TMT, with `MS_TMT_HOME` set to the directory that contains `ThreatModeling.Model.dll`.
