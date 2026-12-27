# Object and link tables

These tables hold the normalized objects, fields and links of the 24 knowledge bases (KBs).

[Offline explorer](kb_explorer.html) · [Research workspace](../README.md) · [Evidence guide](../../docs/EVIDENCE.md)

The tables are tab-delimited UTF-8 files with quoted fields. Open the explorer from a local copy of the repository to search the objects.

| Data | Contents |
|---|---|
| [element.tsv](element.tsv) | One row per object with its KB, version, kind, class, status and replacement |
| [element_value.tsv](element_value.tsv), [field.tsv](field.tsv) | Source values and extracted fields for comparison |
| [link.tsv.gz](link.tsv.gz) | Published links and their intermediaries. `python unpack.py` in the research directory restores `link.tsv`. |
| [link_stage2.tsv](link_stage2.tsv) | Links derived by comparing source fields |
| [link_stage3.tsv](link_stage3.tsv), [action_target_evidence.tsv](action_target_evidence.tsv) | Reviewed links between an action and its target, with the quotation, definitions and reason for each link ID |
| [action_target_screen.tsv](action_target_screen.tsv), [action_target_inventory.tsv](action_target_inventory.tsv), [action_target_overlap.tsv](action_target_overlap.tsv) | Records of the review of action and target |
| [uas_item.tsv](uas_item.tsv), [uas_candidate.tsv](uas_candidate.tsv), [uas_link.tsv](uas_link.tsv) | Unmanned aircraft source material and mapping decisions |
| [asset_candidate.tsv](asset_candidate.tsv) | Comparisons of assets across KBs |

A table name and a link ID identify a link, and its direction runs from subject to object. The JSON files record the checks of earlier stages. The [normalized graph](../outputs/kb_rebuild/current/input.json) holds the input of the algorithm.
