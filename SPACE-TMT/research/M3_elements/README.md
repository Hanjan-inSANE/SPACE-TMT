# Object and relationship tables

For interactive inspection, open [kb_explorer.html](kb_explorer.html) locally after extracting the repository. For an evidence trace through to an executable rule, use [the evidence guide](../../docs/EVIDENCE.md). The full tables are tab-delimited UTF-8 files. Use a TSV reader that supports quoted fields.

| Data | Interpretation |
|---|---|
| [element.tsv](element.tsv) | One object per element ID. Keep the KB, version, kind, type, status and replacement reference together. |
| [element_value.tsv](element_value.tsv) and [field.tsv](field.tsv) | Source values and extracted fields used to compare records. |
| [link.tsv.gz](link.tsv.gz) | Published relationships and recorded intermediaries. Run `python unpack.py` in the parent directory to restore `link.tsv`. |
| [link_stage2.tsv](link_stage2.tsv) | Relationships derived by comparing source fields. Treat these as separately justified mappings. |
| [link_stage3.tsv](link_stage3.tsv) and [action_target_evidence.tsv](action_target_evidence.tsv) | Reviewed action–target mappings. Follow the link ID to the source quotation, predicate definition, target definition and rationale. |
| [Screening](action_target_screen.tsv), [inventory](action_target_inventory.tsv) and [overlap](action_target_overlap.tsv) | Records of the action–target review and potential overlap. |
| [UAS records](uas_item.tsv), [UAS candidates](uas_candidate.tsv) and [UAS relations](uas_link.tsv) | Unmanned aircraft source material and mapping decisions. |
| [Asset candidates](asset_candidate.tsv) | Cross-KB comparisons used during classification. A candidate does not establish equivalence. |

Use the combination of table and link ID for a relationship. Preserve subject and object direction. A source cross-reference is distinct from a DFD flow. The compiler retains direct relationships relevant to its vocabulary and keeps the rest here for inspection. The adjacent JSON check and audit files document earlier processing stages. See [the normalized graph](../outputs/kb_rebuild/current/input.json) and [the release evidence](../../docs/reference/) for the final interpretation.
