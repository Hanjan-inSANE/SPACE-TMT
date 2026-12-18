"""Inventory direct, typed TTP-to-D3FEND-asset links across every integrated KB.

Only published links and source-quoted stage-3 links count as direct evidence.
Stage-1 paths and stage-2 propagated links are excluded from these counts.
"""
from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
M3 = ROOT / "M3_elements"


def read(name):
    with (M3 / name).open(encoding="utf-8-sig", newline="") as handle:
        yield from csv.DictReader(handle, delimiter="\t")


def main():
    entries = {row["element_id"]: row for row in read("element.tsv")}
    ttp = Counter(row["kb"] for row in entries.values() if row["type"] == "TTP")
    published = defaultdict(set)
    added = defaultdict(set)
    buckets = defaultdict(lambda: defaultdict(set))
    published_links = Counter()
    added_links = Counter()
    for filename, ids, counts in (("link.tsv", published, published_links),
                                  ("link_stage3.tsv", added, added_links)):
        for row in read(filename):
            source = entries.get(row["subject_id"])
            target = entries.get(row["object_id"])
            if (source and target and source["type"] == "TTP" and
                target["type"] == "asset" and target["kb"] == "D3FEND" and
                row["predicate_id"].startswith("d3f:")):
                ids[source["kb"]].add(row["subject_id"])
                counts[source["kb"]] += 1
                buckets[(row["predicate_id"], row["object_id"])][source["kb"]].add(row["subject_id"])
    screened = defaultdict(set)
    for row in read("action_target_screen.tsv"):
        screened[row["kb"]].add(row["element_id"])
    fields = ("kb ttp_entries published_direct_links published_ttp_entries "
              "stage3_links stage3_ttp_entries ttp_entries_with_either_direct_link "
              "ttp_entries_without_direct_link name_search_candidates").split()
    output = []
    for kb in sorted({row["kb"] for row in entries.values()}):
        both = published[kb] | added[kb]
        if len(both) > ttp[kb]:
            raise ValueError("More linked TTPs than entries: " + kb)
        output.append(dict(zip(fields, (kb, ttp[kb], published_links[kb], len(published[kb]),
                                        added_links[kb], len(added[kb]), len(both),
                                        ttp[kb] - len(both), len(screened[kb])))))
    with (M3 / "action_target_inventory.tsv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fields, delimiter="\t", lineterminator="\n")
        writer.writeheader()
        writer.writerows(output)
    overlap_fields = ("action target_id source_kbs source_kb_count ttp_entry_count "
                      "ttp_ids_by_kb interpretation").split()
    overlap = []
    for (action, target), by_kb in sorted(buckets.items()):
        if len(by_kb) < 2:
            continue
        overlap.append(dict(zip(overlap_fields, (
            action, target, ", ".join(sorted(by_kb)), len(by_kb),
            sum(map(len, by_kb.values())),
            json.dumps({kb: sorted(ids) for kb, ids in sorted(by_kb.items())}, separators=(",", ":")),
            "same action and D3FEND target only; TTP equivalence and stencil applicability not established"
        ))))
    with (M3 / "action_target_overlap.tsv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, overlap_fields, delimiter="\t", lineterminator="\n")
        writer.writeheader()
        writer.writerows(overlap)
    summary = {"kb_count": len(output), "ttp_entries": sum(ttp.values()),
               "published_direct_links": sum(published_links.values()),
               "stage3_links": sum(added_links.values()),
               "ttp_entries_with_either_direct_link": len(set().union(*published.values(), *added.values())),
               "multi_kb_action_target_buckets": len(overlap),
               "name_search_candidates": sum(map(len, screened.values())),
               "scope": "A direct d3f:* TTP-to-D3FEND-asset edge, not all possible cross-KB links"}
    (M3 / "action_target_inventory_checks.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
