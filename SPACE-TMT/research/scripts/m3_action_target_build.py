"""Build a conservative action--target cross-KB link batch from quoted source text.

No name similarity or two-hop association becomes a link. Every authored row names a
source quotation, a D3FEND object, and a defined D3FEND action. This script checks
the evidence against the received KB files and writes the same link columns as M3.
"""
from __future__ import annotations

import csv
import hashlib
import json
import pathlib
import re
from collections import Counter

ROOT = pathlib.Path(__file__).resolve().parent.parent
M0 = ROOT / "M0_inputs"
M3 = ROOT / "M3_elements"
REVIEW = ROOT / "scripts" / "m3_action_target_review.json"
LINKS = M3 / "link_stage3.tsv"
EVIDENCE = M3 / "action_target_evidence.tsv"
SCREEN = M3 / "action_target_screen.tsv"
CHECKS = M3 / "action_target_checks.json"

LINK_COLUMNS = (
    "link_id subject_id subject_label predicate_id predicate_label object_id object_label "
    "mapping_justification mapping_provider subject_source_version object_source_version "
    "ext_where_written ext_detail ext_via ext_link_1 ext_link_2"
).split()
EVIDENCE_COLUMNS = (
    "link_id source_id source_file source_quote predicate_id predicate_definition "
    "target_id target_definition bridge_id bridge_quote ground incident_reference reviewer"
).split()


def table(path: pathlib.Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t"))


def write_tsv(path: pathlib.Path, fields: list[str], records: list[dict[str, str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fields, delimiter="\t", lineterminator="\n")
        w.writeheader()
        w.writerows(records)


def stix_source(path: pathlib.Path, kb: str) -> dict[str, str]:
    bundle = json.loads(path.read_text(encoding="utf-8"))
    out = {}
    for obj in bundle["objects"]:
        for ref in obj.get("external_references", []):
            if ref.get("external_id"):
                out[kb + ":" + ref["external_id"]] = obj.get("description", "")
    return out


def source_texts() -> tuple[dict[str, str], dict[str, str]]:
    texts, paths = {}, {}
    specs = (
        (M0 / "sparta" / "sparta_data_v4.0.1.json", "SPARTA"),
        (M0 / "capec" / "stix-capec.json", "CAPEC"),
        (M0 / "spaceshield" / "space-attack.json", "SPACESHIELD"),
    )
    for path, kb in specs:
        found = stix_source(path, kb)
        texts.update(found)
        paths.update({key: path.relative_to(ROOT).as_posix() for key in found})
    for row in table(M3 / "uas_item.tsv"):
        if row["report"] == "A38" and row["type"] == "TTP":
            texts[row["item_id"]] = row["characteristics"]
            paths[row["item_id"]] = "M0_inputs/uas_reports/faa_assure_a38_literature_review.pdf (" + row["place"] + ")"
    return texts, paths


def d3fend_block(text: str, local_id: str, kind: str) -> str:
    head = ":" + local_id + " a " + kind
    if head not in text:
        raise ValueError("D3FEND entry missing: " + head)
    return text.split(head, 1)[1].split("\n\n:", 1)[0]


def literal(block: str, field: str) -> str:
    match = re.search(r":" + re.escape(field) + r' "((?:\\.|[^"\\])*)"', block, re.S)
    if not match:
        raise ValueError("D3FEND literal missing: " + field)
    return match.group(1).replace(r'\"', '"')


def existing_pairs() -> set[tuple[str, str, str]]:
    seen = set()
    for filename in ("link.tsv", "link_stage2.tsv"):
        with (M3 / filename).open(encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f, delimiter="\t"):
                seen.add((row["subject_id"], row["predicate_id"], row["object_id"]))
    return seen


def main() -> None:
    entries = {r["element_id"]: r for r in table(M3 / "element.tsv")}
    reviews = json.loads(REVIEW.read_text(encoding="utf-8"))
    descriptions, files = source_texts()
    ontology = (M0 / "d3fend" / "d3fend-protege.ttl").read_text(encoding="utf-8")
    already = existing_pairs()
    links, evidence = [], []
    tuples = set()
    for i, item in enumerate(sorted(reviews, key=lambda r: (r["subject_id"], r["predicate_id"], r["object_id"])), 1):
        subject, predicate, target = item["subject_id"], item["predicate_id"], item["object_id"]
        key = (subject, predicate, target)
        if key in tuples or key in already:
            raise ValueError("duplicate link: " + repr(key))
        tuples.add(key)
        source = entries[subject]
        object_row = entries[target]
        if source["type"] != "TTP" or object_row["type"] != "asset" or object_row["kb"] != "D3FEND":
            raise ValueError("wrong source or target type: " + repr(key))
        if source["status"] in ("deprecated", "revoked", "obsolete", "not found", "catalog not received"):
            raise ValueError("withdrawn or unavailable source: " + subject)
        if not item["source_quote"] or item["source_quote"] not in descriptions[subject]:
            raise ValueError("source quote not found: " + subject)
        relation = d3fend_block(ontology, predicate.split(":", 1)[1], "owl:ObjectProperty")
        artifact = d3fend_block(ontology, target.split(":", 1)[1], "owl:Class")
        relation_label, relation_definition = literal(relation, "label"), literal(relation, "definition")
        target_definition = literal(artifact, "definition")
        if literal(artifact, "label") != object_row["name"]:
            raise ValueError("D3FEND label differs from element.tsv: " + target)
        bridge_id, bridge_quote = item.get("bridge_id", ""), item.get("bridge_quote", "")
        if bridge_id:
            bridge = d3fend_block(ontology, bridge_id.split(":", 1)[1], "owl:Class")
            if bridge_quote not in literal(bridge, "definition"):
                raise ValueError("bridge quote missing: " + bridge_id)
        elif bridge_quote:
            raise ValueError("bridge quotation without a bridge entry: " + subject)
        lid = f"S3#{i}"
        detail = json.dumps({"source_quote": item["source_quote"], "target_definition": target_definition,
                             "relation_definition": relation_definition, "bridge_id": bridge_id,
                             "bridge_quote": bridge_quote, "ground": item["ground"]},
                            ensure_ascii=False, separators=(",", ":"))
        links.append(dict(zip(LINK_COLUMNS, (
            lid, subject, source["name"], predicate, relation_label, target, object_row["name"],
            "semapv:UnspecifiedMatching", "", source["kb_version"], object_row["kb_version"],
            "source description + D3FEND definitions", detail, "", "", ""
        ))))
        evidence.append(dict(zip(EVIDENCE_COLUMNS, (
            lid, subject, files[subject], item["source_quote"], predicate, relation_definition,
            target, target_definition, bridge_id, bridge_quote, item["ground"], "", ""
        ))))

    # This is a search inventory, not a claim that every unselected item was reviewed.
    name_pattern = re.compile(r"spoof|jamm|firmware|command injection|packet sniff|forced quitt|supply chain", re.I)
    searched = [e for e in entries.values() if e["type"] == "TTP" and e["name"] and name_pattern.search(e["name"])]
    searched += [entries[r["subject_id"]] for r in reviews if r["subject_id"] not in {e["element_id"] for e in searched}]
    screening = [{"element_id": e["element_id"], "kb": e["kb"], "name": e["name"],
                  "source_loaded_by_this_batch": "yes" if e["element_id"] in descriptions else "no",
                  "accepted_action_target_links": str(sum(r["subject_id"] == e["element_id"] for r in reviews))}
                 for e in sorted(searched, key=lambda e: e["element_id"])]
    write_tsv(LINKS, LINK_COLUMNS, links)
    write_tsv(EVIDENCE, EVIDENCE_COLUMNS, evidence)
    write_tsv(SCREEN, list(screening[0]), screening)
    summary = {"accepted_links": len(links), "by_kb": dict(sorted(Counter(entries[r["subject_id"]]["kb"] for r in reviews).items())),
               "by_relation": dict(sorted(Counter(r["predicate_id"] for r in reviews).items())),
               "screened_name_candidates": len(screening), "source_quotes_found": len(evidence),
               "target_definitions_found": len(evidence), "relation_definitions_found": len(evidence),
               "no_duplicate_existing_predicate_pair": True,
               "sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (LINKS, EVIDENCE, SCREEN)}}
    CHECKS.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "sha256"}, ensure_ascii=False))


if __name__ == "__main__":
    main()
