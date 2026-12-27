"""Independently check the stage-3 action--target rows against received KB text."""
from __future__ import annotations

import csv
import json
import pathlib
import re
from collections import Counter

BASE = pathlib.Path(__file__).resolve().parent.parent
OUT = BASE / "M3_elements"


def rows(path):
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle, delimiter="\t"))


def stix_descriptions(filename, prefix):
    result = {}
    for record in json.loads(filename.read_text(encoding="utf-8"))["objects"]:
        for ref in record.get("external_references", []):
            code = ref.get("external_id")
            if code:
                result[prefix + ":" + code] = record.get("description", "")
    return result


def ttl_fields(ttl, code, kind):
    pattern = re.compile(r"(?ms)^:" + re.escape(code) + r" a " + kind + r"(?P<block>.*?)(?=^:[A-Za-z]|\Z)")
    match = pattern.search(ttl)
    if not match:
        raise ValueError("TTL node absent: " + code)
    block = match.group("block")
    def field(prop):
        found = re.search(r":" + prop + r' "((?:\\.|[^"\\])*)"', block, re.S)
        if not found:
            raise ValueError("TTL field absent: " + code + " " + prop)
        return found.group(1).replace(r'\"', '"')
    return field("label"), field("definition")


def main():
    descriptions = {}
    source_files = {}
    for relative, prefix in (
        ("M0_inputs/sparta/sparta_data_v4.0.1.json", "SPARTA"),
        ("M0_inputs/capec/stix-capec.json", "CAPEC"),
        ("M0_inputs/spaceshield/space-attack.json", "SPACESHIELD"),
    ):
        found = stix_descriptions(BASE / relative, prefix)
        descriptions.update(found)
        source_files.update({key: relative for key in found})
    for record in rows(OUT / "uas_item.tsv"):
        if record["report"] == "A38":
            descriptions[record["item_id"]] = record["characteristics"]
            source_files[record["item_id"]] = "M0_inputs/uas_reports/faa_assure_a38_literature_review.pdf (" + record["place"] + ")"
    ttl = (BASE / "M0_inputs/d3fend/d3fend-protege.ttl").read_text(encoding="utf-8")
    elements = {r["element_id"]: r for r in rows(OUT / "element.tsv")}
    authored = json.loads((BASE / "scripts/m3_action_target_review.json").read_text(encoding="utf-8"))
    links = rows(OUT / "link_stage3.tsv")
    evidence = rows(OUT / "action_target_evidence.tsv")
    selected = {(r["subject_id"], r["predicate_id"], r["object_id"]): r for r in authored}
    if len(selected) != len(authored) or len(links) != len(evidence) or len(links) != len(authored):
        raise ValueError("row count or uniqueness differs")
    checks = Counter()
    for link, ev in zip(links, evidence):
        key = (link["subject_id"], link["predicate_id"], link["object_id"])
        review = selected.pop(key)
        subject = elements[key[0]]
        target = elements[key[2]]
        relation_label, relation_definition = ttl_fields(ttl, key[1].split(":", 1)[1], "owl:ObjectProperty")
        object_label, object_definition = ttl_fields(ttl, key[2].split(":", 1)[1], "owl:Class")
        if not review["source_quote"] or review["source_quote"] not in descriptions[key[0]]:
            raise ValueError("source quotation differs: " + key[0])
        if review.get("bridge_id"):
            _, bridge_definition = ttl_fields(ttl, review["bridge_id"].split(":", 1)[1], "owl:Class")
            if review["bridge_quote"] not in bridge_definition:
                raise ValueError("bridge quotation differs: " + key[0])
        if (subject["type"], target["type"], target["kb"]) != ("TTP", "asset", "D3FEND"):
            raise ValueError("wrong endpoint type: " + str(key))
        if (link["subject_label"], link["predicate_label"], link["object_label"]) != (
            subject["name"], relation_label, object_label):
            raise ValueError("link label differs: " + str(key))
        if (link["subject_source_version"], link["object_source_version"]) != (
            subject["kb_version"], target["kb_version"]):
            raise ValueError("link version differs: " + str(key))
        detail = json.loads(link["ext_detail"])
        if detail != {"source_quote": review["source_quote"], "target_definition": object_definition,
                      "relation_definition": relation_definition, "bridge_id": review.get("bridge_id", ""),
                      "bridge_quote": review.get("bridge_quote", ""), "ground": review["ground"]}:
            raise ValueError("link ground differs: " + str(key))
        if (ev["link_id"], ev["source_id"], ev["source_quote"], ev["predicate_id"], ev["predicate_definition"],
            ev["target_id"], ev["target_definition"], ev["bridge_id"], ev["bridge_quote"], ev["ground"]) != (
            link["link_id"], key[0], review["source_quote"], key[1], relation_definition,
            key[2], object_definition, review.get("bridge_id", ""), review.get("bridge_quote", ""), review["ground"]):
            raise ValueError("evidence row differs: " + str(key))
        if ev["source_file"] != source_files[key[0]] or ev["incident_reference"]:
            raise ValueError("source file or incident column differs: " + str(key))
        if link["mapping_justification"] != "semapv:UnspecifiedMatching" or ev["reviewer"]:
            raise ValueError("justification or reviewer differs: " + str(key))
        checks[subject["kb"]] += 1
    if selected:
        raise ValueError("authored rows absent: " + str(selected))
    report = {"links_checked": len(links), "source_quotes_checked": len(links),
              "relation_definitions_checked": len(links), "target_definitions_checked": len(links),
              "by_kb": dict(sorted(checks.items())), "all_equal": True,
              "meaning_of_check": "source and definition text, endpoints, labels, IDs and row equality; semantic judgment remains in the quoted grounds"}
    (OUT / "action_target_audit.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False))


if __name__ == "__main__":
    main()
