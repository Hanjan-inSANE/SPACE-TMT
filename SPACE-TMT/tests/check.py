"""Check the release offline with Python and Node.js. No browser is launched."""
import json
import hashlib
import re
import subprocess
import sys
import threading
from unittest.mock import patch
from http.client import HTTPConnection
from pathlib import Path
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "web"
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
sys.dont_write_bytecode = True
import server
import relationships
import nvd


def read(name):
    return json.loads((WEB / name).read_bytes())


def check_library():
    build=json.loads((ROOT/'build.json').read_bytes())
    assert set(build['catalogs'])=={'catalog.json','threat_catalog.json'}
    for name,digest in build['catalogs'].items():
        assert hashlib.sha256((WEB/'kb'/name).read_bytes()).hexdigest()==digest, 'Unverified library change: '+name
    catalog = read("kb/catalog.json")
    stencils = {s["stencil_id"]: s for s in catalog["stencils"]}
    records = read("kb/threat_catalog.json")["threats"]
    threats = {t["threat_id"]: t for t in records}
    sources = {s["source_object"]: s for s in catalog["sources"]}
    sources.update(read("object_name_index.json"))
    counts = build.get("counts", {"stencils": 210, "threats": 327, "branches": 1022})
    assert len(stencils) == len(catalog["stencils"]) == counts["stencils"] > 0
    assert len(threats) == len(records) == len({t["name"] for t in records}) == counts["threats"] > 0
    assert sum(len(t["conditions"]) for t in records) == counts["branches"] > 0
    assert all(o["name"].strip() for o in sources.values())
    references = set()
    pairs, covered = set(), set()
    for key, threat in threats.items():
        assert re.fullmatch("[a-z0-9]+(-[a-z0-9]+)*", key), key
        # One threat holds one action on one stencil.
        sid, = threat["target_stencil_ids"]
        assert stencils[sid]["dfd_type"] == threat["dfd_kind"], key
        assert (threat["action"], sid) not in pairs, key
        pairs.add((threat["action"], sid))
        assert threat["conditions"] or threat.get("from"), key
        for source in threat.get("from", []):
            other = threats[source["threat"]]
            assert source["via"] in ("kind", "part", "component", "system", "software", "access") and other["conditions"], key
            kind = "DATA STORE" if source["via"] == "access" else threat["dfd_kind"]
            assert other["action"] == threat["action"] and other["dfd_kind"] == kind, key
        for cover in threat.get("covers", []):
            assert cover["via"] in ("kind", "part", "system", "software", "access") and cover["stencil"] != sid, key
            kind = ("DATA STORE", "PROCESS") if cover["via"] == "access" else (threat["dfd_kind"],) * 2
            assert (threat["dfd_kind"], stencils[cover["stencil"]]["dfd_type"]) == kind, key
            covered.add((threat["action"], cover["stencil"]))
        for path in threat["conditions"]:
            assert path["stencil_id"] == sid and path["evidence"], key
            for value in path["evidence"]:
                references.update(value[:2])
    # A stencil shares a related threat only while it has none of the same action.
    assert not pairs & covered
    # No two threats rest on the same action, techniques and target assets.
    basis = [(t["action"], frozenset((q, a) for c in t["conditions"] for q, a, _ in c["evidence"])) for t in records if t["conditions"]]
    assert len(basis) == len(set(basis))
    mappings = read("tmt_map.json")
    assert set(mappings["tmt_ids"]) == stencils.keys()
    assert len(set(mappings["tmt_ids"].values())) == len(stencils)
    objects = check_objects(build, catalog, stencils, threats)
    template = ET.parse(WEB / "SPACE_CURRENT.tb7").getroot()
    standard = {x.findtext("ID"): x for x in template.find("StandardElements")}
    assert len(standard) == len(stencils) - 1
    fields = choices = 0
    for sid, s in stencils.items():
        references.update(s["role_sources"] + s["source_objects"] + [s["basis"]["id"]])
        assert set(s["attributes"]) == s["property_info"].keys() == s["attribute_evidence"].keys()
        for key, data in s["attribute_evidence"].items():
            assert s["property_info"][key]["meaning"].strip()
            references.update(data["refs"])
            for refs in data["values"].values():
                references.update(refs)
        if s["dfd_type"] == "TRUST BOUNDARY":
            assert mappings["tmt_ids"][sid] == mappings["generic_ids"]["TRUST BOUNDARY"]
            continue
        native = standard[mappings["tmt_ids"][sid]]
        assert native.findtext("Name") == s["name"]
        assert native.findtext("Description") == s["description"]
        assert native.findtext("ParentElement") == mappings["generic_ids"][s["dfd_type"]]
        props = {a.findtext("DisplayName"): [v.text for v in a.find("AttributeValues")]
                 for a in native.find("Attributes")}
        assert props.pop("Canonical stencil ID") == [sid]
        props.pop("KB source object IDs")
        assert props.keys() == s["attributes"].keys()
        for key, domain in s["attributes"].items():
            fields += 1
            values = domain.split("|")
            choices += len(values)
            assert len(values) == len(set(values))
            prefix = [] if key in s["fixed"] else ["Not Selected"]
            assert props[key] == prefix + values, (sid, key)
    missing = references - sources.keys() - objects
    assert not missing, missing
    print(f"Library OK: {len(stencils)} stencils, {fields} properties, {choices} values, "
          f"{len(threats)} threats, {len(references)} source references")


def check_objects(build, catalog, stencils, threats):
    """Every KB object is present once, and its stencils, threats and path are valid."""
    assert set(build["maps"]) == {"object_map.json"}
    raw = (WEB / "kb/object_map.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == build["maps"]["object_map.json"]
    data = json.loads(raw)
    assert data["catalogs"] == build["catalogs"], "The object map belongs to another library"
    assert set(data["stencils"]) == stencils.keys() and set(data["threats"]) == threats.keys()
    rows = data["objects"]
    ids = {o[0]: n for n, o in enumerate(rows)}
    assert len(ids) == len(rows) and ids.keys() >= {s["source_object"] for s in catalog["sources"]}
    lost = 0
    for n, (key, name, text, kb, _, status, step, depth, on, hits, via, links) in enumerate(rows):
        assert name.strip() and key.split(":")[0] == data["kbs"][kb][0], key
        assert all(0 <= s < len(stencils) for s in on) and all(0 <= t < len(threats) for t in hits)
        assert len(via) % 2 == len(links) % 2 == 0
        assert all(0 <= x < len(data["links"]) for x in via[::2] + links[::2])
        assert all(0 <= x < len(rows) and x != n for x in via[1::2]), key
        assert on or not hits, key
        # An object without a target says so. Every other object has a path to a stencil.
        assert bool(on) != data["steps"][step].startswith(("has no target", "prepares", "concerns")), key
        assert not on or depth == 0 or via, key
        lost += not on
    for number, key in enumerate(data["threats"]):
        for path in threats[key]["conditions"]:
            for technique, asset, _ in path["evidence"]:
                assert number in rows[ids[technique]][9] and number in rows[ids[asset]][9], (key, technique, asset)
    print(f"Objects OK: {len(rows)} objects, {len(rows) - lost} on a stencil, {lost} without a target")
    return ids.keys()


class QuietHandler(server.Handler):
    def log_message(self, *args):
        pass


def check_server():
    with server.ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler) as http:
        thread = threading.Thread(target=http.serve_forever, daemon=True)
        thread.start()

        def request(path, payload=None, status=200):
            client = HTTPConnection(*http.server_address, timeout=15)
            try:
                client.request("POST" if payload is not None else "GET", path, payload,
                               {"Content-Type": "application/json"} if payload is not None else {})
                response = client.getresponse()
                data = response.read()
                assert response.status == status, (path, response.status, data[:120])
                if path.endswith(".mjs"):
                    assert "javascript" in response.getheader("Content-Type")
                return data
            finally:
                client.close()

        try:
            assert request("/") == (WEB / "index.html").read_bytes()
            for f in WEB.rglob("*"):
                if f.is_file():
                    assert request("/" + f.relative_to(WEB).as_posix()) == f.read_bytes()
            for path in ("/server.py", "/resources/model_skeleton.xml", "/kb/"):
                request(path, status=404)
            model = {"name": "Export check", **relationships.valid}
            for index, item in enumerate(model["nodes"] + model["edges"]):
                item["attrs"]["product"] = f"Test product {index} & edition"
            body = request("/api/export/tm7", json.dumps(model).encode())
            doc = ET.fromstring(body)
            assert doc.tag.endswith("ThreatModel")
            assert len(doc.find(".//{*}StandardElements")) == len(server.CATALOG["stencils"]) - 1
            # The template reserves an object ID beyond the first 64 diagram items.
            large = {"nodes": [relationships.node("P.computing", x) for x in range(0, 2000, 20)],
                     "edges": []}
            exported = ET.fromstring(request("/api/export/tm7", json.dumps(large).encode()))
            serials = [elem.get(server.q(server.SER, "Id")) for elem in exported.iter()]
            serials = [value for value in serials if value is not None]
            assert len(serials) >= len(large["nodes"]) + 2
            assert len(serials) == len(set(serials)), "Duplicate MS-TMT serialization ID"
            for element in model["nodes"] + model["edges"]:
                assert element["id"].encode() in body
                assert element["name"] in set(doc.itertext())
                assert element["attrs"]["product"] in set(doc.itertext())
            for query in [{"product": "", "count": 5}, {"product": "Windows 7", "count": 21},
                          {"product": 123, "count": 1}, {"product": "test", "count": True}]:
                request("/api/cves", json.dumps(query).encode(), 400)
            def record(number, description, product=None):
                cve = {"id": f"CVE-2024-{number}", "descriptions": [{"lang": "en", "value": description}]}
                cve["published"] = "2024-01-01T08:00:00.000"
                if product:
                    cve["configurations"] = [{"nodes": [{"cpeMatch": [{
                        "vulnerable": True, "criteria": f"cpe:2.3:o:vendor:{product}:*:*:*:*:*:*:*:*"
                    }]}]}]
                return {"cve": cve}
            results = [record(1001, "A tool runs on Windows 7."), record(1002, "Windows 70 issue"),
                       record(1003, "An affected operating system.", "windows_7")]
            results[0]["cve"]["published"] = "2024-01-01T18:00:00.000"
            results[2]["cve"]["lastModified"] = "2026-01-01T20:00:00.000"
            with patch.object(nvd, "fetch", return_value={"vulnerabilities": results, "totalResults": 3}) as fetch:
                for count in (1, 4):
                    query = json.dumps({"product": "Windows 7", "count": count}).encode()
                    result = json.loads(request("/api/cves", query))
                    assert [item["id"] for item in result["items"]] == ["CVE-2024-1001", "CVE-2024-1003"][:count]
                fetch.assert_called_once_with("Windows 7", True)
            def paged(product, exact, start=0, size=100):
                page = []
                for offset in range(start, start + size):
                    item = record(2000 + offset, "Example OS")
                    item["cve"]["published"] = f"2025-02-01T{offset // 3600:02}:{offset // 60 % 60:02}:{offset % 60:02}.000"
                    page.append(item)
                return {"totalResults": 2450, "vulnerabilities": page}
            with patch.object(nvd, "fetch", side_effect=paged):
                ids = [item["id"] for item in nvd.search("Example OS")["items"]]
                assert ids == [f"CVE-2024-{i}" for i in range(4449, 4444, -1)]
            for bad in (b"[]", b"{}", b"{", b'{"nodes":[null],"edges":[]}'):
                request("/api/export/tm7", bad, 400)
        finally:
            http.shutdown()
            thread.join()
    print("Local HTTP and MS-TMT XML export OK")


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Run checks without Python optimization.")
    for f in WEB.rglob("*"):
        if f.is_file():
            text = f.read_text(encoding="utf8")
            # Publisher text in the object map may quote Windows paths.
            paths = "" if f.name == "object_map.json" else r"|[A-Za-z]:[\\/]Users[\\/]"
            assert not re.search(r"[\uac00-\ud7a3]|\bK-[a-f0-9]{16}\b" + paths, text), f
    check_library()
    check_server()
    for test in sorted((ROOT / "tests").glob("*.mjs")):
        subprocess.run(["node", str(test)], check=True, cwd=ROOT)
    print("All checks passed.")
