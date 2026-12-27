"""Local DFD editor and MS-TMT model exporter. Run: python server.py"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import threading
import uuid
import xml.etree.ElementTree as ET
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import nvd

ROOT = Path(__file__).resolve().parent
HERE = ROOT / "web"
RESOURCES = ROOT / "resources"
CATALOG_PATH = HERE / "kb" / "catalog.json"


def read_catalog():
    return {
        **json.loads(CATALOG_PATH.read_bytes()),
        **json.loads((HERE / "tmt_map.json").read_bytes()),
    }

def verify_library():
    build = json.loads((ROOT / "build.json").read_bytes())
    manifest = build["catalogs"]
    for filename in ("catalog.json", "threat_catalog.json"):
        if hashlib.sha256((HERE / "kb" / filename).read_bytes()).hexdigest() != manifest.get(filename):
            raise ValueError(f"Library verification failed for {filename}. Restore the matching build files.")
    for filename, digest in build.get("maps", {}).items():
        if hashlib.sha256((HERE / "kb" / filename).read_bytes()).hexdigest() != digest:
            raise ValueError(f"Library verification failed for {filename}. Restore the matching build files.")
    if "revision" in build:
        for name in ("web/tmt_map.json", "web/object_name_index.json", "resources/model_skeleton.xml", "web/SPACE_CURRENT.tb7"):
            if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != build["resources"].get(name):
                raise ValueError(f"Library verification failed for {name}. Restore the matching build files.")


verify_library()
CATALOG_MTIME = CATALOG_PATH.stat().st_mtime_ns
CATALOG_LOCK = threading.Lock()
CATALOG = read_catalog()
STENCILS = {s["stencil_id"]: s for s in CATALOG["stencils"]}
GENERIC = {
    "stencil_id": "B.trust_domain",
    "name": "Generic Trust Boundary",
    "dfd_type": "TRUST BOUNDARY",
    "source_objects": [],
    "attributes": {},
}
STENCILS[GENERIC["stencil_id"]] = GENERIC
TMT_IDS = {
    **CATALOG["tmt_ids"],
    GENERIC["stencil_id"]: CATALOG["generic_ids"]["TRUST BOUNDARY"],
}


def refresh_catalog():
    global CATALOG_MTIME, CATALOG, STENCILS, TMT_IDS
    mtime = CATALOG_PATH.stat().st_mtime_ns
    if mtime == CATALOG_MTIME:
        return
    with CATALOG_LOCK:
        mtime = CATALOG_PATH.stat().st_mtime_ns
        if mtime == CATALOG_MTIME:
            return
        verify_library()
        catalog = read_catalog()
        CATALOG = catalog
        STENCILS = {s["stencil_id"]: s for s in catalog["stencils"]}
        STENCILS[GENERIC["stencil_id"]] = GENERIC
        TMT_IDS = {
            **catalog["tmt_ids"],
            GENERIC["stencil_id"]: catalog["generic_ids"]["TRUST BOUNDARY"],
        }
        CATALOG_MTIME = mtime


M = "http://schemas.datacontract.org/2004/07/ThreatModeling.Model"
AB = "http://schemas.datacontract.org/2004/07/ThreatModeling.Model.Abstracts"
KB = "http://schemas.datacontract.org/2004/07/ThreatModeling.KnowledgeBase"
ARR = "http://schemas.microsoft.com/2003/10/Serialization/Arrays"
SER = "http://schemas.microsoft.com/2003/10/Serialization/"
XSI = "http://www.w3.org/2001/XMLSchema-instance"
XSD = "http://www.w3.org/2001/XMLSchema"
for prefix, uri in [
    ("", M),
    ("i", XSI),
    ("z", SER),
    ("a", ARR),
    ("b", KB),
    ("c", XSD),
    ("d", AB),
]:
    ET.register_namespace(prefix, uri)


def q(ns, name):
    return "{" + ns + "}" + name


def child(parent, name):
    return next(x for x in parent if x.tag.rsplit("}", 1)[-1] == name)


def settext(parent, name, value):
    child(parent, name).text = str(value)


def name_property(properties, display, value):
    a = ET.SubElement(
        properties, q(ARR, "anyType"), {q(XSI, "type"): "b:StringDisplayAttribute"}
    )
    ET.SubElement(a, q(KB, "DisplayName")).text = display
    ET.SubElement(a, q(KB, "Name"))
    ET.SubElement(a, q(KB, "Value"), {q(XSI, "type"): "c:string"}).text = value


def header_property(properties, label):
    a = ET.SubElement(
        properties, q(ARR, "anyType"), {q(XSI, "type"): "b:HeaderDisplayAttribute"}
    )
    ET.SubElement(a, q(KB, "DisplayName")).text = label
    ET.SubElement(a, q(KB, "Name"))
    ET.SubElement(a, q(KB, "Value"), {q(XSI, "nil"): "true"})


def list_property(properties, key, values, selected, static=False):
    kind = "StaticListDisplayAttribute" if static else "ListDisplayAttribute"
    a = ET.SubElement(properties, q(ARR, "anyType"), {q(XSI, "type"): "b:" + kind})
    ET.SubElement(a, q(KB, "DisplayName")).text = key
    ET.SubElement(a, q(KB, "Name")).text = str(
        uuid.uuid5(uuid.UUID("d46e9b05-7336-4a2a-9fe1-dd778c130f60"), "attribute:" + key)
    )
    v = ET.SubElement(a, q(KB, "Value"), {q(XSI, "type"): "a:ArrayOfstring"})
    for value in values:
        ET.SubElement(v, q(ARR, "string")).text = value
    ET.SubElement(a, q(KB, "SelectedIndex")).text = str(
        values.index(selected) if selected in values else 0
    )


def properties_for(row, instance, is_flow=False):
    props = ET.Element(q(AB, "Properties"))
    header_property(props, row["name"])
    name_property(props, "Name", str(instance.get("name") or row["name"])[:200])
    name_property(props, "Product", instance.get("attrs", {}).get("product", ""))
    if row["dfd_type"] == "TRUST BOUNDARY":
        return props
    if is_flow:
        name_property(props, "Dataflow Order", "0")
    header_property(props, "Predefined Static Attributes")
    for key, value in [
        ("Canonical stencil ID", row["stencil_id"]),
        ("KB source object IDs", "; ".join(row["source_objects"])),
    ]:
        list_property(props, key, [value], value, True)
    header_property(props, "Configurable Attributes")
    for key, domain in row["attributes"].items():
        choices = domain.split("|")
        if key in row.get("fixed", []):
            list_property(props, key, choices, choices[0], True)
        else:
            choices = ["Not Selected", *choices]
            list_property(
                props, key, choices, instance.get("attrs", {}).get(key) or "Not Selected"
            )
    return props


PROTOS = {
    x.attrib["kind"]: copy.deepcopy(x[0])
    for x in ET.parse(RESOURCES / "model_prototypes.xml").getroot()
}
GEOMETRY = {
    "PROCESS": "StencilEllipse",
    "DATA STORE": "StencilParallelLines",
    "EXTERNAL ENTITY": "StencilRectangle",
    "TRUST BOUNDARY": "BorderBoundary",
    "DATA FLOW": "Connector",
}


def safe_uuid(value):
    try:
        return str(uuid.UUID(str(value)))
    except (ValueError, TypeError, AttributeError):
        raise ValueError("Invalid instance ID")


def normalize_payload(payload):
    if not isinstance(payload, dict):
        raise ValueError("Expected a JSON model object")
    if isinstance(payload.get("nodes"), list) and isinstance(payload.get("edges"), list):
        return payload
    diagrams = payload.get("diagrams", {})
    if not all(key in diagrams for key in ("system", "function")):
        raise ValueError("Invalid model")
    system, functions = diagrams["system"], diagrams["function"]
    shift = (
        max(
            (float(n.get("y", 0)) + float(n.get("h", 92)) for n in system.get("nodes", [])),
            default=-180,
        )
        + 180
    )
    return {
        "schema": "sane-dfd-model/2",
        "templateVersion": CATALOG["version"],
        "name": payload.get("name", "Untitled DFD"),
        "nodes": [
            *system.get("nodes", []),
            *({**n, "y": float(n.get("y", 0)) + shift} for n in functions.get("nodes", [])),
        ],
        "edges": [*system.get("edges", []), *functions.get("edges", [])],
    }


def validate_diagram(diagram):
    nodes = diagram.get("nodes", [])
    edges = diagram.get("edges", [])
    if len(nodes) > 2000 or len(edges) > 4000:
        raise ValueError("Model exceeds the local editor limit")
    for item in [*nodes, *edges]:
        if not isinstance(item, dict) or not isinstance(item.get("attrs", {}), dict):
            raise ValueError("Invalid model element")
        if not isinstance(item.get("stencilId"), str):
            raise ValueError("Invalid stencil")
        if not isinstance(item.get("id"), str) or item["id"] != safe_uuid(item["id"]):
            raise ValueError("Expected a canonical UUID")
        if not isinstance(item.get("name", ""), str):
            raise ValueError("Expected a text label")
        product = item.get("attrs", {}).get("product", "")
        if not isinstance(product, str) or len(product) > CATALOG["common_attributes"]["product"]["maxLength"]:
            raise ValueError("Invalid product name")
    for label in [
        diagram.get("name", ""),
        *[item.get("name", "") for item in [*nodes, *edges]],
        *[item.get("attrs", {}).get("product", "") for item in [*nodes, *edges]],
    ]:
        if not isinstance(label, str) or any(
            ord(c) < 32
            and c not in "\t\n\r"
            or 0xD800 <= ord(c) <= 0xDFFF
            or ord(c) in (0xFFFE, 0xFFFF)
            for c in label
        ):
            raise ValueError("Invalid XML text in label")
    seen = set()
    node_rows = {}
    for n in nodes:
        ident = safe_uuid(n.get("id"))
        if ident in seen:
            raise ValueError("Duplicate node ID")
        seen.add(ident)
        row = STENCILS.get(n.get("stencilId"))
        if row is None or row["dfd_type"] == "DATA FLOW":
            raise ValueError("Invalid node stencil")
        node_rows[n["id"]] = row
        try:
            geometry = [float(n[key]) for key in ("x", "y", "w", "h")]
        except (KeyError, TypeError, ValueError):
            raise ValueError("Invalid node geometry")
        if not all(map(math.isfinite, geometry)) or geometry[2] <= 0 or geometry[3] <= 0:
            raise ValueError("Invalid node geometry")
        for key, value in n.get("attrs", {}).items():
            if key == "product":
                continue
            if key not in row["attributes"] or value not in row["attributes"][key].split("|"):
                raise ValueError("Invalid attribute value")
    rects = {n["id"]:tuple(float(n[k]) for k in ("x","y","w","h")) for n in nodes}
    def contains(box, obj):
        x,y,w,h = box
        a,b,c,d = obj
        return x <= a and y <= b and a+c <= x+w and b+d <= y+h
    for ident, (x,y,w,h) in rects.items():
        if node_rows[ident]["dfd_type"] != "TRUST BOUNDARY":
            continue
        box = rects[ident]
        for other, (a,b,c,d) in rects.items():
            if other == ident or a >= x+w or b >= y+h or a+c <= x or b+d <= y:
                continue
            nested = contains(box, rects[other])
            if node_rows[other]["dfd_type"] == "TRUST BOUNDARY":
                if nested == contains(rects[other], box):
                    raise ValueError("Separate or nest the trust boundaries.")
            elif not nested:
                raise ValueError("Move the entire element inside or outside its trust boundary.")
    node_ids = set(seen)
    for e in edges:
        ident = safe_uuid(e.get("id"))
        if ident in seen:
            raise ValueError("Duplicate edge ID")
        seen.add(ident)
        row = STENCILS.get(e.get("stencilId"))
        if row is None or row["dfd_type"] != "DATA FLOW":
            raise ValueError("Invalid flow stencil")
        if e.get("source") not in node_ids or e.get("target") not in node_ids:
            raise ValueError("Flow endpoint missing")
        if (
            e["source"] == e["target"]
            or node_rows[e["source"]]["dfd_type"] == "TRUST BOUNDARY"
            or node_rows[e["target"]]["dfd_type"] == "TRUST BOUNDARY"
        ):
            raise ValueError("Choose two distinct nodes. A boundary cannot be an endpoint.")
        if not any(node_rows[e[k]]["dfd_type"] == "PROCESS" for k in ("source", "target")):
            raise ValueError("Each flow needs a process endpoint")
        kinds = [node_rows[e[k]]["dfd_type"] for k in ("source","target")]
        if row.get("direction") == "storage":
            op = e.get("attrs",{}).get("operation")
            if not op:
                raise ValueError("Select a storage operation before export.")
            expected = ["DATA STORE","PROCESS"] if op in {"read","export","enumerate"} else ["PROCESS","DATA STORE"]
            if kinds != expected:
                raise ValueError("Storage direction does not agree with the operation.")
        elif "DATA STORE" in kinds:
            raise ValueError("Store endpoints require a store access flow.")
        for key, value in e.get("attrs", {}).items():
            if key == "product":
                continue
            if key not in row["attributes"] or value not in row["attributes"][key].split("|"):
                raise ValueError("Invalid flow attribute")


def attachment(source, target, shift_x=0, shift_y=0):
    ax = float(source.get("x", 100)) + float(source.get("w", 190)) / 2
    ay = float(source.get("y", 100)) + float(source.get("h", 92)) / 2
    bx = float(target.get("x", 100)) + float(target.get("w", 190)) / 2
    by = float(target.get("y", 100)) + float(target.get("h", 92)) / 2
    dx, dy = bx + shift_x - ax, by + shift_y - ay
    if not dx and not dy:
        return ax, ay
    rx = float(source.get("w", 190)) / 2
    ry = float(source.get("h", 92)) / 2
    if STENCILS[source["stencilId"]]["dfd_type"] == "PROCESS":
        factor = 1 / ((dx / rx) ** 2 + (dy / ry) ** 2) ** 0.5
    else:
        factor = min(rx / abs(dx) if dx else float("inf"), ry / abs(dy) if dy else float("inf"))
    return ax + dx * factor, ay + dy * factor


def build_tm7(payload):
    refresh_catalog()
    payload = normalize_payload(payload)
    validate_diagram(payload)
    model = ET.parse(RESOURCES / "model_skeleton.xml").getroot()
    standard = child(child(model, "KnowledgeBase"), "StandardElements")
    for entry in list(standard):
        if child(entry, "ParentId").text == CATALOG["generic_ids"]["TRUST BOUNDARY"]:
            standard.remove(entry)
    title = str(payload.get("name") or "Untitled DFD")[:120]
    fingerprint = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    settext(child(model, "MetaInformation"), "ThreatModelName", title)
    surfaces = child(model, "DrawingSurfaceList")
    surface = child(surfaces, "DrawingSurfaceModel")
    surface.set(q(SER, "Id"), "i1")
    settext(surface, "Guid", str(uuid.uuid5(uuid.NAMESPACE_URL, "space-tmt:" + fingerprint)))
    settext(surface, "Header", title)
    prop = child(surface, "Properties")
    for a in prop:
        try:
            if child(a, "DisplayName").text == "Name":
                child(a, "Value").text = title
        except StopIteration:
            pass
    borders = child(surface, "Borders")
    lines = child(surface, "Lines")
    nodes = {n["id"]: n for n in payload["nodes"]}
    # The skeleton also assigns serialization IDs outside the drawing surface.
    # Start after those IDs so larger models cannot reuse the KnowledgeBase ID.
    serial = max(
        int(ident[1:])
        for elem in model.iter()
        if (ident := elem.get(q(SER, "Id"), "")).startswith("i") and ident[1:].isdigit()
    )
    for n in payload["nodes"]:
        row = STENCILS[n["stencilId"]]
        if row["dfd_type"] == "TRUST BOUNDARY":
            row = GENERIC
        value = copy.deepcopy(PROTOS[GEOMETRY[row["dfd_type"]]])
        serial += 1
        value.set(q(SER, "Id"), "i" + str(serial))
        settext(value, "Guid", n["id"])
        settext(value, "GenericTypeId", CATALOG["generic_ids"][row["dfd_type"]])
        settext(value, "TypeId", TMT_IDS[row["stencil_id"]])
        old = child(value, "Properties")
        pos = list(value).index(old)
        value.remove(old)
        value.insert(pos, properties_for(row, n))
        for key, default in [("Left", 100), ("Top", 100), ("Width", 190), ("Height", 92)]:
            settext(
                value,
                key,
                round(
                    float(
                        n.get(
                            {"Left": "x", "Top": "y", "Width": "w", "Height": "h"}[key], default
                        )
                    )
                ),
            )
        wrap = ET.SubElement(borders, q(ARR, "KeyValueOfguidanyType"))
        ET.SubElement(wrap, q(ARR, "Key")).text = n["id"]
        wrap.append(value)
    pairs = {}
    for e in payload["edges"]:
        key = tuple(sorted((e["source"], e["target"])))
        pairs.setdefault(key, []).append(e["id"])
    for e in payload["edges"]:
        row = STENCILS[e["stencilId"]]
        value = copy.deepcopy(PROTOS["Connector"])
        serial += 1
        value.set(q(SER, "Id"), "i" + str(serial))
        settext(value, "Guid", e["id"])
        settext(value, "GenericTypeId", CATALOG["generic_ids"]["DATA FLOW"])
        settext(value, "TypeId", TMT_IDS[row["stencil_id"]])
        old = child(value, "Properties")
        pos = list(value).index(old)
        value.remove(old)
        value.insert(pos, properties_for(row, e, True))
        a, b = nodes[e["source"]], nodes[e["target"]]
        pair = tuple(sorted((e["source"], e["target"])))
        members = pairs[pair]
        offset = (members.index(e["id"]) - (len(members) - 1) / 2) * 48
        first, second = nodes[pair[0]], nodes[pair[1]]
        fx = float(first.get("x", 100)) + float(first.get("w", 190)) / 2
        fy = float(first.get("y", 100)) + float(first.get("h", 92)) / 2
        sx = float(second.get("x", 100)) + float(second.get("w", 190)) / 2
        sy = float(second.get("y", 100)) + float(second.get("h", 92)) / 2
        length = ((sx - fx) ** 2 + (sy - fy) ** 2) ** 0.5 or 1
        normal_x, normal_y = -(sy - fy) / length, (sx - fx) / length
        ax, ay = attachment(a, b, normal_x * offset, normal_y * offset)
        bx, by = attachment(b, a, normal_x * offset, normal_y * offset)
        handle_x = (ax + bx) / 2 + normal_x * offset * 1.4
        handle_y = (ay + by) / 2 + normal_y * offset * 1.4
        acx = float(a.get("x", 100)) + float(a.get("w", 190)) / 2
        acy = float(a.get("y", 100)) + float(a.get("h", 92)) / 2
        bcx = float(b.get("x", 100)) + float(b.get("w", 190)) / 2
        bcy = float(b.get("y", 100)) + float(b.get("h", 92)) / 2
        if abs(bcx - acx) >= abs(bcy - acy):
            source_port, target_port = ("East", "West") if bcx >= acx else ("West", "East")
        else:
            source_port, target_port = ("South", "North") if bcy >= acy else ("North", "South")
        for key, val in [
            ("SourceGuid", e["source"]),
            ("TargetGuid", e["target"]),
            ("SourceX", round(ax)),
            ("SourceY", round(ay)),
            ("TargetX", round(bx)),
            ("TargetY", round(by)),
            ("HandleX", round(handle_x)),
            ("HandleY", round(handle_y)),
            ("PortSource", source_port),
            ("PortTarget", target_port),
        ]:
            settext(value, key, val)
        wrap = ET.SubElement(lines, q(ARR, "KeyValueOfguidanyType"))
        ET.SubElement(wrap, q(ARR, "Key")).text = e["id"]
        wrap.append(value)
    model.set("xmlns:c", XSD)
    return ET.tostring(model, encoding="utf-8", xml_declaration=True)


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(HERE), **kwargs)

    extensions_map = {
        **SimpleHTTPRequestHandler.extensions_map,
        ".mjs": "text/javascript",
        ".js": "text/javascript",
        ".tb7": "application/octet-stream",
    }

    def list_directory(self, path):
        self.send_error(404)

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def lookup_cves(self):
        try:
            if self.headers.get_content_type() != "application/json":
                raise ValueError("Expected a JSON request.")
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 4096:
                raise ValueError("Invalid request size.")
            request = json.loads(self.rfile.read(size))
            if not isinstance(request, dict) or set(request) != {"product", "count"}:
                raise ValueError("Expected product and count.")
            result = nvd.search(request["product"], request["count"])
            status = 200
        except nvd.LookupFailure as error:
            status, result = error.status, {"error": str(error)}
        except (ValueError, RecursionError) as error:
            status, result = 400, {"error": str(error)}
        except (TypeError, KeyError, AttributeError):
            status, result = 502, {"error": "NVD returned an unexpected record. Try again."}
        body = json.dumps(result).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path == "/api/cves":
            self.lookup_cves()
            return
        if self.path != "/api/export/tm7":
            self.send_error(404)
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if size < 1 or size > 5_000_000:
                raise ValueError("Invalid request size")
            payload = json.loads(self.rfile.read(size))
            body = build_tm7(payload)
        except (
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            OverflowError,
            RecursionError,
            ET.ParseError,
        ) as exc:
            body = str(exc).encode("utf-8")
            self.send_response(400)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/xml; charset=utf-8")
        self.send_header("Content-Disposition", 'attachment; filename="SPACE_model.tm7"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    import argparse

    parser = argparse.ArgumentParser(description="Run the SPACE-TMT editor on localhost.")
    parser.add_argument("--port", type=int, default=8765, help="Local port (default 8765)")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Choose a port from 1 to 65535.")
    ThreadingHTTPServer.allow_reuse_address = False
    try:
        with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
            print(f"SPACE-TMT is ready at http://127.0.0.1:{args.port}/", flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
    except OSError as error:
        parser.exit(1, f"Could not start the local server: {error}. Try --port 8766.\n")


if __name__ == "__main__":
    main()
