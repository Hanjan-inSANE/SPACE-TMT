"""Regression checks for invalid DFD relationships in MS-TMT export."""

import copy
import uuid

from server import validate_diagram


def node(stencil, x):
    return {
        "id": str(uuid.uuid4()),
        "stencilId": stencil,
        "name": stencil,
        "x": x,
        "y": 40,
        "w": 190,
        "h": 92,
        "attrs": {},
    }


source = node("P.vehicle", 40)
target = node("P.propulsion", 360)
boundary = node("B.trust_domain", 280)
boundary.update(y=10,w=320,h=180)
flow = {
    "id": str(uuid.uuid4()),
    "stencilId": "F.exchange",
    "name": "Bus",
    "source": source["id"],
    "target": target["id"],
    "attrs": {},
}
valid = {"nodes": [source, target, boundary], "edges": [flow]}
validate_diagram(valid)


def rejected(model):
    try:
        validate_diagram(model)
    except ValueError:
        return
    raise AssertionError("invalid model was accepted")


bad = copy.deepcopy(valid)
bad["edges"][0]["source"] = boundary["id"]
rejected(bad)
bad = copy.deepcopy(valid)
bad["edges"][0]["target"] = source["id"]
rejected(bad)
bad = copy.deepcopy(valid)
bad["nodes"][0]["w"] = 0
rejected(bad)
bad=copy.deepcopy(valid)
bad["nodes"][-1]["w"]=190
rejected(bad)
bad=copy.deepcopy(valid)
bad["nodes"].append({**boundary,"id":str(uuid.uuid4())})
rejected(bad)
bad=copy.deepcopy(valid)
bad["nodes"][1]["stencilId"]="S.data_storage"
rejected(bad)
bad["edges"][0].update(stencilId="F.exchange.store_access",attrs={"operation":"read"})
rejected(bad)
bad["edges"][0]["attrs"]["operation"]="write"
validate_diagram(bad)
print("model relationship validation passed")
