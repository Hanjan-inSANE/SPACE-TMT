"""Check Stage 3's embedded explorer data and two reciprocal browser links."""
from __future__ import annotations

import base64
import csv
import gzip
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
M3 = ROOT / "M3_elements"
PAGE = M3 / "kb_explorer.html"
html = PAGE.read_text(encoding="utf-8")
blob = re.search(r'<script id="data" type="application/octet-stream">([^<]+)</script>', html).group(1)
data = json.loads(gzip.decompress(base64.b64decode(blob)))
strings = data["s"]
kb = data["kb"]
entries = data["e"]
eid = lambda i: kb[entries[i][0]][0] + ":" + entries[i][1]
with (M3 / "link_stage3.tsv").open(encoding="utf-8", newline="") as handle:
    source = list(csv.DictReader(handle, delimiter="\t"))
embedded = [(row[0], eid(row[1]), eid(row[2]), strings[row[3]], strings[row[4]], strings[row[5]])
            for row in data["s3"]]
expected = [(row["link_id"], row["subject_id"], row["object_id"], row["predicate_label"],
             row["predicate_id"], row["ext_detail"]) for row in source]
if sorted(embedded) != sorted(expected):
    raise ValueError("embedded Stage 3 rows differ")
for row in data["s3"]:
    json.loads(strings[row[5]])
sample = [row for row in embedded if row[1:3] == ("A38:HW-S/GPS", "D3FEND:GNSSSignal")]
if len(sample) != 1 or 'data-src="s3"' not in html or "adj.s3" not in html:
    raise ValueError("sample Stage 3 link or toggle absent")
result = {"embedded_stage3_rows": len(embedded), "all_equal": True,
          "sample_link": "A38:HW-S/GPS → D3FEND:GNSSSignal", "browser_checked": False}
if "--browser" in sys.argv:
    from playwright.sync_api import sync_playwright
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page()
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(PAGE.resolve().as_uri())
        page.wait_for_function("window.__explorer !== undefined", timeout=120000)
        view = page.evaluate("""() => {
          const X=window.__explorer;
          const a=X.E.findIndex((_,i)=>X.eid(i)==='A38:HW-S/GPS');
          const b=X.E.findIndex((_,i)=>X.eid(i)==='D3FEND:GNSSSignal');
          X.setFocus(a);
          return {ab:X.linksOf(a).find(x=>x[0]==='D3FEND:GNSSSignal'),
                  ba:X.linksOf(b).find(x=>x[0]==='A38:HW-S/GPS'),
                  selected:X.conn().get(b)?.s3.length,
                  toggle:!!document.querySelector('[data-src="s3"]')};
        }""")
        browser.close()
    if errors or view["ab"] is None or view["ba"] is None or view["ab"][4] != 1 or view["ba"][4] != 1 or view["selected"] != 1 or not view["toggle"]:
        raise ValueError({"page_errors": errors, "view": view})
    result["browser_checked"] = True
(M3 / "action_target_explorer_audit.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
print(json.dumps(result))
