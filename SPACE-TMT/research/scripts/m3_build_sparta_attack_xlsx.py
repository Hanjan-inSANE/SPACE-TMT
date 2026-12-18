"""Build the SPARTA technique and sub-technique crosswalk to MITRE ATT&CK (M3-2).

Run python scripts/m3_build_sparta_attack_xlsx.py from the research directory.
The ten-column workbook M3_crosswalk/sparta_attack_mapping_v1.0.xlsx contains
one sheet. The layout adopted on 2026-11-24 omits the classification and parent
technique columns.

This offline build reads M0_inputs/sparta/sparta_related_v4.0.1.json.gz,
collected by scripts/m3_sparta_related_scrape.js. Each mapping follows a link
in the "Related MITRE ATT&CK TTPs" section of a SPARTA technique page. The
SPARTA STIX snapshot checked on 2026-11-24 did not contain these references.
Enterprise, ICS and Mobile ATT&CK 20.1 files under M0_inputs/attack supply
the technique names, domains and status.
"""
import gzip, json, zipfile, pathlib, re
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter

ROOT = pathlib.Path(__file__).resolve().parent.parent
IN = ROOT / "M0_inputs"
OUT = ROOT / "M3_crosswalk" / "sparta_attack_mapping_v1.0.xlsx"
SEC = "Related MITRE ATT&CK TTPs"
TACTIC_ORDER = ["REC", "RD", "IA", "EX", "PER", "DE", "LM", "EXF", "IMP"]


def load_attack():
    """Map ATT&CK 20.1 Enterprise, ICS and Mobile IDs to their names, domains and status."""
    def stix(p):
        if p.suffix == ".zip":
            z = zipfile.ZipFile(p); return json.loads(z.read(z.namelist()[0]))
        return json.loads(p.read_text(encoding="utf-8"))
    idx = {}
    for dom, p in [("Enterprise", IN / "attack/enterprise-attack-20.1.json.zip"),
                   ("ICS", IN / "attack/ics-attack-20.1.json"),
                   ("Mobile", IN / "attack/mobile-attack-20.1.json")]:
        objs = stix(p)["objects"]
        by_stix = {}
        for o in objs:
            if o.get("type") != "attack-pattern":
                continue
            ext = next((r["external_id"] for r in o.get("external_references", [])
                        if r.get("source_name") == "mitre-attack"), None)
            if ext:
                by_stix[o["id"]] = (ext, o)
        revoked_by = {r["source_ref"]: r["target_ref"] for r in objs
                      if r.get("type") == "relationship" and r.get("relationship_type") == "revoked-by"}
        for sid, (ext, o) in by_stix.items():
            if o.get("revoked"):
                tgt = by_stix.get(revoked_by.get(sid), (None,))[0]
                status = f"Revoked → {tgt}" if tgt else "Revoked"
            elif o.get("x_mitre_deprecated"):
                status = "Deprecated"
            else:
                status = "Valid"
            # Prefer an active entry when more than one domain lists the ID.
            if ext not in idx or (idx[ext][2] != "Valid" and status == "Valid"):
                idx[ext] = (o["name"], dom, status)
    return idx


def attack_url(tid):
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/")


def main():
    data = json.loads(gzip.decompress((IN / "sparta/sparta_related_v4.0.1.json.gz").read_bytes()))
    atk = load_attack()
    techs = [t for t in data["techniques"] if re.match(r"^(REC|RD|IA|EX|PER|DE|LM|EXF|IMP)-\d{4}", t["id"])]
    techs.sort(key=lambda t: (TACTIC_ORDER.index(t["id"].split("-")[0]), t["id"]))

    rows = []
    for t in techs:
        sid = t["id"]
        base = [t["tactic"], sid, t["name"], t["url"]]
        if SEC not in t["sections"]:
            rows.append(base + ["", "", "", "", "", "No ATT&CK section on page"])
            continue
        links = t["sections"][SEC]
        if not links:
            rows.append(base + ["", "", "", "", "", "Not mapped"])
            continue
        for l in links:
            tid = l["id"]
            name, dom, st = atk.get(tid, ("", "", "Not in ATT&CK 20.1"))
            rows.append(base + [tid, name, dom, l["href"] or attack_url(tid), st, "Mapped"])

    wb = Workbook(); ws = wb.active; ws.title = "SPARTA-ATT&CK"
    F = "Arial"
    title = Font(name=F, size=13, bold=True)
    small = Font(name=F, size=9, color="555555")
    hdr = Font(name=F, size=10, bold=True, color="FFFFFF")
    body = Font(name=F, size=10)
    link = Font(name=F, size=10, color="0563C1", underline="single")
    fill_hdr = PatternFill("solid", fgColor="1F3864")
    fill_none = PatternFill("solid", fgColor="FCE4D6")
    fill_nosec = PatternFill("solid", fgColor="E7E6E6")
    thin = Side(style="thin", color="BFBFBF")

    ws["A1"] = "SPARTA Techniques & Sub-techniques → MITRE ATT&CK Mapping v1.0"; ws["A1"].font = title
    ws["A2"] = (f"Source: 'Related MITRE ATT&CK TTPs' section of each SPARTA v4.0.1 technique page (retrieved {data['retrieved_utc'][:10]}). "
                "ATT&CK name, domain and status per ATT&CK STIX v20.1. One row per mapped ATT&CK technique.")
    ws["A2"].font = small

    # Count distinct technique IDs in the summary formulas.
    H = 8  # Header row
    first, last = H + 1, H + len(rows)
    rid = f"$B${first}:$B${last}"; rst = f"$J${first}:$J${last}"
    summary = [
        ("SPARTA techniques + sub-techniques", f"=SUMPRODUCT(1/COUNTIF({rid},{rid}))"),
        ("With ATT&CK mapping", f"=SUMPRODUCT(({rst}=\"Mapped\")/COUNTIF({rid},{rid}))"),
        ("Without ATT&CK mapping", f"=COUNTIF({rst},\"Not mapped\")+COUNTIF({rst},\"No ATT&CK section on page\")"),
        ("Total mapping links", f"=COUNTIF({rst},\"Mapped\")"),
    ]
    for i, (k, f) in enumerate(summary):
        c = ws.cell(row=3 + i, column=1, value=k); c.font = Font(name=F, size=10, bold=True)
        v = ws.cell(row=3 + i, column=3, value=f); v.font = body; v.number_format = "#,##0"

    headers = ["SPARTA Tactic", "SPARTA ID", "SPARTA Name", "SPARTA Link",
               "ATT&CK ID", "ATT&CK Name (v20.1)", "ATT&CK Domain", "ATT&CK Link", "ATT&CK v20.1 Status", "Mapping Status"]
    for j, h in enumerate(headers, 1):
        c = ws.cell(row=H, column=j, value=h)
        c.font = hdr; c.fill = fill_hdr; c.alignment = Alignment(vertical="center", wrap_text=True)
        c.border = Border(top=thin, bottom=thin, left=thin, right=thin)

    for i, r in enumerate(rows):
        rr = first + i
        for j, v in enumerate(r, 1):
            c = ws.cell(row=rr, column=j, value=v if v != "" else None)
            c.font = body; c.border = Border(bottom=thin)
            c.alignment = Alignment(vertical="top", wrap_text=(j in (3, 6)))
        for j in (4, 8):
            c = ws.cell(row=rr, column=j)
            if c.value:
                c.hyperlink = c.value; c.font = link
        if r[9] == "Not mapped":
            for j in range(1, 11): ws.cell(row=rr, column=j).fill = fill_none
        elif r[9] == "No ATT&CK section on page":
            for j in range(1, 11): ws.cell(row=rr, column=j).fill = fill_nosec

    widths = [16, 13, 38, 44, 11, 34, 12.5, 44, 20, 22]
    for j, w in enumerate(widths, 1):
        ws.column_dimensions[get_column_letter(j)].width = w
    ws.freeze_panes = ws.cell(row=first, column=3)
    ws.auto_filter.ref = f"A{H}:J{last}"
    ws.sheet_view.zoomScale = 90
    OUT.parent.mkdir(exist_ok=True)
    wb.save(OUT)
    print(OUT, len(rows), "rows")


if __name__ == "__main__":
    main()
