"""Build the D3FEND artifact hierarchy and ATT&CK crosswalk (M3-3).

Run python scripts/m3_build_d3fend_attack_xlsx.py from the research directory.
The offline inputs under M0_inputs are the D3FEND ontology at commit 91629ab
(d3fend/d3fend-protege.ttl) and ATT&CK 20.1 datasets in attack/. The ontology
supplies the hierarchy and links. ATT&CK supplies names, domains and status
using the same rules as the SPARTA crosswalk.

In M3_crosswalk/d3fend_artifact_attack_mapping_v1.0.xlsx, "Artifact Hierarchy"
lists each artifact under d3f:Artifact once, with separate parent columns.
"ATT&CK-Artifact" lists one link per row.

Inspect rdfs:subClassOf restrictions of each ATT&CK class with :attack-id.
Keep owl:Restriction nodes with owl:onProperty P and owl:someValuesFrom A
where A is a subclass of d3f:Artifact. Mark direct restrictions as "Asserted".
Mark restrictions from ancestors as "Inherited" under OWL subclass semantics.
An ancestor can be a parent technique (T1195.001 under T1195) or a tactic
class. Only d3f:CredentialAccessTechnique supplies artifact restrictions among
the tactic classes in this snapshot. The collected ATT&CK STIX has no D3FEND
references, and the available D3FEND source is an ontology.

Use the shared "ATT&CK ID" column with dotted sub-technique IDs such as
T1234.001. The D3FEND artifact ID uses the form d3f:ConfigurationFile.
"""
import json, zipfile, pathlib
import rdflib
from rdflib.namespace import RDFS, OWL, RDF
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter

ROOT = pathlib.Path(__file__).resolve().parent.parent
IN = ROOT / "M0_inputs"
OUT = ROOT / "M3_crosswalk" / "d3fend_artifact_attack_mapping_v1.0.xlsx"
TTL = IN / "d3fend/d3fend-protege.ttl"
D = rdflib.Namespace("http://d3fend.mitre.org/ontologies/d3fend.owl#")
REVOKED_BY = {}  # ATT&CK 20.1 STIX maps revoked IDs to replacements via revoked-by.
ATTACK_ROOTS = {"ATTACKEnterpriseTechnique": "Enterprise", "ATTACKICSTechnique": "ICS", "ATTACKMobileTechnique": "Mobile"}


def local(u):
    return str(u).split("#")[-1]


def art_id(u):
    return "d3f:" + local(u)


def art_url(u):
    return "https://d3fend.mitre.org/dao/artifact/d3f:" + local(u)


def attack_url(tid):
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/")


def load_attack():
    """Return ATT&CK names, domains and status by ID using the SPARTA crosswalk rules."""
    def stix(p):
        if p.suffix == ".zip":
            z = zipfile.ZipFile(p); return json.loads(z.read(z.namelist()[0]))
        return json.loads(p.read_text(encoding="utf-8"))
    idx = {}
    for dom, p in [("Enterprise", IN / "attack/enterprise-attack-20.1.json.zip"),
                   ("ICS", IN / "attack/ics-attack-20.1.json"),
                   ("Mobile", IN / "attack/mobile-attack-20.1.json")]:
        objs = stix(p)["objects"]
        by = {}
        for o in objs:
            if o.get("type") != "attack-pattern":
                continue
            ext = next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
            if ext:
                by[o["id"]] = (ext, o)
        rev = {r["source_ref"]: r["target_ref"] for r in objs
               if r.get("type") == "relationship" and r.get("relationship_type") == "revoked-by"}
        for sid, (ext, o) in by.items():
            if o.get("revoked") and by.get(rev.get(sid)):
                REVOKED_BY[ext] = by[rev[sid]][0]
            if o.get("revoked"):
                tgt = by.get(rev.get(sid), (None,))[0]
                st = f"Revoked → {tgt}" if tgt else "Revoked"
            elif o.get("x_mitre_deprecated"):
                st = "Deprecated"
            else:
                st = "Valid"
            if ext not in idx or (idx[ext][2] != "Valid" and st == "Valid"):
                idx[ext] = (o["name"], dom, st)
    return idx


def descendants(g, root):
    seen, st = set(), [root]
    while st:
        x = st.pop()
        for s in g.subjects(RDFS.subClassOf, x):
            if isinstance(s, rdflib.URIRef) and s not in seen:
                seen.add(s); st.append(s)
    return seen


def extract(g):
    """Return artifacts, parents, technique metadata by URI, and mapped links."""
    arts = descendants(g, D.Artifact) | {D.Artifact}
    parents = {a: sorted((p for p in g.objects(a, RDFS.subClassOf) if p in arts), key=local) for a in arts}
    techs = {}
    for root, dom in ATTACK_ROOTS.items():
        for t in descendants(g, D[root]):
            aid = g.value(t, D["attack-id"])
            if aid is not None:
                techs[t] = (str(aid).strip(), str(g.value(t, RDFS.label) or ""), dom)

    def asserted(t):
        out = []
        for b in g.objects(t, RDFS.subClassOf):
            if (b, RDF.type, OWL.Restriction) in g:
                p, v = g.value(b, OWL.onProperty), g.value(b, OWL.someValuesFrom)
                if v in arts:
                    out.append((local(p), v))
        return out

    def tech_ancestors(t):  # Follow all named ancestors, including parent techniques and tactic classes.
        res, st = [], [t]
        while st:
            x = st.pop()
            for p in g.objects(x, RDFS.subClassOf):
                if isinstance(p, rdflib.URIRef) and p not in res:
                    res.append(p); st.append(p)
        return res

    def anc_name(a):
        return techs[a][0] if a in techs else "d3f:" + local(a)

    # Identify artifact instances such as owl:NamedIndividual records.
    inds = {}
    for s, o in g.subject_objects(RDF.type):
        if o in arts and s not in arts and isinstance(s, rdflib.URIRef):
            inds.setdefault(s, []).append(o)
    inds = {s: sorted(v, key=local) for s, v in inds.items()}
    # Collect rdfs:seeAlso and rdfs:isDefinedBy references from artifacts to ATT&CK.
    art_refs = {}
    for a in arts:
        for p in (RDFS.seeAlso, RDFS.isDefinedBy):
            for o in g.objects(a, p):
                ref = techs[o][0] if o in techs else (str(o) if "attack.mitre.org" in str(o) else None)
                if ref:
                    art_refs.setdefault(a, []).append((local(p) if "#" in str(p) else str(p).split("/")[-1], ref))
    links = []
    for t, (tid, _, _) in techs.items():
        seen = set()
        for prop, a in asserted(t):
            if (prop, a) not in seen:
                seen.add((prop, a)); links.append((tid, prop, a, "Asserted"))
        for anc in tech_ancestors(t):
            for prop, a in asserted(anc):
                if (prop, a) not in seen:
                    seen.add((prop, a)); links.append((tid, prop, a, f"Inherited from {anc_name(anc)}"))
    # Record references to ATT&CK techniques as rdfs:seeAlso links.
    import re as _re
    for a, refs in art_refs.items():
        for p, ref in refs:
            m = _re.search(r"(T\d{4}(?:[./]\d{3})?)/?$", ref)
            if m:
                tid = m.group(1).replace("/", ".")
                if not any(l[0] == tid and l[1] == "rdfs:" + p and l[2] == a for l in links):
                    links.append((tid, "rdfs:" + p, a, "Asserted on artifact"))
    return arts, parents, techs, links, inds, art_refs


def revoked_transfer(links, atk):
    """Follow revoked-by chains to a valid ATT&CK 20.1 replacement.
    Transfer only relation and artifact pairs missing from the replacement."""
    have = {(l[0], l[1], l[2]) for l in links}
    out = []
    for tid, prop, a, basis in links:
        if tid not in REVOKED_BY:
            continue
        new, hops = tid, 0
        while new in REVOKED_BY and hops < 10:
            new, hops = REVOKED_BY[new], hops + 1
        if atk.get(new, ("", "", ""))[2] == "Valid" and (new, prop, a) not in have:
            have.add((new, prop, a)); out.append((new, prop, a, f"Via ATT&CK revoked-by from {tid}"))
    return out


def style_header(ws, row, headers, F):
    thin = Side(style="thin", color="BFBFBF")
    for j, h in enumerate(headers, 1):
        c = ws.cell(row=row, column=j, value=h)
        c.font = Font(name=F, size=10, bold=True, color="FFFFFF")
        c.fill = PatternFill("solid", fgColor="1F3864")
        c.alignment = Alignment(vertical="center", wrap_text=True)
        c.border = Border(top=thin, bottom=thin, left=thin, right=thin)


def main():
    g = rdflib.Graph(); g.parse(TTL, format="turtle")
    atk = load_attack()
    arts, parents, techs, links, inds, art_refs = extract(g)
    links += revoked_transfer(links, atk)
    F = "Arial"
    body, link_font = Font(name=F, size=10), Font(name=F, size=10, color="0563C1", underline="single")
    thin = Side(style="thin", color="BFBFBF")
    src = "D3FEND ontology d3fend-protege.ttl (github.com/d3fend/d3fend-ontology, commit 91629ab, 2026-08-31)"

    wb = Workbook()
    # ---------------- Sheet 1: Artifact Hierarchy ----------------
    ws = wb.active; ws.title = "Artifact Hierarchy"
    ws["A1"] = "D3FEND Artifact Hierarchy v1.0"; ws["A1"].font = Font(name=F, size=13, bold=True)
    ws["A2"] = (f"Source: {src}. Hierarchy = rdfs:subClassOf under d3f:Artifact. Each artifact appears once, "
                "placed under its first parent (alphabetical); all parents are listed in 'Parent Artifact IDs'. "
                "Entry Type 'Individual' = a named instance of an artifact class (rdf:type), placed under its first type.")
    ws["A2"].font = Font(name=F, size=9, color="555555")
    children = {}
    for a, ps in parents.items():
        for p in ps:
            children.setdefault(p, []).append(a)
    for p in children:
        children[p].sort(key=lambda x: str(g.value(x, RDFS.label)).lower())
    order, placed = [], set()

    def dfs(a, depth, path):
        placed.add(a); order.append((a, depth, path))
        for c in children.get(a, []):
            if c not in placed and parents[c][0] == a:
                dfs(c, depth + 1, path + [a])
    dfs(D.Artifact, 0, [])
    H = 4
    hdr = ["Level", "Artifact (indented)", "D3FEND Artifact ID", "Artifact Name", "Entry Type", "Parent Artifact IDs",
           "Path from Root", "Definition", "D3FEND Link", "Mapped ATT&CK Techniques", "ATT&CK References in D3FEND"]
    style_header(ws, H, hdr, F)
    n_map = {}
    for tid, prop, a, basis in links:
        n_map.setdefault(a, set()).add(tid)
    # Place each individual directly below its first declared type.
    ind_under = {}
    for s, types in inds.items():
        ind_under.setdefault(types[0], []).append(s)
    entries = []
    for a, depth, path in order:
        entries.append((a, depth, path, "Class", parents[a]))
        for s in sorted(ind_under.get(a, []), key=local):
            entries.append((s, depth + 1, path + [a], "Individual", inds[s]))
    for i, (a, depth, path, etype, ps) in enumerate(entries):
        r = H + 1 + i
        name = str(g.value(a, RDFS.label) or local(a))
        refs = "; ".join(f"{p}: {ref}" for p, ref in art_refs.get(a, []))
        vals = [depth, name, art_id(a), name, etype, "; ".join(art_id(p) for p in ps),
                " > ".join([str(g.value(p, RDFS.label)) for p in path] + [name]),
                str(g.value(a, D.definition) or ""), art_url(a), len(n_map.get(a, ())), refs]
        for j, v in enumerate(vals, 1):
            c = ws.cell(row=r, column=j, value=v if v != "" else None)
            c.font = body; c.border = Border(bottom=thin); c.alignment = Alignment(vertical="top")
        ws.cell(row=r, column=2).alignment = Alignment(horizontal="left", indent=depth * 2, vertical="top")
        if etype == "Individual":
            ws.cell(row=r, column=2).font = Font(name=F, size=10, italic=True, color="595959")
        c = ws.cell(row=r, column=9); c.hyperlink = c.value; c.font = link_font
    for j, w in enumerate([7, 46, 36, 34, 11, 40, 70, 60, 58, 14, 44], 1):
        ws.column_dimensions[get_column_letter(j)].width = w
    ws.freeze_panes = ws.cell(row=H + 1, column=3)
    ws.auto_filter.ref = f"A{H}:K{H + len(entries)}"

    # ---------------- Sheet 2: ATT&CK-Artifact ----------------
    ws2 = wb.create_sheet("ATT&CK-Artifact")
    ws2["A1"] = "MITRE ATT&CK Techniques ↔ D3FEND Artifacts Mapping v1.0"; ws2["A1"].font = Font(name=F, size=13, bold=True)
    ws2["A2"] = (f"Source: {src}. A row = one OWL restriction 'ATT&CK technique ⊑ ∃relation.Artifact'. "
                 "Basis 'Inherited' = restriction stated on a superclass (parent ATT&CK technique or tactic class), valid by OWL subclass semantics. "
                 "Basis 'Asserted on artifact' = rdfs:seeAlso from the artifact to the technique. "
                 "Basis 'Via ATT&CK revoked-by' = link of a revoked ATT&CK ID carried to its official replacement ID (ATT&CK STIX revoked-by). "
                 "ATT&CK name/domain/status per ATT&CK STIX v20.1. Rows also list every valid ATT&CK v20.1 technique with no artifact link.")
    ws2["A2"].font = Font(name=F, size=9, color="555555")
    rows = []
    by_t = {}
    for tid, prop, a, basis in links:
        by_t.setdefault(tid, []).append((prop, a, basis))
    d3_ids = {v[0]: v for v in techs.values()}
    all_ids = set(d3_ids) | {k for k, v in atk.items() if v[2] == "Valid"}

    def sortkey(t):
        import re
        m = re.match(r"T(\d+)(?:\.(\d+))?", t)
        return (int(m.group(1)), int(m.group(2) or 0)) if m else (10**9, 0)
    for tid in sorted(all_ids, key=sortkey):
        name, dom, st = atk.get(tid, ("", d3_ids.get(tid, ("", "", ""))[2], "Not in ATT&CK 20.1"))
        base = [tid, name, dom, attack_url(tid), st]
        if tid not in d3_ids:
            rows.append(base + ["", "", "", "", "", "Not in D3FEND"]); continue
        ls = by_t.get(tid, [])
        if not ls:
            rows.append(base + ["", "", "", "", "", "Not mapped"]); continue
        ls.sort(key=lambda x: (x[2] != "Asserted", x[0], local(x[1])))
        for prop, a, basis in ls:
            rows.append(base + [prop, art_id(a), str(g.value(a, RDFS.label)), art_url(a), basis, "Mapped"])

    H2 = 8
    first, last = H2 + 1, H2 + len(rows)
    rid, rst = f"$A${first}:$A${last}", f"$K${first}:$K${last}"
    summ = [("ATT&CK techniques listed", f"=SUMPRODUCT(1/COUNTIF({rid},{rid}))"),
            ("With artifact mapping", f"=SUMPRODUCT(({rst}=\"Mapped\")/COUNTIF({rid},{rid}))"),
            ("In D3FEND, no artifact mapping", f"=COUNTIF({rst},\"Not mapped\")"),
            ("Not in D3FEND ontology", f"=COUNTIF({rst},\"Not in D3FEND\")"),
            ]
    for i, (k, f) in enumerate(summ):
        ws2.cell(row=3 + i, column=1, value=k).font = Font(name=F, size=10, bold=True)
        c = ws2.cell(row=3 + i, column=3, value=f); c.font = body; c.number_format = "#,##0"
    ws2.cell(row=3 + len(summ), column=1, value="Total mapping links").font = Font(name=F, size=10, bold=True)
    c = ws2.cell(row=3 + len(summ), column=3, value=f"=COUNTIF({rst},\"Mapped\")"); c.font = body; c.number_format = "#,##0"
    hdr2 = ["ATT&CK ID", "ATT&CK Name (v20.1)", "ATT&CK Domain", "ATT&CK Link", "ATT&CK v20.1 Status",
            "D3FEND Relation", "D3FEND Artifact ID", "D3FEND Artifact Name", "D3FEND Artifact Link", "Basis", "Mapping Status"]
    style_header(ws2, H2, hdr2, F)
    fill_none = PatternFill("solid", fgColor="FCE4D6"); fill_out = PatternFill("solid", fgColor="E7E6E6")
    for i, r in enumerate(rows):
        rr = first + i
        for j, v in enumerate(r, 1):
            c = ws2.cell(row=rr, column=j, value=v if v != "" else None)
            c.font = body; c.border = Border(bottom=thin); c.alignment = Alignment(vertical="top")
        for j in (4, 9):
            c = ws2.cell(row=rr, column=j)
            if c.value:
                c.hyperlink = c.value; c.font = link_font
        if r[10] in ("Not mapped", "Not in D3FEND"):
            for j in range(1, 12):
                ws2.cell(row=rr, column=j).fill = fill_none if r[10] == "Not mapped" else fill_out
    for j, w in enumerate([11, 40, 11, 44, 18, 14, 34, 32, 58, 20, 16], 1):
        ws2.column_dimensions[get_column_letter(j)].width = w
    ws2.freeze_panes = ws2.cell(row=first, column=2)
    ws2.auto_filter.ref = f"A{H2}:K{last}"
    OUT.parent.mkdir(exist_ok=True)
    wb.save(OUT)
    print(OUT, "artifact classes", len(order), "individuals", len(inds), "mapping rows", len(rows), "links", len(links))


if __name__ == "__main__":
    main()
