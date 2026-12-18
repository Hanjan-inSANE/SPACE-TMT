"""M3 검증: d3fend_artifact_attack_mapping_v1.0.xlsx 를 빌드 스크립트와 독립된 방법으로 다시 계산해 대조한다.

독립성: rdflib(RDF 파서)를 쓰지 않고 TTL 원문을 문자열·정규식으로 직접 읽는다.
확인 항목
  H1 아티팩트 집합: TTL에서 d3f:Artifact 하위로 계산한 집합 = 시트 'Artifact Hierarchy'의 ID 집합 (누락·추가 0)
  H2 각 아티팩트가 시트에 정확히 한 번
  H3 각 아티팩트의 상위 목록 = TTL의 rdfs:subClassOf 중 아티팩트인 것
  H4 Path의 마지막 바로 앞 = 첫 번째 상위 (계층 표시가 실제 상위와 일치)
  H5 아티팩트 인스턴스(클래스가 아닌 개체) 집합 = 시트의 Individual 행
  M1 연결 집합 (ATT&CK ID, 관계, 아티팩트, 근거) = 시트 'ATT&CK-Artifact'의 Mapped 행 (누락·추가 0)
     근거 = 직접 제약 / 상위 클래스 상속 / 아티팩트 쪽 seeAlso / ATT&CK revoked-by 대체 ID 이전
  M2 TTL에서 :attack-id 를 가진 ATT&CK 기법 전부가 시트에 있음
  M3 ATT&CK STIX 20.1의 유효 기법 전부가 시트에 있음
  M4 링크 형식 (ATT&CK / D3FEND)
  M5 아티팩트가 아닌 대상(전술 등)으로 가는 제약 수 — 제외된 것이 무엇인지 보고
사용법: python scripts/m3_verify_d3fend_attack.py   → 모든 항목 PASS면 종료 코드 0
"""
import re, sys, json, zipfile, pathlib, collections
from openpyxl import load_workbook

ROOT = pathlib.Path(__file__).resolve().parent.parent
TTL = (ROOT / "M0_inputs/d3fend/d3fend-protege.ttl").read_text(encoding="utf-8")
XLSX = ROOT / "M3_crosswalk/d3fend_artifact_attack_mapping_v1.0.xlsx"
NAME = r":([A-Za-z0-9_][A-Za-z0-9_.\-]*[A-Za-z0-9_\-])"

# ---- TTL 원문 파싱 (블록 = 빈 줄로 구분된 주어 단위) ----
sub = collections.defaultdict(set)       # child -> named parents
restr = collections.defaultdict(list)    # class -> [(prop, target)]
attack_id = {}
indiv_types = {}
seealso = collections.defaultdict(list)
for block in re.split(r"\n\s*\n", TTL):
    m = re.match(r"\s*" + NAME + r"\s+a\s+([^;]*?)\s;", block, re.S)  # 타입 목록에 owl:Class 가 있으면 클래스
    if not m:
        continue
    if "owl:Class" not in m.group(2):   # 클래스가 아닌 개체: 타입 목록 기록 (아티팩트 인스턴스 판정용)
        indiv_types[m.group(1)] = set(re.findall(NAME, m.group(2)))
        continue
    c = m.group(1)
    for sa in re.finditer(r"rdfs:(seeAlso|isDefinedBy)\s+([^;]*?)\s(?:;|\.\s*$)", block, re.S):
        for ref in re.findall(r"<(https://attack\.mitre\.org/[^>]+)>|" + NAME, sa.group(2)):
            seealso[c].append((sa.group(1), ref[0] or ref[1]))
    for mm in re.finditer(r"rdfs:subClassOf\s+(.*?)(?=\s;\s*\n\s{4}[:a-z]|\s\.\s*$)", block, re.S):
        body = mm.group(1)
        for r in re.finditer(r"\[\s*a owl:Restriction\s*;\s*owl:onProperty\s+" + NAME + r"\s*;\s*owl:someValuesFrom\s+" + NAME + r"\s*\]", body):
            restr[c].append((r.group(1), r.group(2)))
        flat = re.sub(r"\[.*?\]", "", body, flags=re.S)
        for p in re.findall(NAME, flat):
            sub[c].add(p)
    a = re.search(r':attack-id\s+"([^"]+)"', block)
    if a:
        attack_id[c] = a.group(1).strip()

children = collections.defaultdict(set)
for c, ps in sub.items():
    for p in ps:
        children[p].add(c)


def desc(root):
    seen, st = set(), [root]
    while st:
        x = st.pop()
        for c in children.get(x, ()):
            if c not in seen:
                seen.add(c); st.append(c)
    return seen


arts = desc("Artifact") | {"Artifact"}
techs = {c for r in ("ATTACKEnterpriseTechnique", "ATTACKICSTechnique", "ATTACKMobileTechnique") for c in desc(r) if c in attack_id}
exp = set()
for t in techs:
    own = {(p, v) for p, v in restr[t] if v in arts}
    for p, v in own:
        exp.add((attack_id[t], p, "d3f:" + v, "Asserted"))
    anc, st = [], [t]
    while st:
        x = st.pop()
        for p in sub[x]:
            if p not in anc:
                anc.append(p); st.append(p)
    done = set(own)
    for a in anc:
        for p, v in restr[a]:
            if v in arts and (p, v) not in done:
                done.add((p, v)); exp.add((attack_id[t], p, "d3f:" + v, "Inherited from " + (attack_id[a] if a in techs else "d3f:" + a)))
# 아티팩트 쪽 seeAlso → ATT&CK 기법
for a in arts:
    for p, ref in seealso[a]:
        tid = attack_id.get(ref) or (re.search(r"/techniques/(T\d{4}(?:/\d{3})?)/?$", ref) or [None, None])[1]
        if tid:
            exp.add((tid.replace("/", "."), "rdfs:" + p, "d3f:" + a, "Asserted on artifact"))
# 아티팩트 인스턴스
exp_inds = {"d3f:" + s for s, ty in indiv_types.items() if ty & arts and s not in arts}
nonart = collections.Counter(v for t in techs for p, v in restr[t] if v not in arts)

# ---- 엑셀 읽기 ----
wb = load_workbook(XLSX)
h = [r for r in wb["Artifact Hierarchy"].iter_rows(min_row=5, values_only=True) if r[2]]
m = [r for r in wb["ATT&CK-Artifact"].iter_rows(min_row=9, values_only=True) if r[0]]
res = {}
hc = [r for r in h if r[4] == "Class"]
ids = [r[2] for r in h]
res["H1 artifact class set equal"] = {r[2] for r in hc} == {"d3f:" + a for a in arts}
res["H2 each artifact once"] = len(ids) == len(set(ids))
res["H3 parents equal TTL"] = all(set((r[5] or "").split("; ")) - {""} == {"d3f:" + p for p in sub[r[2][4:]] if p in arts} for r in hc)
lab = {r[2]: r[3] for r in h}
res["H4 path parent = first parent"] = all((r[6].split(" > ")[-2] == lab[r[5].split("; ")[0]]) if r[5] else r[2] == "d3f:Artifact" for r in h)
res["M1 no duplicate link rows"] = len([r for r in m if r[10] == "Mapped"]) == len({(r[0], r[5], r[6]) for r in m if r[10] == "Mapped"})
sheet_ids = {r[0] for r in m}
res["M2 all D3FEND ATT&CK techniques present"] = {attack_id[t] for t in techs} <= sheet_ids


def valid_attack():
    out = set()
    for p in ["attack/enterprise-attack-20.1.json.zip", "attack/ics-attack-20.1.json", "attack/mobile-attack-20.1.json"]:
        p = ROOT / "M0_inputs" / p
        d = json.loads(zipfile.ZipFile(p).read(zipfile.ZipFile(p).namelist()[0])) if p.suffix == ".zip" else json.loads(p.read_text(encoding="utf-8"))
        for o in d["objects"]:
            if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
                out |= {r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"}
    return out


def revoked_and_valid():
    revby, valid = {}, set()
    for p in ["attack/enterprise-attack-20.1.json.zip", "attack/ics-attack-20.1.json", "attack/mobile-attack-20.1.json"]:
        p = ROOT / "M0_inputs" / p
        d = json.loads(zipfile.ZipFile(p).read(zipfile.ZipFile(p).namelist()[0])) if p.suffix == ".zip" else json.loads(p.read_text(encoding="utf-8"))
        ext = {o["id"]: next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
               for o in d["objects"] if o.get("type") == "attack-pattern"}
        for o in d["objects"]:
            if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
                valid.add(ext[o["id"]])
            if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by" and ext.get(o["source_ref"]) and ext.get(o["target_ref"]):
                revby[ext[o["source_ref"]]] = ext[o["target_ref"]]
    return revby, valid


revby, valid20 = revoked_and_valid()
base = set(exp)
have = {(e[0], e[1], e[2]) for e in base}
for tid, p, a, b in sorted(base):
    if tid in revby:
        n, k = tid, 0
        while n in revby and k < 10:
            n, k = revby[n], k + 1
        if n in valid20 and (n, p, a) not in have:
            have.add((n, p, a)); exp.add((n, p, a, "Via ATT&CK revoked-by from " + tid))
got = {(r[0], r[5], r[6], r[9]) for r in m if r[10] == "Mapped"}
res["M1 link set equal (incl. seeAlso, revoked-by)"] = got == exp
res["H5 individuals equal"] = {r[2] for r in h if r[4] == "Individual"} == exp_inds
res["M3 all valid ATT&CK 20.1 techniques present"] = valid_attack() <= sheet_ids
res["M4 link formats"] = all(r[3] == "https://attack.mitre.org/techniques/" + r[0].replace(".", "/") for r in m) and \
    all(r[8] == "https://d3fend.mitre.org/dao/artifact/" + r[6] for r in m if r[6]) and \
    all(r[8] == "https://d3fend.mitre.org/dao/artifact/" + r[2] for r in h)
for k, v in res.items():
    print("PASS" if v else "FAIL", k)
if not res["M1 link set equal (incl. seeAlso, revoked-by)"]:
    print("  missing:", sorted(exp - got)[:10]); print("  extra:", sorted(got - exp)[:10])
bc = collections.Counter(e[3].split(" from ")[0] for e in exp)
print(f"INFO techniques={len(techs)} artifact classes={len(arts)} individuals={len(exp_inds)} expected links={len(exp)} {dict(bc)}")
print("INFO M5 excluded restrictions to non-artifact targets:", sum(nonart.values()), dict(nonart.most_common(8)))
sys.exit(0 if all(res.values()) else 1)
