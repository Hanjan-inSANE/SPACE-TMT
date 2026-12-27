"""Give every direct KB relation one typed meaning (Algorithm 1, lines 1-7).

The normalized tables store most cross-references as rdfs:seeAlso. This step restores the
meaning from the publisher's own wording. Where the publisher only says "related", the
meaning follows from the types of the two objects. The basis is recorded for each relation:

  stated   the publisher's wording gives the relation
  typed    the publisher only relates the objects; their types give the relation
  matched  the research matched the two objects by name or definition

Hierarchy, membership and replacement relations inside a KB are read from the packaged
publisher files. An unknown relation family stops the build.
"""
from pathlib import Path
import collections, csv, gzip, io, json, re, sys, zipfile
import xml.etree.ElementTree as ET
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SRC = ROOT/'M0_inputs'
csv.field_size_limit(10**9)

# Relation -> allowed (subject type, object type). None accepts any pair of equal types.
ANY = None
SIGNATURE = {
    'targets': {('TTP', 'asset')},
    'exploits': {('TTP', 'vulnerability')},
    'mitigates': {('mitigation', 'TTP')},
    'detects': {('mitigation', 'TTP')},
    'protects': {('mitigation', 'asset')},
    'observes': {('mitigation', 'asset')},
    'addresses': {('mitigation', 'vulnerability')},
    'affects': {('vulnerability', 'asset')},
    'uses': {('threat actor', 'TTP'), ('TTP', 'TTP')},
    'attributed to': {('TTP', 'threat actor')},
    'operates on': {('threat actor', 'asset')},
    'corresponds to': ANY,
    'example of': {('vulnerability', 'vulnerability')},
    'part of': ANY,
    'replaced by': ANY,
    'precedes': ANY,
    'associated with': ANY,
    'interacts with': {('asset', 'asset'), ('asset', 'mitigation'), ('TTP', 'mitigation')},
}
# D3FEND places its Attacker class under the general Agent class.
MIXED = {('part of', ('threat actor', 'asset'))}
# The meaning that the two types give when the publisher only says "related".
BY_TYPE = {
    ('TTP', 'asset'): 'targets', ('TTP', 'vulnerability'): 'exploits',
    ('mitigation', 'TTP'): 'mitigates', ('mitigation', 'asset'): 'protects',
    ('mitigation', 'vulnerability'): 'addresses', ('vulnerability', 'asset'): 'affects',
    ('threat actor', 'TTP'): 'uses',
}
def fam(text, relation, basis, flip=False):
    return {f: (relation, basis, flip) for f in text.split()}
# flip: the published subject and object are exchanged to keep one direction per relation.
FAMILY = {
    # Techniques and their targets
    **fam('E044 U06 E071 E072 E103 S3', 'targets', 'stated'),
    **fam('U01', 'targets', 'typed'),
    **fam('E173 E190 E109', 'targets', 'typed', True),
    # Weaknesses and vulnerabilities
    **fam('E154 U04 E004 E003', 'exploits', 'typed'),
    **fam('E159 E150 E198 E199', 'exploits', 'typed', True),
    **fam('E171', 'exploits', 'stated', True),
    **fam('E161', 'example of', 'stated', True),
    **fam('E152 E151', 'corresponds to', 'typed'),
    **fam('E075', 'affects', 'stated'),
    **fam('E206', 'affects', 'typed'),
    **fam('E148 E177', 'affects', 'typed', True),
    # Safeguards
    **fam('E032 E157 E144 E170 E185 U02 E013', 'mitigates', 'stated'),
    **fam('E011 E041', 'detects', 'stated'),
    **fam('E012 E182 E183 E187 E191 E194 E113 U05 U07 E097', 'mitigates', 'typed'),
    **fam('E026', 'mitigates', 'typed', True),
    **fam('E073 E074', 'interacts with', 'stated'),
    **fam('E043', 'observes', 'stated'),
    **fam('E099 E098 E082 E083 U03', 'protects', 'stated'),
    **fam('E019 E020 E193', 'protects', 'typed'),
    **fam('E174 E175 E176 E111 E107', 'protects', 'typed', True),
    **fam('E162 E205', 'addresses', 'typed', True),
    **fam('E114 E203', 'addresses', 'typed'),
    # Users of techniques
    **fam('E033 E034 E035 E036 E037', 'uses', 'stated'),
    **fam('E038', 'attributed to', 'stated'),
    **fam('E077', 'operates on', 'stated'),
    # Same kind of object in two KBs
    **fam('E001 E002 E005 E006 E025 E045 E155 E195 E018 E022 E014 E015 E016 E017 E023 E024 '
          'E027 E178 E179 E184 E192 E196 E197 E153 E200 E202 E204 E048 E201 E108 E046 E047',
          'corresponds to', 'typed'),
    **fam('E180', 'part of', 'stated'),
    # Same KB
    **fam('E010 E104 E110 E105', 'associated with', 'typed'),
    **fam('E158', 'precedes', 'stated'),
    **fam('E030 E040', 'replaced by', 'stated'),
    **fam('E079 E078 E085 E086 E080 E081 E053 E087', 'interacts with', 'stated'),
    **fam('E088', 'precedes', 'stated'),
}
def meaning(family, predicate, label, a, b, same_kb):
    """Return (relation, basis, flip) for one published relation."""
    if family in ('E164', 'E167'):
        # CWE taxonomy mappings lead to another weakness list or to a coding practice.
        return ('corresponds to', 'typed', False) if b == 'vulnerability' else ('addresses', 'typed', True)
    if family == 'E019' and b == 'mitigation':
        return 'corresponds to', 'typed', False
    if family == 'E158' and label == 'peer of':
        return 'associated with', 'stated', False
    if family == 'E088' and label == 'preceded-by':
        return 'precedes', 'stated', True
    if family == 'E077' and a == 'asset':
        return 'interacts with', 'stated', False
    if family in ('S1', 'S2'):
        if a == b:
            return 'corresponds to', 'matched', False
        if (a, b) in BY_TYPE:
            return BY_TYPE[a, b], 'matched', False
        return BY_TYPE[b, a], 'matched', True
    if family not in FAMILY:
        raise ValueError(f'No meaning is defined for {family} {predicate} {label!r} ({a}, {b})')
    return FAMILY[family]


def table(name):
    path = ROOT/'M3_elements'/name
    raw = path.open('rb') if path.exists() else gzip.open(str(path)+'.gz')
    with io.TextIOWrapper(raw, encoding='utf-8-sig', newline='') as f:
        yield from csv.DictReader(f, delimiter='\t')


def bundle(name):
    path = SRC/name
    if name.endswith('.zip'):
        with zipfile.ZipFile(path) as z:
            return json.loads(z.read(z.namelist()[0]))['objects']
    return json.loads(path.read_bytes())['objects']


def internal(E):
    """Relations inside one KB: hierarchy, membership, replacement and EMB3D safeguards."""
    found = []
    def add(a, relation, b, where, basis='stated'):
        if a in E and b in E and a != b:
            found.append((a, relation, b, where, basis))
    # ATT&CK, CAPEC, EMB3D, SPACE-SHIELD, ESTM and SPARTA publish STIX.
    codes = {'mitre-attack', 'mitre-ics-attack', 'mitre-mobile-attack', 'capec', 'mitre-emb3d', 'emb3d',
             'SPACE-SHIELD', 'sparta', 'esa'}
    files = [('ATTACK', 'attack/enterprise-attack-20.1.json.zip'), ('ATTACK', 'attack/ics-attack-20.1.json'),
             ('ATTACK', 'attack/mobile-attack-20.1.json'), ('CAPEC', 'capec/stix-capec.json'),
             ('EMB3D', 'emb3d/emb3d-stix-2.0.1.json'), ('SPACESHIELD', 'spaceshield/space-attack.json'),
             ('ESTM', 'estm/ESTM-Stix-2.1attack-patterns_full.zip'), ('SPARTA', 'sparta/sparta_data_v4.0.1.json')]
    seen = collections.Counter()
    for kb, name in files:
        objects = bundle(name)
        ids, tactic = {}, {}
        for x in objects:
            options = [x.get('x_mitre_id'), x.get('x_mitre_emb3d_property_id'), x.get('x_mitre_emb3d_threat_id'),
                       x.get('x_mitre_emb3d_mitigation_id')]
            options += [r.get('external_id') for r in x.get('external_references', [])]
            hit = next((f'{kb}:{o}' for o in options if o and f'{kb}:{o}' in E), None)
            if f"{kb}:{x['id']}" in E:
                hit = f"{kb}:{x['id']}"
            if hit:
                ids[x['id']] = hit
                if x['type'] == 'x-mitre-tactic':
                    tactic[x.get('x_mitre_shortname', '')] = hit
        for e in E.values():
            if e['kb'] == kb and e['item_kind'].endswith('_tactic'):
                label = re.sub(r'\s*\[.*', '', e['name']).strip().casefold()
                tactic.setdefault(label.replace(' ', '-'), e['element_id'])
                tactic.setdefault(e['name'].strip().casefold(), e['element_id'])
        for x in objects:
            here = f"{name}#{x['id']}"
            if x['type'] == 'relationship':
                if x.get('revoked') or x.get('x_mitre_deprecated'):
                    continue
                a, b = ids.get(x['source_ref']), ids.get(x['target_ref'])
                kind = {'subtechnique-of': 'part of', 'subproperty-of': 'part of', 'revoked-by': 'replaced by'}.get(x['relationship_type'])
                if x['relationship_type'] == 'mitigates' and a and b:
                    kind = 'addresses' if E[b]['type'] == 'vulnerability' else 'mitigates'
                if kind:
                    add(a, kind, b, here)
            me = ids.get(x['id'])
            if not me:
                continue
            seen[kb] += 1
            for phase in x.get('kill_chain_phases', []):
                key = phase['phase_name'].strip().casefold()
                add(me, 'part of', tactic.get(key) or tactic.get(re.sub(r'\s*\[.*', '', key).strip().replace(' ', '-')), here+'/kill_chain_phases')
            for r in x.get('x_mitre_analytic_refs', []):
                add(ids.get(r), 'part of', me, here+'/x_mitre_analytic_refs')
            if x.get('x_mitre_data_source_ref'):
                add(me, 'part of', ids.get(x['x_mitre_data_source_ref']), here+'/x_mitre_data_source_ref')
            for r in x.get('x_capec_child_of_refs', []):
                add(me, 'part of', ids.get(r), here+'/x_capec_child_of_refs')
    # Identifier structure of publishers that number children under their parent.
    for i, e in E.items():
        local = i.split(':', 1)[1]
        parent = None
        if e['item_kind'] in ('atk_tech', 'sparta_tech', 'ss_tech') and '.' in local:
            parent = local.rsplit('.', 1)[0]
        elif e['item_kind'] == 'nist53' and '(' in local and not local.startswith('('):
            parent = local.split('(', 1)[0].strip()
        elif e['item_kind'] == 'sparta_subsys' and '_' in local:
            parent = local.rsplit('_', 1)[0]
        elif e['item_kind'] == 'iec62443':
            parent = re.sub(r'\s*(RE\s*\(?\d.*|BR)$', '', local) if re.search(r'(RE\s*\(?\d|BR$)', local) else None
        if parent:
            add(i, 'part of', i.split(':', 1)[0]+':'+parent, 'identifier')
        for g in e.get('groups', []):
            add(i, 'part of', g, 'VTR-2026-00702 Attachment 1, App C Table 3')
        for g in e.get('areas', []):
            add(i, 'part of', g, 'VTR-2026-00702 Attachment 1, App C Table 3')
        if e.get('replaced_by'):
            add(i, 'replaced by', e['replaced_by'], 'element.tsv replaced_by')
        if e['status'] in ('deprecated', 'obsolete', 'revoked'):
            # Publishers name the replacement in the text of a withdrawn entry.
            pattern = {'CAPEC': r'CAPEC-\d+', 'CWE': r'CWE-\d+', 'ATTACK': r'\b[TMS]\d{4}(?:\.\d{3})?\b'}.get(e['kb'])
            for ref in sorted(set(re.findall(pattern, e['definition']))) if pattern else []:
                other = e['kb']+':'+ref
                if other in E and E[other]['type'] == e['type']:
                    add(i, 'replaced by', other, 'definition of the withdrawn entry')
                elif other in E and (e['type'], E[other]['type']) == ('mitigation', 'TTP'):
                    add(i, 'mitigates', other, 'definition of the withdrawn entry', 'matched')
        if e['item_kind'] == 'atk_mit' and e['name'].endswith(' Mitigation'):
            base = e['name'][:-len(' Mitigation')].strip().casefold()
            for t in NAMES[e['kb'], 'TTP'].get(base, []):
                add(i, 'mitigates', t, 'name of the mitigation', 'matched')
    # CWE: weakness hierarchy, category and view membership.
    with zipfile.ZipFile(SRC/'cwe/cwec_latest.xml.zip') as z:
        for _, x in ET.iterparse(z.open(z.namelist()[0])):
            kind = x.tag.split('}')[-1]
            # CWE 5.0 names its categories "Grouping". Earlier releases used "Category".
            if kind not in ('Weakness', 'Category', 'Grouping', 'View') or not x.get('ID'):
                continue
            me = 'CWE:CWE-'+x.get('ID')
            for n in x.iter():
                k = n.tag.split('}')[-1]
                if k == 'Related_Weakness':
                    other, nature = 'CWE:CWE-'+n.get('CWE_ID'), n.get('Nature')
                    add(me, {'ChildOf': 'part of', 'CanPrecede': 'precedes'}.get(nature, 'associated with'), other, me+'/Related_Weaknesses/'+nature)
                elif k == 'Has_Member':
                    add('CWE:CWE-'+n.get('CWE_ID'), 'part of', me, me+'/Has_Member')
            x.clear()
    # D3FEND: technique hierarchy, tactic, knowledge-base references and typed individuals.
    ttl = (SRC/'d3fend/d3fend-protege.ttl').read_text(encoding='utf8')
    for local, body in re.findall(r'^:([\w.-]+) a (.*?)(?= \.\r?$)', ttl, re.M | re.S):
        me = 'D3FEND:'+local
        if me not in E:
            continue
        head, _, tail = body.partition(';')
        for t in re.findall(r'(?:^|,\s*):([\w.-]+)', head):
            add(me, 'part of', 'D3FEND:'+t, 'd3fend-protege.ttl rdf:type')
        block = re.search(r'rdfs:subClassOf (.*?)(?: ;\s*\r?$|\Z)', tail, re.M | re.S)
        if block:
            for t in re.findall(r'(?:^|,\s*):([\w.-]+)', re.sub(r'\[.*?\]', '', block[1], flags=re.S)):
                add(me, 'part of', 'D3FEND:'+t, 'd3fend-protege.ttl rdfs:subClassOf')
        for t in re.findall(r'owl:onProperty :enables ;\s*owl:someValuesFrom :([\w.-]+)', tail):
            add(me, 'part of', 'D3FEND:'+t, 'd3fend-protege.ttl :enables')
        for prop, listed in re.findall(r':(kb-reference|kb-reference-of|enables) ((?::[\w.-]+,?\s*)+)', tail):
            for t in re.findall(r':([\w.-]+)', listed):
                add(*((me, 'part of', 'D3FEND:'+t) if prop != 'kb-reference' else ('D3FEND:'+t, 'part of', me)), 'd3fend-protege.ttl :'+prop)
    return found


def withdrawn(data):
    """Packaged rows and parents that a KB update removed or replaced, compared with the frozen snapshot."""
    frozen = json.loads((ROOT/'outputs/kb_rebuild/current/input.json').read_bytes())
    now = {tuple(e[:2]): list(e) for e in data['edges']}
    rows = {e[1] for e in frozen['edges'] if now.get(tuple(e[:2])) != list(e)}
    return rows, set(map(tuple, frozen['parents']))-set(map(tuple, data['parents']))


def build(data):
    E = data['objects']
    stale, orphaned = withdrawn(data)
    global NAMES
    NAMES = collections.defaultdict(lambda: collections.defaultdict(list))
    for i, e in E.items():
        NAMES[e['kb'], e['type']][e['name'].strip().casefold()].append(i)
    rows, used = {}, collections.Counter()
    def put(a, relation, b, basis, where, source, words):
        pair = (E[a]['type'], E[b]['type'])
        allowed = SIGNATURE[relation]
        if not (pair in allowed if allowed else pair[0] == pair[1] or (relation, pair) in MIXED):
            raise ValueError(f'{relation} does not accept {pair}: {a} -> {b} ({source})')
        rank = ('stated', 'typed', 'matched').index(basis)
        old = rows.get((a, relation, b))
        if old is None or rank < old[0]:
            rows[a, relation, b] = (rank, basis, where, source, words)
        used[source.split('#')[0], relation, basis] += 1
    direct, known = 0, set()
    for name in ('link.tsv', 'link_stage2.tsv', 'link_stage3.tsv'):
        for r in table(name):
            if r['ext_via'] or r['ext_link_1']:
                continue
            direct += 1
            if r['link_id'] in stale:
                continue
            known.add(r['link_id'])
            a, b = r['subject_id'], r['object_id']
            if a not in E or b not in E:
                # A KB update may remove an object.
                continue
            family = r['link_id'].split('#')[0]
            words = r['predicate_label'] or r['predicate_id'].split(':')[1]
            relation, basis, flip = meaning(family, r['predicate_id'], r['predicate_label'], E[a]['type'], E[b]['type'], E[a]['kb'] == E[b]['kb'])
            if flip:
                a, b = b, a
            if a != b:
                put(a, relation, b, basis, r['ext_where_written'], r['link_id'], words)
    # Relations that a KB update adds to the packaged tables.
    for row in data['edges']:
        source, a, words, b = row[1:5]
        if source in known or a not in E or b not in E or a == b:
            continue
        if (E[a]['type'], E[b]['type']) not in BY_TYPE and (E[b]['type'], E[a]['type']) in BY_TYPE:
            a, b = b, a
        pair = (E[a]['type'], E[b]['type'])
        if pair in BY_TYPE or pair[0] == pair[1]:
            put(a, BY_TYPE.get(pair, 'associated with'), b, 'typed', 'KB update', source, words.split(':')[-1])
    for a, relation, b, where, basis in internal(E):
        if relation == 'part of' and (a, b) in orphaned:
            continue
        put(a, relation, b, basis, where, 'KB:'+E[a]['kb'], relation)
    for child, parent in data['parents']:
        put(child, 'part of', parent, 'stated', 'd3fend-protege.ttl rdfs:subClassOf', 'KB:D3FEND', 'part of')
    return rows, used, direct


def main(run):
    base = ROOT/'outputs/kb_rebuild'/run
    data = json.loads((base/'input.json').read_bytes())
    rows, used, direct = build(data)
    lines = ['subject_id\trelation\tobject_id\tbasis\tpublisher_wording\tsource\twhere_written']
    for (a, relation, b), (_, basis, where, source, words) in sorted(rows.items()):
        lines.append('\t'.join(' '.join(str(v).split()) for v in (a, relation, b, basis, words, source, where)))
    payload = ('\n'.join(lines)+'\n').encode()
    with (base/'relations.tsv.gz').open('wb') as f:
        with gzip.GzipFile(filename='', mode='wb', fileobj=f, mtime=0) as g:
            g.write(payload)
    count = collections.Counter(k[1] for k in rows)
    basis = collections.Counter(v[1] for v in rows.values())
    linked = {i for a, _, b in rows for i in (a, b)}
    print('Direct source rows:', direct, '| typed relations:', len(rows), dict(basis))
    print(dict(count))
    print('Objects with a relation:', len(linked), 'of', len(data['objects']))
    return rows, linked, data


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else 'current')
