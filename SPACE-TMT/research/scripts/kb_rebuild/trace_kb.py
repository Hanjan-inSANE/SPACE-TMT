"""Pass every KB object through Algorithm 1 and record where it arrives.

  1  Classification   the object type assigned by the normalized KB
  2  Linking          lines 3-7: a published relation, one common object, or the source text
  3  Stencil          lines 8-14: the stencil of the asset, directly or as an attribute
  4  Threat           lines 15-20: the action of the technique on the stencil (threats.py)

Vulnerabilities, mitigations and threat actors arrive through the techniques, weaknesses
and assets that their publishers relate them to. Stencils and threats are inputs here.
"""
from pathlib import Path
import collections, csv, json, sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import labels, relations, threats as threat_step
from threats import TECHNIQUES, WITHDRAWN
ROOT = HERE.parents[1]

# Routes of the object types that Algorithm 1 attaches to techniques and assets.
# First the relations to another type, then relations inside the type.
PRIMARY = {
    'vulnerability': [('exploits', -1), ('affects', 1)],
    'mitigation': [('mitigates', 1), ('detects', 1), ('addresses', 1), ('protects', 1), ('observes', 1)],
    'threat actor': [('uses', 1), ('operates on', 1)],
    'TTP': [('uses', 1)],
}
SECONDARY = [('replaced by', 1), ('corresponds to', 0), ('example of', 1), ('part of', 1), ('part of', -1),
             ('attributed to', 0), ('associated with', 0), ('precedes', 0), ('interacts with', 0), ('addresses', -1),
             ('exploits', 1), ('mitigates', -1), ('replaced by', -1), ('example of', -1), ('uses', -1), ('protects', -1),
             ('member of', 1)]


def readings():
    with (HERE/'readings.tsv').open(encoding='utf8', newline='') as f:
        out = {}
        for r in csv.DictReader(f, delimiter='\t'):
            seen = out.setdefault(r['object_id'], {**r, 'target_objects': '', 'action': ''})
            for k in ('target_objects', 'action'):
                seen[k] = '|'.join(dict.fromkeys(x for x in (seen[k]+'|'+r[k]).split('|') if x))
        return out


def build(base=ROOT/'outputs/kb_rebuild/current'):
    data = json.loads((base/'input.json').read_bytes())
    E, D = data['objects'], json.loads((base/'assets.json').read_bytes())
    S = {s['stencil_id']: s for s in json.loads((base/'release/catalog.json').read_bytes())['stencils']}
    threats, derived = threat_step.derive(base)
    T = {t['threat_id']: t for t in threats}
    rows, _, direct = relations.build(data)
    text, read = labels.complete(E), readings()
    # A KB update may remove objects that were read before.
    read = {i: {**r, 'target_objects': '|'.join(a for a in r['target_objects'].split('|') if a in E)} for i, r in read.items() if i in E}
    read = {i: r for i, r in read.items() if r['target_objects'] or r['action']}
    out = collections.defaultdict(list)
    for (a, k, b), v in sorted(rows.items()):
        out[a].append((k, 1, b, v))
        out[b].append((k, -1, a, v))
    def near(i, kind, way=0):
        return [b for k, d, b, _ in out[i] if k == kind and way in (0, d)]
    aimed = lambda i: E[i]['type'] == 'asset' or E[i]['item_kind'] in TECHNIQUES
    for i, r in read.items():
        aims = [a for a in r['target_objects'].split('|') if a]
        if any(aimed(i) and (a not in D or D[a]['stencil'] not in S) for a in aims):
            raise ValueError('Reading without a valid object or target: '+i)

    record = {}
    # Assets. The compiled catalog decides which assets define a stencil or an attribute.
    for i, d in D.items():
        if d['stencil']:
            record[i] = dict(step='defines the stencil' if d['decision'] == 'stencil' else 'gives a stencil attribute',
                             stencils={d['stencil']}, threats=set(), via=[], how='')
    for i in D:
        if i not in record and i in read:
            target = read[i]['target_objects'].split('|')
            record[i] = dict(step='relates to the stencil', stencils={D[a]['stencil'] for a in target}, threats=set(),
                             via=[(a, 'observed on') for a in target], how='name')
    def climb(i):
        """Nearest classified ancestors. The hierarchy is transitive."""
        level, seen = [i], {i}
        while level:
            nxt = sorted({p for x in level for p in near(x, 'part of', 1)+near(x, 'replaced by', 1) if E[p]['type'] == 'asset'}-seen)
            hit = [p for p in nxt if p in record]
            if hit:
                return hit
            seen.update(nxt)
            level = nxt
        return []
    def group(i, hits, how, words):
        record[i] = dict(step='relates to the stencil', stencils=set().union(*(record[h]['stencils'] for h in hits)),
                         threats=set(), via=[(h, words) for h in hits], how=how)
    pending = [i for i in D if i not in record]
    routes = [
        ('relation', 'corresponds to', lambda i: near(i, 'corresponds to')),
        ('relation', 'involves', lambda i: near(i, 'interacts with')),
        ('hierarchy', 'part of', climb),
        ('hierarchy', 'contains', lambda i: near(i, 'part of', -1)),
        ('relation', 'involves', lambda i: near(i, 'associated with')+near(i, 'precedes'))]
    # Each round tries the routes in order and restarts after the first one that places an asset.
    while pending:
        for how, words, find in routes:
            found = {i: hits for i in pending if (hits := sorted({h for h in find(i) if E[h]['type'] == 'asset' and h in record}))}
            if found:
                break
        else:
            break
        for i, hits in found.items():
            group(i, hits, how, words)
        pending = [i for i in pending if i not in record]
    if pending:
        raise ValueError('Assets without a place: '+', '.join(sorted(pending)))

    # Techniques: the confirmed assets give the stencils, and the action on each gives the threat.
    owner = {(t['action'], t['target_stencil_ids'][0]): i for i, t in T.items()}
    source = collections.defaultdict(set)
    for i, t in T.items():
        for c in t['conditions']:
            for q, a, _ in c['evidence']:
                source[q].add(i)
    for q, found in derived['pairs'].items():
        peers = derived['peers'].get(q, [])
        hits = source[q] | {owner[act, D[a]['stencil']] for act, a in found if (act, D[a]['stencil']) in owner}
        record[q] = dict(step='gives the threat' if source[q] else 'same action on the same stencil' if hits else 'targets the stencil',
                         stencils={D[a]['stencil'] for _, a in found} | {T[i]['target_stencil_ids'][0] for i in source[q]}, threats=hits,
                         how=sorted(set(found.values()))[0], actions=sorted({act for act, _ in found}),
                         via=[(p, 'common object') for p in peers] if peers else sorted({(a, 'targets') for _, a in found}))
    # The catalog also names techniques as the basis of a function stencil.
    for s in S.values():
        if s['level'] == 'function':
            for q in s['source_objects']:
                if E[q]['item_kind'] in TECHNIQUES and q in record:
                    record[q]['stencils'].add(s['stencil_id'])
    named = {}
    # Remaining types, one relation at a time from the resolved objects.
    def route(i, peers):
        record[i] = dict(step='arrives through related objects', how='relation', via=peers,
                         stencils=set().union(*(record[p]['stencils'] for p, _ in peers)),
                         threats=set().union(*(record[p]['threats'] for p, _ in peers)))
    for i, r in read.items():
        if not aimed(i):
            named[i] = [(a, 'named in the source') for a in r['target_objects'].split('|')]
    outside = derived['outside']
    rest = [i for i in E if i not in record and i not in outside]
    def primary(i):
        found = sorted({(b, k) for kind, way in PRIMARY.get(E[i]['type'], []) for k, d, b, _ in out[i] if k == kind and d == way and b in record})
        # SPARTA relates most weaknesses and countermeasures to nearly every subsystem. A specific relation wins.
        return [x for x in found if E[x[0]]['item_kind'] != 'sparta_subsys'] or found
    for depth in range(12):
        found = {}
        for i in rest:
            peers = primary(i)
            if not peers:
                for kind, way in SECONDARY:
                    # A category, view or tactic lists unlike members, so it lends its place last.
                    word = 'part of' if kind == 'member of' else kind
                    same_kind = lambda b: way != 1 or word != 'part of' or (E[b]['item_kind'] == E[i]['item_kind']) == (kind == word)
                    peers = sorted({(b, word) for b in near(i, word, way) if b in record and same_kind(b)})
                    if peers:
                        break
            if not peers:
                peers = [(b, k) for b, k in named.get(i, []) if b in record]
            if peers:
                found[i] = peers
        if depth == 0:
            # Every object with a relation to another type uses it before relations inside its type.
            strong = {i: p for i, p in found.items() if primary(i)}
            found = strong or found
        if not found:
            break
        for i, peers in found.items():
            route(i, peers)
        rest = [i for i in rest if i not in record]
    # Preparation outside the modeled system has no target in the DFD. Its countermeasures say so too.
    for i in E:
        if i in outside:
            record[i] = dict(step=outside[i], stencils=set(), threats=set(), how='relation' if out[i] else '', via=[])
    about = {}
    for _ in range(4):
        for i in E:
            if i not in record and i not in about:
                peers = sorted({(b, k) for k, _, b, _ in out[i] if outside.get(b, '').startswith('prepares') or b in about})
                if peers:
                    about[i] = peers
    for i in E:
        if i in about:
            record[i] = dict(step='concerns preparation outside the modeled system', stencils=set(), threats=set(), how='relation', via=about[i])
        elif i not in record:
            record[i] = dict(step='has no target in the KBs', stencils=set(), threats=set(), how='relation' if out[i] else '', via=[])
    def attach(i, threat, via):
        record[i]['threats'].add(threat)
        if not record[i]['stencils']:
            record[i].update(step='arrives through related objects', how='relation')
        record[i]['stencils'] |= set(T[threat]['target_stencil_ids'])
        if via not in record[i]['via']:
            record[i]['via'].append(via)
    for i, t in T.items():
        for c in t['conditions']:
            for _, a, _ in c['evidence']:
                record[a]['threats'].add(i)
    # A threat without a linked mitigation takes those of the equal and parent techniques.
    covered = {t for i, r in record.items() if E[i]['type'] == 'mitigation' for t in r['threats']}
    for t in sorted(i for i in T if T[i]['conditions'] and i not in covered):
        for q in sorted({q for c in T[t]['conditions'] for q, _, _ in c['evidence']}):
            for p in near(q, 'corresponds to')+near(q, 'part of', 1):
                for m in near(p, 'mitigates', -1)+near(p, 'detects', -1)+near(p, 'addresses', -1):
                    if E[m]['type'] == 'mitigation':
                        attach(m, t, (p, 'mitigates'))
    # Distance from the DFD, used to list the closest objects first.
    def distance(i, seen=()):
        r = record[i]
        if 'depth' not in r:
            r['depth'] = 0 if not r['via'] else 1+min((distance(p, (*seen, i)) for p, _ in r['via'] if p not in seen), default=0)
        return r['depth']
    for i in sorted(record, key=lambda i: E[i]['type'] != 'asset'):
        distance(i)
    return E, text, record, rows, S, T, direct


if __name__ == '__main__':
    E, text, record, rows, S, T, _ = build()
    print('Objects:', len(record))
    print(collections.Counter(r['step'] for r in record.values()))
    for kind in ('asset', 'TTP', 'vulnerability', 'mitigation', 'threat actor'):
        mine = [record[i] for i, e in E.items() if e['type'] == kind]
        print(f"{kind}: {len(mine)}, stencil {sum(bool(r['stencils']) for r in mine)}, threat {sum(bool(r['threats']) for r in mine)}, neither {sum(not r['stencils'] and not r['threats'] for r in mine)}")
