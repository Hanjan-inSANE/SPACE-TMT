"""Count the published techniques that each tool identifies at their element. Usage: score.py [RESULTS]"""
import json
import re
import sys
from pathlib import Path

import openpyxl

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parent
RESULTS = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / 'results'
read = lambda p: json.loads(Path(p).read_text('utf8'))
objects = read(ROOT / 'research/outputs/kb_rebuild/current/input.json')['objects']
objects = {x['element_id']: x for x in (objects if isinstance(objects, list) else objects.values())}
ID = re.compile(r'^(T\d{4}|(?:REC|RD|IA|EX|EXF|PER|DE|LM|IMP)-\d{4})(\.\d+)?$')
attack = lambda t: t[0] == 'T'
record = lambda t: objects.get(('ATTACK:' if attack(t) else 'SPARTA:') + t, {})
parent = lambda t: t.split('.')[0]
deprecated = lambda t: record(t).get('status') == 'deprecated'
ALIAS = {'Attacker-to-Login': 'Internet-Party-to-Login', 'Remote Attacker': 'Remote-Internet-Party'}
TOOLS = ('space_tmt_system', 'space_tmt_function', 'secopstm', 'secopstm_published', 'pytm')


def current(t):
    """The ID that replaced a revoked technique."""
    x = record(t)
    return x['replaced_by'].split(':')[-1] if x.get('status') == 'revoked' and x['replaced_by'] else t


def sparta_links():
    """ATT&CK technique -> SPARTA techniques, from the mapping that SPARTA publishes."""
    link = {}
    book = openpyxl.load_workbook(ROOT / 'research/M3_crosswalk/sparta_attack_mapping_v1.0.xlsx', read_only=True)
    for sheet in book.worksheets:
        for row in sheet.iter_rows(values_only=True):
            ids = [x for x in row if isinstance(x, str) and ID.match(x)]
            for a in filter(attack, ids):
                link.setdefault(parent(current(a)), set()).update(parent(y) for y in ids if not attack(y) and not deprecated(y))
    return link


def places(system):
    """Element, store and flow IDs, and the places that count for a step at one of them."""
    owner = {s['id']: e['id'] for e in system['elements'] for s in e.get('stores') or []}
    flows = {f['id']: (f['from'], f['to']) for f in system['flows']}
    ids = {e['id'] for e in system['elements']} | set(owner) | set(flows)

    def near(at):
        out = set(at)
        for a in at:
            assert a in ids, a
            out |= set(flows[a]) if a in flows else \
                {s for s, e in owner.items() if e == a} | {f for f, ends in flows.items() if a in ends}
        return out
    return ids, near


def report(path, case, tool, ids):
    """Techniques of a result file at each ID of the system description."""
    pairs = read(path)['pairs']
    if tool.startswith('space_tmt'):
        return pairs
    names = read(HERE / 'models' / tool.split('_')[0] / 'names.json')
    names = names[case] if isinstance(names.get(case), dict) else names
    out = {}
    for name, found in pairs.items():
        n = names.get(name, name)
        n = n if n in ids else names.get(case + ':' + name, n)
        n = n if n in ids else next((x for x in (n.replace(' ', '-'), ALIAS.get(n)) if x in ids), None)
        if n:
            out.setdefault(n, set()).update(found)
    return out


link, truth, score = sparta_links(), read(HERE / 'ground_truth.json'), {}
for case, steps in truth.items():
    ids, near = places(read(HERE / f'systems/{case}.json'))
    steps = [s for s in steps if s['scored']]
    row = score[case] = {'steps': len(steps)}
    for tool in TOOLS:
        path = RESULTS / f'{tool}_{case}.json'
        if not path.exists():
            continue
        given, found = {}, {}
        for at, techniques in report(path, case, tool, ids).items():
            techniques = [t for kb, t in (x.split(':', 1) for x in techniques) if kb in ('ATTACK', 'SPARTA') and ID.match(t)]
            given[at] = {parent(t) for t in techniques}
            found[at] = {parent(current(t)) for t in techniques if not deprecated(t)}
        reports = sum(map(len, given.values()))
        if tool == 'pytm':
            found = {at: v.union(*(link.get(t, ()) for t in v)) for at, v in found.items()}
        hit = lambda s: any({parent(s['technique']), parent(current(s['technique']))} & found.get(a, set())
                            or parent(s['technique']) in given.get(a, ()) for a in near(s['at']))
        row[tool] = {'identified': sum(map(hit, steps)), 'reports': reports,
                     'missed': [s['technique'] for s in steps if not hit(s)]}
    # SecOpsTM counts with the better of its published model and the model of this evaluation.
    published = row.pop('secopstm_published', None)
    if published and published['identified'] > row['secopstm']['identified']:
        row['secopstm'] = {**published, 'model': 'published'}

columns = [t for t in TOOLS if t != 'secopstm_published']
print(f"{'case':16}{'steps':>6}" + ''.join(f'{t:>28}' for t in columns))
for case, row in score.items():
    print(f"{case:16}{row['steps']:6}" + ''.join(f"{row[t]['identified']:14} ({row[t]['reports']:>6} rep.)" for t in columns))
total = sum(r['steps'] for r in score.values())
print(f"{'total':16}{total:6}" + ''.join(
    f"{sum(r[t]['identified'] for r in score.values()):9} {sum(r[t]['identified'] for r in score.values()) / total:4.0%} ({sum(r[t]['reports'] for r in score.values()):>6} rep.)" for t in columns))
(RESULTS / 'score.json').write_text(json.dumps(score, indent=1) + '\n', 'utf8', newline='\n')
