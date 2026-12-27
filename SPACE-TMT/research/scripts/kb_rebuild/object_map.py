"""Write web/kb/threat_catalog.json (threats.py) and web/kb/object_map.json, the editor's index of every KB object.

Each object carries its type, its publisher status, the build step that placed it,
the stencils and threats that it reaches, and the objects that it reached them through.
"""
from pathlib import Path
import argparse, hashlib, json, sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import labels, trace_kb, threats as threat_step
TYPES = ['asset', 'TTP', 'vulnerability', 'mitigation', 'threat actor']
LIMIT = 320


def short(text, limit=LIMIT):
    return text if len(text) <= limit else text[:limit].rsplit(' ', 1)[0]+'…'


def make(base):
    E, text, record, rows, S, T, _ = trace_kb.build(base)
    ids = sorted(E)
    at = {i: n for n, i in enumerate(ids)}
    stencils, threats = sorted(S), sorted(T)
    sn, tn = ({x: n for n, x in enumerate(v)} for v in (stencils, threats))
    kbs = sorted({e['kb'] for e in E.values()})
    status = sorted({e['status'] for e in E.values()})
    steps = sorted({r['step'] for r in record.values()})
    links = sorted({k for r in record.values() for _, k in r['via']} | {k for _, k, _ in rows})
    ln = {k: n for n, k in enumerate(links)}
    related = {i: [] for i in ids}
    for a, k, b in sorted(rows):
        related[a] += [ln[k], at[b]]
    objects = []
    for i in ids:
        r, e, t = record[i], E[i], text[i]
        name = t['name'].strip()
        about = t['text'].strip()
        objects.append([i, short(name, 200), short(about) if about != name else '', kbs.index(e['kb']), TYPES.index(e['type']),
                        status.index(e['status']), steps.index(r['step']), r['depth'],
                        sorted(sn[x] for x in r['stencils']), sorted(tn[x] for x in r['threats']),
                        [n for p, k in sorted(set(r['via'])) for n in (ln[k], at[p])], related[i]])
    raw = threat_step.encode(list(T.values()), E, rows)
    release = {'catalog.json': hashlib.sha256((base/'release/catalog.json').read_bytes()).hexdigest(), 'threat_catalog.json': hashlib.sha256(raw).hexdigest()}
    return dict(catalogs=release, withdrawn=sorted(trace_kb.WITHDRAWN), types=TYPES, kbs=[[k, labels.KB_NAMES.get(k, k)] for k in kbs],
                status=status, steps=steps, links=links, stencils=stencils, threats=threats, objects=objects), raw


def write(base, target):
    """Write the threat catalog and the map next to each other. Return both hashes."""
    target = Path(target)
    data, threats = make(Path(base))
    raw = json.dumps(data, ensure_ascii=False, separators=(',', ':')).encode('utf8')+b'\n'
    (target/'threat_catalog.json').write_bytes(threats)
    (target/'object_map.json').write_bytes(raw)
    return hashlib.sha256(threats).hexdigest(), hashlib.sha256(raw).hexdigest()


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--check', action='store_true', help='compare the installed map with a new build')
    args = p.parse_args()
    app, base = trace_kb.ROOT.parent, trace_kb.ROOT/'outputs/kb_rebuild/current'
    known = json.loads((base/'input.json').read_bytes())['objects'].keys()
    for i, r in trace_kb.readings().items():
        unknown = [a for a in (i, *r['target_objects'].split('|')) if a and a not in known]
        if unknown:
            raise SystemExit('Unknown object in readings.tsv: '+', '.join(unknown))
    kb = app/'web/kb'
    if args.check:
        data, raw = make(base)
        if raw != (kb/'threat_catalog.json').read_bytes() or json.dumps(data, ensure_ascii=False, separators=(',', ':')).encode('utf8')+b'\n' != (kb/'object_map.json').read_bytes():
            raise SystemExit('The threats or the object map differ from their sources. Run object_map.py.')
        print('Threats and object map verified.')
    else:
        build = json.loads((app/'build.json').read_bytes())
        build['catalogs']['threat_catalog.json'], build['maps']['object_map.json'] = write(base, kb)
        (app/'build.json').write_text(json.dumps(build, indent=2)+'\n', encoding='utf8', newline='\n')
        print('Wrote', (kb/'threat_catalog.json').stat().st_size, (kb/'object_map.json').stat().st_size)
