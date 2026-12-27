"""Complete object names and descriptions from the packaged publisher files.

The frozen input keeps its values. This step only fills what it leaves empty. An object
that no packaged file describes is named by its KB and identifier and has no description.
"""
import collections, gzip, json, re, zipfile
import xml.etree.ElementTree as ET
from relations import SRC, bundle

KB_NAMES = {'A38': 'FAA ASSURE A38', 'AERO': 'Aerospace space threats', 'AEROGND': 'Aerospace ground system defenses',
    'ATTACK': 'MITRE ATT&CK', 'BSI': 'BSI', 'CAPEC': 'CAPEC', 'CAR': 'MITRE CAR', 'CSF': 'NIST CSF 2.0', 'CVE': 'CVE',
    'CWE': 'CWE', 'CWETAX': 'CWE taxonomy mappings', 'D3FEND': 'MITRE D3FEND', 'EMB3D': 'MITRE EMB3D', 'ESTM': 'ESTM',
    'IEC62443': 'ISA/IEC 62443', 'ISO27001': 'ISO/IEC 27001', 'MITRE-OG0067': 'MITRE OG0067', 'NASA-UAM': 'NASA UAM',
    'NASABPG': 'NASA Best Practices Guide', 'NIST160': 'NIST SP 800-160', 'NIST53': 'NIST SP 800-53',
    'NISTMTC': 'NIST Mobile Threat Catalogue', 'SPACESHIELD': 'ESA SPACE-SHIELD', 'SPARTA': 'SPARTA'}

def flat(text):
    text = re.sub(r'\[([^\]]+)\]\([^)]*\)', r'\1', str(text or ''))
    text = re.sub(r'\(Citation:[^)]*\)|<[^>]+>', ' ', text)
    # Some source files lost their apostrophes.
    text = re.sub(r'(?<=\w)\ufffd(?=\w)', '’', text).replace('\ufffd', '')
    return ' '.join(text.split())

def complete(E):
    names, texts = {}, collections.defaultdict(list)
    def text(i, value):
        value = flat(value)
        if i in E and value and value.casefold() not in ('tbd', 'missing', 'none', 'n/a') and value not in texts[i]:
            texts[i].append(value)
    def name(i, value):
        value = flat(value)
        if i in E and value and not E[i]['name'].strip():
            names.setdefault(i, value)
    for kb, file in [('ATTACK', 'attack/enterprise-attack-20.1.json.zip'), ('ATTACK', 'attack/ics-attack-20.1.json'),
                     ('ATTACK', 'attack/mobile-attack-20.1.json'), ('CAPEC', 'capec/stix-capec.json'),
                     ('EMB3D', 'emb3d/emb3d-stix-2.0.1.json'), ('SPACESHIELD', 'spaceshield/space-attack.json'),
                     ('SPARTA', 'sparta/sparta_data_v4.0.1.json')]:
        for x in bundle(file):
            if x['type'] in ('relationship', 'identity', 'marking-definition'):
                continue
            ids = [x['id'], x.get('name', '').split(':')[0] if x['type'] == 'indicator' else None, x.get('x_mitre_id'), x.get('x_mitre_emb3d_property_id'), x.get('x_mitre_emb3d_threat_id'),
                   x.get('x_mitre_emb3d_mitigation_id')] + [r.get('external_id') for r in x.get('external_references', [])]
            hit = next((f'{kb}:{v}' for v in ids if v and f'{kb}:{v}' in E), None)
            if hit:
                name(hit, x.get('name'))
                text(hit, x.get('description'))
    with zipfile.ZipFile(SRC/'cwe/cwec_latest.xml.zip') as z:
        for _, x in ET.iterparse(z.open(z.namelist()[0])):
            tag = x.tag.split('}')[-1]
            if tag not in ('Weakness', 'Category', 'Grouping', 'View') or not x.get('ID'):
                continue
            me = 'CWE:CWE-'+x.get('ID')
            name(me, x.get('Name'))
            for n in x.iter():
                k = n.tag.split('}')[-1]
                if k in ('Summary', 'Objective') and tag != 'Weakness':
                    text(me, ''.join(n.itertext()))
                elif k == 'Observed_Example':
                    part = {c.tag.split('}')[-1]: ''.join(c.itertext()) for c in n}
                    text('CVE:'+part.get('Reference', '').strip(), part.get('Description'))
            x.clear()
    for r in json.loads((SRC/'ctid_mappings/kev-07.28.2025_attack-16.1-enterprise.json').read_bytes())['mapping_objects']:
        name('CVE:'+str(r['capability_id']), r['capability_description'])
        text('CVE:'+str(r['capability_id']), r.get('comments'))
    for r in json.loads((SRC/'ctid_mappings/nist_800_53-rev5_attack-16.1-enterprise.json').read_bytes())['mapping_objects']:
        control = str(r['capability_id'])
        m = re.fullmatch(r'([A-Z]{2})-0*(\d+)(?:\.0*(\d+))?', control)
        if m:
            name(f'NIST53:{m[1]}-{m[2]}'+(f'({m[3]})' if m[3] else ''), r['capability_description'])
    with gzip.open(SRC/'sparta/sparta_related_pages_v4.0.1.json.gz') as f:
        pages = json.load(f)['pages']
    def tables(node):
        if isinstance(node, dict):
            for v in node.values():
                yield from tables(v)
        elif isinstance(node, list):
            if node and all(isinstance(c, dict) and 'text' in c for c in node):
                yield node
            else:
                for v in node:
                    yield from tables(v)
    control = ''
    for row in tables(pages['/countermeasures/space-segment-control-tailoring']):
        # A control row starts with its code. An enhancement row starts empty and gives its number.
        cells = [c['text'].strip() for c in row]
        if len(cells) < 3:
            continue
        if re.fullmatch(r'[A-Z]{2}-\d+', cells[0]):
            control = cells[0]
            name('NIST53:'+control, cells[1])
        elif not cells[0] and re.fullmatch(r'\d+', cells[1]) and control:
            name(f'NIST53:{control}({cells[1]})', cells[2] if not re.fullmatch(r'CM\d+|YES|NA|', cells[2]) else '')
    # Titles that publishers place in the identifier or in a referring record.
    for i, e in E.items():
        local = i.split(':', 1)[1]
        if e['item_kind'] == 'd3f_kb':
            m = re.match(r'Reference - (CAR-\d{4}-\d\d-\d+):\s*(.*?)(?: - MITRE)?$', e['name'])
            if m:
                name('CAR:'+m[1], m[2])
        elif e['kb'] == 'CWETAX':
            name(i, local.replace(':', ' · ', 1))
        elif e['kb'] == 'NIST160':
            name(i, local)
    ttl = (SRC/'d3fend/d3fend-protege.ttl').read_text(encoding='utf8')
    for local, body in re.findall(r'^:([\w.,-]+) a (.*?)(?= \.\r?$)', ttl, re.M | re.S):
        i = 'D3FEND:'+local
        if i in E:
            m = re.search(r'(?:rdfs:label|:kb-reference-title) "([^"]+)"', body)
            if m:
                name(i, m[1])
            for v in re.findall(r':(?:definition|kb-abstract|comment) (?:"""(.*?)"""|"((?:[^"\\]|\\.)*)")', body, re.S):
                text(i, (v[0] or v[1]).replace('\\n', ' ').replace('\\"', '"'))
    result = {}
    for i, e in E.items():
        own = e['name'].strip()
        label = flat(own or names.get(i) or (i.split(':', 1)[1] if e['kb'] == 'CVE' else f"{KB_NAMES[e['kb']]} {i.split(':', 1)[1]}"))
        body = flat(e['definition']) or ' '.join(texts[i])
        # The publisher stores the text of a few record types in the name field.
        if not body and own and len(own) > 90:
            body = own
        result[i] = {'name': label, 'text': body}
    # CAPEC gives its mitigations codes such as coa-102-0. Their text is the readable title.
    for i, e in E.items():
        if e['item_kind'] == 'capec_mit' and result[i]['text']:
            first = re.split(r'(?<=[.;])\s', result[i]['text'])[0]
            result[i]['name'] = first if len(first) <= 120 else first[:117].rsplit(' ', 1)[0]+'…'
    return result
