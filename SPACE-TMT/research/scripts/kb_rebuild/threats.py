"""Derive the threats and their DFD conditions from every technique.

A linked pair of a technique and an asset gives a threat when the definitions confirm the
action and the target. The preconditions of the technique become the DFD conditions.

A threat is one action on one stencil. Techniques with the same action and stencil share
the threat, and each path lists the techniques that contribute it. No threat is written by
hand: a stencil without a linked technique has none.
"""
from pathlib import Path
import collections, csv, json, re, sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import relations

TECHNIQUES = {'atk_tech', 'capec', 'sparta_tech', 'estm_tech', 'ss_tech', 'nist_mtc', 'aero_threat', 'a38_attack', 'uam_threat'}
WITHDRAWN = {'deprecated', 'revoked', 'obsolete'}
FAMILY = {'modifies': 'Loss of integrity', 'discloses': 'Information disclosure', 'disrupts': 'Loss of availability',
          'impersonates': 'Deception and impersonation', 'misuses': 'Authentication and authorization failures'}
ACTION = {v: k for k, v in FAMILY.items()}
VERB = {a: k for k, words in {
    'modifies': 'modifies modify creates create adds add injects installs obfuscates hides corrupt',
    'discloses': 'accesses access reads copies monitors enumerates queries',
    'disrupts': 'jams disables impairs blocks deletes unmounts encrypts',
    'impersonates': 'spoofs forges',
    'misuses': 'loads runs run abuses'}.items() for a in words.split()}
# Verbs such as produces, invokes, uses or executes name what the attacker works with.
# They do not name the target, so the source text decides (readings.tsv).
SPACE, UAV = {'SPARTA', 'SPACESHIELD', 'AERO'}, {'A38', 'NASA-UAM'}

# Property values that describe a missing protection. They never decide whether a threat
# exists. They only separate an exposed element from one that is protected or unknown.
WEAK = {k: v for v, keys in {
    'not_enforced': 'authorization release_authorization command_authorization tenant_authorization image_verification '
                    'bounds_checking route_validation neighbor_validation identity_binding workload_limit',
    'absent': 'source_authentication privilege_enforcement plausibility_check',
    'disabled': 'attempt_limiting rate_limiting management_frame_protection',
    'not_checked': 'message_freshness', 'plaintext': 'confidentiality data_protection', 'not_validated': 'input_validation',
    'concatenated': 'query_binding', 'unshielded': 'signal_protection', 'shared': 'credential_reuse credential_scope',
    'not_required': 'reauthentication', 'reduced': 'contingency_checks', 'single': 'recovery_path', 'single_path': 'forwarding',
    'overwrite_oldest': 'retention',
    'enabled': 'remote_configuration command_parameter_update file_parameter_update maintenance_parameter_update task_reassignment'}.items()
    for k in keys.split()}
# The protection that answers the method named by the technique: action, words of the name or
# first sentence, and properties of the target or of the flow that reaches it.
# Without such a word, a protected exchange still answers any reading or forging in transit.
DEFAULT = {('DATA FLOW', 'discloses'): ['confidentiality'], ('DATA FLOW', 'impersonates'): ['source_authentication'],
           ('DATA FLOW', 'modifies'): ['source_authentication'], ('PROCESS', 'impersonates'): ['source_authentication']}
# SPARTA, SPACE-SHIELD and ASSURE describe the vehicle, but these stencils also serve the ground.
SHARED = ('E.', 'P.ground', 'P.mission', 'P.launch', 'P.networking', 'P.shared.authentication', 'P.shared.patch',
          'S.data_storage.credential', 'S.data_storage.identity', 'F.exchange.session', 'F.exchange.management')
GUARDS = [
    ('impersonates', r'replay|retransmit|re-?send', 'message_freshness'),
    ('impersonates', r'spoof|forg|rogue|masquerad|impersonat|in.the.middle|inject|fak|fals|counterfeit', 'source_authentication identity_binding neighbor_validation route_validation plausibility_check'),
    ('discloses', r'sniff|eavesdrop|intercept|captur|monitor|wiretap|traffic|tap', 'confidentiality'),
    ('misuses', r'brute|guess|spray|stuffing|try common', 'attempt_limiting'),
    ('misuses', r'session', 'reauthentication'),
    ('misuses', r'unauthori[sz]ed|improper|command|access control|acl|privilege', 'command_authorization tenant_authorization privilege_enforcement authorization'),
    ('modifies', r'sql|query', 'query_binding'),
    ('modifies', r'overflow|buffer|length|format string', 'bounds_checking input_validation'),
    ('modifies', r'inject|input|malformed|encoding|script|parser', 'input_validation'),
    ('modifies', r'update|firmware|boot|image|rootkit', 'image_verification'),
    ('modifies', r'command|message|traffic|transmi|parameter|report', 'source_authentication authorization'),
    ('disrupts', r'flood|denial.of.service|\bdos\b|exhaust|saturat|amplif|overwhelm', 'rate_limiting workload_limit'),
    ('disrupts', r'deauth|disassoc|disconnect', 'management_frame_protection'),
]
# How the attacker acts, by the words of the technique. The name decides, then the first sentence.
METHODS = {
    'input': (r'overflow|buffer|overread|format string|malformed|crafted|fuzz|pars(er|ing)|oversiz|memory corrupt|input data|serialized|data expansion|exploit(ing|s|ation)?\b(?! (kit|non))|code flaw|software (flaw|vulnerab|bug)',
              'malformed or oversized input that the software does not check, which corrupts memory, crashes the software or runs code of the attacker'),
    'injection': (r'inject|cross.site|\bxss\b|command delimiter|code inclusion|eval\b|interpreter',
                  'commands, scripts or queries placed in input that the software then executes'),
    'path': (r'travers|absolute path|manipulating.{0,20}(path|file)|symlink|relative path|file (name|path)', 'a file name or path that leads outside the permitted directory'),
    'flood': (r'flood|exhaust|denial.of.service|\bdos\b|saturat|amplif|overload|excessive|deplet', 'a flood of requests or data that uses up memory, processing time or bandwidth'),
    'replay': (r'replay|retransmi|re-?send', 'recorded valid messages that are sent again'),
    'spoofing': (r'spoof|forg|rogue|masquerad|impersonat|counterfeit|fake|false', 'messages or an identity that look like those of a legitimate source'),
    'interception': (r'sniff|eavesdrop|intercept|wiretap|captur|in.the.middle', 'interception of the communication'),
    'guessing': (r'brute|guess|spray|stuffing', 'repeated attempts to guess a password or key'),
    'credentials': (r'credential|password|token|session|cookie|\bkeys?\b|certificate|valid account', 'stolen or leaked credentials, session tokens or keys'),
    'jamming': (r'jam|interfer|blind|dazzl', 'jamming or interference with the signal'),
    'malicious code': (r'malware|malicious (code|software|firmware|librar)|backdoor|implant|trojan|rootkit|bootkit|supply|update|firmware|modif', 'malicious code in software, firmware or an update'),
    'configuration': (r'config|setting|parameter|disabl|registry|policy', 'a changed configuration or a disabled protection'),
    'permission': (r'privilege|permission|access control|authori[sz]|bypass|elevat|account', 'operations that the attacker is not permitted to perform'),
    'command': (r'command', 'commands that the operator did not send'),
    'destruction': (r'wip|delet|destr|eras|encrypt.{0,20}impact|corrupt', 'deletion, encryption or overwriting of data'),
    'discovery': (r'scan|probe|enumerat|discover|gather|collect|footprint|reconn|quer|harvest|locate|identif', 'scans and queries that reveal services, versions or data'),
    'physical': (r'side.channel|electromagnetic|timing|fault|glitch|physical|hardware|voltage|laser', 'physical access, induced faults or side channels'),
}
# Methods that serve certain actions only.
METHOD_ACTIONS = {'flood': ['disrupts'], 'jamming': ['disrupts', 'modifies'], 'discovery': ['discloses'], 'interception': ['discloses', 'impersonates', 'modifies'],
                  'destruction': ['disrupts', 'modifies'], 'replay': ['impersonates', 'misuses', 'modifies'], 'guessing': ['misuses', 'discloses', 'impersonates']}
# Attacks that reach a function through the data that it processes.
INPUT_BORNE = {'input', 'injection', 'path', 'flood'}
# Attacks on stored data that work through the function that opens the store.
ACCESS_BORNE = {'injection', 'path'}
# KBs that name the weakness of each single attack. SPARTA lists weaknesses for whole groups of techniques.
WEAKNESS_KBS = {'CAPEC', 'A38'}
STORE = {'modifies': ['write', 'create', 'append'], 'disrupts': ['delete', 'write'], 'discloses': ['read', 'enumerate', 'export'],
         'impersonates': ['write', 'create', 'append'], 'misuses': ['read', 'write']}
CREDENTIALS = ('S.data_storage.credential_storage', 'S.data_storage.identity_records')
WIRELESS = re.compile(r'\bjam|radio|\bRF\b|wireless|wi-?fi|bluetooth|cellular|over.the.air|uplink|downlink|crosslink|inter.?satellite', re.I)
OUTSIDE = re.compile(r'external|internet|public.facing|trusted relationship|partner|third.party|3rd.party|vendor|collaborator', re.I)
NAME = {('PROCESS', 'modifies'): 'Unauthorized modification of', ('PROCESS', 'discloses'): 'Information disclosure from',
        ('PROCESS', 'disrupts'): 'Disruption of', ('PROCESS', 'impersonates'): 'Deception of', ('PROCESS', 'misuses'): 'Unauthorized use of',
        ('DATA STORE', 'impersonates'): 'Forged records in', ('DATA FLOW', 'modifies'): 'Tampering with', ('DATA FLOW', 'discloses'): 'Information disclosure through',
        ('DATA FLOW', 'impersonates'): 'Forged', ('DATA FLOW', 'disrupts'): 'Interruption of',
        ('EXTERNAL ENTITY', 'discloses'): 'Information disclosure from', ('EXTERNAL ENTITY', 'misuses'): 'Abuse of trust in'}
TEXT = {
    'PROCESS': dict(modifies='An attacker may change the program, settings or state of {s}, so its output can no longer be trusted.',
        discloses='An attacker may obtain information that {s} holds or produces.',
        disrupts='An attacker may stop, delay or exhaust {s}.',
        impersonates='{S} may accept input from an attacker who poses as a legitimate source.',
        misuses='An attacker may use the functions of {s} without the required permission.'),
    'DATA STORE': dict(modifies='An attacker may change or add records in the {s}.', discloses='An attacker may read the records in the {s}.',
        disrupts='An attacker may delete or overwrite records in the {s}.', impersonates='An attacker may place false records in the {s}.',
        misuses='An attacker may use the content of the {s} in a way that the operator did not permit.'),
    'DATA FLOW': dict(modifies='An attacker may alter the content of the {s} in transit.', discloses='An attacker may capture the content of the {s} in transit, or use it to carry data out.',
        disrupts='An attacker may block, jam or flood the {s}.', impersonates='An attacker may send false or repeated {s} as if it came from the legitimate sender.',
        misuses='An attacker may use the {s} for access or traffic that the operator did not permit.'),
    'EXTERNAL ENTITY': dict(modifies='An attacker may alter what {s} sends.', discloses='An attacker may obtain information from {s}.',
        disrupts='An attacker may prevent {s} from taking part in the exchange.', impersonates='An attacker may deceive {s} by posing as a trusted party.',
        misuses='An attacker may abuse the trust placed in {s}.')}


def table(name, **kw):
    with (HERE/name).open(encoding='utf8', newline='') as f:
        return list(csv.DictReader(f, delimiter='\t', **kw))


def methods(e):
    """The attack methods that a technique names."""
    found = [k for k, (words, _) in METHODS.items() if re.search(words, e['name'], re.I)]
    return found or [k for k, (words, _) in METHODS.items() if re.search(words, e['definition'][:160], re.I)][:1]


def input_checked(E, rows):
    """Attacks in the input that a check of the input stops.

    The attack exploits a weakness for which CWE lists the mitigation strategy Input Validation
    (input_weaknesses.tsv), or a narrower form of such a weakness.
    """
    broader, exploited = collections.defaultdict(set), collections.defaultdict(set)
    for a, k, b in rows:
        if k == 'part of' and a.startswith('CWE:') and b.startswith('CWE:'):
            broader[a].add(b)
        elif k == 'exploits' and b.startswith('CWE:'):
            exploited[a].add(b)
    stopped = {r['weakness'] for r in table('input_weaknesses.tsv')}
    def covered(w):
        seen, todo = set(), [w]
        while todo:
            w = todo.pop()
            if w in stopped:
                return True
            if w not in seen:
                seen.add(w)
                todo += broader[w]
        return False
    return {q for q, found in exploited.items() if E[q]['kb'] in WEAKNESS_KBS and any(map(covered, found))
            and (INPUT_BORNE - {'flood'}) & set(methods(E[q]))}


def slug(text):
    return re.sub('[^a-z0-9]+', '-', text.casefold()).strip('-')


def load(base):
    read = lambda n: json.loads((base/n).read_bytes())
    data = read('input.json')
    rows, _, direct = relations.build(data)
    return data, read('assets.json'), {s['stencil_id']: s for s in read('release/catalog.json')['stencils']}, read('release/threat_catalog.json')['threats'], rows, direct


def link(data, D, S, rules, rows):
    """The confirmed (action, asset, evidence) pairs of every technique."""
    E = data['objects']
    readings = collections.defaultdict(list)
    for r in table('readings.tsv'):
        if r['object_id'] in E:
            readings[r['object_id']].append(r)
    near = collections.defaultdict(lambda: collections.defaultdict(set))
    published, lists = collections.defaultdict(list), collections.defaultdict(set)
    for (a, k, b), v in sorted(rows.items()):
        near[a][k].add(b)
        near[b][k+'<'].add(a)
        if k == 'corresponds to':
            near[b][k].add(a)
        if k == 'targets':
            if v[1] == 'stated':
                published[a].append((v[4].removeprefix('may-'), b))
            elif v[4] in ('representative ATT&CK techniques', 'related techniques'):
                lists[a].add((v[4], b))
    placed = lambda a: a in D and D[a]['stencil'] in S
    def place(a):
        """The asset itself, or the asset that holds it when it has no stencil of its own."""
        if placed(a):
            return [a]
        return [x for r in readings[a] for x in r['target_objects'].split('|') if a in D and placed(x)]
    curated = collections.defaultdict(set)
    for t in rules:
        for e in t['evidence']:
            curated[e['ttp']].add((ACTION[t['family']], e['asset']))
    Q = [q for q, e in sorted(E.items()) if (e['item_kind'] in TECHNIQUES or q in curated)]
    words = [('SPARTA:'+r['object_id'], re.compile(r['words'], re.I)) for r in table('subsystems.tsv', quoting=csv.QUOTE_NONE)]
    excluded = {(r['technique'], r['asset']) for r in table('target_exclusions.tsv')}
    # The ground framework lists representative techniques for a group of functions. The definition of a
    # technique decides whether it reaches one function of the group or the ground system that holds the group.
    named, areas = collections.defaultdict(set), collections.defaultdict(set)
    for r in table('group_targets.tsv'):
        for g in near[r['function']]['part of'] if r['function'] in E else ():
            named[r['technique'], g].add((r['action'], r['function']))
    for a, e in E.items():
        if e['item_kind'] == 'gnd_fg':
            areas[a].update(x for x in e['areas'] if placed(x))
    pairs, acts, reason, outside = {}, {}, {}, {}
    for q in Q:
        out = {}
        mine = readings[q]
        # The definition decides the action. A published verb decides it where no reading is recorded.
        text = {a for r in mine for a in r['action'].split('|') if a in FAMILY}
        acts[q] = set(text)
        stated = lambda act: {act} if not text or act in text else text
        for verb, a in published[q]:
            if verb in VERB:
                for x in place(a):
                    act = VERB[verb]
                    kind = S[D[x]['stencil']]['dfd_type']
                    # An attacker who opens a session misuses the exchange. Nothing in transit is changed.
                    if verb == 'creates' or verb == 'create':
                        act = 'misuses' if kind == 'DATA FLOW' else act
                    # Most attacks leave a log entry. The log is the target only when the technique says so.
                    if D[x]['stencil'] == 'S.data_storage.event_logs' and not re.search(r'\blogs?\b|logging|audit', E[q]['name']+E[q]['definition'], re.I):
                        continue
                    for act in {act} if act == 'misuses' and text == {'modifies'} and kind == 'DATA FLOW' else stated(act):
                        acts[q].add(act)
                        out.setdefault((act, x), 'published relation')
        for r in mine:
            for a in [x for t in r['target_objects'].split('|') for x in place(t)]:
                for act in filter(FAMILY.get, r['action'].split('|')):
                    out.setdefault((act, a), 'source text')
            if not r['target_objects']:
                # ATT&CK for ICS and ASSURE A38 publish the target and leave the action to the text.
                for verb, a in published[q]:
                    if verb in ('targets', 'threat to'):
                        for x in place(a):
                            for act in filter(FAMILY.get, r['action'].split('|')):
                                out.setdefault((act, x), 'published relation')
        for pair in curated[q]:
            for act in stated(pair[0]):
                acts[q].add(act)
                for x in place(pair[1]):
                    out.setdefault((act, x), 'published relation')
        first = [E[q]['definition'], E[q]['name']]
        for how, a in sorted(lists[q]):
            hits = []
            if how == 'representative ATT&CK techniques':
                for act, f in named[q, a]:
                    out.setdefault((act, f), 'published list')
                hits = [] if named[q, a] else sorted(areas[a])
            elif not re.match('SPARTA:(REC|RD)-', q):
                # SPARTA lists almost every technique for almost every subsystem, so its own text must name the part.
                hits = [x for x, w in words if x == a and placed(x) and (w.search(first[1]) or len(w.findall(first[0])) > 1)]
            for x in hits:
                for act in acts[q]:
                    out.setdefault((act, x), 'published list')
        # A forged or stolen credential takes effect where it is presented. The store of the owner stays unchanged.
        presented = {(act, x) for act, x in out if act in ('impersonates', 'misuses') and D[x]['stencil'] in CREDENTIALS}
        for act, x in sorted(presented):
            how = out.pop((act, x))
            if not any(a == act for a, _ in set(out) - presented):
                out[act, 'D3FEND:AuthenticationService'] = how
        out = {k: v for k, v in out.items() if (q, k[1]) not in excluded}
        if out and not any(r['action'] == 'prepares' for r in mine):
            pairs[q] = out
        elif any(r['action'] == 'prepares' for r in mine):
            outside[q] = 'prepares the attack outside the modeled system'
        elif any(r['action'] == 'none' for r in mine) or not E[q]['definition'] and not any(near[q][k] for k in ('corresponds to', 'part of', 'replaced by')):
            outside[q] = 'has no target in the KBs'
    # A narrower technique keeps the action and the target of the broader one. A technique whose text the
    # snapshot does not contain takes them from the technique that its publisher declares equal.
    for _ in range(6):
        new = {}
        for q in Q:
            if q in pairs or q in outside:
                continue
            for kind in ('replaced by', 'part of', 'corresponds to') if not E[q]['definition'] or not readings[q] else ('replaced by', 'part of'):
                peers = [p for p in near[q][kind] if p in pairs]
                found = {k: 'common object' for p in peers for k in pairs[p]
                         if not acts[q] or k[0] in acts[q]} or {k: 'common object' for p in peers for k in pairs[p]}
                if found:
                    new[q] = (found, peers)
                    break
                if any(p in outside for p in near[q][kind]):
                    outside[q] = next(outside[p] for p in sorted(near[q][kind]) if p in outside)
                    break
        if not new:
            break
        for q, (found, peers) in new.items():
            pairs[q] = found
            reason[q] = peers
    return Q, pairs, reason, outside


def derive(base):
    data, D, S, rules, rows, _ = load(base)
    E = data['objects']
    Q, pairs, peers, outside = link(data, D, S, rules, rows)
    checked = input_checked(E, rows)
    # Curated preconditions of earlier rules, by technique, action and stencil.
    known, stated = collections.defaultdict(set), collections.defaultdict(list)
    for t in rules:
        act = ACTION[t['family']]
        for c in t['conditions']:
            g = c['graph']
            guard = {('anchor', k) for k, v in c['attributes'].items() if WEAK.get(k) == v}
            guard |= {('flow', k) for k, v in g.get('flow_attrs', {}).items() if WEAK.get(k) == v}
            for q in t['source_ttp_ids']:
                known[q, act, c['stencil_id']].add(frozenset(guard))
                known[q, c['stencil_id']].add(frozenset(guard))
                stated[q, act, c['stencil_id']].append(c)
    onboard = {r['technique'] for r in table('onboard_techniques.tsv')}
    paths = {}
    def expects(q, act, stencil):
        """Preconditions of the technique that a model may leave open but not contradict."""
        conditions = stated[q, act, stencil]
        out = {}
        for side, pick in (('anchor', lambda c: c['attributes']), ('flow', lambda c: c['graph'].get('flow_attrs', {}))):
            shared = set.intersection(*(set(pick(c)) for c in conditions)) if conditions else set()
            values = {k: sorted({pick(c)[k] for c in conditions}) for k in sorted(shared) if k not in WEAK and k != 'platform'}
            if values:
                out[side] = values
        if conditions and all(c['graph'].get('flow') for c in conditions):
            out['flows'] = sorted({c['graph']['flow'] for c in conditions})
        return out, bool(conditions) and all(c['graph'].get('boundary') for c in conditions), {c['graph'].get('crossing') for c in conditions}
    def put(q, asset, how, act, stencil, role, attributes, scope, graph, guards, expected=None):
        guards = {(o, k) for o, k in guards if k not in attributes}
        # The channel already states these facts, and the editor infers them in the same way.
        for a in (attributes, graph.get('flow_attrs', {})):
            linked = a.get('path') in ('uplink', 'downlink', 'crosslink')
            if (linked or a.get('medium') == 'RF' or a.get('link_medium') == 'wireless') and a.get('delivery') == 'network':
                del a['delivery']
            if (linked or a.get('medium') == 'RF') and a.get('link_medium') == 'wireless':
                del a['link_medium']
        extra = {'expects': expected} if expected else {}
        key = json.dumps([act, stencil, role, attributes, scope, graph, sorted(guards), extra], sort_keys=True)
        paths.setdefault((act, stencil), {}).setdefault(key, dict(anchor_role=role, stencil_id=stencil, attributes=attributes,
            scope=scope, graph=graph, **extra, guards=[dict(on=o, key=k, weak=WEAK[k]) for o, k in sorted(guards)], evidence={}))['evidence'].setdefault((q, asset), how)
    def guard(q, act, stencil):
        """Sets of protections, one for each alternative path. The words of the technique select them."""
        return sorted(known[q, act, stencil] or known[q, stencil], key=sorted) or [worded(q, act, stencil)]
    def worded(q, act, stencil):
        kind = S[stencil]['dfd_type']
        if kind == 'DATA STORE':
            return {('flow', 'authorization')} if act != 'misuses' else set()
        head = E[q]['name']+' '+E[q]['definition'][:160]
        def place(keys):
            own = {('anchor', k) for k in keys if WEAK[k] in S[stencil]['attributes'].get(k, '').split('|')}
            carried = {('flow', k) for k in keys if k in ('message_freshness', 'source_authentication', 'rate_limiting', 'confidentiality')}
            return own or (carried if kind == 'PROCESS' else set())
        for a, words, keys in GUARDS:
            if a == act and re.search(words, head, re.I) and (out := place(keys.split())):
                return out
        # Encryption does not stop an attacker who already holds the data and sends it out.
        return set() if re.search('exfiltrat', head, re.I) else place(DEFAULT.get((kind, act), []))
    for q, found in pairs.items():
        if E[q]['status'] in WITHDRAWN:
            continue
        for (act, asset), how in found.items():
            stencil, own = D[asset]['stencil'], dict(D[asset]['attributes'])
            kind = S[stencil]['dfd_type']
            scope = {}
            if 'platform' in own:
                scope['platform'] = own.pop('platform')
            elif E[q]['kb'] in SPACE | UAV and not asset.startswith('AEROGND:'):
                scope['platform'] = 'satellite' if E[q]['kb'] in SPACE else 'UAV'
            if 'platform' not in S[stencil]['attributes'] or stencil.startswith(SHARED):
                scope = {}
            # Every exchange carries a digital message. The value separates nothing in a DFD.
            if own.get('message_purpose') == 'digital_message':
                own.pop('message_purpose')
            # A transceiver includes its receiver and transmitter.
            if own.get('transceiver_role') == 'bidirectional':
                own.pop('transceiver_role')
            graph = {}
            name = E[q]['name'] if E[q]['kb'] != 'AERO' else E[q]['definition'][:120]
            if kind == 'DATA FLOW':
                role = 'flow'
                if WIRELESS.search(name) and act in ('disrupts', 'discloses') and 'wireless' in S[stencil]['attributes'].get('link_medium', '') and own.get('path') != 'bus_transfer' and own.get('delivery') != 'ipc':
                    own['link_medium'] = 'wireless'
            elif kind == 'DATA STORE':
                role = 'source' if act in ('discloses', 'misuses') else 'target'
                ops = [o for o in STORE[act] if (o in ('read', 'enumerate', 'export')) == (role == 'source')]
                graph = {'flow': 'F.exchange.store_access', 'flow_attrs': {'operation': ops}}
            else:
                role = 'source' if act == 'discloses' else 'target'
                if act == 'disrupts' and stencil.startswith('P.communications') and re.search(r'\bjam|radio|\bRF\b', name, re.I):
                    graph['flow_attrs'] = {'link_medium': 'wireless'}
            if OUTSIDE.search(E[q]['name']) and kind == 'PROCESS' and act != 'discloses':
                graph.update(boundary=True, crossing='in')
            expected, boundary, crossing = expects(q, act, stencil)
            if kind == 'DATA STORE':
                expected = {}
            elif boundary:
                graph['boundary'] = True
                if len(crossing) == 1 and None not in crossing:
                    graph['crossing'] = min(crossing)
            if 'anchor' in expected:
                expected['anchor'] = {k: v for k, v in expected['anchor'].items() if k not in own}
                expected = {k: v for k, v in expected.items() if v}
            # The definition places the attack on the spacecraft. Another stated deployment rules the path out.
            open_place = 'deployment' not in own and 'deployment' not in S[stencil]['fixed'] and 'vehicle' in S[stencil]['attributes'].get('deployment', '').split('|')
            if q in onboard and kind != 'DATA FLOW' and open_place:
                expected['anchor'] = {'deployment': ['vehicle'], **expected.get('anchor', {})}
            validates = kind == 'PROCESS' and 'input_validation' in S[stencil]['attributes']
            for guards in guard(q, act, stencil):
                if q in checked and validates:
                    guards = set(guards) | {('anchor', 'input_validation')}
                own_graph = json.loads(json.dumps(graph))
                # A flood of new entries pushes the older ones out of a log.
                if ('anchor', 'retention') in guards and act == 'disrupts':
                    own_graph['flow_attrs']['operation'] = STORE['modifies']
                put(q, asset, how, act, stencil, role, dict(own), scope, own_graph, guards, expected)
    def record(act, stencil):
        s, kind = S[stencil], S[stencil]['dfd_type']
        noun = ' '.join(w if re.search('[A-Z]', w[1:]) else w.lower() for w in s['name'].split())
        noun = {'generic flow': 'data exchange', 'generic store': 'data store'}.get(noun, noun)
        name = NAME.get((kind, act), NAME['PROCESS', act])+' '+noun
        return dict(threat_id=slug(name), name=name, family=FAMILY[act], action=act, dfd_kind=kind,
                    description=TEXT[kind][act].format(s=noun, S=noun[:1].upper()+noun[1:]), target_stencil_ids=[stencil], conditions=[])
    threats = {}
    for (act, stencil), found in sorted(paths.items()):
        t = threats[act, stencil] = record(act, stencil)
        for _, p in sorted(found.items()):
            p['evidence'] = [[q, a, how] for (q, a), how in sorted(p['evidence'].items())]
            t['conditions'].append(p)
    # The stencil hierarchy relates threats. A narrower flow is a kind of exchange. A system contains its
    # functions, and a function receives what enters its system from outside. A threat takes the related
    # paths as well ('from'). A stencil without evidence of its own shares the related threat ('covers').
    direct, related = dict(threats), collections.defaultdict(list)
    for stencil, s in sorted(S.items()):
        for parent in s['parents'] if s.get('direction') != 'storage' else []:
            for act in FAMILY:
                for source, target, via in ((parent, stencil, 'kind' if s['dfd_type'] == 'DATA FLOW' else 'system'), (stencil, parent, 'part')):
                    t = direct.get((act, source))
                    if t and (via != 'part' or s['dfd_type'] != 'DATA FLOW') and any(fits(p, S[target], via) for p in t['conditions']):
                        related[act, target].append((via, t))
    # A system also holds computers, software, network interfaces and similar parts that have stencils
    # of their own (system_parts.tsv). It takes the paths of these parts and of their functions.
    # The network of a system is that of its trust domain, so an entry into the domain reaches the system.
    domain = set()
    for r in table('system_parts.tsv'):
        if unknown := [b for b in r['basis'].split('|') if b not in E]:
            raise ValueError('Unknown basis in system_parts.tsv: '+', '.join(unknown))
        system, part = r['system'], r['part']
        for source in [part]+[x for x, s in sorted(S.items()) if part in s['parents'] and r['reach'] == 'all']:
            if source == system or system in S[source]['parents']:
                continue
            for act in FAMILY:
                t = direct.get((act, source))
                if t and not any(x is t for _, x in related[act, system]) and any(fits(p, S[system], 'component') for p in t['conditions']):
                    related[act, system].append(('component', t))
                    if r['reach'] == 'domain':
                        domain.add((act, system, t['threat_id']))
    # A function that runs as software processes input, so it takes the paths of software that arrive with
    # the input (software_functions.tsv).
    borne = {q for q in Q if INPUT_BORNE & set(methods(E[q]))}
    # It also opens stores on behalf of the input, so a path or a command in the input reaches the stored
    # data through the function. These paths need a flow between the function and the store.
    opened = {q for q in Q if ACCESS_BORNE & set(methods(E[q]))}
    software = {r['part'] for r in table('software_functions.tsv')}
    for r in table('software_functions.tsv'):
        software.add(r['function'])
        if unknown := [b for b in r['basis'].split('|') if b not in E]:
            raise ValueError('Unknown basis in software_functions.tsv: '+', '.join(unknown))
        for act in FAMILY:
            t = direct.get((act, r['part']))
            if t and any(fits(p, S[r['function']], 'component') and any(e[0] in borne for e in p['evidence']) for p in t['conditions']):
                related[act, r['function']].append(('software', t))
    for (act, store), t in sorted(direct.items()):
        if S[store]['dfd_type'] == 'DATA STORE' and any(e[0] in opened for p in t['conditions'] for e in p['evidence']):
            for function in sorted(software):
                related[act, function].append(('access', t))
    def protections(act, stencil, source):
        """The protections of a narrower exchange that the general exchange cannot state."""
        own = collections.defaultdict(list)
        for p in paths.get((act, stencil), {}).values():
            for q in {e[0] for e in p['evidence']}:
                own[q].append({(g['on'], g['key']) for g in p['guards']})
        out = {}
        for q in sorted({e[0] for p in source['conditions'] for e in p['evidence']}):
            sets = own[q] or list(known[q, act, stencil])
            if sets and (keys := set.intersection(*map(set, sets))):
                out[q] = [dict(on=o, key=k, weak=WEAK[k]) for o, k in sorted(keys)]
        return dict(guards=out) if out else {}
    def link_to(act, stencil, via, source):
        return dict(via=via, **(protections(act, stencil, source) if via == 'kind' else {}),
                    **(dict(domain=True) if via == 'component' and (act, stencil, source['threat_id']) in domain else {}))
    for (act, stencil), found in sorted(related.items()):
        parts = [t for via, t in found if via in ('part', 'component')]
        # A system whose functions are threatened in several places has one threat that combines them.
        if (act, stencil) in direct or len(parts) > 1:
            t = threats.setdefault((act, stencil), record(act, stencil))
            t['from'] = [dict(threat=x['threat_id'], **link_to(act, stencil, via, x)) for via, x in found]
        else:
            for via, t in found:
                t.setdefault('covers', []).append(dict(stencil=stencil, **link_to(act, stencil, via, t)))
    if len({t['threat_id'] for t in threats.values()}) != len(threats):
        raise ValueError('Repeated threat ID')
    return sorted(threats.values(), key=lambda t: (t['name'].casefold(), t['threat_id'])), dict(techniques=Q, pairs=pairs, peers=peers, outside=outside)


def fits(path, stencil, via):
    """A path keeps its attributes in a related stencil. A system does not show those of its functions."""
    wanted = path.get('expects', {}).get('anchor', {})
    if any(k in wanted and stencil['attributes'][k] not in wanted[k] for k in stencil['fixed']):
        return False
    if via in ('component', 'software'):
        return not any(k in path['attributes'] and stencil['attributes'][k] != path['attributes'][k] for k in stencil['fixed'])
    return via == 'part' or all(v in stencil['attributes'].get(k, '').split('|') for k, v in path['attributes'].items())


def encode(threats, objects, rows):
    """The threat catalog, with the attack methods that its techniques name."""
    used = sorted({e[0] for t in threats for p in t['conditions'] for e in p['evidence']})
    named = {q: m for q in used if (m := methods(objects[q]))}
    texts = {k: v[1] for k, v in METHODS.items()}
    return (json.dumps(dict(threats=threats, methods=dict(texts=texts, actions=METHOD_ACTIONS, techniques=named, input_borne=sorted(INPUT_BORNE), access_borne=sorted(ACCESS_BORNE), input_checked=sorted(input_checked(objects, rows) & set(used)))), ensure_ascii=False, sort_keys=True, separators=(',', ':'))+'\n').encode()


if __name__ == '__main__':
    T, r = derive(HERE.parents[1]/'outputs/kb_rebuild/current')
    print(len(r['techniques']), 'techniques', len(r['pairs']), 'linked', len(r['outside']), 'outside the model', len(T), 'threats',
          sum(len(t['conditions']) for t in T), 'paths on', len({t['target_stencil_ids'][0] for t in T}), 'stencils')
