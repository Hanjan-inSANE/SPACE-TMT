/** Use the very same validity checks for the editor and the rule evaluator. */
const allowedGraphKeys = new Set(['flow', 'flow_attrs', 'source_deployment', 'target_deployment',
  'source_kind', 'target_kind', 'source_role', 'target_role', 'source_attrs', 'target_attrs',
  'boundary', 'crossing', 'party', 'receiver'
]);
const branchKeys = new Set(['anchor_role','stencil_id','attributes','graph','before','after']);
const storeRead = new Set(['read', 'enumerate', 'export']);
const compatible = (...elements) => new Set(elements.map(e => e.attrs?.platform).filter(Boolean)).size <= 1;
const inside = (n, b) => n.x >= b.x && n.y >= b.y && n.x+n.w <= b.x+b.w && n.y+n.h <= b.y+b.h;
const overlaps = (n,b) => n.x < b.x+b.w && b.x < n.x+n.w && n.y < b.y+b.h && b.y < n.y+n.h;

// Logical membership depends on complete endpoints. An arrow drawn through a
// third domain is not evidence that a process in that domain handled the data.
export function trustIndex(model, rows) {
  const boxes = model.nodes.filter(n=>rows[n.stencilId]?.dfd_type==='TRUST BOUNDARY');
  const membership = new Map(), ambiguous = new Set(), issues = [], invalid = new Set();
  const warn = (n,message) => issues.push({id:n.id,kind:'node',message:n.name+' · '+message});
  for (const [i,a] of boxes.entries()) for (const b of boxes.slice(i+1)) {
    if (overlaps(a,b) && inside(a,b)===inside(b,a)) {
      invalid.add(a); invalid.add(b);
      warn(a,'Separate or nest the trust boundaries: '+b.name);
    }
  }
  for (const n of model.nodes) {
    if (rows[n.stencilId]?.dfd_type==='TRUST BOUNDARY') continue;
    const domains = new Set();
    for (const b of boxes) {
      if (!overlaps(n,b)) continue;
      if (!inside(n,b)) {
        ambiguous.add(n.id);
        warn(n,'Place the whole element inside or outside '+b.name+'.');
      } else if (invalid.has(b)) ambiguous.add(n.id);
      else domains.add(b.id);
    }
    membership.set(n.id,domains);
  }
  function crossings(e) {
    const a=membership.get(e.source), b=membership.get(e.target);
    if (!a || !b || ambiguous.has(e.source) || ambiguous.has(e.target)) return null;
    return [...[...a].filter(id=>!b.has(id)).map(id=>({id,direction:'out'})),
            ...[...b].filter(id=>!a.has(id)).map(id=>({id,direction:'in'}))];
  }
  return {membership,ambiguous,issues,crossings};
}
const receivesNavigation = (t, rows) => rows[t.stencilId]?.dfd_type === 'PROCESS' &&
  (t.attrs?.navigation_source === 'GNSS' || t.attrs?.gnss_receiver === 'present');

export function attributeIssue(n, rows) {
  const a = n.attrs || {},
    r = rows[n.stencilId];
  if (!r || Object.entries(a).some(([k, v]) => k === 'product' ? typeof v !== 'string' :
    !r.attributes[k]?.split('|').includes(v)))
  return 'An attribute does not belong to the selected role.';
  if (r.fixed.some(k => a[k] !== r.attributes[k])) return 'Missing or conflicting role constraint.';
  if (a.radio_type && a.carrier !== 'RF' || a.emitter === 'laser' && (a.carrier !== 'optical' || a
      .transceiver_role === 'receive')) return 'Choose a compatible transceiver carrier and role.';
  if (a.audience === 'public' && a.exposure === 'internal')
  return 'Public access conflicts with internal exposure.';
  if (a.network_scope === 'internet' && a.exposure === 'internal')
  return 'Internet scope conflicts with internal exposure.';
  if (a.server_role && a.compute_role && a.compute_role !== 'server')
  return 'A server function requires a server role.';
  if (a.key_role && a.key_family === 'symmetric' || a.key_family && a.credential_kind && a
    .credential_kind !== 'cryptographic_key') return 'Check the key family and credential type.';
  if (a.certificate_role && a.credential_kind && a.credential_kind !== 'certificate')
  return 'Check the certificate type.';
  if (a.dns_operation && a.service && a.service !== 'dns') return 'A DNS operation requires DNS service.';
  if (a.ipc_mechanism && a.delivery === 'network') return 'A local pipe cannot be a network delivery.';
  if ((a.ipc_mechanism || a.delivery === 'ipc') && (a.medium === 'RF' || a.link_medium === 'wireless' || a.radio_network))
    return 'A local IPC operation cannot also be a wireless link.';
  if (a.channel_allocation === 'dedicated' && a.medium !== 'RF')
  return 'Choose RF for a dedicated radio channel.';
  if (a.network_service === 'present' && a.execution_role && a.execution_role !== 'service')
  return 'Check the service execution role.';
  if (a.analysis_mode && a.application_kind && a.application_kind !== 'analysis_tool' || a.test_scope && a
    .application_kind && a.application_kind !== 'test_execution_tool')
  return 'Check the selected tool and its purpose.';
  if (a.snapshot_scope && a.stored_content && a.stored_content !== 'snapshot' || a.snapshot_mode && a
    .snapshot_scope === 'computing') return 'Check the snapshot content and scope.';
  return '';
}
export function flowIssue(e, s, t, rows) {
  if (!s || !t || s.id === t.id) return 'Choose two different endpoints.';
  const kind = n => rows[n.stencilId]?.dfd_type;
  const direction = rows[e.stencilId]?.direction || e.attrs?.path;
  if (kind(e) !== 'DATA FLOW' || [s, t].some(n => !['PROCESS', 'EXTERNAL ENTITY', 'DATA STORE'].includes(
      kind(n))) ||
    ![s, t].some(n => kind(n) === 'PROCESS'))
  return 'A flow must connect to a process. A boundary cannot be an endpoint.';
  for (const endpoint of [s, e, t]) {
    const issue = attributeIssue(endpoint, rows);
    if (issue) return issue;
  }
  if (direction !== 'storage' && [s, t].some(n => kind(n) === 'DATA STORE'))
  return 'Use store access and select the operation.';
  if (!compatible(...(direction === 'navigation_signal' ? [e, t] : [s, e, t])))
  return 'The flow and endpoints have conflicting platforms.';
  if (['uplink', 'downlink', 'bus_transfer', 'crosslink', 'navigation_signal'].includes(direction) && [s, t]
    .some(n => kind(n) === 'DATA STORE'))
    return 'Connect the channel to the process that reads or writes the store.';
  const sd = s.attrs?.deployment,
    td = t.attrs?.deployment;
  if (e.attrs?.radio_network && e.attrs.medium !== 'RF')
return 'A radio network requires RF as its medium.';
  if (e.attrs?.management_frame_protection && e.attrs?.radio_network !== 'wifi')
  return 'Choose Wi-Fi for management frame protection.';
  if (e.attrs?.medium === 'electrical' && e.attrs?.link_medium === 'wireless' || e.attrs?.medium === 'RF' &&
    e.attrs?.link_medium === 'wired')
    return 'Link type and transmission medium disagree.';
  if (direction === 'storage') {
    if (!rows[e.stencilId].attributes.operation.split('|').includes(e.attrs?.operation))
    return 'Select the storage operation.';
    const read = storeRead.has(e.attrs.operation);
    if (kind(read ? s : t) !== 'DATA STORE' || kind(read ? t : s) !== 'PROCESS')
      return read ? 'Read, export and enumerate go from store to process.' :
        'Write, create, delete and append go from process to store.';
    return '';
  }
  const signalPath = ['uplink', 'downlink', 'crosslink', 'navigation_signal'].includes(direction) ||
    (!direction && ['RF', 'optical'].includes(e.attrs?.medium));
  if (signalPath && (rows[s.stencilId]?.direction === 'transceiver' && s.attrs?.transceiver_role ===
      'receive' ||
      rows[t.stencilId]?.direction === 'transceiver' && t.attrs?.transceiver_role === 'transmit'))
    return 'The transceiver role contradicts the signal direction.';
  if (e.attrs?.bus_protocol && direction !== 'bus_transfer')
  return 'Choose the onboard bus path for a bus protocol.';
  if (direction === 'bus_transfer' && (e.attrs?.medium === 'RF' || e.attrs?.link_medium === 'wireless' || e
      .attrs?.delivery === 'network'))
    return 'An internal bus cannot also be an external network or wireless path.';
  if (['uplink', 'downlink', 'crosslink'].includes(direction) && (e.attrs?.link_medium === 'wired' || e
      .attrs?.medium === 'electrical' || e.attrs?.delivery === 'ipc'))
    return 'A vehicle link requires a compatible channel.';
  if (signalPath && [s, t].some(n => n.attrs?.carrier && e.attrs?.medium && n.attrs.carrier !== e.attrs
      .medium))
    return 'The selected carrier and transmission medium disagree.';
  switch (direction) {
    case 'uplink':
      if (!['ground', 'user_site'].includes(sd) || td !== 'vehicle')
      return 'Set uplink endpoints from ground or user site to vehicle.';
      break;
    case 'downlink':
      if (sd !== 'vehicle' || !['ground', 'user_site'].includes(td))
      return 'Set downlink endpoints from vehicle to ground or user site.';
      break;
    case 'bus_transfer':
    case 'crosslink':
      if (sd !== 'vehicle' || td !== 'vehicle') return 'Both endpoints must be deployed on a vehicle.';
      break;
    case 'navigation_signal':
      if (kind(s) !== 'EXTERNAL ENTITY' || s.attrs?.navigation_source !== 'GNSS' || td !== 'vehicle' || !
        receivesNavigation(t, rows))
        return 'Connect a navigation source to an onboard GNSS receiver or specify receiver capability.';
      break;
  }
  return '';
}

export function diagramIssues(model, rows) {
  const nodes = new Map(model.nodes.map(n => [n.id, n])),
    seenIn = new Set(),
    seenOut = new Set(),
    issues = trustIndex(model,rows).issues;
  for (const e of model.edges) {
    const reason = flowIssue(e, nodes.get(e.source), nodes.get(e.target), rows);
    if (reason) issues.push({
      id: e.id,
      kind: 'edge',
      message: e.name + ' · ' + reason
    });
    else {
      seenOut.add(e.source);
      seenIn.add(e.target)
    }
  }
  for (const n of model.nodes) {
    const invalid = attributeIssue(n, rows);
    if (invalid) issues.push({
      id: n.id,
      kind: 'node',
      message: n.name + ' · ' + invalid
    });
    if (rows[n.stencilId]?.dfd_type !== 'PROCESS') continue;
    const missing = [!seenIn.has(n.id) && 'input', !seenOut.has(n.id) && 'output'].filter(Boolean);
    if (missing.length) issues.push({
      id: n.id,
      kind: 'node',
      code: 'incomplete-process',
      message: n.name + ' · Missing ' + missing.join(' and ') + '.'
    });
  }
  return issues;
}

// The order of keys in a KB record has no semantic significance. Preserve the
// position of each predicate (e.g. source vs target, prior vs subsequent leg).
function predicateKey(value) {
  return JSON.stringify(value, (_,v)=>v && typeof v==='object' && !Array.isArray(v)
    ? Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])) : v);
}

function summarizes(specific, general) {
  const a=specific.branch.attributes || {}, b=general.branch.attributes || {};
  return Object.keys(a).length>Object.keys(b).length &&
    Object.entries(b).every(([key,value])=>a[key]===value);
}

// Keep the original evidence and its exact scope without mutating either
// catalog entry or implying that the generic source proves the narrower fact.
function retainEvidence(hit, {owner,branch,path}) {
  if (hit===owner) return;
  let evidence=hit.coveredThreats.find(x=>x.threat===owner.threat && x.branch===branch);
  if (!evidence) {
    evidence={threat:owner.threat,branch,flowIds:new Set()};
    hit.coveredThreats.push(evidence);
  }
  for (const edge of path) evidence.flowIds.add(edge.id);
}

export function kbMatches(model, rows, threats) {
  const nodes = new Map(model.nodes.map(n => [n.id, n]));
  const kind = n => rows[n?.stencilId]?.dfd_type;
  const attrs = (n, a) => Object.entries(a || {}).every(([k, v]) =>
    v === n.attrs?.[k] && rows[n.stencilId]?.attributes[k]?.split('|').includes(v));
  const valid = model.edges.filter(e => !flowIssue(e, nodes.get(e.source), nodes.get(e.target), rows));
  const trust=trustIndex(model,rows);
  const incoming=new Map(), outgoing=new Map();
  for(const e of valid) for(const [map,id] of [[incoming,e.target],[outgoing,e.source]]) {
    if(!map.has(id)) map.set(id,[]);
    map.get(id).push(e);
  }

  function witness(e, g) {
    if (!g || Object.keys(g).some(k=>!allowedGraphKeys.has(k))) return false;
    const s = nodes.get(e.source),
      t = nodes.get(e.target);
    if (g.flow && e.stencilId !== g.flow || !attrs(e, g.flow_attrs) || !attrs(s, g.source_attrs) || !attrs(
        t, g.target_attrs) ||
      g.source_deployment && s.attrs?.deployment !== g.source_deployment ||
      g.target_deployment && t.attrs?.deployment !== g.target_deployment ||
      g.source_kind && kind(s) !== g.source_kind || g.source_role && s.stencilId !== g.source_role ||
      g.target_kind && kind(t) !== g.target_kind || g.target_role && t.stencilId !== g.target_role ||
      g.receiver && (g.receiver !== 'GNSS' || !receivesNavigation(t, rows)) ||
      g.party && ![s, t].some(n => n.stencilId === g.party)) return false;
    if (g.crossing && (!g.boundary || !['in', 'out'].includes(g.crossing))) return false;
    if (g.boundary && (g.boundary !== true || !trust.crossings(e)?.some(c=>!g.crossing || c.direction===g.crossing))) return false;
    return true;
  }
  const hits = [];
  for (const threat of threats) {
    const matched = new Map();
    for (const branch of threat.conditions) {
      const g = branch.graph || {},
        role = branch.anchor_role;
      if (!['node', 'flow', 'source', 'target'].includes(role) ||
        Object.keys(branch).some(k=>!branchKeys.has(k)) ||
        ['before','after'].some(k=>Object.hasOwn(branch,k) &&
          (role==='node'||rows[branch[k]?.flow]?.dfd_type!=='DATA FLOW')) ||
        Object.keys(g).some(k => !allowedGraphKeys.has(k))) continue;
      for (const instance of role === 'flow' ? valid : model.nodes) {
        if (instance.stencilId !== branch.stencil_id || !attrs(instance, branch.attributes)) continue;
        const paths = [];
        if (role === 'node') {
          if (Object.keys(g).length) continue
          paths.push([]);
        } else {
          const anchors=role==='flow'?[instance]:(role==='source'?outgoing:incoming).get(instance.id) || [];
          // Optional adjacent legs must join the exact same directed path.
          // Never combine a write on one store with a read on another.
          for (const e of anchors) {
            if(!witness(e,g)) continue;
            const prior=branch.before?(incoming.get(e.source)||[]).filter(x=>x!==e&&witness(x,branch.before)):[];
            const next=branch.after?(outgoing.get(e.target)||[]).filter(x=>x!==e&&witness(x,branch.after)):[];
            if ((branch.before&&!prior.length)||(branch.after&&!next.length)) continue;
            paths.push([e,...prior,...next]);
          }
          if (!paths.length) continue;
        }
        if (!matched.has(instance.id)) {
          const hit = {
            threat,
            instance,
            branch,
            branches: [],
            paths: [],
            coveredThreats: [],
            flowIds: new Set(),
            kind: role === 'flow' ? 'edge' : 'node'
          };
          matched.set(instance.id, hit);
          hits.push(hit);
        }
        const hit = matched.get(instance.id);
        for (const path of paths) hit.paths.push({owner:hit,branch,path});
      }
    }
  }
  // A specialized finding covers only the same mechanism on the very same
  // exchange. Another operation on this node is evaluated independently.
  const groups = new Map();
  for (const hit of hits) for (const item of hit.paths) {
    const t=hit.threat, b=item.branch;
    // Only specialize the affected asset. Keep distinct graph requirements,
    // directions, mechanisms and adjacent legs independent.
    if (t.fallback || !t.family || !t.mechanism || !t.action) continue;
    const key=predicateKey([hit.instance.id,item.path[0]?.id,t.family,t.mechanism,
      t.action,t.action_relation,t.specific_for,b.anchor_role,b.stencil_id,b.graph||{},b.before,b.after]);
    if (!groups.has(key)) groups.set(key,[]);
    groups.get(key).push(item);
  }
  for (const group of groups.values()) {
    if (group.length<2) continue;
    const winners=group.filter(item=>!group.some(other=>summarizes(other,item)));
    for (const item of group) for (const winner of winners)
      if (winner.owner!==item.owner && summarizes(winner,item)) {
        item.subsumed=true;
        retainEvidence(winner.owner,item);
      }
  }
  const covered = new Map();
  for (const hit of hits) {
    const key=hit.threat.specific_for;
    if (!key) continue;
    if (!covered.has(key)) covered.set(key,new Map());
    const byFlow=covered.get(key);
    for (const {path,subsumed} of hit.paths) {
      // An adjacent leg is evidence, not the operation covered by this rule.
      if (subsumed || !path.length) continue;
      const id=path[0].id;
      if (!byFlow.has(id)) byFlow.set(id,new Set());
      byFlow.get(id).add(hit);
    }
  }
  for (const hit of hits) {
    const winners=hit.kind==='edge' && covered.get(hit.threat.fallback)?.get(hit.instance.id);
    if (winners) {
      for (const winner of winners) for (const item of hit.paths) retainEvidence(winner,item);
      delete hit.paths;
      hit.branch=undefined;
      continue;
    }
    for (const {branch,path,subsumed} of hit.paths) {
      if (subsumed) continue;
      if (!hit.branches.includes(branch)) hit.branches.push(branch);
      for (const e of path) hit.flowIds.add(e.id);
    }
    delete hit.paths;
    hit.branch=hit.branches[0];
  }
  return hits.filter(hit=>hit.branch);
}

// Collapse a linked full-model refinement to its parent interfaces. The
// selected system can have peers that have themselves been decomposed.
function compareLinked(model, parentId, detail, rows) {
  const coarse=trustIndex(model,rows), fine=trustIndex(detail,rows);
  const errors=diagramIssues(model,rows).map(i=>i.message);
  const original=new Map(model.nodes.map(n=>[n.id,n]));
  const ref=n=>n.parentNodeId || n.refParentNodeId || n.id;
  const mapped=new Map(detail.nodes.map(n=>[n.id,ref(n)]));
  const boundaries=m=>m.nodes.filter(n=>rows[n.stencilId]?.dfd_type==='TRUST BOUNDARY');
  const required=new Set(boundaries(model).map(n=>n.id));
  for(const b of boundaries(detail)) {
    if(!required.delete(ref(b))) errors.push('Unknown or repeated trust domain · '+b.name);
  }
  for(const id of required) errors.push('Missing trust domain · '+original.get(id).name);
  const signatures=(idx,e,translate)=>idx.crossings(e)?.map(c=>c.direction+' '+translate(c.id)).sort().join('|');
  const type=n=>rows[n?.stencilId]?.dfd_type;
  const systems=new Set(model.nodes.filter(n=>type(n)==='PROCESS' && rows[n.stencilId].level==='system').map(n=>n.id));
  const declared=detail.decomposition.parentNodeIds;
  if(!Array.isArray(declared) || declared.length!==systems.size ||
    new Set(declared).size!==systems.size || declared.some(id=>!systems.has(id)) || !systems.has(parentId))
    errors.push('The list of decomposed systems differs from the parent diagram.');
  const expected=new Map(model.edges.map(e=>[e.id,e]));
  const represented=new Set();
  for(const n of detail.nodes) {
    const id=ref(n), p=original.get(id);
    if(type(n)==='TRUST BOUNDARY') continue;
    if (!p || type(n)!==type(p) || (n.parentNodeId && n.refParentNodeId && n.parentNodeId!==n.refParentNodeId)
        || (n.stencilId!==p.stencilId && !rows[n.stencilId]?.parents.includes(p.stencilId))
        || (systems.has(id) && (n.parentNodeId!==id || !rows[n.stencilId]?.parents.includes(p.stencilId)))) {
      errors.push('Invalid parent role · '+n.name); continue;
    }
    if(represented.has(id) && !systems.has(id)) errors.push('Duplicate counterpart · '+n.name);
    represented.add(id);
    for (const key of Object.keys(p.attrs)) if(rows[n.stencilId].attributes[key] && p.attrs[key] && n.attrs[key]!==p.attrs[key])
      errors.push('Changed '+key+' · '+n.name);
    const domains=[...(fine.membership.get(n.id)||[])].map(b=>mapped.get(b)).sort();
    if(domains.join('|')!==[...(coarse.membership.get(id)||[])].sort().join('|'))
      errors.push('Changed trust domain · '+n.name);
  }
  for (const p of model.nodes) if(type(p)!=='TRUST BOUNDARY' && !represented.has(p.id))
    errors.push('Missing counterpart · '+p.name);
  for(const e of detail.edges) {
    const a=mapped.get(e.source), b=mapped.get(e.target);
    if(a===b && systems.has(a) && !e.refParentFlowId) continue;
    const old=expected.get(e.refParentFlowId);
    if(!old || old.source!==a || old.target!==b || old.name!==e.name ||
      (old.stencilId!==e.stencilId&&!rows[e.stencilId]?.parents.includes(old.stencilId)) ||
      Object.entries(old.attrs).some(([k,v])=>e.attrs[k]!==v) ||
      signatures(coarse,old,id=>id)!==signatures(fine,e,id=>mapped.get(id)))
      errors.push('Changed or extra interface · '+e.name);
    if(old) expected.delete(old.id);
  }
  for(const e of expected.values()) errors.push('Missing interface · '+e.name);
  return [...new Set([...errors,...diagramIssues(detail,rows).map(i=>i.message)])];
}

// Compare the external interface of one process to a separately saved refinement.
// Counterparts are identified by stable instance ID, or by an unambiguous name and role.
export function compareDecomposition(model, parentId, detail, rows) {
  const parent = model.nodes.find(n => n.id === parentId),
    issues = [];
  if (!parent || rows[parent.stencilId]?.level !== 'system' || rows[parent.stencilId].dfd_type !==
    'PROCESS')
    return ['Select a system process first.'];
  if (detail.decomposition?.scope==='all-processes') return compareLinked(model,parentId,detail,rows);
  const label = n => String(n.name ?? '').trim().toLowerCase();
  const local = new Set(),
    external = new Map(),
    inner = new Map(detail.nodes.map(n => [n.id, n]));
  const incident = model.edges.filter(e => [e.source, e.target].includes(parentId));
  const peers = new Set(incident.flatMap(e => [e.source, e.target]).filter(id => id !== parentId));
  const outside = model.nodes.filter(n => peers.has(n.id));
  const isChild = (child, system) => rows[child]?.parents.includes(system);
  for (const n of detail.nodes) {
    const role = rows[n.stencilId],
      same = outside.filter(x => x.stencilId === n.stencilId);
    const exact = same.find(x => x.id === n.id);
    const alike = same.filter(x => label(n) && label(x) === label(n));
    if (exact || alike.length === 1) {
      const peer = exact || alike[0];
      if ([...external.values()].includes(peer.id)) issues.push('Repeated peer · ' + n.name);
      external.set(n.id, peer.id);
      for (const k of ['platform', 'deployment'])
        if (peer.attrs[k] && peer.attrs[k] !== n.attrs[k]) issues.push('Changed peer ' + k + ' · ' + n
        .name);
    } else if (alike.length > 1) issues.push('Ambiguous peer · ' + n.name);
    else if (role.dfd_type === 'PROCESS') {
      if (!isChild(n.stencilId, parent.stencilId)) issues.push('Outside the selected responsibility · ' + n
        .name);
      else local.add(n.id);
      for (const k of ['platform', 'deployment'])
        if (parent.attrs[k] && n.attrs[k] && n.attrs[k] !== parent.attrs[k])
          issues.push('Conflicting ' + k + ' · ' + n.name);
    } else if (role.dfd_type === 'EXTERNAL ENTITY') issues.push('New external participant · ' + n.name);
  }
  if (!local.size) issues.push('No subordinate process found.');
  const indexes=new Map([model,detail].map(m=>[m,trustIndex(m,rows)]));
  for(const index of indexes.values()) issues.push(...index.issues.map(i=>i.message));
  const boxes=model.nodes.filter(n=>rows[n.stencilId]?.dfd_type==='TRUST BOUNDARY');
  const pairing=new Map();
  for(const n of detail.nodes.filter(n=>rows[n.stencilId]?.dfd_type==='TRUST BOUNDARY')) {
    const same=boxes.filter(b=>label(n) && label(b)===label(n));
    const id=n.refParentNodeId || boxes.find(b=>b.id===n.id)?.id || (same.length===1 && same[0].id);
    if(id && boxes.some(b=>b.id===id)) {
      if([...pairing.values()].includes(id)) issues.push('Repeated trust domain · '+n.name);
      pairing.set(n.id,id);
    }
  }
  const crossing = (m,e) => (indexes.get(m).crossings(e)||[])
    .map(c=>c.direction+' '+(m===model?c.id:pairing.get(c.id))).sort();
  const candidates = [];
  for (const e of detail.edges) {
    const a = external.get(e.source),
      b = external.get(e.target);
    if (!a && !b) continue;
    if (a && b) {
      issues.push('Flow between peers · ' + e.name);
      continue
    }
    candidates.push({
      e,
      fromPeer: !!a,
      peer: a || b,
      trust: crossing(detail, e)
    });
  }
  // More specific requirements take priority when there are parallel flows.
  const signatures = incident.map(e => {
    const fromPeer = e.target === parentId,
      peer = fromPeer ? e.source : e.target;
    const trust = crossing(model, e);
    const matches = candidates.filter(c => c.fromPeer === fromPeer && peer === c.peer &&
      (e.stencilId === c.e.stencilId || isChild(c.e.stencilId, e.stencilId)) &&
      Object.entries(e.attrs).every(([k, v]) => !v || c.e.attrs[k] === v) &&
      trust.every((v, i) => c.trust.filter(x => x === v).length >= trust.slice(0, i + 1).filter(x =>
        x === v).length));
    return {
      e,
      matches
    };
  });
  const owner = new Map();

  function assign(req, visited) {
    for (const c of req.matches) {
      if (visited.has(c)) continue;
      visited.add(c);
      if (!owner.has(c) || assign(owner.get(c), visited)) {
        owner.set(c, req);
        return true
      }
    }
    return false;
  }
  for (const req of signatures)
    if (!assign(req, new Set())) issues.push('Missing or changed interface · ' + req.e.name);
  for (const c of candidates)
    if (!owner.has(c)) issues.push('Additional interface · ' + c.e.name);
  for (const e of detail.edges) {
    const reason = flowIssue(e, inner.get(e.source), inner.get(e.target), rows);
    if (reason) issues.push(e.name + ' · ' + reason);
  }
  return issues;
}
