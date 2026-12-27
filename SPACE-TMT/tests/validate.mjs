import {
  readFileSync
} from 'node:fs';
import assert from 'node:assert/strict';
import {
  attributeIssue,
  flowIssue,
  kbMatches,
  expandThreats,
  diagramIssues,
  compareDecomposition
} from '../web/kb_match.mjs';
const folder = '../web/kb/';
const read = n => JSON.parse(readFileSync(new URL(folder + n + '.json', import.meta.url)));
const S = Object.fromEntries(read('catalog').stencils.map(s => [s.stencil_id, s]));
const T = expandThreats(read('threat_catalog'), S);
const first = a => Object.fromEntries(Object.entries(a || {}).map(([k, v]) => [k, [].concat(v)[0]]));
const node = (id, stencilId, attrs = {}, x = 0) => ({
  id,
  stencilId,
  attrs,
  x,
  y: 20,
  w: 100,
  h: 50
});
const edge = (stencilId, attrs, source = 'a', target = 'b') => ({
  id: 'e',
  source,
  target,
  stencilId,
  attrs
});
const withFixed = (entry) => {
  const s = S[entry.stencilId];
  assert.ok(s, entry.stencilId);
  for (const k of s.fixed) entry.attrs[k] ??= s.attributes[k];
  for (const [k, v] of Object.entries(entry.attrs)) assert.ok(s.attributes[k]?.split('|').includes(v),
    JSON.stringify(entry));
  return entry
};
assert.deepEqual(Object.keys(S).filter(k => S[k].dfd_type === 'TRUST BOUNDARY'), ['B.trust_domain']);
assert.deepEqual(S['B.trust_domain'].attributes, {});
let edges = 0,
  positive = 0,
  negative = 0,
  alternatives = 0,
  branches = 0;
for (const s of Object.values(S)) {
  const productInstance = withFixed({stencilId: s.stencil_id, attrs: {}});
  productInstance.attrs.product = 'Windows 7';
  assert.equal(attributeIssue(productInstance, S), '', s.name);
  productInstance.attrs.product = 7;
  assert(attributeIssue(productInstance, S), s.name);
  assert(s.source_objects.length);
  assert.equal(s.level !== 'function', s.parents.length === 0);
  for (const p of s.parents) {
    edges++;
    assert.ok(['system', 'generic'].includes(S[p].level));
    assert.equal(S[p].dfd_type, s.dfd_type);
    assert(s.relation)
  }
  for (const k of Object.keys(s.attributes)) assert(s.attribute_evidence[k]?.refs.length);
}
const tried = new Set();
for (const t of T)
  for (const b of t.conditions) {
    assert(b.evidence.length && (b.stencil_id === t.target_stencil_ids[0] || t.covers.some(c => c.stencil === b.stencil_id)));
    const {evidence, owner, via, part, ...predicate} = b, signature = JSON.stringify(predicate);
    if (tried.has(signature)) continue;
    tried.add(signature);
    branches++;
    const g = b.graph, flowId = g.flow || (b.anchor_role === 'flow' ? b.stencil_id : 'F.exchange');
    const flowAttrs = first(b.anchor_role === 'flow' ? {...b.attributes, ...g.flow_attrs} : g.flow_attrs);
    const graph = b.anchor_role !== 'node';
    const direction = S[flowId].direction || flowAttrs.path;
    let a = node('a', g.party || g.source_role || (g.source_kind === 'EXTERNAL ENTITY' ? 'E.participant' :
      'P.computing'), {
      deployment: g.source_deployment || (['bus_transfer', 'crosslink', 'downlink'].includes(
        direction) || g.source_role === 'E.peer_vehicle' ? 'vehicle' : 'ground')
    });
    let z = node('b', g.target_role || (g.target_kind === 'EXTERNAL ENTITY' ? 'E.participant' : g.receiver ?
      'P.sensors_and_actuators.position_reception' : 'P.computing'), {
      deployment: g.target_deployment || (direction === 'downlink' ? 'ground' : 'vehicle')
    }, 300);
    if (b.anchor_role === 'source') a = node('a', b.stencil_id, {
      ...b.attributes
    });
    if (b.anchor_role === 'target' || b.anchor_role === 'node') z = node('b', b.stencil_id, {
      ...b.attributes
    }, 300);
    if (b.anchor_role === 'target' && !z.attrs.deployment && ['uplink', 'crosslink', 'bus_transfer']
      .includes(direction)) z.attrs.deployment = 'vehicle';
    for (const n of [a, z]) {
      if (S[n.stencilId].fixed.includes('deployment')) n.attrs.deployment = S[n.stencilId].attributes
        .deployment;
      if (!S[n.stencilId].attributes.deployment) delete n.attrs.deployment;
    }
    if (direction === 'navigation_signal') {
      if (b.anchor_role !== 'source') a = node('a', 'E.navigation_source');
      if (b.anchor_role !== 'target') z = node('b', 'P.sensors_and_actuators.position_reception', {deployment: 'vehicle'}, 300);
    }
    if (g.source_kind==='DATA STORE') a=node('a','S.data_storage');
    if (g.target_kind==='DATA STORE') z=node('b','S.data_storage',{},300);
    const nodes = graph ? [a, z] : [z];
    const flows = graph ? [edge(flowId, flowAttrs)] : [];
    if (g.boundary) {
      const boundary = Object.values(S).find(s => s.dfd_type === 'TRUST BOUNDARY');
      assert(boundary, g.boundary);
      nodes.push(node('boundary', boundary.stencil_id, {}, g.crossing === 'out' ? 0 : 300));
    }
    if (b.before || b.after) {
      const inner = node('domain','B.trust_domain',{},-20);
      inner.w=440;
      nodes.push(inner);
      for(const [leg,spec] of [['before',b.before],['after',b.after]]) {
        if(!spec) continue;
        const pre=leg==='before', role=pre?'source':'target';
        const sid=spec[role+'_role'] || (spec[role+'_kind']==='EXTERNAL ENTITY'?'E.participant':'P.computing');
        nodes.push(node(leg,sid,first(spec[role+'_attrs']),pre?-250:600));
        flows.push({...edge(spec.flow,first(spec.flow_attrs),pre?leg:'b',pre?'a':leg),id:leg});
      }
    }
    for (const [side, n] of [['source', nodes[0]], ['target', nodes.at(graph ? 1 : 0)]])
      if (graph) Object.assign(n.attrs, first(g[side + '_attrs']));
    const model = {
      nodes: nodes.map(withFixed),
      edges: flows.map(withFixed)
    };
    const anchorOf = m => b.anchor_role === 'flow' ? m.edges[0] : m.nodes.find(n => n.id === (b.anchor_role === 'source' ? 'a' : 'b'));
    if (b.scope.platform) anchorOf(model).attrs.platform = b.scope.platform;
    // Count only the intended element. Its peer may play the same role.
    const anchorId = b.anchor_role === 'flow' ? 'e' : b.anchor_role === 'source' ? 'a' : 'b';
    const hit = m => kbMatches(m, S, [{
      ...t,
      conditions: [b]
    }]).filter(h => h.instance.id === anchorId).length;
    assert.equal(hit(model), 1, JSON.stringify([t.name, b, model]));
    positive++;
    if (b.scope.platform) {
      const other = structuredClone(model);
      for (const n of [...other.nodes, ...other.edges]) if (S[n.stencilId].attributes.platform)
        n.attrs.platform = b.scope.platform === 'UAV' ? 'satellite' : 'UAV';
      assert.equal(hit(other), 0, t.name + ' on another platform');
      negative++;
    }
    // Protections change the status. One that is in place closes the path.
    if (b.guards.length) {
      const place = (m, x) => x.on === 'flow' ? m.edges[0] : anchorOf(m);
      const state = m => kbMatches(m, S, [{...t, conditions: [b]}]).find(h => h.instance.id === anchorId)?.status;
      const usable = b.guards.filter(x => S[place(model, x).stencilId].attributes[x.key]?.split('|').includes(x.weak));
      assert.equal(state(model), 'check', t.name);
      const absent = structuredClone(model);
      for (const x of usable) place(absent, x).attrs[x.key] = x.weak;
      if (usable.length === b.guards.length && !b.assumes && !attributeIssue(anchorOf(absent), S) && hit(absent))
        assert.equal(state(absent), 'open', t.name);
      for (const x of usable) {
        const closed = structuredClone(model);
        place(closed, x).attrs[x.key] = S[place(closed, x).stencilId].attributes[x.key].split('|').find(v => v !== x.weak);
        assert.equal(hit(closed), 0, t.name + ' ignores ' + x.key);
        negative++;
      }
    }
    if (b.expects) {
      for (const [side, wanted] of [['anchor', b.expects.anchor], ['flow', b.expects.flow]])
        for (const [k, values] of Object.entries(wanted || {})) {
          const contrary = structuredClone(model), n = side === 'flow' ? contrary.edges[0] : anchorOf(contrary);
          const wrong = S[n.stencilId].attributes[k]?.split('|').find(v => !values.includes(v));
          if (!wrong) continue;
          n.attrs[k] = wrong;
          assert.equal(hit(contrary), 0, t.name + ' ignores a contrary ' + k);
          negative++;
        }
    }
    if (g.interface) {
      const inner = structuredClone(model);
      for (const n of inner.nodes) n.parentNodeId = 'one system';
      assert.equal(hit(inner), 0, t.name + ' inside one system');
      inner.edges[0].refParentFlowId = 'an interface';
      assert.equal(hit(inner), 1, t.name);
      negative++;
    }
    // Mutate the endpoints separately. An unrelated correct-looking peer
    // cannot satisfy a prerequisite on the actual sender or recipient.
    for (const [side,index] of [['source',0],['target',1]]) {
      const role=g[side+'_role'],kind=g[side+'_kind'];
      if(g[side+'_deployment']){
        for(const replacement of [null,g[side+'_deployment']==='vehicle'?'ground':'vehicle']){
          const bad=structuredClone(model);
          if(replacement)bad.nodes[index].attrs.deployment=replacement;
          else delete bad.nodes[index].attrs.deployment;
          assert.equal(hit(bad),0,t.name+' misplaced '+side);
          negative++;
        }
      }
      if(role || kind || (side==='source'&&g.party) || (side==='target'&&g.receiver)){
        const bad=structuredClone(model), replaced=bad.nodes[index];
        bad.nodes.push({...replaced,id:'unconnected'});
        const oldKind=S[replaced.stencilId].dfd_type;
        const alternate=role||g.party||g.receiver
          ? (oldKind==='EXTERNAL ENTITY'?'E.participant':S[role]?.parents.includes('P.computing')?'P.networking':'P.computing')
          : (oldKind==='PROCESS'?'E.participant':'P.computing');
        const id=alternate!==replaced.stencilId?alternate:
          (oldKind==='EXTERNAL ENTITY'?'E.service_provider':'P.communications');
        bad.nodes[index]=withFixed(node(replaced.id,id,{},replaced.x));
        assert.equal(hit(bad),0,t.name+' wrong '+side);
        negative++;
      }
    }
    for(const leg of ['before','after']) if (b[leg]) {
      const removed=structuredClone(model);
      removed.edges=removed.edges.filter(e=>e.id!==leg);
      assert.equal(hit(removed),0,t.name+' incomplete chain');
      const wrong=structuredClone(model), piece=wrong.edges.find(e=>e.id===leg);
      const endpoint=leg==='before'?'target':'source';
      wrong.nodes.push({...wrong.nodes.find(n=>n.id===piece[endpoint]),id:'unrelated'});
      piece[endpoint]='unrelated';
      assert.equal(hit(wrong),0,t.name+' unrelated adjacent edge');
      negative+=2;
      for(const key of Object.keys(b[leg].flow_attrs||{})) {
        const missing=structuredClone(model);
        delete missing.edges.find(e=>e.id===leg).attrs[key];
        assert.equal(hit(missing),0,t.name+' missing '+leg+' '+key);
        negative++;
      }
      if(b[leg].boundary) {
        const unbounded=structuredClone(model);
        unbounded.nodes=unbounded.nodes.filter(n=>n.id!=='domain');
        assert.equal(hit(unbounded),0,t.name+' absent adjacent boundary');
        negative++;
      }
    }
    if (g.boundary) {
      for (const patch of [{
          x: 150
        }, {
          x: -1,
          w: 500
        }]) {
        const copy = structuredClone(model);
        Object.assign(copy.nodes.at(-1), patch);
        assert.equal(hit(copy), 0, t.name);
        negative++;
      }
      if (g.crossing) {
        const copy = structuredClone(model);
        copy.nodes.at(-1).x = g.crossing === 'out' ? 300 : 0;
        assert.equal(hit(copy), 0, t.name);
        negative++;
      }
    }

    function vary(entry, k) {
      for (const value of S[entry.stencilId].attributes[k].split('|')) {
        if ([b.attributes[k], g.flow_attrs?.[k]].flat().includes(value)) continue;
        const copy = structuredClone(model);
        [...copy.nodes, ...copy.edges].find(n => n.id === entry.id).attrs[k] = value;
        assert.equal(hit(copy), 0, t.name + ' incorrectly accepts ' + k + '=' + value);
        negative++;
        alternatives++;
      }
    }
    for (const k of Object.keys(b.attributes)) {
      vary(b.anchor_role === 'flow' ? model.edges[0] : model.nodes.find(n => n.id === (b.anchor_role ===
        'source' ? 'a' : 'b')), k);
      const copy = structuredClone(model);
      delete(b.anchor_role === 'flow' ? copy.edges[0] : copy.nodes.find(n => n.id === (b.anchor_role ===
        'source' ? 'a' : 'b'))).attrs[k];
      // An empty property of an element is unknown, so the path stays one to check. A flow needs the stated value.
      const kept = b.anchor_role !== 'flow' &&
        copy.edges.every(e => !flowIssue(e, ...[e.source, e.target].map(id => copy.nodes.find(n => n.id === id)), S));
      assert.deepEqual(kbMatches(copy, S, [{...t, conditions: [b]}]).filter(h => h.instance.id === anchorId)
        .map(h => h.status), kept ? ['check'] : [], t.name + ' without ' + k);
      kept ? positive++ : negative++;
    }
    for (const k of Object.keys(g.flow_attrs || {})) {
      vary(model.edges[0], k);
      const copy = structuredClone(model);
      delete copy.edges[0].attrs[k];
      assert.equal(hit(copy), 0, t.name + ' without flow ' + k);
      negative++;
    }
    if (graph) {
      assert.equal(hit({
        ...model,
        edges: []
      }), 0);
      negative++
    }
    if (['target', 'source'].includes(b.anchor_role) || g.source_kind || g.source_deployment && g
      .source_deployment !== g.target_deployment) {
      assert.equal(hit({
        ...model,
        edges: [{
          ...flows[0],
          source: 'b',
          target: 'a'
        }]
      }), 0, t.name);
      negative++;
    }
    if (['target', 'source'].includes(b.anchor_role) && g.flow_attrs) {
      const wrong = structuredClone(model);
      const n = wrong.nodes.find(x => x.id === (b.anchor_role === 'source' ? 'a' : 'b'));
      wrong.nodes.push({
        ...n,
        id: 'other',
        stencilId: n.stencilId === 'P.computing' ? 'P.networking' : 'P.computing',
        attrs: {
          deployment: n.attrs.deployment || 'vehicle'
        }
      });
      const other = {
        ...structuredClone(wrong.edges[0]),
        id: 'e2',
        [b.anchor_role]: 'other'
      };
      wrong.edges.push(other);
      wrong.edges[0].attrs = {};
      assert.equal(hit(wrong), 0, t.name + ' uses an unrelated flow');
      negative++;
      const dup = structuredClone(model);
      dup.edges.push({
        ...dup.edges[0],
        id: 'e2'
      });
      const tied = kbMatches(dup, S, [{
        ...t,
        conditions: [b]
      }]).filter(h => h.instance.id === anchorId);
      assert.equal(tied.length, 1);
      assert.equal(tied[0].flowIds.size, flows.length+1);
      positive++;
    }
  }
// Independent architecture counterexamples, including an uncommanded relay and two unrelated edges.
const gateway = 'P.ground_station_as_a_service.command_uplink_gateway';
// The status of a technique or a threat on its element: open, check or null when it does not apply.
const status = (nodes, edges, t) => {
  const hits = kbMatches({
    nodes: nodes.map(withFixed),
    edges: edges.map(withFixed)
  }, S, T).flatMap(h => h.branches.filter(b => h.threat.threat_id === t || b.evidence.some(e => e[0] === t)).map(b => h.open.has(b) ? 'open' : 'check'));
  return hits.includes('open') ? 'open' : hits[0] || null;
};
const test = (nodes, edges, t, expected) => {
  assert.equal(status(nodes, edges, t), expected, t);
  if (expected) positive++;
  else negative++
};
const sat = {
  platform: 'satellite'
};
const a = node('a', gateway, {
    ...sat
  }),
  z = node('b', 'P.propulsion', {
    ...sat,
    command_parameter_update: 'enabled'
  }, 300);
const u = edge('F.exchange.command', {
  ...sat,
  path: 'uplink',
  operation: 'parameter_write',
  medium: 'RF'
});
test([a, z], [u], 'SPARTA:EX-0012.07', 'open');
test([a, z], [{
  ...u,
  source: 'b',
  target: 'a'
}], 'SPARTA:EX-0012.07', null);
test([a, z], [edge(u.stencilId, {
  ...sat,
  path: 'uplink',
  operation: 'other'
})], 'SPARTA:EX-0012.07', null);
// A vehicle contains the propulsion system. The thermal control system does not.
for (const [other, expected] of [['P.thermal_control', null], ['P.vehicle', 'check']])
test([a, z, node('c', other, {
  ...sat
})], [{
  ...u,
  target: 'c'
}, {
  ...edge(u.stencilId, {
    ...sat,
    path: 'uplink',
    operation: 'other'
  }),
  id: 'e2'
}], 'SPARTA:EX-0012.07', expected);
test([a, node('b', 'P.propulsion.thrust_actuation', {
  ...sat
})], [u], 'SPARTA:EX-0012.07', 'check');
test([a, node('b', 'P.propulsion', {
  ...sat,
  file_parameter_update: 'enabled'
})], [edge('F.exchange.parameter_file', {
  ...sat,
  operation: 'parameter_write'
})], 'SPARTA:EX-0012.07', 'open');
test([node('a', 'P.computing', {
  ...sat
})], [], 'SPARTA:EX-0009.01', null);
test([node('a', 'P.computing.flight_software_execution', {
  ...sat
})], [], 'SPARTA:EX-0009.01', null);
test([a, node('b', 'P.computing.flight_software_execution', {
  ...sat,
  input_validation: 'not_validated'
})], [u], 'SPARTA:EX-0009.01', 'open');
test([a, node('b', 'P.computing.flight_software_execution', {
  ...sat,
  input_validation: 'validated'
})], [u], 'SPARTA:EX-0009.01', null);
test([node('a', 'P.computing.flight_software_execution', {
  platform: 'UAV'
})], [], 'SPARTA:EX-0009.01', null);
const boundary = node('boundary', 'B.trust_domain', {}, 300);
// Mission data leaves through the function that connects the partner, in that direction only.
const partner = node('a', 'E.partner_service', {});
const link = edge('F.exchange.mission_data', {});
const integration = node('b', 'P.networking.mission_partner_integration', {}, 300);
const outward = {...link, source: 'b', target: 'a'};
test([partner, integration], [outward], 'SPARTA:EXF-0009', 'check');
test([partner, integration], [link], 'SPARTA:EXF-0009', null);
test([partner, node('b', 'P.mission_operations_center', {}, 300)], [outward], 'SPARTA:EXF-0009', null);
// A KB update may withdraw one of the techniques behind this threat. The others keep it.
const forged = T.find(t => t.threat_id === 'forged-navigation-reference');
const spoofing = [forged.threat_id, ...['SPARTA:EX-0014.04'].filter(t => forged.conditions.some(c => c.evidence.some(e => e[0] === t)))];
const gps = edge('F.exchange.navigation_reference', {
  ...sat
});
const nav = node('b', 'P.sensors_and_actuators.position_reception', {
  ...sat
}, 300);
for (const t of spoofing) test([node('a', 'E.navigation_source', {
  ...sat
}), nav], [gps], t, 'check');
for (const t of spoofing) test([node('a', 'E.participant', {
  ...sat
}), nav], [gps], t, null);
assert.equal(kbMatches({
  nodes: [withFixed(node('a', 'E.navigation_source', {
    ...sat
  })), nav],
  edges: [gps]
}, S, T).some(h => h.instance === gps && h.threat.threat_id === 'forged-navigation-reference'), true);
// Source-derived cases. Do not construct these from generated predicates.
const unit = node('a', 'P.industrial_control.process_control', {
  deployment: 'vehicle'
});
const program = node('b', 'S.data_storage.control_program', {
  deployment: 'vehicle'
});
const access = (operation, read = false) => edge('F.exchange.store_access', {
  operation,
  authorization: 'not_enforced'
}, read ? 'b' : 'a', read ? 'a' : 'b');
test([unit, program], [edge('F.exchange.store_access', {
  operation: 'write'
})], 'ATTACK:T0889', 'check');
test([unit, program], [edge('F.exchange.store_access', {
  operation: 'write',
  authorization: 'enforced'
})], 'ATTACK:T0889', null);
test([unit, program], [], 'ATTACK:T0845', null);
test([unit, program], [access('read', true)], 'ATTACK:T0845', 'open');
test([unit, program], [access('read')], 'ATTACK:T0845', null);
test([unit, program], [access('create')], 'ATTACK:T0843', 'open');
test([unit, program], [access('write')], 'ATTACK:T0889', 'open');
test([unit, program], [access('write')], 'ATTACK:T0873', 'open');
test([unit, program], [access('write')], 'ATTACK:T0845', null);
test([unit, node('b', 'P.industrial_control.control_logic', {})], [access('read', true)], 'ATTACK:T0845',
null);
test([unit, node('b', 'S.data_storage.credential_storage', {
  credential_kind: 'password'
})], [access('read', true)], 'ATTACK:T1003', 'open');
const login = edge('F.exchange.authentication_request', {
  credential_type: 'password'
});
const auth = node('b', 'P.shared.authentication', {
  account_count: 'single',
  attempt_limiting: 'disabled'
});
test([unit, auth], [login], 'ATTACK:T1110.001', 'open');
test([unit, auth], [login], 'ATTACK:T1110.003', null);
test([unit, {
  ...auth,
  attrs: {
    account_count: 'multiple',
    attempt_limiting: 'disabled'
  }
}], [login], 'ATTACK:T1110.003', 'open');
test([unit, {
  ...auth,
  attrs: {
    account_count: 'multiple',
    attempt_limiting: 'enabled'
  }
}], [login], 'ATTACK:T1110.003', null);
test([unit, node('b', 'S.data_storage.event_logs', {
  ...sat,
  retention: 'overwrite_oldest',
  deployment: 'vehicle',
  log_kind: 'event_log'
})], [access('append')], 'SPARTA:DE-0010', 'open');
test([unit, node('b', 'S.data_storage.event_logs', {
  ...sat,
  retention: 'stop_when_full',
  deployment: 'vehicle',
  log_kind: 'event_log'
})], [access('append')], 'SPARTA:DE-0010', null);
test([node('a', 'E.navigation_source', {
  ...sat
}), z], [gps], 'SPARTA:EX-0014.04', null);
const receiver = node('b', 'P.communications.transmission_and_reception', {
  ...sat,
  carrier: 'RF',
  deployment: 'vehicle',
  transceiver_role: 'bidirectional'
});
test([a, receiver], [u], 'SPARTA:EX-0016.01', 'check');
test([a, {
  ...receiver,
  attrs: {
    ...receiver.attrs,
    transceiver_role: 'transmit'
  }
}], [u], 'SPARTA:EX-0016.01', null);
test([a, z], [edge(u.stencilId, {
  ...sat,
  path: 'uplink',
  message_freshness: 'verified'
})], 'SPARTA:EX-0001.01', null);
test([a, z], [edge(u.stencilId, {
  ...sat,
  path: 'uplink',
  message_freshness: 'not_checked'
})], 'SPARTA:EX-0001.01', 'open');
const bus = edge('F.exchange.telemetry', {
  ...sat,
  path: 'bus_transfer',
  source_authentication: 'absent'
});
test([unit, z], [bus], 'SPARTA:EX-0014.02', 'open');
test([unit, z], [edge(bus.stencilId, {
  ...bus.attrs,
  source_authentication: 'present'
})], 'SPARTA:EX-0014.02', null);
assert(diagramIssues({
  nodes: [unit, z],
  edges: [{
    ...bus,
    attrs: {
      ...bus.attrs,
      operation: 'parameter_write'
    }
  }]
}, S).some(i => i.kind === 'edge'));
const drone = node('a', 'P.vehicle', {
    platform: 'UAV'
  }),
  peerDrone = node('b', 'P.vehicle', {
    platform: 'UAV'
  }, 300);
const air = edge('F.exchange', {
  path: 'crosslink',
  platform: 'UAV',
  medium: 'RF',
  message_freshness: 'not_checked',
  source_authentication: 'absent'
});
// A relay forwards a fresh and authentic signal, so neither protection closes it. RF jamming needs a radio link.
for (const [id, exposed, guarded] of [['A38:NL-RelayA', 'check', 'check'], ['A38:NL-PitM', 'open', null],
    ['A38:NL-ReplayA', 'open', null], ['A38:NL-RFJam', 'check', null]]) {
  test([drone, peerDrone], [air], id, exposed);
  test([drone, peerDrone], [edge(bus.stencilId, {
    path: 'bus_transfer',
    platform: 'UAV',
    message_freshness: 'not_checked',
    source_authentication: 'absent'
  })], id, null);
  test([drone, peerDrone], [edge(air.stencilId, {
    path: 'crosslink',
    platform: 'UAV',
    medium: 'optical',
    message_freshness: 'verified',
    source_authentication: 'present'
  })], id, guarded);
}
test([a, program], [u], 'SPARTA:EX-0016.01', null);
assert(diagramIssues({
  nodes: [unit, z],
  edges: [access('read')]
}, S).some(x => x.kind === 'edge'));
assert.equal(diagramIssues({
  nodes: [unit, program],
  edges: [access('write'), access('read', true)]
}, S).length, 0);
const peer = {
    ...a,
    name: 'Mission gateway'
  },
  parent = {
    ...z,
    name: 'Propulsion'
  };
const coarse = {
  nodes: [peer, parent, boundary],
  edges: [{
    ...u,
    name: 'Maneuver request'
  }]
};
const child = {
  ...node('b', 'P.propulsion.maneuver_execution', {
    ...sat
  }, 300),
  name: 'Plan burn'
};
const fine = {
  nodes: [peer, withFixed(child), boundary],
  edges: [{
    ...u,
    name: 'Maneuver request'
  }]
};
const compare = detail => compareDecomposition(coarse, 'b', detail, S);
assert.deepEqual(compare(fine), []);
assert(compare({...fine,nodes:[peer,withFixed(child),{...boundary,id:'different',name:'Another trust domain'}]}).length);
assert(compare({
  ...fine,
  nodes: [peer, child]
}).length);
assert(compare({
  ...fine,
  nodes: [peer, {
    ...child,
    stencilId: 'P.docking.approach_guidance'
  }, boundary]
}).length);
assert(compare({
  ...fine,
  edges: []
}).length);
assert(compare({
  ...fine,
  edges: [u, {
    ...u,
    id: 'another'
  }]
}).length);
assert(compare({
  ...fine,
  edges: [{
    ...u,
    target: 'a',
    source: 'b'
  }]
}).length);
assert(compare({
  ...fine,
  edges: [{
    ...u,
    attrs: {
      ...u.attrs,
      medium: 'optical'
    }
  }]
}).length);
console.log(JSON.stringify({
  hierarchy_edges: edges,
  branches,
  positive,
  negative,
  alternatives,
  balance_cases: 8,
  diagram_checks: 2
}));
