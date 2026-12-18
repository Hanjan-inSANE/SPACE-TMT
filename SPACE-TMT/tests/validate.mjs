import {
  readFileSync
} from 'node:fs';
import assert from 'node:assert/strict';
import {
  attributeIssue,
  kbMatches,
  diagramIssues,
  compareDecomposition
} from '../web/kb_match.mjs';
const folder = '../web/kb/';
const read = n => JSON.parse(readFileSync(new URL(folder + n + '.json', import.meta.url)));
const S = Object.fromEntries(read('catalog').stencils.map(s => [s.stencil_id, s]));
const T = read('threat_catalog').threats;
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
for (const t of T)
  for (const b of t.conditions) {
    branches++;
    const g = b.graph;
    const graph = b.anchor_role !== 'node';
    const direction = S[g.flow || b.stencil_id].direction || (g.flow_attrs || b.attributes).path;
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
    if (g.source_kind==='DATA STORE') a=node('a','S.data_storage');
    if (g.target_kind==='DATA STORE') z=node('b','S.data_storage',{},300);
    const nodes = graph ? [a, z] : [z];
    const flows = graph ? [edge(g.flow || b.stencil_id, {
      ...(g.flow_attrs || b.attributes)
    })] : [];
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
        nodes.push(node(leg,sid,spec[role+'_attrs']||{},pre?-250:600));
        flows.push({...edge(spec.flow,spec.flow_attrs||{},pre?leg:'b',pre?'a':leg),id:leg});
      }
    }
    const model = {
      nodes: nodes.map(withFixed),
      edges: flows.map(withFixed)
    };
    const hit = m => kbMatches(m, S, [{
      ...t,
      conditions: [b]
    }]).length;
    assert.equal(hit(model), 1, JSON.stringify([t.name, b, model]));
    positive++;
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
          ? (oldKind==='EXTERNAL ENTITY'?'E.participant':'P.computing')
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
        if (value === entry.attrs[k]) continue;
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
      assert.equal(hit(copy), 0, t.name + ' without ' + k);
      negative++;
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
    if (['target', 'source'].includes(b.anchor_role)) {
      const wrong = structuredClone(model);
      const n = wrong.nodes.find(x => x.id === (b.anchor_role === 'source' ? 'a' : 'b'));
      wrong.nodes.push({
        ...n,
        id: 'other',
        stencilId: 'P.computing',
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
      }]);
      assert.equal(tied.length, 1);
      assert.equal(tied[0].flowIds.size, flows.length+1);
      positive++;
    }
  }
// Independent architecture counterexamples, including an uncommanded relay and two unrelated edges.
const gateway = 'P.ground_station_as_a_service.command_uplink_gateway';
const test = (nodes, edges, t, expected) => {
  const hits = kbMatches({
    nodes: nodes.map(withFixed),
    edges: edges.map(withFixed)
  }, S, T);
  const matching=hits.filter(h=>t==='SPARTA:EX-0014.04'
    ? h.threat.threat_id==='spoofing-of-gnss-signal-navigation-reference'
    : h.threat.source_ttp_ids.includes(t));
  assert.equal(matching.length,expected,t);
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
test([a, z], [u], 'SPARTA:EX-0012.07', 1);
test([a, z], [{
  ...u,
  source: 'b',
  target: 'a'
}], 'SPARTA:EX-0012.07', 0);
test([a, z], [edge(u.stencilId, {
  ...sat,
  path: 'uplink',
  operation: 'other'
})], 'SPARTA:EX-0012.07', 0);
test([a, z, node('c', 'P.vehicle', {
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
}], 'SPARTA:EX-0012.07', 0);
test([a, node('b', 'P.propulsion.thrust_actuation', {
  ...sat
})], [u], 'SPARTA:EX-0012.07', 0);
test([a, node('b', 'P.propulsion', {
  ...sat,
  file_parameter_update: 'enabled'
})], [edge('F.exchange.parameter_file', {
  ...sat,
  operation: 'parameter_write'
})], 'SPARTA:EX-0012.07', 1);
test([node('a', 'P.computing', {
  ...sat
})], [], 'SPARTA:EX-0009.01', 0);
test([node('a', 'P.computing.flight_software_execution', {
  ...sat
})], [], 'SPARTA:EX-0009.01', 0);
test([a, node('b', 'P.computing.flight_software_execution', {
  ...sat,
  input_validation: 'not_validated'
})], [u], 'SPARTA:EX-0009.01', 1);
test([a, node('b', 'P.computing.flight_software_execution', {
  ...sat,
  input_validation: 'validated'
})], [u], 'SPARTA:EX-0009.01', 0);
test([node('a', 'P.computing.flight_software_execution', {
  platform: 'UAV'
})], [], 'SPARTA:EX-0009.01', 0);
const partner = node('a', 'E.partner_service', {
    ...sat
  }),
  moc = node('b', 'P.mission_operations_center', {
    ...sat
  }, 300);
const link = edge('F.exchange.mission_data', {
  ...sat
});
const boundary = node('boundary', 'B.trust_domain', {}, 300);
test([partner, moc, boundary], [link], 'SPARTA:EXF-0009', 1);
test([partner, moc, {
  ...boundary,
  x: 145
}], [link], 'SPARTA:EXF-0009', 0);
test([partner, moc, {
  ...boundary,
  x: 0,
  w: 500
}], [link], 'SPARTA:EXF-0009', 0);
test([partner, moc], [link], 'SPARTA:EXF-0009', 0);
const gps = edge('F.exchange.navigation_reference', {
  ...sat
});
const nav = node('b', 'P.sensors_and_actuators.position_reception', {
  ...sat
}, 300);
test([node('a', 'E.navigation_source', {
  ...sat
}), nav], [gps], 'SPARTA:EX-0014.04', 1);
test([node('a', 'E.participant', {
  ...sat
}), nav], [gps], 'SPARTA:EX-0014.04', 0);
assert.equal(kbMatches({
  nodes: [withFixed(node('a', 'E.navigation_source', {
    ...sat
  })), nav],
  edges: [gps]
}, S, T).filter(h => h.threat.action === 'spoofs').length, 1);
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
})], 'ATTACK:T0889', 0);
test([unit, program], [edge('F.exchange.store_access', {
  operation: 'write',
  authorization: 'enforced'
})], 'ATTACK:T0889', 0);
test([unit, program], [], 'ATTACK:T0845', 0);
test([unit, program], [access('read', true)], 'ATTACK:T0845', 1);
test([unit, program], [access('read')], 'ATTACK:T0845', 0);
test([unit, program], [access('create')], 'ATTACK:T0843', 1);
test([unit, program], [access('write')], 'ATTACK:T0889', 1);
test([unit, program], [access('write')], 'ATTACK:T0873', 0);
test([unit, program], [access('write')], 'ATTACK:T0845', 0);
test([unit, node('b', 'P.industrial_control.control_logic', {})], [access('read', true)], 'ATTACK:T0845',
0);
test([unit, node('b', 'S.data_storage.credential_storage', {
  credential_kind: 'password'
})], [access('read', true)], 'ATTACK:T1110.001', 0);
const login = edge('F.exchange.authentication_request', {
  credential_type: 'password'
});
const auth = node('b', 'P.shared.authentication', {
  account_count: 'single',
  attempt_limiting: 'disabled'
});
test([unit, auth], [login], 'ATTACK:T1110.001', 1);
test([unit, auth], [login], 'ATTACK:T1110.003', 0);
test([unit, {
  ...auth,
  attrs: {
    account_count: 'multiple',
    attempt_limiting: 'disabled'
  }
}], [login], 'ATTACK:T1110.003', 1);
test([unit, {
  ...auth,
  attrs: {
    account_count: 'multiple',
    attempt_limiting: 'enabled'
  }
}], [login], 'ATTACK:T1110.003', 0);
test([unit, node('b', 'S.data_storage.event_logs', {
  ...sat,
  retention: 'overwrite_oldest',
  deployment: 'vehicle',
  log_kind: 'event_log'
})], [access('append')], 'SPARTA:DE-0010', 1);
test([unit, node('b', 'S.data_storage.event_logs', {
  ...sat,
  retention: 'stop_when_full',
  deployment: 'vehicle',
  log_kind: 'event_log'
})], [access('append')], 'SPARTA:DE-0010', 0);
test([node('a', 'E.navigation_source', {
  ...sat
}), z], [gps], 'SPARTA:EX-0014.04', 0);
const receiver = node('b', 'P.communications.transmission_and_reception', {
  ...sat,
  carrier: 'RF',
  deployment: 'vehicle',
  transceiver_role: 'bidirectional'
});
test([a, receiver], [u], 'SPARTA:EX-0016.01', 2); // affected link and affected receiver
test([a, {
  ...receiver,
  attrs: {
    ...receiver.attrs,
    transceiver_role: 'transmit'
  }
}], [u], 'SPARTA:EX-0016.01', 0);
test([a, z], [edge(u.stencilId, {
  ...sat,
  path: 'uplink',
  message_freshness: 'verified'
})], 'SPARTA:EX-0001.01', 0);
test([a, z], [edge(u.stencilId, {
  ...sat,
  path: 'uplink',
  message_freshness: 'not_checked'
})], 'SPARTA:EX-0001.01', 1);
const bus = edge('F.exchange.telemetry', {
  ...sat,
  path: 'bus_transfer',
  source_authentication: 'absent'
});
test([unit, z], [bus], 'SPARTA:EX-0014.02', 1);
test([unit, z], [edge(bus.stencilId, {
  ...bus.attrs,
  source_authentication: 'present'
})], 'SPARTA:EX-0014.02', 0);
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
for (const id of ['A38:NL-RelayA', 'A38:NL-PitM', 'A38:NL-ReplayA', 'A38:NL-RFJam']) {
  test([drone, peerDrone], [air], id, 1);
  test([drone, peerDrone], [edge(bus.stencilId, {
    path: 'bus_transfer',
    platform: 'UAV',
    message_freshness: 'not_checked',
    source_authentication: 'absent'
  })], id, 0);
  test([drone, peerDrone], [edge(air.stencilId, {
    path: 'crosslink',
    platform: 'UAV',
    medium: 'optical',
    message_freshness: 'verified',
    source_authentication: 'present'
  })], id, 0);
}
test([a, program], [u], 'SPARTA:EX-0016.01', 0);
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
