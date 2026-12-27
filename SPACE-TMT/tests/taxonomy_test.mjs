import assert from 'node:assert/strict';
import {
  readFileSync
} from 'node:fs';
import {
  upgradeEntry
} from '../web/kb_upgrade.mjs';
import {
  flowIssue,
  expandThreats,
  kbMatches
} from '../web/kb_match.mjs';
const folder = '../web/kb/';
const read = n => JSON.parse(readFileSync(new URL(folder + n + '.json', import.meta.url)));
const raw = read('catalog');
const rows = Object.fromEntries(raw.stencils.map(s => [s.stencil_id, s]));
const T = expandThreats(read('threat_catalog').threats, rows);
const prior = Object.entries(raw.conversions).map(([stencil_id, r]) => ({
  stencil_id,
  name: r.name,
  attributes: Object.fromEntries(Object.entries(r.values).map(([k, v]) => [k, Object.keys(v).join(
    '|')]))
}));
const upgrade = (stencilId, attrs) => upgradeEntry({
  stencilId,
  attrs,
  name: 'Preserved label'
}, raw);
let fields = 0;
for (const s of prior) {
  const rule = raw.conversions[s.stencil_id];
  assert(rule, s.stencil_id);
  for (const [k, domain] of Object.entries(s.attributes))
    for (const v of domain.split('|')) {
      const input = {
          [k]: v
        },
        out = upgrade(s.stencil_id, input),
        expect = rule.values[k][v];
      assert.equal(out.name, 'Preserved label');
      assert.equal(out.stencilId, expect.to);
      assert.deepEqual(out.attrs, {
        ...rule.base,
        ...expect.attrs
      }, JSON.stringify({
        s: s.name,
        input,
        out
      }));
      assert.deepEqual(input, {
        [k]: v
      });
      fields++;
    }
}
assert.equal(prior.length, Object.keys(raw.conversions).length);
for (const [stencilId, rule] of Object.entries(raw.roleChanges)) {
  const entry = {
    stencilId,
    name: rule.name,
    attrs: {}
  };
  const next = upgradeEntry(entry, raw, 'kb-rebuild/4');
  assert(rows[next.stencilId], stencilId);
  assert.equal(next.name, rows[next.stencilId].name);
  assert.deepEqual(next.previousClassification, {
    stencilId,
    attrs: {}
  });
  for (const [k, v] of Object.entries(next.attrs)) assert(rows[next.stencilId].attributes[k]?.split('|')
    .includes(v), stencilId + ' / ' + k);
}
const adcs = 'P.attitude_determination_and_control';
const drive = upgradeEntry({
  stencilId: adcs + '.attitude_actuation',
  name: 'RW-2',
  attrs: {
    actuator_type: 'reaction_wheel'
  }
}, raw, 'kb-rebuild/4');
assert.equal(drive.name, 'RW-2');
assert.equal(drive.stencilId, 'P.sensors_and_actuators.actuation');
assert.deepEqual(drive.attrs, {
  actuator_type: 'reaction_wheel',
  actuation_purpose: 'attitude'
});
assert.deepEqual(new Set(rows[drive.stencilId].parents), new Set([adcs, 'P.sensors_and_actuators']));
assert.deepEqual(new Set(rows['P.propulsion.thrust_actuation'].parents), new Set([adcs, 'P.propulsion']));
assert.equal(upgradeEntry({
  stencilId: adcs + '.control_law_evaluation',
  attrs: {}
}, raw, 'kb-rebuild/4').stencilId, adcs + '.attitude_control');
const oldFlow = upgrade('F.network_transfer.uplink', {
  payload_kind: 'command',
  medium: 'RF',
  operation: 'parameter_write'
});
assert.equal(oldFlow.stencilId, 'F.exchange.command');
assert.deepEqual(oldFlow.attrs, {
  medium: 'RF',
  operation: 'parameter_write',
  path: 'uplink'
});
assert.equal(upgrade('F.network_transfer.uplink', {}).stencilId, 'F.exchange');
assert.deepEqual(upgrade('F.network_transfer.traffic', {
  traffic_class: 'inbound_internet_encrypted_web_traffic'
}).attrs, {
  delivery: 'network',
  perimeter_direction: 'inbound',
  network_scope: 'internet',
  confidentiality: 'encrypted',
  service: 'web'
});
const ambiguous = upgrade('F.network_transfer.traffic', {
  traffic_class: 'inbound_internet_encrypted_web_traffic',
  confidentiality: 'plaintext'
});
assert(!ambiguous.attrs.confidentiality && ambiguous.previousClassification.attrs.confidentiality ===
  'plaintext');
assert.deepEqual(upgrade('P.shared.authentication', {
  account_scope: 'multiple'
}).attrs, {
  account_count: 'multiple'
});
assert.deepEqual(upgrade('F.network_transfer.session', {
  account_scope: 'shared',
  protocol: 'ssh_session'
}).attrs, {
  credential_reuse: 'shared',
  protocol: 'ssh'
});
assert.deepEqual(upgrade('S.data_storage.credential_storage', {
  credential_kind: 'encrypted_password'
}).attrs, {
  credential_kind: 'password',
  data_protection: 'encrypted'
});
assert.equal(upgrade('P.sensors_and_actuators.sensing', {
  sensor_type: 'network_flow_sensor'
}).stencilId, 'P.computing.security_monitoring');
const a = {
  id: 'a',
  stencilId: 'P.ground_station_as_a_service.command_uplink_gateway',
  attrs: {
    deployment: 'ground',
    platform: 'satellite'
  }
};
const b = {
  id: 'b',
  stencilId: 'P.propulsion',
  attrs: {
    deployment: 'vehicle',
    platform: 'satellite',
    command_parameter_update: 'enabled'
  }
};
const flow = (stencilId, attrs) => ({
  id: 'e',
  source: 'a',
  target: 'b',
  stencilId,
  attrs: {
    platform: 'satellite',
    ...attrs
  }
});
const hits = (e, id) => kbMatches({
  nodes: [a, b],
  edges: [e]
}, rows, T).some(h => h.branches.some(b => b.evidence.some(r => r[0] === id)));
const route = {
    path: 'uplink',
    medium: 'RF'
  },
  op = {
    operation: 'parameter_write'
  };
const command = flow('F.exchange.command', {
  ...route,
  ...op
});
assert.equal(hits(command, 'SPARTA:EX-0012.07'), true);
assert.equal(hits(flow('F.exchange', {
  ...route,
  ...op
}), 'SPARTA:EX-0012.07'), true); // the kind of exchange and the channel may stay open
assert.equal(hits(flow('F.exchange.command', op), 'SPARTA:EX-0012.07'), true);
assert.equal(hits(flow('F.exchange.command', {
  ...route,
  operation: 'other'
}), 'SPARTA:EX-0012.07'), false);
assert.equal(hits(flow('F.exchange.software_update', route), 'SPARTA:EX-0012.07'), false);
assert.equal(hits(flow('F.exchange.software_update', route), 'SPARTA:EX-0016.01'), true);
assert.equal(hits(flow('F.exchange.software_update', {
  ...route,
  medium: 'optical'
}), 'SPARTA:EX-0016.01'), false);
assert.equal(hits(flow('F.exchange.command', {
  ...route,
  delivery: 'network',
  radio_network: 'wifi'
}), 'CAPEC:CAPEC-604'), true);
for (const attrs of [{
    path: 'downlink'
  }, {
    path: 'bus_transfer'
  }, {
    ...route,
    link_medium: 'wired'
  }, {
    ...route,
    bus_protocol: 'ethernet'
  }, {
    medium: 'optical',
    radio_network: 'wifi'
  }]) {
  assert.ok(flowIssue(flow('F.exchange.command', attrs), a, b, rows), JSON.stringify(attrs));
}
assert.ok(flowIssue(command, b, a, rows));
assert.equal(flowIssue(command, a, b, rows), '');
const tx = {
  ...b,
  stencilId: 'P.communications.transmission_and_reception',
  attrs: {
    deployment: 'vehicle',
    carrier: 'RF',
    transceiver_role: 'transmit'
  }
};
assert.ok(flowIssue(command, a, tx, rows));
assert.equal(flowIssue(flow('F.exchange.command', {
  path: 'bus_transfer'
}), {
  ...a,
  stencilId: 'P.computing',
  attrs: {
    deployment: 'vehicle'
  }
}, tx, rows), '');
console.log(JSON.stringify({
  migrated_roles: prior.length,
  migrated_values: fields,
  semantic_cases: 'passed'
}));
