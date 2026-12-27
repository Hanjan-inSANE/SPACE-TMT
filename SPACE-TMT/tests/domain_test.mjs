// Independent fixtures are stated in terms of use cases. Never read branch
// definitions to construct the diagram. Verify both missing and contrary facts.
import assert from 'node:assert/strict';
import {
  readFileSync
} from 'node:fs';
import {
  kbMatches,
  expandThreats,
  flowIssue
} from '../web/kb_match.mjs';
const read = n => JSON.parse(readFileSync(new URL('../web/kb/' + n + '.json', import.meta.url)));
const rows = Object.fromEntries(read('catalog').stencils.map(x => [x.stencil_id, x]));
const threats = expandThreats(read('threat_catalog').threats, rows);
const node = (id, stencilId, attrs, x) => ({
  id,
  stencilId,
  attrs,
  x,
  y: 40,
  w: 80,
  h: 60,
  name: id
});
const flow = (stencilId, attrs) => ({
  id: 'transfer',
  source: 'sender',
  target: 'recipient',
  stencilId,
  attrs
});
const box = (x, name = 'Z') => ({
  ...node('zone-' + x, 'B.trust_domain', {}, x),
  name,
  y: 15,
  h: 150,
  w: 170
});
const sat = {
    platform: 'satellite'
  },
  uav = {
    platform: 'UAV'
  };
let checks = 0;

// The expected status of a technique on one element, or null when it does not apply there.
function check(id, where, expected, s, t, e, ...boxes) {
  for (const item of [s, t, e, ...boxes]) {
    const row = rows[item.stencilId];
    for (const k of row.fixed) assert.equal(item.attrs[k], row.attributes[k], row.name + ' / ' + k);
    for (const [k, v] of Object.entries(item.attrs)) assert(row.attributes[k]?.split('|').includes(v), item
      .stencilId + ' / ' + k + ' / ' + v);
  }
  const hits = kbMatches({
    nodes: [s, t, ...boxes],
    edges: [e]
  }, rows, threats);
  const states = hits.filter(h => h.instance.id === where)
    .flatMap(h => h.branches.filter(b => b.evidence.some(r => r[0] === id)).map(b => h.open.has(b) ? 'open' : 'check'));
  assert.equal(states.includes('open') ? 'open' : states[0] || null, expected, id);
  checks++;
}
const ground = node('sender', 'P.ground_station_as_a_service.command_uplink_gateway', {
  ...sat,
  deployment: 'ground'
}, 40);
const onboard = node('recipient', 'P.command_and_data_handling.receiving_commands', {
  ...sat,
  deployment: 'vehicle',
  command_authorization: 'not_enforced'
}, 400);
const uplink = flow('F.exchange.command', {
  ...sat,
  path: 'uplink',
  source_authentication: 'present',
  medium: 'RF'
});
for (const zone of [
    [],
    [box(360, 'Arbitrary name')],
    [box(15, 'Command Acceptance Boundary')],
    [box(200)]
  ]) {
  check('SPARTA:IA-0007.02', 'recipient', 'open', ground, onboard, uplink, ...zone);
}
check('SPARTA:IA-0007.02', 'recipient', null, ground, {
  ...onboard,
  attrs: {
    ...onboard.attrs,
    command_authorization: 'enforced'
  }
}, uplink, box(360));
check('SPARTA:IA-0007.02', 'recipient', 'check', ground, {
  ...onboard,
  attrs: {
    ...sat,
    deployment: 'vehicle'
  }
}, uplink, box(360));
const ota = node('recipient', 'P.command_and_data_handling.secure_over_the_air_update', {
  ...sat,
  deployment: 'vehicle',
  image_verification: 'not_enforced'
}, 400);
const image = flow('F.exchange.software_update', {
  ...sat
});
check('SPARTA:IA-0007.01', 'recipient', 'open', ground, ota, image);
check('SPARTA:IA-0007.01', 'recipient', null, ground, {
  ...ota,
  attrs: {
    ...ota.attrs,
    image_verification: 'enforced'
  }
}, image, box(360, 'Software Update'));
const cloud = node('sender', 'P.computing', {
  ...uav,
  deployment: 'cloud'
}, 40);
const recipient = node('recipient', 'E.participant', {
  ...uav,
  deployment: 'user_site'
}, 400);
const data = flow('F.exchange.data_release', {
  ...uav,
  data_class: 'pilot_identity',
  release_authorization: 'not_enforced'
});
check('A38:SRV-PIL', 'sender', 'open', cloud, recipient, data, box(10));
check('A38:SRV-PIL', 'sender', null, cloud, recipient, data, box(360));
check('A38:SRV-PIL', 'sender', null, cloud, recipient, data, {
  ...box(10),
  w: 550
});
check('A38:SRV-PIL', 'sender', null, cloud, recipient, data, box(200));
check('A38:SRV-PIL', 'sender', null, cloud, recipient, data);
check('A38:SRV-PIL', 'sender', null, cloud, recipient, {
  ...data,
  attrs: {
    ...data.attrs,
    release_authorization: 'enforced'
  }
}, box(10));
check('A38:SRV-LL', 'sender', null, cloud, recipient, data, box(10));
// Partially overlapping domains give no reliable crossing. Nested ones do.
check('A38:SRV-PIL', 'sender', null, cloud, recipient, data, box(10), box(30));
check('A38:SRV-PIL', 'sender', 'open', cloud, recipient, data, box(10), {...box(30),w:120});
check('A38:SRV-PIL', 'sender', null, cloud, recipient, data, box(55));
const partner = node('sender', 'E.partner_service', {
  ...sat
}, 40);
const scheduler = node('recipient', 'P.ground_station_as_a_service.scheduling_api_access', {
  ...sat,
  deployment: 'ground',
  tenant_authorization: 'not_enforced'
}, 400);
const call = flow('F.exchange.scheduling_request', {
  ...sat,
  credential_scope: 'shared'
});
check('SPARTA:IA-0009', 'recipient', 'open', partner, scheduler, call, box(360));
check('SPARTA:IA-0009', 'recipient', null, partner, scheduler, call, box(10));
// The trusted third party may reach the interface through any element of another trust domain.
check('SPARTA:IA-0009', 'recipient', 'open', ground, scheduler, call, box(360));
check('SPARTA:IA-0009', 'recipient', null, partner, scheduler, {
  ...call,
  attrs: {
    ...call.attrs,
    credential_scope: 'per_tenant'
  }
}, box(360));
assert(flowIssue(call, box(0), scheduler, rows));
assert(flowIssue(call, partner, box(0), rows));
checks += 2;
const host = node('recipient', 'P.computing', {
  deployment: 'cloud',
  compute_role: 'host'
}, 400);
const management = flow('F.exchange.management_request', {
  operation: 'delete',
  managed_resource: 'cloud_instance',
  authorization: 'not_enforced'
});
check('ATTACK:T1578.003', 'recipient', 'open', partner, host, management);
check('ATTACK:T1578.002', 'recipient', null, partner, host, management);
check('ATTACK:T1578.003', 'recipient', null, partner, host, {
  ...management,
  attrs: {
    ...management.attrs,
    authorization: 'enforced'
  }
});
// One modelled request path, different account populations. Unknown is neither.
const request = flow('F.exchange.authentication_request', {
  credential_type: 'password'
});
for (const population of [undefined, 'single', 'multiple']) {
  for (const limit of [undefined, 'enabled', 'disabled']) {
    const attrs = {
      ...(population ? {
        account_count: population
      } : {}),
      ...(limit ? {
        attempt_limiting: limit
      } : {})
    };
    const auth = node('recipient', 'P.shared.authentication', attrs, 400);
    for (const [id, scope] of [
        ['ATTACK:T1110.001', 'single'],
        ['ATTACK:T1110.003', 'multiple']
      ]) {
      check(id, 'recipient', population && population !== scope || limit === 'enabled' ? null : limit === 'disabled' ? 'open' : 'check', partner, auth, request);
      check(id, 'recipient', null, partner, auth, {
        ...request,
        source: 'recipient',
        target: 'sender'
      });
    }
  }
}
// Reproduce the walkthrough in the README, including unknown authorization.
const repository = node('sender', 'S.data_storage.repository', { representation: 'file' }, 40);
const reader = node('recipient', 'P.computing', {}, 400);
for (const authorization of ['not_enforced', 'enforced', null]) {
  const attrs = { operation: 'read' };
  if (authorization) attrs.authorization = authorization;
  const transfer = flow('F.exchange.store_access', attrs);
  const hits = kbMatches({ nodes: [repository, reader], edges: [transfer] }, rows, threats);
  assert.equal(hits.find(hit => hit.threat.threat_id === 'information-disclosure-from-file-and-volume-repository')?.status,
    { not_enforced: 'open', enforced: undefined }[authorization] ?? (authorization ? undefined : 'check'));
  checks++;
}
console.log(JSON.stringify({
  independent_checks: checks
}));
