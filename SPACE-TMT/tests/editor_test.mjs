// Exercise app.js event handlers without opening a browser, making network requests or touching a real user model.
import {
  readFileSync
} from 'node:fs';
import assert from 'node:assert/strict';
const app = new URL('../web/', import.meta.url);
const read = path => JSON.parse(readFileSync(new URL(path, app)));
const refs = new Map(),
  memory = new Map();
class Element {
  constructor() {
    this.events = {};
    this.children = [];
    this.style = {};
    this.dataset = {};
    this.classList = {
      add() {},
      remove() {},
      toggle() {}
    };
    this.value = '';
    this.clientWidth = 3000;
    this.clientHeight = 2100
  }
  set innerHTML(v) {
    this.html = v;
    this.children = []
  }
  get innerHTML() {
    return this.html
  }
  getBoundingClientRect() {
    return {
      top: 0,
      left: 0
    }
  }
  setPointerCapture() {}
  focus() {}
  setAttribute() {}
  remove() {}
  scrollTo() {}
  append(child) {
    this.children.push(child)
  }
  addEventListener(k, f) {
    this.events[k] = f
  }
  removeEventListener(k) {
    delete this.events[k]
  }
  querySelectorAll(selector) {
    if (selector === '.threat-item') {
      this.buttons = [...this.html.matchAll(/data-threat="([^"]+)"/g)].map(([, threat]) => {
        const button = new Element();
        button.dataset.threat = threat;
        return button;
      });
      return this.buttons;
    }
    if (selector === '.attr-select') return [...this.html.matchAll(
      /class="attr-select" data-key="([^"]+)"/g)].map(m => {
      const select = el('attr-' + m[1]);
      select.dataset.key = m[1];
      return select
    });
    return [];
  }
  querySelector(selector) {
    return selector === '.resize-handle' ? null : new Element()
  }
}

function el(id) {
  if (!refs.has(id)) refs.set(id, new Element());
  return refs.get(id)
}
globalThis.document = {
  documentElement: {dataset: {}},
  getElementById: el,
  querySelector: el,
  addEventListener() {},
  createElement: () => new Element(),
  createElementNS: () => new Element()
};
globalThis.window = {
  addEventListener() {}
};
globalThis.CSS = {
  escape: v => v
};
globalThis.localStorage = {
  getItem: k => memory.get(k),
  setItem: (k, v) => memory.set(k, v)
};
globalThis.fetch = async url => ({
  ok: true,
  json: async () => read(url),
  text: async () => JSON.stringify(read(url))
});
const migrations = read('kb/catalog.json').migrations;
assert.equal(migrations.length, 20);
const old = {
  schema: 'sane-dfd-model/2',
  templateVersion: 'kb-rebuild/1',
  name: 'Migration test',
  nodes: migrations.map((m, i) => ({
    id: String(i),
    name: 'Old ' + i,
    x: 1200,
    y: 100,
    w: 100,
    h: 60,
    stencilId: m.previous,
    attrs: {
      ...m.when,
      platform: 'UAV'
    }
  })),
  edges: []
};
const prior = JSON.stringify(old);
memory.set('space-kb-model', prior);
const saved = () => JSON.parse(memory.get('space-kb-model-v5'));
async function start(mode, tag = mode) {
  refs.clear();
  globalThis.location = {
    search: '?catalog=' + mode
  };
  await import(new URL('app.js?' + tag, app));
  assert(el('palette-tree').innerHTML.includes('system-group'));
  el('tab-threats').events.click();
  assert(el('palette-tree').innerHTML.includes('threat-item'));
  el('tab-stencils').events.click();
}
await start('kb');
assert.equal(memory.size, 1);
el('model-name').events.input();
const converted = saved();
for (const [i, m] of migrations.entries()) {
  const n = converted.nodes[i];
  assert.equal(n.stencilId, m.stencil);
  assert.equal(n.attrs.platform, 'UAV');
  assert.deepEqual(n.previousClassification.attrs, old.nodes[i].attrs);
  for (const [k, v] of Object.entries(m.attrs)) assert.equal(n.attrs[k], v);
}
await start('kb', 'reload');
el('model-name').events.input();
assert.deepEqual(saved(), converted);
const originals = read('kb/catalog.json').boundaryAliases.map((stencilId, i) => ({
  id: 'border-' + i,
  stencilId,
  name: 'Original ' + i,
  x: 1500 + i * 50,
  y: 450,
  w: 250,
  h: 130,
  attrs: {
    platform: 'UAV',
    boundary_kind: 'command'
  }
}));
assert.equal(originals.length, 7);
memory.delete('space-kb-model-v5');
const previous = JSON.stringify({
  ...old,
  templateVersion: 'kb-rebuild/2',
  nodes: originals
});
memory.set('space-kb-model-v2', previous);
await start('kb', 'boundary-reload');
el('model-name').events.input();
assert.deepEqual(saved().nodes, originals.map(n => ({
  ...n,
  stencilId: 'B.trust_domain',
  attrs: {}
})));
assert.equal(memory.get('space-kb-model-v2'), previous);
memory.delete('space-kb-model-v5');
const v3 = JSON.stringify({
  ...old,
  templateVersion: 'kb-rebuild/3',
  nodes: [{
    id: 'g',
    name: 'Gateway',
    x: 80,
    y: 100,
    w: 120,
    h: 60,
    stencilId: 'P.ground_station_as_a_service.command_uplink_gateway',
    attrs: {
      platform: 'satellite',
      deployment: 'ground'
    }
  }, {
    id: 'p',
    name: 'Thruster',
    x: 400,
    y: 100,
    w: 120,
    h: 60,
    stencilId: 'P.propulsion',
    attrs: {
      platform: 'satellite',
      deployment: 'vehicle',
      command_parameter_update: 'enabled'
    }
  }],
  edges: [{
    id: 'u',
    source: 'g',
    target: 'p',
    name: 'Maneuver',
    stencilId: 'F.network_transfer.uplink',
    attrs: {
      platform: 'satellite',
      payload_kind: 'command',
      operation: 'parameter_write',
      medium: 'RF'
    }
  }]
});
memory.set('space-kb-model-v3', v3);
await start('kb', 'v3-convert');
el('model-name').events.input();
assert.equal(saved().edges[0].stencilId, 'F.exchange.command');
assert.equal(saved().edges[0].attrs.path, 'uplink');
assert.equal(saved().edges[0].name, 'Maneuver');
assert.equal(memory.get('space-kb-model-v3'), v3);
assert(Number(el('findings-count').textContent) > 0);
const upgraded = saved();
await start('kb', 'v4-reload');
el('model-name').events.input();
assert.deepEqual(saved(), upgraded);
memory.set('space-kb-model-v5', JSON.stringify(converted));
await start('kb', 'kb-actions');
const canvas = el('canvas');
const pointer = (x, y) => ({
  target: canvas,
  button: 0,
  pointerId: 1,
  clientX: x,
  clientY: y,
  preventDefault() {},
  stopPropagation() {}
});

function drop(stencilId, x, y) {
  el('canvas').events.drop({
    ...pointer(x, y),
    dataTransfer: {
      getData: () => JSON.stringify({
        stencilId
      })
    }
  })
}

function select(key, value) {
  const target = el('attr-' + key);
  target.value = value;
  target.events.change({
    target
  })
}
drop('P.ground_station_as_a_service.command_uplink_gateway', 150, 180);
el('attr-product').value = 'Windows 7';
el('attr-product').events.input();
select('platform', 'satellite');
assert.equal(saved().nodes.at(-1).attrs.product, 'Windows 7');
drop('P.propulsion', 500, 180);
assert.equal(saved().nodes.at(-1).attrs.product, undefined);
select('platform', 'satellite');
select('command_parameter_update', 'enabled');
el('dfd-checks').events.click();
assert.match(el('inspector-body').innerHTML, /Compare a refinement/);
el('inspector-details').events.click();
drop('F.exchange.command', 320, 150);
el('nodes').children.at(-2).events.pointerdown(pointer(150, 180));
el('nodes').children.at(-1).events.pointerdown(pointer(500, 180));
select('platform', 'satellite');
select('path', 'uplink');
select('medium', 'RF');
select('operation', 'parameter_write');
assert.equal(saved().edges.length, 1);
const before = Number(el('findings-count').textContent);
assert(before > 0);
el('attr-product').value = 'Example protocol stack';
el('attr-product').events.input();
assert.equal(saved().edges[0].attrs.product, 'Example protocol stack');
assert.equal(saved().nodes.at(-2).attrs.product, 'Windows 7');
assert.equal(Number(el('findings-count').textContent), before);
select('operation', 'other');
assert(Number(el('findings-count').textContent) <= before);
// Protections against a forged and a replayed command remove that threat.
select('source_authentication', 'present');
select('message_freshness', 'verified');
assert(Number(el('findings-count').textContent) < before);
canvas.events.pointerdown(pointer(0, 0));
canvas.events.pointermove(pointer(740, 350));
canvas.events.pointerup({
  ...pointer(740, 350),
  type: 'pointerup'
});
assert.match(el('inspector-body').innerHTML, /2 elements · 1 flow selected/);
const first = el('nodes').children.at(-2);
first.events.pointerdown(pointer(150, 180));
first.events.pointermove(pointer(190, 205));
first.events.pointerup();
assert.deepEqual(saved().nodes.slice(-2).map(n => [n.x, n.y]), [
  [95, 159],
  [445, 159]
]);
el('delete-selection').events.click();
assert.deepEqual(saved(), converted);
const imported = {
  ...converted,
  name: 'Imported model'
};
await el('file-input').events.change({
  target: {
    files: [{
      name: 'imported.space.json',
      text: async () => JSON.stringify(imported)
    }],
    value: 'imported.space.json'
  }
});
assert.equal(el('model-name').value, imported.name);
assert.deepEqual(saved(), imported);
el('tab-threats').events.click();
const menu = el('palette-tree').innerHTML;
assert(!menu.includes('Information exchange') && !menu.includes('Data storage'));
assert(menu.includes('Information disclosure') && menu.includes('Loss of integrity'));
assert.equal((menu.match(/data-threat="/g) || []).length, read('kb/threat_catalog.json').threats.length);
const cards = el('palette-tree').buttons;
assert.equal(cards.length, read('kb/threat_catalog.json').threats.length);
// These TTPs come from a KB without mitigations and have no equal in another KB.
const unmitigated = [];
for (const button of cards) {
  button.events.click();
  const view = el('inspector-body').innerHTML;
  assert(view.includes('Identification conditions') && view.includes('Stencil: '), button.dataset.threat);
  assert(/Mitigations/.test(view) && /TTPs/.test(view), button.dataset.threat);
  if (view.includes('the KBs offer none')) unmitigated.push(button.dataset.threat);
  assert(!/Unknown source|undefined|\[object Object\]|relationship--|\bK-[a-f0-9]{16}\b/.test(view), button.dataset.threat);
  if (button.dataset.threat === 'information-disclosure-from-file-and-volume-repository') {
    assert(view.includes('File and volume repository') && /authorization/i.test(view));
  }
}
if (!read('../build.json').revision) assert.deepEqual(unmitigated.sort(), ['disruption-of-credential-storage',
]);
console.log('All '+cards.length+' threat detail views rendered with resolved references.');
el('tab-stencils').events.click();
el('search').events.input({
  target: {
    value: 'telemetry'
  }
});
assert(!el('palette-tree').innerHTML.includes('Information exchange'));
console.log(
  'OK: one model canvas, file imports, flat flow/store menus, migrations, drop, attribute updates, selection and deletion'
  );
