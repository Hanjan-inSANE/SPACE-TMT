const $ = id => document.getElementById(id);
const escapeHtml = s => String(s ?? '').replace(/[&<>"']/g, c => ({
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;'
} [c]));
const KIND_ORDER = ['PROCESS', 'DATA STORE', 'EXTERNAL ENTITY', 'DATA FLOW', 'TRUST BOUNDARY'];
const KIND_LABEL = {
  'PROCESS': 'Process',
  'DATA STORE': 'Data Store',
  'EXTERNAL ENTITY': 'External Entity',
  'DATA FLOW': 'Data Flow',
  'TRUST BOUNDARY': 'Trust Boundary'
};
const KIND_SYMBOL = {
  'PROCESS': '◉',
  'DATA STORE': '▥',
  'EXTERNAL ENTITY': '▣',
  'DATA FLOW': '⟶',
  'TRUST BOUNDARY': '▧'
};
const storageKey = 'space-kb-model-v5',
  prefix = 'kb/';
const {
  upgradeEntry
} = await import('./kb_upgrade.mjs');
const {
  kbMatches,
  attackMethods,
  expandThreats,
  diagramIssues,
  compareDecomposition
} = await import('./kb_match.mjs');
const {
  objectIndex,
  TYPE_LABEL
} = await import('./kb_objects.mjs');
const fixed = (row, key) => row.fixed.includes(key);
const raw = await fetch(prefix + 'catalog.json', {
  cache: 'no-store'
}).then(r => {
  if (!r.ok) throw new Error('Catalog unavailable');
  return r.json()
});
const initialCatalog = JSON.stringify(raw);
const interchange = await fetch('tmt_map.json', {
  cache: 'no-store'
}).then(r => r.json());
raw.tmt_ids = interchange.tmt_ids;
const threatRaw = await fetch(prefix + 'threat_catalog.json', {
  cache: 'no-store'
}).then(r => {
  if (!r.ok) throw new Error('Threat catalog unavailable');
  return r.json()
});

const objectNameIndex = await fetch('object_name_index.json', {
  cache: 'no-store'
}).then(r => {
  if (!r.ok) throw new Error('KB object index unavailable');
  return r.json()
});
const objectMapResponse = await fetch(prefix + 'object_map.json', {
  cache: 'no-store'
});
if (!objectMapResponse.ok) throw new Error('KB object map unavailable');
const objectMapDate = objectMapResponse.headers?.get('Last-Modified');
const objectMap = await objectMapResponse.json();
const stencils = Object.fromEntries(raw.stencils.map(r => [r.stencil_id, r]));
const threatList = expandThreats(threatRaw, stencils);
const threats = Object.fromEntries(threatList.map(r => [r.threat_id, r]));
const tmtToStencil = Object.fromEntries(Object.entries(raw.tmt_ids).map(([id, tmt]) => [tmt, id]));
for (const id of raw.boundaryAliases || [])
  if (raw.tmt_ids[id]) tmtToStencil[raw.tmt_ids[id]] = raw.genericBoundary;
const sources = Object.fromEntries(raw.sources.map(s => [s.source_object, s]));
const kbObjects = objectIndex(objectMap, stencils);

function withdrawnTag(row) {
  return row?.withdrawn ?
    ` <span class="tag-deprecated" title="Publisher status: ${escapeHtml(row.status)}">deprecated</span>` : '';
}

function sourceName(id) {
  return sources[id]?.name || objectNameIndex[id]?.name || kbObjects.byId.get(id)?.name || 'Unknown source'
}

function sourceReference(id, technique) {
  const description = objectNameIndex[id]?.referenceOnly && technique ?
    'Referenced by ' + sourceName(technique) + '. The source supplied a cross-reference only.' :
    kbObjects.byId.get(id)?.text || sources[id]?.description;
  const reference = id.replace(/^CVE:CVE-/, 'CVE-').replace(/^NIST53:/, 'NIST SP 800-53 ').replace(
    /^ATTACK:/, 'MITRE ATT&CK ').replace(/^D3FEND:/, 'MITRE D3FEND ');
  const known = kbObjects.byId.get(id);
  const name = escapeHtml(sourceName(id));
  return `${known ? `<button class="object-link" data-object="${escapeHtml(id)}">${name}</button>` : `<strong>${name}</strong>`}${withdrawnTag(known)}<code>${escapeHtml(reference)}</code>${description?`<p class="kb-quote">${escapeHtml(description)}</p>`:''}`;
}

function evidenceCard(row) {
  const b = row.basis;
  if (!b) return '';
  return `<details class="evidence-group"><summary>Classification and comparison</summary><p class="desc">${escapeHtml(row.placement)}</p><p class="desc">${escapeHtml(row.distinction)}</p><ul class="source-list"><li>${sourceReference(b.id)}</li>${b.asset?`<li>${sourceReference(b.asset)}</li>`:''}</ul></details>`;
}

function uuid() {
  if (globalThis.crypto?.randomUUID) return crypto.randomUUID();
  const b = new Uint8Array(16);
  if (globalThis.crypto?.getRandomValues) crypto.getRandomValues(b);
  else
    for (let i = 0; i < b.length; i++) b[i] = Math.floor(Math.random() * 256);
  b[6] = b[6] & 15 | 64;
  b[8] = b[8] & 63 | 128;
  const h = [...b].map(x => x.toString(16).padStart(2, '0')).join('');
  return `${h.slice(0,8)}-${h.slice(8,12)}-${h.slice(12,16)}-${h.slice(16,20)}-${h.slice(20)}`
}
const freshModel = () => ({
  schema: 'sane-dfd-model/2',
  templateVersion: raw.version,
  name: 'Untitled threat model',
  nodes: [],
  edges: []
});
const previousDefaultNames = Object.fromEntries(Object.entries(raw.roleChanges).map(([id, x]) => [id, x
  .name]));

function normalizeModel(data) {
  const clean = entry => {
    const product = entry.attrs?.product;
    if (product != null && (typeof product !== 'string' || product.length > raw.common_attributes.product.maxLength))
      throw new Error('Invalid product attribute');
    if (data.templateVersion !== raw.version && !raw.boundaryAliases.includes(entry.stencilId)) entry =
      upgradeEntry(entry, raw, data.templateVersion);
    const {
      systemContext,
      ...rest
    } = entry;
    const attrs = {
      ...(rest.attrs || {})
    };
    if ((rest.stencilId === raw.genericBoundary || raw.boundaryAliases?.includes(rest.stencilId)) && raw
      .genericBoundary) {
      rest.stencilId = raw.genericBoundary;
      for (const key of Object.keys(attrs)) delete attrs[key];
      delete rest.previousClassification;
    }
    const row = stencils[rest.stencilId];
    if (!row) return rest;
    if (row.dfd_type === 'DATA FLOW' && attrs.authentication && row.attributes.source_authentication) {
      attrs.source_authentication ??= attrs.authentication;
      delete attrs.authentication
    }
    if (row.dfd_type === 'EXTERNAL ENTITY' && attrs.source_authentication && row.attributes
      .authentication) {
      attrs.authentication ??= attrs.source_authentication;
      delete attrs.source_authentication
    }
    for (const [key, value] of Object.entries(attrs))
      if (key !== 'product' && (!Object.hasOwn(row.attributes, key) || !row.attributes[key].split('|').includes(value))) {
        if (value) rest.previousClassification ??= {
          stencilId: entry.stencilId,
          attrs: {
            ...entry.attrs
          }
        };
        delete attrs[key];
      }
    for (const [key, domain] of Object.entries(row.attributes))
      if (fixed(row, key, domain)) attrs[key] = domain;
    if (product) attrs.product = product;
    return {
      ...rest,
      name: !rest.name || rest.name === previousDefaultNames[rest.stencilId] ? row.name : String(rest
        .name),
      attrs
    };
  };
  const validate = (nodes, edges) => {
    const ids = new Set(),
      nodeMap = new Map();
    for (const node of nodes) {
      const row = stencils[node.stencilId];
      if (!row || row.dfd_type === 'DATA FLOW' || !node.id || ids.has(node.id)) throw new Error(
        'Model contains an invalid or duplicate element');
      if (![node.x, node.y, node.w, node.h].every(Number.isFinite) || node.w <= 0 || node.h <= 0)
      throw new Error('Model contains invalid element geometry');
      ids.add(node.id);
      nodeMap.set(node.id, row)
    }
    for (const edge of edges) {
      if (stencils[edge.stencilId]?.dfd_type !== 'DATA FLOW' || !edge.id || ids.has(edge.id))
      throw new Error('Model contains an invalid or duplicate flow');
      ids.add(edge.id);
      if (!nodeMap.has(edge.source) || !nodeMap.has(edge.target) || edge.source === edge.target || nodeMap
        .get(edge.source).dfd_type === 'TRUST BOUNDARY' || nodeMap.get(edge.target).dfd_type ===
        'TRUST BOUNDARY') throw new Error(
        'Choose two distinct elements. A boundary cannot be an endpoint.')
    }
    // Imported links can become invalid after reclassification. Keep them visible
    // for repair. flowIssue excludes them from identification.
    return {
      nodes,
      edges
    }
  };
  if (data?.schema === 'sane-dfd-model/2' && Array.isArray(data.nodes) && Array.isArray(data.edges))
  return {
    ...data,
    templateVersion: raw.version,
    ...validate(data.nodes.map(clean), data.edges.map(clean))
  };
  if (data?.diagrams?.system && data?.diagrams?.function) {
    const system = data.diagrams.system,
      functions = data.diagrams.function;
    const shift = system.nodes?.length ? Math.max(...system.nodes.map(n => Number(n.y || 0) + Number(n.h ||
      92))) + 180 : 0;
    return {
      schema: 'sane-dfd-model/2',
      templateVersion: raw.version,
      name: data.name || 'Imported model',
      ...validate([...(system.nodes || []).map(clean), ...(functions.nodes || []).map(n => ({
          ...clean(n),
          y: Number(n.y || 0) + shift
        }))],
        [...(system.edges || []).map(clean), ...(functions.edges || []).map(clean)])
    };
  }
  throw new Error('Unsupported SPACE model');
}
let model, loadError = '';
let savedModel = localStorage.getItem(storageKey) ?? (localStorage.getItem(
  'space-kb-model-v4') ?? localStorage.getItem('space-kb-model-v3') ?? localStorage.getItem(
  'space-kb-model-v2') ?? localStorage.getItem('space-kb-model'));
try {
  model = savedModel ? normalizeModel(JSON.parse(savedModel)) : freshModel();
} catch (error) {
  model = freshModel();
  loadError = error.message;
  if (savedModel) localStorage.setItem(storageKey + '-recovery-' + Date.now(), savedModel);
}
let selected = null,
  pendingFlow = null,
  connectSource = null,
  search = '',
  toastTimer = null,
  libraryMode = 'stencils',
  inspectorMode = 'instance',
  findingsScope = 'all',
  findingContext = null;
let selection = {
    nodes: new Set(),
    edges: new Set()
  },
  suppressCanvasClick = false;
const selectionCount = () => selection.nodes.size + selection.edges.size;

function selectOnly(kind, id) {
  selection = {
    nodes: new Set(kind === 'node' ? [id] : []),
    edges: new Set(kind === 'edge' ? [id] : [])
  };
  selected = {
    kind,
    id
  }
}

function clearSelection() {
  selection = {
    nodes: new Set(),
    edges: new Set()
  };
  selected = null
}
const openGroups = new Set();
const openKinds = new Set(['PROCESS']);
const diagram = () => model;

function save() {
  model.name = $('model-name').value.trim() || 'Untitled threat model';
  localStorage.setItem(storageKey, JSON.stringify(model))
}

function notify(message) {
  const box = $('toast');
  box.textContent = message;
  box.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => box.classList.remove('show'), 3000)
}

function setStatus(message) {
  $('status').textContent = message;
  $('cancel-connect').hidden = !pendingFlow
}

function symbol(row) {
  return KIND_SYMBOL[row.dfd_type]
}

function matches(row) {
  if (!search) return true;
  const hay = [row.name, row.stencil_id, row.description, row.distinction, ...row.source_objects.map(id =>
    `${id} ${sources[id]?.name||''}`)].join(' ').toLowerCase();
  return hay.includes(search) || searchReach().stencils.has(row.stencil_id)
}

let reachedFor = null, reached = null;
// Objects that the search text names, and the stencils and threats that they reach.
function searchReach() {
  if (reachedFor !== search) reached = kbObjects.reached(reachedFor = search);
  return reached
}

function objectMatches() {
  const count = search.length < 2 ? 0 : kbObjects.search(search).length;
  return count ? `<button class="object-matches">KB objects matching “${escapeHtml(search)}” · ${count}</button>` : ''
}

function bindObjectMatches() {
  const button = $('palette-tree').querySelectorAll('.object-matches')[0];
  button?.addEventListener('click', () => {
    const text = $('search').value;
    switchLibrary('objects');
    $('search').value = text;
    search = text.trim().toLowerCase();
    renderPalette()
  });
}

function matchesThreat(row) {
  if (!search) return true;
  return [row.name, row.threat_id, row.family, row.description, ...row.target_stencil_ids.map(id => stencils[id].name),
    ...(row.covers || []).map(x => stencils[x.stencil].name),
    ...row.source_ttp_ids, ...row.source_ttp_ids.map(sourceName), ...row.target_asset_ids, ...row.target_asset_ids.map(sourceName)
  ].join(' ').toLowerCase().includes(search) || searchReach().threats.has(row.threat_id)
}

function threatMatches() {
  return {
    hits: kbMatches(diagram(), stencils, threatList)
  }
}

function identifyThreats() {
  return threatMatches().hits
}

function matchedRole(branch) {
  return branch.anchor_role === 'source' ? 'Source of an outgoing flow' : branch.anchor_role === 'target' ?
    'Target of an incoming flow' : stencils[branch.stencil_id]?.dfd_type === 'DATA FLOW' ? 'Data flow' :
    'Modeled element'
}

function hitRoles(hit) {
  return [...new Set(hit.branches.map(matchedRole))].join(' · ')
}

function findingLabel(hit) {
  if (hit.kind !== 'edge') return hit.instance.name;
  const e=hit.instance;
  return nodeById(e.source).name+' → '+nodeById(e.target).name+' · '+e.name;
}

// Processes are listed under their system. Other stencils are listed under their DFD type.
function threatPlace(threat) {
  const row = stencils[threat.target_stencil_ids[0]];
  if (row.dfd_type !== 'PROCESS') return KIND_LABEL[row.dfd_type];
  return row.level === 'system' ? row.name : row.parents.length === 1 ? stencils[row.parents[0]].name : 'Shared functions'
}

function renderThreatPalette() {
  const shown = threatList.filter(matchesThreat);
  let html = '';
  const groups = new Map();
  const button = t =>
    `<button class="threat-item" data-threat="${escapeHtml(t.threat_id)}">${escapeHtml(t.name)}</button>`;
  for (const t of shown) {
    if (!groups.has(t.family)) groups.set(t.family, new Map());
    const places = groups.get(t.family);
    const place = threatPlace(t);
    if (!places.has(place)) places.set(place, []);
    places.get(place).push(t);
  }
  const folder = (css, title, n, body) =>
    `<details class="${css}" ${search?'open':''}><summary><span class="folder-label">${escapeHtml(title)}</span><span class="folder-count">${n}</span></summary>${body}</details>`;
  for (const [family, methods] of [...groups].sort(([a], [b]) => a.localeCompare(b, 'en'))) {
    let body = '',
      count = 0;
    for (const [method, ts] of [...methods].sort(([a], [b]) => a.localeCompare(b, 'en'))) {
      count += ts.length;
      body += ts.length === 1 ? button(ts[0]) : folder('threat-target', method, ts.length, ts.map(button)
        .join(''));
    }
    html += folder('threat-family', family, count, body);
  }
  $('palette-tree').innerHTML = objectMatches() + (html || '<p class="inspector-empty">No matching threats.</p>');
  bindObjectMatches();
  $('palette-count').textContent = `${shown.length} / ${threatList.length} threats`;
  $('palette-tree').querySelectorAll('.threat-item').forEach(el => el.addEventListener('click', () => {
    clearSelection();
    objectTrail.length = 0;
    selected = {
      kind: 'threat',
      id: el.dataset.threat
    };
    findingContext = null;
    inspectorMode = 'instance';
    renderAll()
  }));
}

const objectFilter = {
  type: '',
  kb: '',
  shown: 100
};

function renderObjectPalette() {
  const found = kbObjects.search(search, objectFilter.type, objectFilter.kb);
  const option = (value, label, current) =>
    `<option value="${escapeHtml(value)}" ${value===current?'selected':''}>${escapeHtml(label)}</option>`;
  const kbs = [...kbObjects.kbs].sort((a, b) => a[1].localeCompare(b[1], 'en'));
  const item = r =>
    `<button class="threat-item" data-object="${escapeHtml(r.id)}">${escapeHtml(r.name)}${withdrawnTag(r)}<small>${escapeHtml(r.kbName)} · ${escapeHtml(r.id.slice(r.kb.length+1))} · ${escapeHtml(r.type)}</small></button>`;
  $('palette-tree').innerHTML =
    `<div class="object-filter"><select id="object-type" aria-label="Object type">${option('','All types',objectFilter.type)}${kbObjects.types.map(t=>option(t,TYPE_LABEL[t],objectFilter.type)).join('')}</select><select id="object-kb" aria-label="Knowledge base">${option('','All KBs',objectFilter.kb)}${kbs.map(([id,name])=>option(id,name,objectFilter.kb)).join('')}</select></div>` +
    (found.slice(0, objectFilter.shown).map(item).join('') || '<p class="inspector-empty">No matching KB objects.</p>') +
    (found.length > objectFilter.shown ? `<button id="object-more" class="quiet more">Show more · ${found.length-objectFilter.shown} left</button>` : '');
  $('palette-count').textContent = `${found.length} / ${kbObjects.rows.length} objects`;
  for (const key of ['type', 'kb']) $('object-' + key).addEventListener('change', e => {
    objectFilter[key] = e.target.value;
    objectFilter.shown = 100;
    renderPalette()
  });
  if (found.length > objectFilter.shown) $('object-more').addEventListener('click', () => {
    objectFilter.shown += 200;
    renderPalette()
  });
  $('palette-tree').querySelectorAll('[data-object]').forEach(el => el.addEventListener('click', () => {
    objectTrail.length = 0;
    showObject(el.dataset.object, false)
  }));
}

const objectTrail = [];

function leaveTrail() {
  if (selected?.kind !== 'object' && selected?.kind !== 'threat') objectTrail.length = 0;
  if (selected) objectTrail.push({
    selected,
    nodes: [...selection.nodes],
    edges: [...selection.edges],
    findingContext
  })
}

function goBack() {
  const last = objectTrail.pop();
  clearSelection();
  last.nodes.forEach(id => selection.nodes.add(id));
  last.edges.forEach(id => selection.edges.add(id));
  selected = last.selected;
  findingContext = last.findingContext;
  inspectorMode = 'instance';
  renderAll()
}

function showObject(id, keep = true) {
  if (!kbObjects.byId.has(id)) return;
  if (keep) leaveTrail();
  clearSelection();
  selected = {
    kind: 'object',
    id
  };
  inspectorMode = 'instance';
  renderAll()
}

// Lists of mapped objects. A group is filled when it opens, because some hold thousands of objects.
const PAGE = 40;
let objectGroups = [];

function objectItem(row, scope) {
  const path = scope.links ? [] : kbObjects.path(row, scope);
  const via = path.length ?
    `<small class="object-path">${escapeHtml(path[0].link)}: ${path.slice(0,3).map(x=>escapeHtml(x.peer.name)).join(', ')}${path.length>3?` +${path.length-3}`:''}</small>` : '';
  const link = scope.links ? `<small class="object-path">${escapeHtml(scope.links.get(row).join(', '))}</small>` : '';
  return `<li><button class="object-link" data-object="${escapeHtml(row.id)}">${escapeHtml(row.name)}</button>${withdrawnTag(row)}<code>${escapeHtml(row.kbName)} · ${escapeHtml(row.id.slice(row.kb.length+1))}</code>${via}${link}</li>`;
}

function groupBody(group) {
  const text = group.query.toLowerCase();
  const rows = text ? group.rows.filter(r => r.hay.includes(text)) : group.rows;
  return `<ul class="source-list">${rows.slice(0,group.shown).map(r=>objectItem(r,group.scope)).join('')||'<li>No matching objects.</li>'}</ul>` +
    (rows.length > group.shown ? `<button class="quiet more" data-more="${group.index}">Show more · ${rows.length-group.shown} left</button>` : '');
}

function objectGroup(title, rows, scope = {}, open = false) {
  if (!rows.length) return '';
  const group = {
    rows,
    scope,
    index: objectGroups.length,
    shown: PAGE,
    query: ''
  };
  objectGroups.push(group);
  const filter = rows.length > PAGE ?
    `<input type="search" class="group-filter" data-filter="${group.index}" placeholder="Filter by name or ID…" aria-label="Filter ${escapeHtml(title)}">` : '';
  return `<details class="evidence-group" data-group="${group.index}" ${open?'open':''}><summary>${escapeHtml(title)} · ${rows.length}</summary>${filter}<div data-body="${group.index}">${open?groupBody(group):''}</div></details>`;
}

function typedGroups(rows, scope, open = []) {
  return kbObjects.types.map(type => objectGroup(TYPE_LABEL[type], rows.filter(r => r.type === type), scope, open
    .includes(type))).join('')
}

function bindObjectGroups() {
  const host = $('inspector-body');
  const refill = index => {
    host.querySelector(`[data-body="${index}"]`).innerHTML = groupBody(objectGroups[index])
  };
  host.querySelectorAll('[data-group]').forEach(el => el.addEventListener('toggle', () => {
    // The event arrives late, so the list may already have been replaced.
    const body = el.isConnected && el.querySelector('[data-body]');
    if (body && el.open && !body.innerHTML) refill(el.dataset.group)
  }));
  host.querySelectorAll('[data-filter]').forEach(el => el.addEventListener('input', () => {
    const group = objectGroups[el.dataset.filter];
    group.query = el.value.trim();
    group.shown = PAGE;
    refill(el.dataset.filter)
  }));
}
$('inspector-body').addEventListener('click', e => {
  const more = e.target.closest?.('[data-more]');
  if (more) {
    const group = objectGroups[more.dataset.more];
    group.shown += 100;
    $('inspector-body').querySelector(`[data-body="${group.index}"]`).innerHTML = groupBody(group);
    return
  }
  const link = e.target.closest?.('[data-object]');
  if (link) showObject(link.dataset.object)
});

const STEP_TEXT = {
  'defines the stencil': 'This asset has the function, input and output of the stencil.',
  'gives a stencil attribute': 'This asset shares the function, input and output of the stencil. Its difference is a stencil attribute.',
  'relates to the stencil': 'This asset is placed through the assets below.',
  'gives the threat': 'The action of this technique on the stencil below gives the threats below.',
  'same action on the same stencil': 'The publisher withdrew this technique. Current techniques with the same action on the same stencil give the threats below.',
  'targets the stencil': 'This technique targets the stencil. No threat in the library has the same action on it.',
  'arrives through related objects': 'This object is placed through the objects below.',
  'prepares the attack outside the modeled system': 'This technique prepares an attack outside the modeled system, so no stencil or threat lists it.',
  'concerns preparation outside the modeled system': 'This object concerns an attack preparation outside the modeled system, so no stencil or threat lists it.',
  'has no target in the KBs': 'No related object leads to an asset of the modeled system, so no stencil or threat lists it.'
};

function renderObjectDetail(row) {
  const host = $('inspector-body');
  const links = new Map();
  const add = (peer, word) => {
    if (!links.has(peer)) links.set(peer, []);
    if (!links.get(peer).includes(word)) links.get(peer).push(word)
  };
  for (const x of row.links) add(x.peer, x.link);
  for (const x of row.back) add(x.peer, '← ' + x.link);
  const related = [...links.keys()].sort((a, b) => a.withdrawn - b.withdrawn || a.name.localeCompare(b.name, 'en'));
  const names = [...row.stencils].map(id => stencils[id]).sort((a, b) => a.name.localeCompare(b.name, 'en'));
  const hits = [...row.threats].map(id => threats[id]).sort((a, b) => a.name.localeCompare(b.name, 'en'));
  const list = (title, rows, body) => rows.length ?
    `<details class="evidence-group" ${rows.length<=8?'open':''}><summary>${title} · ${rows.length}</summary>${rows.map(body).join('')}</details>` : '';
  const via = row.via.length ? objectGroup('Placed through', [...new Set(row.via.map(x => x.peer))], {
    links: row.via.reduce((m, x) => m.set(x.peer, [...(m.get(x.peer) || []), x.link]), new Map())
  }, row.via.length <= 8) : '';
  host.innerHTML =
    `<div class="inspector-scroll">${objectTrail.length?'<button id="object-back" class="finding-back">← Back</button>':''}<div class="badge-row"><span class="badge">${escapeHtml(row.type)}</span><span class="badge">${escapeHtml(row.kbName)}</span>${withdrawnTag(row)}</div><h2>${escapeHtml(row.name)}</h2><p class="desc"><code>${escapeHtml(row.id.slice(row.kb.length+1))}</code></p>${row.text?`<p class="desc">${escapeHtml(row.text)}</p>`:''}<div class="section-label">PLACE IN THE LIBRARY</div><p class="desc">${escapeHtml(STEP_TEXT[row.step])}</p>${via}${list('Stencils',names,s=>`<button class="threat-item" data-stencil="${escapeHtml(s.stencil_id)}">${escapeHtml(s.name)}<small>${escapeHtml(KIND_LABEL[s.dfd_type])}</small></button>`)}${list('Threats',hits,t=>`<button class="threat-item" data-threat="${escapeHtml(t.threat_id)}">${escapeHtml(t.name)}<small>${escapeHtml(t.family)}</small></button>`)}${related.length?`<div class="section-label">RELATED KB OBJECTS</div>${typedGroups(related,{links})}`:''}</div>`;
  bindObjectGroups();
  if (objectTrail.length) $('object-back').addEventListener('click', goBack);
  host.querySelectorAll('[data-threat]').forEach(el => el.addEventListener('click', () => {
    leaveTrail();
    findingContext = null;
    selected = {
      kind: 'threat',
      id: el.dataset.threat
    };
    renderAll()
  }));
  host.querySelectorAll('[data-stencil]').forEach(el => el.addEventListener('click', () => {
    switchLibrary('stencils');
    $('search').value = stencils[el.dataset.stencil].name;
    search = $('search').value.toLowerCase();
    renderPalette()
  }));
}

function paletteItem(row) {
  return `<button class="palette-item" draggable="true" data-id="${escapeHtml(row.stencil_id)}" title="Drag onto canvas"><span class="symbol">${symbol(row)}</span><span class="item-copy">${escapeHtml(row.name)}</span></button>`;
}

function renderPalette() {
  if (libraryMode === 'threats') {
    renderThreatPalette();
    return
  }
  if (libraryMode === 'objects') {
    renderObjectPalette();
    return
  }
  let html = '';
  for (const kind of KIND_ORDER) {
    const systemRows = raw.stencils.filter(r => r.level !== 'function' && r.dfd_type === kind);
    let body = '',
      count = 0;
    for (const parent of systemRows) {
      const children = raw.stencils.filter(r => r.level === 'function' && r.dfd_type === kind && r.parents
        .includes(parent.stencil_id));
      const found = children.filter(matches);
      if (search && !matches(parent) && !found.length) continue;
      const displayed = search && matches(parent) ? children : search ? found : children;
      const expanded = search ? true : openGroups.has(parent.stencil_id);
      if (systemRows.length === 1 && children.length) {
        const generic = (!search || matches(parent)) ? [{
          ...parent,
          name: kind === 'DATA FLOW' ? 'Generic flow' : 'Generic store'
        }] : [];
        const visible = [...displayed, ...generic];
        body += visible.map(paletteItem).join('');
        count += visible.length;
        continue;
      }
      count++;
      if (!children.length) {
        body += paletteItem(parent);
        continue
      }
      body +=
        `<div class="system-group${expanded?' open':''}"><button class="group-head" draggable="true" data-id="${escapeHtml(parent.stencil_id)}" data-parent="${escapeHtml(parent.stencil_id)}" aria-expanded="${expanded}" title="Click to expand; drag to canvas"><span class="symbol">${symbol(parent)}</span><span class="group-label">${escapeHtml(parent.name)}</span><span class="drag-hint">⠿</span><span class="group-chevron">${expanded?'⌄':'›'}</span></button>${expanded?`<div class="function-list">${displayed.map(paletteItem).join('')}</div>`:''}</div>`;
    }
    if (count) {
      const expanded = search || openKinds.has(kind);
      html +=
        `<section class="kind"><button class="kind-title" data-kind="${kind}" aria-expanded="${expanded}"><span class="chev">${expanded?'▾':'▸'}</span>${KIND_LABEL[kind]}<span class="kind-count">${count}</span></button>${expanded?body:''}</section>`
    }
  }
  $('palette-tree').innerHTML = objectMatches() + (html || '<p class="inspector-empty">No matching stencils.</p>');
  bindObjectMatches();
  $('palette-count').textContent = `${raw.stencils.length} stencils`;
  $('palette-tree').querySelectorAll('.kind-title').forEach(el => el.addEventListener('click', () => {
    const kind = el.dataset.kind;
    if (openKinds.has(kind)) openKinds.delete(kind);
    else openKinds.add(kind);
    renderPalette()
  }));
  $('palette-tree').querySelectorAll('[draggable]').forEach(el => {
    el.addEventListener('dragstart', event => {
      const data = JSON.stringify({
        stencilId: el.dataset.id
      });
      event.dataTransfer.effectAllowed = 'copy';
      event.dataTransfer.setData('application/x-space-stencil', data);
      event.dataTransfer.setData('text/plain', data)
    });
    el.addEventListener('click', () => {
      if (el.dataset.parent) {
        const id = el.dataset.parent;
        if (openGroups.has(id)) openGroups.delete(id);
        else openGroups.add(id);
        renderPalette()
      } else placeFromPalette(el.dataset.id)
    });
  });
}

function placeFromPalette(id, x = null, y = null) {
  const row = stencils[id];
  if (!row) return;
  if (row.dfd_type === 'DATA FLOW') {
    pendingFlow = {
      stencilId: id
    };
    connectSource = null;
    setStatus(`${row.name}: click a source element, then a target element.`);
    notify('Select source and target elements');
    return
  }
  const viewport = $('canvas-viewport');
  const px = x ?? viewport.scrollLeft + Math.max(120, viewport.clientWidth / 2 - 100),
    py = y ?? viewport.scrollTop + Math.max(120, viewport.clientHeight / 2 - 50);
  const attrs = Object.fromEntries(Object.entries(row.attributes).filter(([key, domain]) => fixed(row, key,
    domain)));
  const node = {
    id: uuid(),
    stencilId: id,
    name: row.name,
    x: Math.round(px),
    y: Math.round(py),
    w: row.dfd_type === 'TRUST BOUNDARY' ? 270 : 190,
    h: row.dfd_type === 'TRUST BOUNDARY' ? 150 : 92,
    attrs
  };
  diagram().nodes.push(node);
  selectOnly('node', node.id);
  inspectorMode = 'instance';
  save();
  renderAll();
  notify('Element added');
}

function nodeById(id) {
  return diagram().nodes.find(n => n.id === id)
}

function edgeById(id) {
  return diagram().edges.find(e => e.id === id)
}

function center(node) {
  return {
    x: node.x + node.w / 2,
    y: node.y + node.h / 2
  }
}

function attach(from, to, shiftX = 0, shiftY = 0) {
  const a = center(from),
    b = center(to),
    dx = b.x + shiftX - a.x,
    dy = b.y + shiftY - a.y,
    rx = from.w / 2,
    ry = from.h / 2;
  if (!dx && !dy) return a;
  const isEllipse = stencils[from.stencilId]?.dfd_type === 'PROCESS';
  const t = isEllipse ? 1 / Math.sqrt((dx / rx) ** 2 + (dy / ry) ** 2) : Math.min(dx ? rx / Math.abs(dx) :
    Infinity, dy ? ry / Math.abs(dy) : Infinity);
  return {
    x: a.x + dx * t,
    y: a.y + dy * t
  }
}

function renderNodes() {
  const host = $('nodes');
  host.innerHTML = '';
  for (const node of diagram().nodes) {
    const row = stencils[node.stencilId];
    if (!row) continue;
    const el = document.createElement('div');
    el.className =
      `node ${({'PROCESS':'process','DATA STORE':'store','EXTERNAL ENTITY':'entity','TRUST BOUNDARY':'boundary'})[row.dfd_type]}${selection.nodes.has(node.id)?' selected':''}`;
    el.dataset.id = node.id;
    el.style.left = node.x + 'px';
    el.style.top = node.y + 'px';
    el.style.width = node.w + 'px';
    el.style.height = node.h + 'px';
    el.innerHTML =
      `<div><div class="node-name">${escapeHtml(node.name)}</div></div>${row.dfd_type==='TRUST BOUNDARY'?'<span class="resize-handle" title="Resize boundary"></span>':''}`;
    el.addEventListener('pointerdown', event => startNodePointer(event, node, el));
    el.querySelector('.resize-handle')?.addEventListener('pointerdown', event => startBoundaryResize(event,
      node, el));
    host.append(el)
  }
}

function startBoundaryResize(event, node, el) {
  event.stopPropagation();
  event.preventDefault();
  const startX = event.clientX,
    startY = event.clientY,
    w = node.w,
    h = node.h;
  event.target.setPointerCapture(event.pointerId);
  const handle = event.target;
  const move = e => {
    node.w = Math.max(170, Math.round(w + e.clientX - startX));
    node.h = Math.max(100, Math.round(h + e.clientY - startY));
    el.style.width = node.w + 'px';
    el.style.height = node.h + 'px';
    renderEdges()
  };
  const up = () => {
    handle.removeEventListener('pointermove', move);
    handle.removeEventListener('pointerup', up);
    handle.removeEventListener('pointercancel', up);
    save();
    renderAll()
  };
  handle.addEventListener('pointermove', move);
  handle.addEventListener('pointerup', up);
  handle.addEventListener('pointercancel', up)
}

function renderEdges() {
  const svg = $('edges');
  svg.querySelectorAll('.edge-group').forEach(x => x.remove());
  const groups = new Map();
  for (const edge of diagram().edges) {
    const key = [edge.source, edge.target].sort().join('|');
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(edge.id)
  }
  for (const edge of diagram().edges) {
    const a = nodeById(edge.source),
      b = nodeById(edge.target),
      row = stencils[edge.stencilId];
    if (!a || !b || !row) continue;
    const pair = [edge.source, edge.target].sort(),
      members = groups.get(pair.join('|')),
      offset = (members.indexOf(edge.id) - (members.length - 1) / 2) * 120;
    const first = nodeById(pair[0]),
      second = nodeById(pair[1]),
      fc = center(first),
      sc = center(second),
      dx = sc.x - fc.x,
      dy = sc.y - fc.y,
      len = Math.hypot(dx, dy) || 1,
      nx = -dy / len,
      ny = dx / len;
    const p = attach(a, b, nx * offset, ny * offset),
      q = attach(b, a, nx * offset, ny * offset),
      control = {
        x: (p.x + q.x) / 2 + nx * offset * 1.4,
        y: (p.y + q.y) / 2 + ny * offset * 1.4
      };
    const d = offset ? `M ${p.x} ${p.y} Q ${control.x} ${control.y} ${q.x} ${q.y}` :
      `M ${p.x} ${p.y} L ${q.x} ${q.y}`;
    const group = document.createElementNS('http://www.w3.org/2000/svg', 'g');
    group.setAttribute('class', 'edge-group' + (selection.edges.has(edge.id) ? ' selected' : ''));
    const line = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    line.setAttribute('d', d);
    line.setAttribute('class', 'edge-path');
    group.append(line);
    const hit = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    hit.setAttribute('d', d);
    hit.setAttribute('class', 'edge-hit');
    hit.addEventListener('click', event => {
      event.stopPropagation();
      $('canvas').focus({
        preventScroll: true
      });
      selectOnly('edge', edge.id);
      inspectorMode = 'instance';
      renderAll()
    });
    group.append(hit);
    const text = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    text.setAttribute('x', String(offset ? (p.x + 2 * control.x + q.x) / 4 : (p.x + q.x) / 2));
    text.setAttribute('y', String((offset ? (p.y + 2 * control.y + q.y) / 4 : (p.y + q.y) / 2) - 10));
    text.setAttribute('class', 'edge-label');
    text.setAttribute('text-anchor', 'middle');
    text.textContent = edge.name || row.name;
    group.append(text);
    svg.append(group)
  }
}
let issues = [];

function renderAll() {
  issues = diagramIssues(model, stencils);
  $('dfd-checks').hidden = false;
  $('dfd-checks').textContent = issues.length ? 'DFD checks · ' + issues.length : 'Check DFD';
  $('dfd-checks').classList.toggle('has-issues', !!issues.length);
  renderNodes();
  renderEdges();
  const hits = identifyThreats();
  renderInspector(hits);
  $('empty-state').hidden = diagram().nodes.length > 0;
  const {nodes, edges} = diagram();
  $('counts').textContent = `${nodes.length} element${nodes.length === 1 ? '' : 's'} · ${edges.length} flow${edges.length === 1 ? '' : 's'}`;
  $('findings-count').textContent = String(hits.length);
  for (const mode of ['instance', 'findings']) {
    const button = $('inspector-' + (mode === 'instance' ? 'details' : 'findings'));
    button.classList.toggle('active', inspectorMode === mode);
    button.setAttribute('aria-pressed', String(inspectorMode === mode))
  }
  $('delete-selection').disabled = selectionCount() === 0
}

function startNodePointer(event, node, el) {
  event.stopPropagation();
  if (event.button !== 0) return;
  $('canvas').focus({
    preventScroll: true
  });
  if (pendingFlow) {
    if (stencils[node.stencilId]?.dfd_type === 'TRUST BOUNDARY') {
      notify('A trust boundary cannot be a flow endpoint');
      return
    }
    if (connectSource && ![nodeById(connectSource), node].some(n => stencils[n?.stencilId]?.dfd_type ===
        'PROCESS')) {
      notify('Connect the flow through a process');
      return
    }
    if (!connectSource) {
      connectSource = node.id;
      selectOnly('node', node.id);
      setStatus('Now click the target element.');
      renderAll()
    } else if (connectSource === node.id) {
      notify('Choose a different target element')
    } else {
      const row = stencils[pendingFlow.stencilId];
      const attrs = Object.fromEntries(Object.entries(row.attributes).filter(([key, domain]) => fixed(row,
        key, domain)));
      const edge = {
        id: uuid(),
        stencilId: row.stencil_id,
        name: row.name,
        source: connectSource,
        target: node.id,
        attrs
      };
      diagram().edges.push(edge);
      pendingFlow = null;
      connectSource = null;
      selectOnly('edge', edge.id);
      setStatus('Flow connected. Drag another flow stencil to connect more.');
      save();
      renderAll()
    }
    return
  }
  const keepGroup = selection.nodes.has(node.id) && selectionCount() > 1;
  if (!keepGroup) {
    selectOnly('node', node.id);
    $('nodes').querySelectorAll('.node.selected').forEach(x => x.classList.remove('selected'));
    el.classList.add('selected');
    renderEdges()
  }
  inspectorMode = 'instance';
  const startX = event.clientX,
    startY = event.clientY;
  const origins = new Map([...selection.nodes].map(id => {
    const item = nodeById(id);
    return [id, {
      x: item.x,
      y: item.y
    }]
  }));
  let moved = false;
  el.setPointerCapture(event.pointerId);
  const move = ev => {
    let dx = Math.round(ev.clientX - startX),
      dy = Math.round(ev.clientY - startY);
    if (Math.abs(dx) + Math.abs(dy) > 3) moved = true;
    if (!moved) return;
    dx = Math.max(dx, 8 - Math.min(...[...origins.values()].map(p => p.x)));
    dy = Math.max(dy, 8 - Math.min(...[...origins.values()].map(p => p.y)));
    for (const [id, start] of origins) {
      const item = nodeById(id);
      item.x = start.x + dx;
      item.y = start.y + dy;
      const element = $('nodes').querySelector(`.node[data-id="${CSS.escape(id)}"]`);
      if (element) {
        element.style.left = item.x + 'px';
        element.style.top = item.y + 'px'
      }
    }
    renderEdges()
  };
  const up = () => {
    el.removeEventListener('pointermove', move);
    el.removeEventListener('pointerup', up);
    el.removeEventListener('pointercancel', up);
    if (moved) save();
    renderAll()
  };
  el.addEventListener('pointermove', move);
  el.addEventListener('pointerup', up);
  el.addEventListener('pointercancel', up);
  renderInspector()
}

function canvasPoint(event) {
  const rect = $('canvas').getBoundingClientRect();
  return {
    x: Math.max(0, Math.min($('canvas').clientWidth, event.clientX - rect.left)),
    y: Math.max(0, Math.min($('canvas').clientHeight, event.clientY - rect.top))
  }
}

function selectInRect(a, b) {
  const left = Math.min(a.x, b.x),
    right = Math.max(a.x, b.x),
    top = Math.min(a.y, b.y),
    bottom = Math.max(a.y, b.y);
  const nodes = new Set(diagram().nodes.filter(n => stencils[n.stencilId]?.dfd_type === 'TRUST BOUNDARY' ? n
    .x >= left && n.y >= top && n.x + n.w <= right && n.y + n.h <= bottom : n.x < right && n.x + n.w >
    left && n.y < bottom && n.y + n.h > top).map(n => n.id));
  const edges = new Set(diagram().edges.filter(e => {
    const source = nodeById(e.source),
      target = nodeById(e.target);
    if (!source || !target) return false;
    if (nodes.has(source.id) && nodes.has(target.id)) return true;
    const a = center(source),
      b = center(target),
      x = (a.x + b.x) / 2,
      y = (a.y + b.y) / 2;
    return x >= left && x <= right && y >= top && y <= bottom
  }).map(e => e.id));
  selection = {
    nodes,
    edges
  };
  selected = selectionCount() === 1 ? (nodes.size ? {
    kind: 'node',
    id: [...nodes][0]
  } : {
    kind: 'edge',
    id: [...edges][0]
  }) : null;
  inspectorMode = 'instance';
  renderAll()
}

function startMarquee(event) {
  if (event.button !== 0 || pendingFlow || ![$('canvas'), $('nodes'), $('edges')].includes(event.target))
    return;
  event.preventDefault();
  const canvas = $('canvas'),
    box = $('marquee'),
    start = canvasPoint(event);
  canvas.focus({
    preventScroll: true
  });
  let moved = false;
  canvas.setPointerCapture(event.pointerId);
  const move = e => {
    const end = canvasPoint(e);
    if (Math.abs(end.x - start.x) + Math.abs(end.y - start.y) > 5) moved = true;
    if (!moved) return;
    box.hidden = false;
    box.style.left = Math.min(start.x, end.x) + 'px';
    box.style.top = Math.min(start.y, end.y) + 'px';
    box.style.width = Math.abs(end.x - start.x) + 'px';
    box.style.height = Math.abs(end.y - start.y) + 'px'
  };
  const finish = e => {
    canvas.removeEventListener('pointermove', move);
    canvas.removeEventListener('pointerup', finish);
    canvas.removeEventListener('pointercancel', finish);
    box.hidden = true;
    if (moved && e.type === 'pointerup') {
      suppressCanvasClick = true;
      selectInRect(start, canvasPoint(e));
      setTimeout(() => suppressCanvasClick = false, 0)
    }
  };
  canvas.addEventListener('pointermove', move);
  canvas.addEventListener('pointerup', finish);
  canvas.addEventListener('pointercancel', finish)
}

function attributeEvidence(row, key, value) {
  const item = row.attribute_evidence?.[key];
  if (!item) return '';
  const refs = (item.values?.[value] || item.refs).map(id => `<li>${sourceReference(id)}</li>`).join('');
  return `<details class="attr-evidence"><summary>Value evidence · ${escapeHtml(item.kind)}</summary><p>${escapeHtml(row.name)} — ${escapeHtml(row.property_info[key].meaning)}. The selected value describes your model. These sources explain the available choices.</p><ul>${refs}</ul></details>`
}

const words = key => key.replace(/_/g, ' ');
const STATUS = {
  open: 'Unprotected',
  check: 'Check protection'
};

function statusTag(status) {
  return `<span class="status status-${status}">${STATUS[status]}</span>`
}

/** The DFD conditions of one path, in words. */
function pathWords(c) {
  const g = c.graph || {}, out = [];
  const list = a => Object.entries(a || {}).map(([k, v]) => `${words(k)} = ${[].concat(v).map(words).join(' or ')}`);
  if (c.scope?.platform) out.push('on a ' + c.scope.platform);
  out.push(...list(c.attributes));
  if (c.part) out.push('the element includes ' + stencils[c.part].name);
  if (c.anchor_role === 'source') out.push('has an outgoing flow');
  if (c.anchor_role === 'target') out.push('has an incoming flow');
  if (g.flow) out.push('flow is ' + stencils[g.flow].name);
  out.push(...list(g.flow_attrs).map(x => 'flow ' + x));
  for (const side of ['source', 'target']) {
    if (g[side + '_deployment']) out.push(`${side} deployment = ${words(g[side + '_deployment'])}`);
    if (g[side + '_kind']) out.push(`${side} is a ${KIND_LABEL[g[side + '_kind']]}`);
    if (g[side + '_role']) out.push(`${side} is ${stencils[g[side + '_role']].name}`);
    out.push(...list(g[side + '_attrs']).map(x => side + ' ' + x))
  }
  const either = (a, where) => Object.entries(a || {}).map(([k, v]) => `${where}${words(k)} = ${v.map(words).join(' or ')} if stated`);
  out.push(...either(c.expects?.anchor, ''), ...either(c.expects?.flow, 'flow '));
  if (c.expects?.flows) out.push('flow is ' + c.expects.flows.map(id => stencils[id].name).join(' or ') + ' if specified');
  if (g.party) out.push('one end is ' + stencils[g.party].name);
  if (g.receiver) out.push('the target receives ' + g.receiver);
  if (g.boundary) out.push('the flow crosses a trust boundary' + (g.crossing ? ' ' + (g.crossing === 'in' ? 'inward' : 'outward') : ''));
  if (g.interface) out.push('the flow enters or leaves the system');
  for (const [key, text] of [['before', 'an earlier'], ['after', 'a later']])
    if (c[key]) out.push(`${text} flow is ${stencils[c[key].flow].name}`);
  return out.join(', ') || 'the element is in the diagram'
}

function conditionList(threat) {
  const groups = new Map();
  for (const c of threat.conditions) {
    const text = pathWords(c);
    if (!groups.has(text)) groups.set(text, {ttps: new Set(), guards: new Set()});
    c.evidence.forEach(e => groups.get(text).ttps.add(e[0]));
    c.guards.forEach(g => groups.get(text).guards.add(words(g.key)))
  }
  const rows = [...groups].sort((a, b) => b[1].ttps.size - a[1].ttps.size);
  return `<details class="evidence-group"><summary>Identification conditions · ${rows.length}</summary><p class="desc">One matching condition is enough. A protection that is in place closes the condition.</p><ul class="source-list">${rows.map(([text, x])=>`<li>${escapeHtml(text[0].toUpperCase()+text.slice(1))}<small class="object-path">${x.ttps.size} TTP${x.ttps.size===1?'':'s'}${x.guards.size?' · closed by '+escapeHtml([...x.guards].join(', ')):''}</small></li>`).join('')}</ul></details>`
}

function methodList(threat) {
  const {texts} = threatRaw.methods, names = attackMethods(threat, threat.conditions, threatRaw.methods);
  return names.length ?
    `<details class="evidence-group" open><summary>Attack methods · ${names.length}</summary><ul class="source-list">${names.map(k=>`<li><strong>${escapeHtml(k[0].toUpperCase()+k.slice(1))}</strong><small class="object-path">${escapeHtml(texts[k])}</small></li>`).join('')}</ul></details>` : ''
}

// Stencils without a threat of the same action share the threat of the related stencil.
function coveredStencils(threat) {
  const names = [...new Set((threat.covers || []).map(x => stencils[x.stencil].name))].sort((a, b) => a.localeCompare(b, 'en'));
  return names.length ?
    `<details class="evidence-group"><summary>Also applies to · ${names.length}</summary><ul class="source-list">${names.map(n=>`<li>${escapeHtml(n)}</li>`).join('')}</ul></details>` : ''
}

function renderThreatDetail(threat) {
  const host = $('inspector-body');
  const finding = findingContext?.threatId === threat.threat_id ? findingContext : null;
  const all = new Set(threat.source_ttp_ids);
  // A finding shows the paths that the model satisfies. The library shows those on the stencil of the threat.
  threat = {...threat, conditions: finding ? finding.branches :
    threat.conditions.filter(c => threat.target_stencil_ids.includes(c.stencil_id))};
  const evidence = threat.conditions.flatMap(c => c.evidence.map(e => ({
    ttp: e[0], asset: e[1], open: !!finding?.open.has(c)
  })));
  const sources = new Set(evidence.map(e => e.ttp)), assets = new Set(evidence.map(e => e.asset));
  const unset = new Set(), missing = new Set();
  for (const c of finding ? threat.conditions : [])
    for (const g of c.guards)(finding.open.has(c) ? missing : unset).add(words(g.key));
  missing.forEach(x => unset.delete(x));
  const match = finding ?
    `<button id="finding-back" class="finding-back">← Identified threats</button><div class="matched-context"><strong>${escapeHtml(finding.instanceName)}</strong><span>${escapeHtml(finding.role)}</span>${finding.routes.map(r=>'<span>'+escapeHtml(r)+'</span>').join('')}</div><p class="desc">${statusTag(finding.status)} ${missing.size?'Set as absent in the model: '+escapeHtml([...missing].join(', '))+'. ':''}${unset.size?'Left open in the model: '+escapeHtml([...unset].join(', '))+'.':''}${missing.size||unset.size?'':'Review the safeguards of this element against the mitigations below.'}</p>` : '';
  const scope = {
    threats: new Set(threat.conditions.map(c => c.owner))
  };
  const candidates = kbObjects.forThreats(scope.threats);
  // Objects that only the techniques of other paths lead to stay out of this view.
  const kept = new Set(candidates.filter(r => sources.has(r.id) || assets.has(r.id)));
  for (let size = -1; size !== kept.size;) {
    size = kept.size;
    for (const r of candidates)
      if (!all.has(r.id) && r.type !== 'asset' && r.via.some(x => kept.has(x.peer))) kept.add(r)
  }
  const mapped = candidates.filter(r => kept.has(r) && !sources.has(r.id) && r.type !== 'asset');
  // Objects linked to a source technique or its equal in another KB come first. The rest arrive through related techniques.
  const equal = new Set(sources);
  for (const id of sources) {
    const row = kbObjects.byId.get(id);
    for (const x of [...row.links, ...row.back])
      if (x.link === 'corresponds to' && x.peer.type === 'TTP') equal.add(x.peer.id)
  }
  const linked = r => r.via.some(x => equal.has(x.peer.id));
  // Without a mitigation of its own, a technique takes those of its equal in another KB, then of its broader technique.
  const wider = [...equal].flatMap(id => kbObjects.byId.get(id).links.filter(x => x.link === 'part of').map(x => x.peer.id));
  for (const ids of [equal, wider])
    if (!mapped.some(r => r.type === 'mitigation'))
      mapped.push(...new Set([...ids].flatMap(id => kbObjects.byId.get(id).back.map(x => x.peer)).filter(r => r.type === 'mitigation')));
  const group = (title, type, open = false) => {
    // Countermeasures before detections and references.
    const later = r => r.via.some(x => ['mitigates', 'addresses', 'protects'].includes(x.link)) ? 0 : 1;
    const rows = mapped.filter(r => r.type === type);
    if (type === 'mitigation') rows.sort((a, b) => a.withdrawn - b.withdrawn || later(a) - later(b));
    const near = rows.filter(linked);
    const far = rows.filter(r => !linked(r));
    return objectGroup(title, near, {
      ...scope,
      only: equal
    }, open) + objectGroup(title + ' through related TTPs', far, scope, open && !near.length)
  };
  const targets = new Map();
  for (const e of evidence) {
    const row = kbObjects.byId.get(e.ttp), text = 'targets: ' + sourceName(e.asset);
    if (!targets.has(row)) targets.set(row, []);
    if (!targets.get(row).includes(text)) targets.get(row).push(text)
  }
  const byName = ids => [...ids].map(id => kbObjects.byId.get(id)).sort((a, b) => a.name.localeCompare(b.name, 'en'));
  host.innerHTML =
    `<div class="inspector-scroll">${objectTrail.length?'<button id="object-back" class="finding-back">← Back</button>':''}${match}<div class="badge-row"><span class="badge">${escapeHtml(KIND_LABEL[threat.dfd_kind])}</span><span class="badge">${escapeHtml(threat.family)}</span></div><h2>${escapeHtml(threat.name)}</h2><p class="desc">${escapeHtml(threat.description)}</p><p class="desc">Stencil: ${threat.target_stencil_ids.map(id=>escapeHtml(stencils[id].name)).join(' · ')}</p>${coveredStencils(threat)}${methodList(threat)}${conditionList(threat)}<div class="section-label">SOURCES</div>${objectGroup('TTPs',byName(sources),{links:targets},true)}${group('Mitigations','mitigation',true)||'<p class="desc">Mitigations: the KBs offer none for these TTPs.</p>'}${objectGroup('Affected assets',byName(assets),{links:new Map(byName(assets).map(r=>[r,[r.type]]))})}${objectGroup('Related TTPs',mapped.filter(r=>r.type==='TTP'),scope)}${group('Vulnerabilities','vulnerability')}${group('Threat actors','threat actor')}</div>`;
  bindObjectGroups();
  if (objectTrail.length) $('object-back').addEventListener('click', goBack);
  $('finding-back')?.addEventListener('click', () => {
    selectOnly(findingContext.kind, findingContext.instanceId);
    inspectorMode = 'findings';
    findingContext = null;
    renderAll()
  });
}

function renderFindings(allHits) {
  const host = $('inspector-body');
  const instance = selected?.kind === 'node' ? nodeById(selected.id) : selected?.kind === 'edge' ? edgeById(
    selected.id) : null;
  const scoped = findingsScope === 'selected' && !!instance;
  const selectedHits = instance ? allHits.filter(hit => hit.instance.id === instance.id || (selected
    .kind === 'edge' && hit.flowIds.has(instance.id))) : [];
  const hits = scoped ? selectedHits : allHits;
  const groups = new Map();
  for (const hit of [...hits].sort((a, b) => (a.status === 'check') - (b.status === 'check'))) {
    if (!groups.has(hit.threat)) groups.set(hit.threat, []);
    groups.get(hit.threat).push(hit)
  }
  const distinct = groups.size, open = hits.filter(hit => hit.status === 'open').length;
  const techniques = list => new Set(list.flatMap(hit => hit.branches.flatMap(b => b.evidence.map(e => e[0])))).size;
  const item = hit => `<button class="finding-item" data-threat="${escapeHtml(hit.threat.threat_id)}" data-kind="${hit.kind}" data-instance="${escapeHtml(hit.instance.id)}"><strong>${escapeHtml(scoped&&hit.instance.id===instance.id?hit.threat.name:findingLabel(hit))}</strong><small>${statusTag(hit.status)} ${techniques([hit])} TTPs · ${escapeHtml(hitRoles(hit))}</small></button>`;
  const empty = diagram().nodes.length && !diagram().edges.length ?
    'No threats identified from the placed elements alone. Connect a data flow to evaluate source and target roles.' :
    'No threats identified for this scope.';
  host.innerHTML =
    `<div class="inspector-scroll"><div class="findings-scope"><button data-scope="all" class="${scoped?'':'active'}" aria-pressed="${!scoped}">Entire model · ${allHits.length}</button><button data-scope="selected" class="${scoped?'active':''}" aria-pressed="${scoped}" ${instance?'':'disabled'}>Selected ${selected?.kind==='edge'?'flow':'element'}${instance?' · '+selectedHits.length:''}</button></div><h2>${distinct} threat${distinct===1?'':'s'} · ${hits.length} match${hits.length===1?'':'es'}</h2><p class="desc">${scoped?'For '+escapeHtml(instance.name)+'. ':''}${open} unprotected · ${hits.length-open} to check · ${techniques(hits)} TTPs. “${STATUS.open}” means that the model states the protection as absent. “${STATUS.check}” means that the model leaves it open.</p>${[...groups].map(([t,list])=>scoped?list.map(item).join(''):`<details class="evidence-group finding-group" ${groups.size<=6?'open':''}><summary>${escapeHtml(t.name)} · ${list.length}</summary>${list.map(item).join('')}</details>`).join('')||`<p class="inspector-empty">${escapeHtml(empty)}</p>`}</div>`;
  host.querySelectorAll('.findings-scope button').forEach(el => el.addEventListener('click', () => {
    findingsScope = el.dataset.scope;
    renderAll()
  }));
  host.querySelectorAll('.finding-item').forEach(el => el.addEventListener('click', () => {
    const match = allHits.find(hit => hit.threat.threat_id === el.dataset.threat && hit.instance
      .id === el.dataset.instance);
    if (!match) return;
    objectTrail.length = 0;
    findingContext = {
      threatId: match.threat.threat_id,
      kind: match.kind,
      instanceId: match.instance.id,
      instanceName: findingLabel(match),
      routes: match.kind==='edge'?[]:[...match.flowIds].map(id=>{
        const e=diagram().edges.find(flow=>flow.id===id);
        return nodeById(e.source).name+' → '+nodeById(e.target).name+' · '+e.name;
      }),
      status: match.status,
      branches: match.branches,
      open: match.open,
      role: hitRoles(match)
    };
    clearSelection();
    selected = {
      kind: 'threat',
      id: match.threat.threat_id
    };
    inspectorMode = 'instance';
    renderAll()
  }))
}

// Results stay attached to the current object in memory. Only the product is model data.
const cveStates = new WeakMap();

function productField(inst) {
  const schema = raw.common_attributes.product;
  const examples = stencils[inst.stencilId].product_examples;
  const example = examples?.[inst.attrs.platform] ?? examples?.default;
  const hint = example ? ` placeholder="${escapeHtml(example)}"` : '';
  const count = cveStates.get(inst)?.count ?? 5;
  return `<div class="field product-field">
    <label for="attr-product">${escapeHtml(schema.label)}</label>
    <input id="attr-product" data-key="product" type="text" maxlength="${schema.maxLength}" autocomplete="off"${hint}
      value="${escapeHtml(inst.attrs.product || '')}">
    <div class="cve-controls">
      <button type="button" id="retrieve-cves" class="primary">Retrieve CVEs</button>
      <label for="cve-count">Count</label>
      <input id="cve-count" type="number" min="1" max="20" step="1" required value="${count}" title="1 to 20 results">
    </div>
    <div class="attr-hint">Sends the product name to NVD on request.</div>
    <div id="cve-results" aria-live="polite"></div>
  </div>`;
}

function resultCards(data) {
  const items = data.items;
  if (!items.length) return '<p class="cve-message">No matching CVEs. Check the product name or version.</p>';
  return `<div class="cve-message">${items.length} NVD match${items.length === 1 ? '' : 'es'} · Newest first</div>` +
    items.map(item => {
      const score = item.score == null ? '' : `<span class="cvss">CVSS ${escapeHtml(item.score)} ${escapeHtml(item.severity)}</span>`;
      return `<article class="cve-card">
        <div class="cve-title"><a target="_blank" rel="noopener noreferrer" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(item.id)}">${escapeHtml(item.id)} ↗</a>${score}</div>
        <small>Published ${escapeHtml(item.published)} · ${escapeHtml(item.match)}</small>
        <p>${escapeHtml(item.description || 'No English description available.')}</p>
      </article>`;
    }).join('');
}

function bindProduct(inst) {
  const input = $('attr-product'), button = $('retrieve-cves'), count = $('cve-count');
  const state = cveStates.get(inst) || { count: 5 };
  cveStates.set(inst, state);
  function update() {
    const current = selected?.kind === 'node' ? nodeById(selected.id) :
      selected?.kind === 'edge' ? edgeById(selected.id) : null;
    if (current !== inst || inspectorMode !== 'instance' || !$('cve-results')) return;
    const busy = Boolean(state.pending);
    const action = $('retrieve-cves');
    action.disabled = busy || !inst.attrs.product?.trim();
    action.textContent = busy ? 'Retrieving…' : 'Retrieve CVEs';
    $('cve-results').innerHTML = busy ? '<p class="cve-message">Searching NVD…</p>' :
      state.error ? `<p class="dfd-warning">${escapeHtml(state.error)}</p>` :
      state.data ? resultCards(state.data) : '';
  }
  function clearResults() {
    state.pending?.abort();
    state.pending = state.data = state.error = null;
    update();
  }
  input.addEventListener('input', () => {
    if (input.value) inst.attrs.product = input.value;
    else delete inst.attrs.product;
    clearResults();
    save();
  });
  count.addEventListener('input', () => {
    if (count.validity.valid) state.count = count.valueAsNumber;
    clearResults();
  });
  async function retrieve() {
    if (state.pending || !input.value.trim() || !count.reportValidity()) return;
    const controller = new AbortController();
    state.pending = controller;
    state.count = count.valueAsNumber;
    state.data = state.error = null;
    update();
    try {
      const response = await fetch('/api/cves', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ product: input.value.trim(), count: state.count }),
        signal: controller.signal
      });
      const data = await response.json();
      if (state.pending !== controller) return;
      if (response.ok) state.data = data;
      else state.error = data.error || 'NVD lookup failed. Try again.';
    } catch {
      if (state.pending === controller) state.error = 'Could not retrieve CVEs. Check the server and retry.';
    } finally {
      if (state.pending === controller) {
        state.pending = null;
        update();
      }
    }
  }
  button.addEventListener('click', retrieve);
  update();
}

let inspectorView = '';

function renderInspector(allHits = identifyThreats()) {
  const host = $('inspector-body');
  const view = [inspectorMode, selected?.kind, selected?.id, selectionCount() > 1].join('/');
  if (view !== inspectorView) host.scrollTop = 0;
  objectGroups = [];
  inspectorView = view;
  if (inspectorMode === 'checks') {
    const current = selected?.kind === 'node' ? nodeById(selected.id) : null;
    const stencil = stencils[current?.stencilId];
    const canCompare = stencil?.level === 'system' && stencil.dfd_type === 'PROCESS';
    const compare = canCompare ?
      `<button id="compare-dfd" class="quiet">Compare a refinement</button><input id="detail-file" type="file" accept=".json" hidden><div class="desc" id="balance-result">Select a saved detail model for ${escapeHtml(current.name)}. Use the same names for external peers.</div>` :
      '<p class="desc">Select a system process to compare its interfaces with a saved refinement.</p>';
    host.innerHTML =
      `<div class="inspector-scroll"><h2>Diagram checks</h2>${issues.map((issue,i)=>`<button class="finding-item" data-issue="${i}">${escapeHtml(issue.message)}</button>`).join('')||'<p class="desc">No flow or process connectivity issues found.</p>'}${compare}</div>`;
    host.querySelectorAll('[data-issue]').forEach(b => b.addEventListener('click', () => {
      const item = issues[Number(b.dataset.issue)];
      selectOnly(item.kind, item.id);
      inspectorMode = 'instance';
      renderAll();
    }));
    if (canCompare) {
      $('compare-dfd').onclick = () => $('detail-file').click();
      $('detail-file').onchange = async ev => {
        const file = ev.target.files[0],
          output = $('balance-result');
        if (!file) return;
        try {
          const detail = normalizeModel(JSON.parse(await file.text()));
          const result = compareDecomposition(model, current.id, detail, stencils);
          output.textContent = result.length ? result.join('\n') :
            'External interfaces match by role, direction, properties and required trust crossings.';
        } catch (err) {
          output.textContent = err.message
        }
        ev.target.value = '';
      };
    }
    return;
  }
  if (inspectorMode === 'findings') {
    renderFindings(allHits);
    return
  }
  if (selectionCount() > 1) {
    host.innerHTML =
      `<div class="inspector-scroll"><h2>${selection.nodes.size} element${selection.nodes.size===1?'':'s'} · ${selection.edges.size} flow${selection.edges.size===1?'':'s'} selected</h2><p class="desc">Drag any selected element to move the group. Connected flows follow their endpoints.</p><button id="delete-selected" class="delete-btn">Delete selection</button></div>`;
    $('delete-selected').addEventListener('click', deleteSelected);
    return
  }
  if (selected?.kind === 'threat') {
    renderThreatDetail(threats[selected.id]);
    return
  }
  if (selected?.kind === 'object') {
    renderObjectDetail(kbObjects.byId.get(selected.id));
    return
  }
  if (!selected) {
    host.innerHTML =
      '<div class="inspector-empty">Drag across empty canvas space to select multiple elements, or click one element to edit it.</div>';
    return
  }
  const inst = selected.kind === 'node' ? nodeById(selected.id) : edgeById(selected.id);
  if (!inst) {
    selected = null;
    renderInspector();
    return
  }
  const row = stencils[inst.stencilId];
  if (!row) return;
  const fields = Object.entries(row.attributes);
  {
    const first = ['platform', 'deployment', 'path', 'operation', 'medium', 'link_medium', 'delivery',
      'carrier', 'transceiver_role', 'bus_protocol', 'radio_network', 'source_authentication',
      'confidentiality', 'message_freshness'
    ];
    const rank = k => first.includes(k) ? first.indexOf(k) : first.length;
    fields.sort(([a], [b]) => rank(a) - rank(b));
  }
  const names = {
    path: 'Link path',
    medium: 'Signal medium',
    link_medium: 'Wired or wireless',
    carrier: 'Transceiver carrier',
    delivery: 'Delivery mechanism',
    perimeter_direction: 'Network perimeter direction',
    credential_reuse: 'Credential reuse across zones'
  };
  const label = key => names[key] || key.replaceAll('_', ' ').replace(/^./, c => c.toUpperCase()).replace(
    /\b(api|gnss|os|ipc|cpu|ddr|ram|dram|rom|vram|dns|rf)\b/gi, s => s.toUpperCase());
  const field = ([key, domain]) => !fixed(row, key, domain) ?
    `<div class="field"><label for="attr-${escapeHtml(key)}">${escapeHtml(label(key))}</label><div class="attr-hint">${escapeHtml(row.property_info[key].meaning)}</div><select class="attr-select" data-key="${escapeHtml(key)}" id="attr-${escapeHtml(key)}"><option value="">Select value…</option>${domain.split('|').map(value=>`<option value="${escapeHtml(value)}" ${inst.attrs?.[key]===value?'selected':''}>${escapeHtml(value.replaceAll('_',' '))}</option>`).join('')}</select>${attributeEvidence(row,key,inst.attrs?.[key])}</div>` :
    `<div class="field"><label>${escapeHtml(label(key))}</label><div class="attr-hint">${escapeHtml(row.property_info[key].meaning)}</div><div class="fixed-value">${escapeHtml(domain)} <small>fixed</small></div>${attributeEvidence(row,key,inst.attrs?.[key])}</div>`;
  const groups = new Map();
  for (const item of fields) {
    const group = row.property_info[item[0]].group;
    if (!groups.has(group)) groups.set(group, []);
    groups.get(group).push(item);
  }
  const attrs = [...groups].map(([group, items]) => {
    const body = items.map(field).join('');
    return fields.length <= 6 ? body :
      `<details class="evidence-group" ${items.some(([k])=>inst.attrs?.[k])||group==='Operating context'||group==='Path and signal'?'open':''}><summary>${escapeHtml(group)} · ${items.length}</summary>${body}</details>`;
  }).join('');
  const issue = issues.find(x => x.id === inst.id);
  const previous = inst.previousClassification;
  const help = (issue ? `<p class="dfd-warning">${escapeHtml(issue.message)}</p>` : '') +
    (previous ?
      `<details class="dfd-warning"><summary>Review migrated values</summary>Previous values are retained for reference only. ${escapeHtml(previous.stencilId)} · ${escapeHtml(JSON.stringify(previous.attrs))}</details>` :
      '');
  const own = kbObjects.forStencil(row.stencil_id);
  const systems = row.level === 'function' ? row.parents : [];
  const listed = new Set(own);
  const inherited = kbObjects.placedOn(systems).filter(r => !listed.has(r));
  const mapped = typedGroups(own, {
    stencil: row.stencil_id
  }, ['asset']) + (inherited.length ?
    `<div class="section-label">MAPPED TO THE SYSTEM STENCIL</div><p class="desc">${systems.map(id=>escapeHtml(stencils[id].name)).join(' · ')}</p>${typedGroups(inherited,{stencils:systems})}` : '');
  host.innerHTML =
    `<div class="inspector-scroll"><div class="badge-row"><span class="badge">${escapeHtml(KIND_LABEL[row.dfd_type])}</span></div><h2>${escapeHtml(row.name)}</h2><p class="desc">${escapeHtml(row.description)}</p>${evidenceCard(row)}${help}<div class="field"><label for="instance-name">Instance name</label><input id="instance-name" value="${escapeHtml(inst.name)}"></div><div class="section-label">ATTRIBUTE VALUES</div>${productField(inst)}${attrs}<div class="section-label">MAPPED KB OBJECTS</div>${mapped}<button id="delete-selected" class="delete-btn">Delete ${selected.kind==='edge'?'flow':'element'}</button></div>`;
  bindProduct(inst);
  bindObjectGroups();
  $('instance-name').addEventListener('input', e => {
    inst.name = e.target.value;
    save();
    renderNodes();
    renderEdges()
  });
  host.querySelectorAll('.attr-select').forEach(select => select.addEventListener('change', e => {
    if (e.target.value) inst.attrs[e.target.dataset.key] = e.target.value;
    else delete inst.attrs[e.target.dataset.key];
    save();
    renderAll()
  }));
  $('delete-selected').addEventListener('click', deleteSelected)
}

function deleteSelected() {
  if (!selectionCount()) return;
  const d = diagram(),
    nodes = selection.nodes,
    edges = selection.edges;
  d.nodes = d.nodes.filter(n => !nodes.has(n.id));
  d.edges = d.edges.filter(e => !edges.has(e.id) && !nodes.has(e.source) && !nodes.has(e.target));
  clearSelection();
  findingContext = null;
  findingsScope = 'all';
  save();
  renderAll();
  notify('Removed')
}

function downloadBlob(name, blob) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000)
}

function filename(ext) {
  return (model.name || 'SPACE_model').replace(/[^a-zA-Z0-9_-]+/g, '_').slice(0, 70) + ext
}
async function downloadTm7() {
  try {
    save();
    const invalid = diagramIssues(model, stencils).find(i=>i.code!=='incomplete-process');
    if (invalid) {
      inspectorMode='checks';
      renderAll();
      notify(invalid.message);
      return;
    }
    const button = $('save-tm7');
    button.disabled = true;
    const res = await fetch('/api/export/tm7', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(model)
    });
    if (!res.ok) throw new Error(await res.text());
    downloadBlob(filename('.tm7'), await res.blob());
    notify('MS-TMT model downloaded')
  } catch (err) {
    notify('Export failed: ' + err.message)
  } finally {
    $('save-tm7').disabled = false
  }
}

function localName(el) {
  return el?.localName || ''
}

function direct(parent, name) {
  return [...(parent?.children || [])].find(x => localName(x) === name)
}

function directText(parent, name) {
  return direct(parent, name)?.textContent || ''
}

function parseProperties(value) {
  const out = {
    attrs: {}
  };
  const props = direct(value, 'Properties');
  for (const a of props?.children || []) {
    const key = directText(a, 'DisplayName');
    const v = direct(a, 'Value');
    const selectedIndex = Number(directText(a, 'SelectedIndex') || 0);
    const options = [...(v?.children || [])].filter(x => localName(x) === 'string').map(x => x.textContent);
    const chosen = options[selectedIndex] || '';
    if (key === 'Name') out.name = v?.textContent || '';
    else if (key === 'Product' && v?.textContent) out.attrs.product = v.textContent;
    else if (key && chosen && chosen !== 'Not Selected') out.attrs[key] = chosen
  }
  return out
}

function parseTm7(text) {
  const xml = new DOMParser().parseFromString(text, 'application/xml');
  if (xml.querySelector('parsererror')) throw new Error('Invalid .tm7 XML');
  const root = xml.documentElement;
  if (localName(root) !== 'ThreatModel') throw new Error('Not an MS-TMT model');
  const result = freshModel();
  result.name = directText(direct(root, 'MetaInformation'), 'ThreatModelName') || 'Imported threat model';
  const surfaces = [...(direct(root, 'DrawingSurfaceList')?.children || [])].filter(x => localName(x) ===
    'DrawingSurfaceModel');
  let shift = 0;
  for (const surface of surfaces) {
    const nodes = [],
      edges = [];
    for (const section of ['Borders', 'Lines'])
      for (const wrap of direct(surface, section)?.children || []) {
        const val = direct(wrap, 'Value');
        if (!val) continue;
        const sid = tmtToStencil[directText(val, 'TypeId')],
          row = stencils[sid];
        if (!row) throw new Error('This TM7 uses a different template.');
        const id = directText(val, 'Guid'),
          props = parseProperties(val),
          attrs = Object.fromEntries(Object.entries(props.attrs).filter(([key, value]) => key === 'product' || row.attributes[
            key]?.split('|').includes(value)));
        if (row.dfd_type === 'DATA FLOW') edges.push({
          id,
          stencilId: sid,
          name: props.name || row.name,
          source: directText(val, 'SourceGuid'),
          target: directText(val, 'TargetGuid'),
          attrs
        });
        else nodes.push({
          id,
          stencilId: sid,
          name: props.name || row.name,
          x: Number(directText(val, 'Left') || 100),
          y: Number(directText(val, 'Top') || 100) + shift,
          w: Number(directText(val, 'Width') || 190),
          h: Number(directText(val, 'Height') || 92),
          attrs
        })
      }
    result.nodes.push(...nodes);
    result.edges.push(...edges.filter(e => nodes.some(n => n.id === e.source) && nodes.some(n => n.id === e
      .target)));
    if (nodes.length) shift = Math.max(...result.nodes.map(n => n.y + n.h)) + 180
  }
  return result
}
async function openFile(file) {
  if (!file) return;
  try {
    const text = await file.text();
    const next = normalizeModel(file.name.toLowerCase().endsWith('.tm7') ? parseTm7(text) : JSON.parse(
      text));
    model = next;
    $('model-name').value = model.name || 'Untitled threat model';
    clearSelection();
    inspectorMode = 'instance';
    findingsScope = 'all';
    findingContext = null;
    pendingFlow = null;
    connectSource = null;
    $('canvas-viewport').scrollTo(0, 0);
    save();
    renderAll();
    setStatus('Model opened.');
    notify('Model opened')
  } catch (err) {
    notify('Open failed: ' + err.message)
  }
}

const themeKey = 'space-theme';
let theme = localStorage.getItem(themeKey) === 'light' ? 'light' : 'dark';

function applyTheme() {
  document.documentElement.dataset.theme = theme;
  $('theme-toggle').textContent = theme === 'light' ? 'Dark mode' : 'Light mode'
}
applyTheme();
$('theme-toggle').addEventListener('click', () => {
  theme = theme === 'light' ? 'dark' : 'light';
  localStorage.setItem(themeKey, theme);
  applyTheme()
});
$('model-name').value = model.name;
$('model-name').addEventListener('input', save);
$('search').addEventListener('input', e => {
  search = e.target.value.trim().toLowerCase();
  objectFilter.shown = 100;
  renderPalette()
});

function switchLibrary(mode) {
  libraryMode = mode;
  search = '';
  $('search').value = '';
  $('search').placeholder = mode === 'threats' ? 'Search threats, stencils or sources…' :
    mode === 'objects' ? 'Search KB objects by name or ID…' : 'Search stencils or KB objects…';
  $('palette-note').textContent = mode === 'threats' ?
    'Browse by impact and stencil, or search by name or source.' : mode === 'objects' ?
    'Choose an object to see its stencils, threats and related objects.' :
    'Choose a flow, then click its source and target.';
  for (const value of ['stencils', 'threats', 'objects']) {
    const button = $('tab-' + value);
    button.classList.toggle('active', value === mode);
    button.setAttribute('aria-pressed', String(value === mode))
  }
  renderPalette()
}
$('tab-stencils').addEventListener('click', () => switchLibrary('stencils'));
$('tab-threats').addEventListener('click', () => switchLibrary('threats'));
$('tab-objects').addEventListener('click', () => switchLibrary('objects'));
$('dfd-checks').addEventListener('click', () => {
  inspectorMode = 'checks';
  renderAll()
});
$('inspector-details').addEventListener('click', () => {
  inspectorMode = 'instance';
  renderAll()
});
$('inspector-findings').addEventListener('click', () => {
  if (inspectorMode !== 'findings') findingsScope = selected?.kind === 'node' || selected?.kind ===
    'edge' ? 'selected' : 'all';
  inspectorMode = 'findings';
  renderAll()
});
$('cancel-connect').addEventListener('click', () => {
  pendingFlow = null;
  connectSource = null;
  setStatus('Connection cancelled.')
});
$('delete-selection').addEventListener('click', deleteSelected);
$('canvas').addEventListener('dragover', e => {
  if (e.dataTransfer.types.includes('application/x-space-stencil')) {
    e.preventDefault();
    e.dataTransfer.dropEffect = 'copy'
  }
});
$('canvas').addEventListener('drop', e => {
  e.preventDefault();
  let data;
  try {
    data = JSON.parse(e.dataTransfer.getData('application/x-space-stencil') || e.dataTransfer.getData(
      'text/plain'))
  } catch {
    return
  }
  const rect = $('canvas').getBoundingClientRect();
  placeFromPalette(data.stencilId, Math.max(8, e.clientX - rect.left - 95), Math.max(8, e.clientY - rect
    .top - 46))
});
$('canvas').addEventListener('pointerdown', startMarquee);
$('canvas').addEventListener('click', e => {
  if (suppressCanvasClick) {
    suppressCanvasClick = false;
    return
  }
  if (e.target === $('canvas') || e.target === $('nodes') || e.target === $('edges')) {
    clearSelection();
    renderAll()
  }
});
$('save-json').addEventListener('click', () => {
  save();
  downloadBlob(filename('.space.json'), new Blob([JSON.stringify(model, null, 2)], {
    type: 'application/json'
  }));
  notify('Editable model downloaded')
});
$('save-tm7')?.addEventListener('click', downloadTm7);
$('open-model').addEventListener('click', () => $('file-input').click());
$('file-input').addEventListener('change', e => {
  const opened = openFile(e.target.files[0]);
  e.target.value = '';
  return opened;
});
window.addEventListener('keydown', e => {
  if (e.key === 'Escape' && pendingFlow) {
    pendingFlow = null;
    connectSource = null;
    setStatus('Connection cancelled.')
  } else if ((e.key === 'Delete' || e.key === 'Backspace') && selectionCount() && !['INPUT', 'SELECT',
      'TEXTAREA'
    ].includes(document.activeElement.tagName)) {
    e.preventDefault();
    deleteSelected()
  }
});
let lastCatalogCheck = 0;
async function refreshStencilsIfChanged() {
  if (Date.now() - lastCatalogCheck < 2000) return;
  lastCatalogCheck = Date.now();
  try {
    const [next, nextThreats, nextIndex, nextIds, nextMap] = await Promise.all([
      fetch(prefix + 'catalog.json', {
        cache: 'no-store'
      }).then(r => r.json()),
      fetch(prefix + 'threat_catalog.json', {
        cache: 'no-store'
      }).then(r => r.json()),
      fetch('object_name_index.json', {cache:'no-store'}).then(r=>r.json()),
      fetch('tmt_map.json', {cache:'no-store'}).then(r=>r.json()),
      fetch(prefix + 'object_map.json', {method:'HEAD', cache:'no-store'})
    ]);
    if (nextMap.ok && nextMap.headers.get('Last-Modified') !== objectMapDate ||
      JSON.stringify(next) !== initialCatalog ||
      JSON.stringify(nextIndex) !== JSON.stringify(objectNameIndex) ||
      JSON.stringify(nextIds) !== JSON.stringify(interchange) ||
      JSON.stringify(nextThreats.threats) !== JSON.stringify(threatRaw.threats)) {
      save();
      location.reload()
    }
  } catch {}
}
window.addEventListener('focus', refreshStencilsIfChanged);
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) refreshStencilsIfChanged()
});
renderPalette();
renderAll();
if (loadError) setStatus('Could not load saved model. A recovery copy was kept. ' + loadError);
