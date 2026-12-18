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
  diagramIssues,
  compareDecomposition
} = await import('./kb_match.mjs');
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
const stencils = Object.fromEntries(raw.stencils.map(r => [r.stencil_id, r]));
const threats = Object.fromEntries(threatRaw.threats.map(r => [r.threat_id, r]));
const tmtToStencil = Object.fromEntries(Object.entries(raw.tmt_ids).map(([id, tmt]) => [tmt, id]));
for (const id of raw.boundaryAliases || [])
  if (raw.tmt_ids[id]) tmtToStencil[raw.tmt_ids[id]] = raw.genericBoundary;
const sources = Object.fromEntries(raw.sources.map(s => [s.source_object, s]));

function sourceName(id) {
  return sources[id]?.name || objectNameIndex[id]?.name || 'Unknown source'
}

function sourceReference(id, technique) {
  const description = objectNameIndex[id]?.referenceOnly && technique ?
    'Referenced by ' + sourceName(technique) + '. The source supplied a cross-reference only.' :
    sources[id]?.description;
  const reference = id.replace(/^CVE:CVE-/, 'CVE-').replace(/^NIST53:/, 'NIST SP 800-53 ').replace(
    /^ATTACK:/, 'MITRE ATT&CK ').replace(/^D3FEND:/, 'MITRE D3FEND ');
  return `<strong>${escapeHtml(sourceName(id))}</strong><code>${escapeHtml(reference)}</code>${description?`<p class="kb-quote">${escapeHtml(description)}</p>`:''}`;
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
  return hay.includes(search)
}

function matchesThreat(row) {
  if (!search) return true;
  return [row.name, row.threat_id, row.family, row.mechanism, row.description, row.action_family, row
    .action_relation, ...row.target_stencil_ids.map(id => stencils[id]?.name || id), ...row
    .source_ttp_ids, ...row.source_ttp_ids.map(sourceName), ...row.target_asset_ids, ...row
    .target_asset_ids.map(sourceName), ...row.related_context.vulnerability.map(x => x.object_id)
  ].join(' ').toLowerCase().includes(search)
}

function threatMatches() {
  return {
    hits: kbMatches(diagram(), stencils, threatRaw.threats)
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

function renderThreatPalette() {
  const shown = threatRaw.threats.filter(matchesThreat);
  let html = '';
  const groups = new Map();
  const button = t =>
    `<button class="threat-item" data-threat="${escapeHtml(t.threat_id)}">${escapeHtml(t.name)}</button>`;
  for (const t of shown) {
    if (!groups.has(t.family)) groups.set(t.family, new Map());
    const methods = groups.get(t.family);
    if (!methods.has(t.mechanism)) methods.set(t.mechanism, []);
    methods.get(t.mechanism).push(t);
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
  $('palette-tree').innerHTML = html || '<p class="inspector-empty">No matching threats.</p>';
  $('palette-count').textContent = `${shown.length} / ${threatRaw.threats.length} threats`;
  $('palette-tree').querySelectorAll('.threat-item').forEach(el => el.addEventListener('click', () => {
    clearSelection();
    selected = {
      kind: 'threat',
      id: el.dataset.threat
    };
    findingContext = null;
    inspectorMode = 'instance';
    renderAll()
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
  $('palette-tree').innerHTML = html || '<p class="inspector-empty">No matching stencils.</p>';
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

function renderThreatDetail(threat) {
  const host = $('inspector-body');
  const records = (title, rows, open = false) => rows?.length ?
    `<details class="evidence-group" ${open?'open':''}><summary>${escapeHtml(title)} · ${rows.length}</summary><ul class="source-list">${rows.map(x=>`<li>${sourceReference(x.id||x.object_id, x.ttp)}</li>`).join('')}</ul></details>` :
    '';

  const match = findingContext && findingContext.threatId === threat.threat_id ?
    `<button id="finding-back" class="finding-back">← Identified threats</button><div class="matched-context"><strong>${escapeHtml(findingContext.instanceName)}</strong><span>${escapeHtml(findingContext.role)}</span>${findingContext.routes.map(r=>'<span>'+escapeHtml(r)+'</span>').join('')}</div>` :
    !threat.conditions.length ?
    '<p class="desc">KB reference only. This record does not produce findings.</p>' : '';

  if (findingContext?.threatId === threat.threat_id) {
    const matched = threat.evidence.filter(e => !e.scope || e.scope === findingContext.platform);
    const scoped = new Set(matched.map(e => e.ttp));
    const visible = new Set([...scoped, ...(threat.additional_evidence || [])]);
    const assets = new Set(matched.map(e => e.asset));
    const primary = matched.find(e=>e.ttp===threat.basis.id && e.asset===threat.basis.asset) || matched[0];
    threat = {
      ...threat,
      basis: primary ? {...threat.basis,id:primary.ttp,asset:primary.asset} : null,
      evidence: matched,
      target_asset_objects: threat.target_asset_objects.filter(r=>assets.has(r.id)),
      source_ttp_objects: threat.source_ttp_objects.filter(r => visible.has(r.id)),
      related_context: Object.fromEntries(Object.entries(threat.related_context).map(([key, rows]) => [
        key, rows.filter(r => scoped.has(r.ttp))
      ]))
    };

  }
  host.innerHTML =
    `<div class="inspector-scroll">${match}<div class="badge-row"><span class="badge">${escapeHtml(KIND_LABEL[threat.dfd_kind]||'KB reference')}</span></div><h2>${escapeHtml(threat.name)}</h2><p class="desc">${escapeHtml(threat.family)} › ${escapeHtml(threat.mechanism)}</p><p class="desc">${escapeHtml(threat.description)}</p>${evidenceCard(threat)}<details class="evidence-group"><summary>Applicable stencils</summary><p class="desc">${threat.target_stencil_ids.map(id=>escapeHtml(stencils[id].name)).join(' · ')}</p></details><div class="section-label">SOURCES</div>${records('Threat sources',threat.source_ttp_objects,true)}${records('Affected assets',threat.target_asset_objects)}${records('Control definitions',[...new Set(threat.evidence.map(e=>e.control_source).filter(Boolean))].map(id=>({id})))}${records('Related vulnerabilities',threat.related_context.vulnerability)}${records('Related mitigations',threat.related_context.mitigation)}${records('Related threat actors',threat.related_context['threat actor'])}</div>`;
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
  const distinct = new Set(hits.map(hit=>hit.threat.threat_id)).size;
  const empty = diagram().nodes.length && !diagram().edges.length ?
    'No threats identified from the placed elements alone. Connect a data flow to evaluate source and target roles.' :
    'No threats identified for this scope.';
  host.innerHTML =
    `<div class="inspector-scroll"><div class="findings-scope"><button data-scope="all" class="${scoped?'':'active'}" aria-pressed="${!scoped}">Entire model · ${allHits.length}</button><button data-scope="selected" class="${scoped?'active':''}" aria-pressed="${scoped}" ${instance?'':'disabled'}>Selected ${selected?.kind==='edge'?'flow':'element'}${instance?' · '+selectedHits.length:''}</button></div><h2>${distinct} threat type${distinct===1?'':'s'} · ${hits.length} match${hits.length===1?'':'es'}</h2><p class="desc">${scoped?'For '+escapeHtml(instance.name)+'. ':''}Each match identifies a scenario for review. Verify safeguards before assessing risk.</p>${hits.map(hit=>`<button class="finding-item" data-threat="${escapeHtml(hit.threat.threat_id)}" data-kind="${hit.kind}" data-instance="${escapeHtml(hit.instance.id)}"><strong>${escapeHtml(hit.threat.name)}</strong><small>${escapeHtml(findingLabel(hit))} · ${escapeHtml(hitRoles(hit))}</small></button>`).join('')||`<p class="inspector-empty">${escapeHtml(empty)}</p>`}</div>`;
  host.querySelectorAll('.findings-scope button').forEach(el => el.addEventListener('click', () => {
    findingsScope = el.dataset.scope;
    renderAll()
  }));
  host.querySelectorAll('.finding-item').forEach(el => el.addEventListener('click', () => {
    const match = allHits.find(hit => hit.threat.threat_id === el.dataset.threat && hit.instance
      .id === el.dataset.instance);
    if (!match) return;
    findingContext = {
      threatId: match.threat.threat_id,
      kind: match.kind,
      instanceId: match.instance.id,
      instanceName: findingLabel(match),
      routes: match.kind==='edge'?[]:[...match.flowIds].map(id=>{
        const e=diagram().edges.find(flow=>flow.id===id);
        return nodeById(e.source).name+' → '+nodeById(e.target).name+' · '+e.name;
      }),
      platform: match.instance.attrs?.platform,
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
  const refs = row.source_objects.map(id => `<li>${sourceReference(id)}</li>`).join('');
  host.innerHTML =
    `<div class="inspector-scroll"><div class="badge-row"><span class="badge">${escapeHtml(KIND_LABEL[row.dfd_type])}</span></div><h2>${escapeHtml(row.name)}</h2><p class="desc">${escapeHtml(row.description)}</p>${evidenceCard(row)}${help}<div class="field"><label for="instance-name">Instance name</label><input id="instance-name" value="${escapeHtml(inst.name)}"></div><div class="section-label">ATTRIBUTE VALUES</div>${productField(inst)}${attrs}<div class="section-label">MAPPED KB OBJECTS</div><ul class="source-list">${refs}</ul><button id="delete-selected" class="delete-btn">Delete ${selected.kind==='edge'?'flow':'element'}</button></div>`;
  bindProduct(inst);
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

$('model-name').value = model.name;
$('model-name').addEventListener('input', save);
$('search').addEventListener('input', e => {
  search = e.target.value.trim().toLowerCase();
  renderPalette()
});

function switchLibrary(mode) {
  libraryMode = mode;
  search = '';
  $('search').value = '';
  $('search').placeholder = mode === 'threats' ? 'Search threats, stencils or sources…' :
    'Search stencils or KB objects…';
  $('palette-note').textContent = mode === 'threats' ?
    'Browse by impact and mechanism, or search by stencil name.' :
    'Choose a flow, then click its source and target.';
  for (const value of ['stencils', 'threats']) {
    const button = $('tab-' + value);
    button.classList.toggle('active', value === mode);
    button.setAttribute('aria-pressed', String(value === mode))
  }
  renderPalette()
}
$('tab-stencils').addEventListener('click', () => switchLibrary('stencils'));
$('tab-threats').addEventListener('click', () => switchLibrary('threats'));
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
    const [next, nextThreats, nextIndex, nextIds] = await Promise.all([
      fetch(prefix + 'catalog.json', {
        cache: 'no-store'
      }).then(r => r.json()),
      fetch(prefix + 'threat_catalog.json', {
        cache: 'no-store'
      }).then(r => r.json()),
      fetch('object_name_index.json', {cache:'no-store'}).then(r=>r.json()),
      fetch('tmt_map.json', {cache:'no-store'}).then(r=>r.json())
    ]);
    if (JSON.stringify(next) !== initialCatalog ||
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
