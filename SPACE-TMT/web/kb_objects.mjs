// Index of every KB object and of the stencils and threats that it reaches.
const pairs = (list, a, b) => {
  const out = [];
  for (let i = 0; i < list.length; i += 2) out.push({ [a]: list[i], [b]: list[i + 1] });
  return out;
};

export const TYPE_LABEL = {
  'asset': 'Assets',
  'TTP': 'TTPs',
  'vulnerability': 'Vulnerabilities',
  'mitigation': 'Mitigations',
  'threat actor': 'Threat actors'
};

export function objectIndex(map, stencils) {
  const withdrawn = new Set(map.withdrawn);
  const rows = map.objects.map((o, n) => ({
    n, id: o[0], name: o[1], text: o[2], kb: map.kbs[o[3]][0], kbName: map.kbs[o[3]][1],
    type: map.types[o[4]], status: map.status[o[5]], withdrawn: withdrawn.has(map.status[o[5]]),
    step: map.steps[o[6]], depth: o[7],
    stencils: new Set(o[8].map(i => map.stencils[i])), threats: new Set(o[9].map(i => map.threats[i])),
    via: pairs(o[10], 'link', 'peer'), links: pairs(o[11], 'link', 'peer'), back: [],
    hay: (o[0] + ' ' + o[1] + (withdrawn.has(map.status[o[5]]) ? ' deprecated' : '')).toLowerCase()
  }));
  for (const row of rows) {
    for (const x of row.via) x.link = map.links[x.link], x.peer = rows[x.peer];
    for (const x of row.links) x.link = map.links[x.link], x.peer = rows[x.peer];
  }
  for (const row of rows)
    for (const x of row.links) x.peer.back.push({ link: x.link, peer: row });
  const byId = new Map(rows.map(r => [r.id, r]));
  // Current objects first, then the closest to the DFD, then the most specific.
  const spread = r => r.stencils.size + r.threats.size;
  const order = (a, b) => a.withdrawn - b.withdrawn || a.depth - b.depth || spread(a) - spread(b) ||
    a.name.localeCompare(b.name, 'en') || a.n - b.n;
  const children = {};
  for (const s of Object.values(stencils))
    for (const p of s.parents || [])(children[p] ??= []).push(s.stencil_id);
  const family = id => new Set([id, ...(children[id] || [])]);
  const meets = (set, ids) => {
    for (const id of ids) if (set.has(id)) return true;
    return false;
  };
  const cache = new Map();
  const remember = (key, make) => {
    if (!cache.has(key)) cache.set(key, make());
    return cache.get(key);
  };
  return {
    rows, byId, kbs: map.kbs, types: map.types,
    // A system stencil also lists the objects of its functions.
    forStencil: id => remember('s/' + id, () => {
      const ids = family(id), sources = new Set(stencils[id]?.source_objects || []);
      return rows.filter(r => sources.has(r.id) || meets(r.stencils, ids)).sort(order);
    }),
    // Objects placed on these stencils themselves, without those of their functions.
    placedOn: ids => remember('p/' + ids.join('/'), () => rows.filter(r => meets(r.stencils, ids)).sort(order)),
    forThreats: ids => remember('t/' + [...ids].sort().join('/'), () => rows.filter(r => meets(r.threats, ids)).sort(order)),
    // The linked objects through which an object reaches this stencil or threat.
    path: (row, scope) => {
      const inside = row.via.filter(({ peer }) => scope.only ? scope.only.has(peer.id) : scope.threats ? meets(peer.threats, scope.threats) :
        meets(peer.stencils, scope.stencils || family(scope.stencil)));
      return inside.length ? inside : row.via;
    },
    search: (text, type = '', kb = '') => rows.filter(r => (!type || r.type === type) && (!kb || r.kb === kb) &&
      (!text || r.hay.includes(text) || r.text.toLowerCase().includes(text)))
      .sort((a, b) => (text ? b.hay.includes(text) - a.hay.includes(text) : 0) || a.withdrawn - b.withdrawn || a.n - b.n),
    // An exact identifier or name finds any object. Partial text finds only those next to the DFD.
    reached: text => {
      const found = { stencils: new Set(), threats: new Set() };
      if (text.length < 3) return found;
      for (const r of rows)
        if (r.id.toLowerCase().split(':').slice(1).join(':') === text || r.id.toLowerCase() === text ||
          r.name.toLowerCase() === text || r.depth <= 1 && r.hay.includes(text)) {
          for (const x of r.stencils) found.stencils.add(x);
          for (const x of r.threats) found.threats.add(x);
        }
      return found;
    }
  };
}
