// Convert only recorded facts. Keep the original on every changed or ambiguous entry.
export function upgradeEntry(entry, raw, version) {
  const id = entry.stencilId,
    original = {
      ...(entry.attrs || {})
    };
  const prior = {
    stencilId: id,
    attrs: original
  };
  if (version === 'kb-rebuild/4') {
    const change = raw.roleChanges[id];
    if (!change) return entry;
    const row = raw.stencils.find(s => s.stencil_id === change.to);
    return {
      ...entry,
      stencilId: change.to,
      previousClassification: prior,
      attrs: {
        ...original,
        ...change.attrs
      },
      name: entry.name === change.name ? row.name : entry.name
    };
  }
  const attrs = {
    ...original
  };
  const older = raw.migrations.filter(m => m.previous === id && Object.entries(m.when).every(([k, v]) =>
    attrs[k] === v));
  if (older.length === 1) {
    const m = older[0];
    for (const k in m.when) delete attrs[k];
    return {
      ...entry,
      previousClassification: prior,
      stencilId: m.stencil,
      attrs: {
        ...attrs,
        ...m.attrs
      }
    };
  }
  const rule = raw.conversions?.[id];
  if (!rule) return entry;
  const selected = new Set(),
    facts = {
      ...rule.base
    },
    conflicts = new Set();
  if (attrs.authentication && id.startsWith('F.')) attrs.source_authentication ??= attrs.authentication;
  for (const [k, v] of Object.entries(attrs)) {
    const change = rule.values[k]?.[v];
    if (!change) continue;
    if (change.to !== rule.to) selected.add(change.to);
    for (const [key, value] of Object.entries(change.attrs)) {
      if (Object.hasOwn(facts, key) && facts[key] !== value) conflicts.add(key);
      else facts[key] = value;
    }
  }
  for (const key of conflicts) delete facts[key];
  const stencilId = selected.size === 1 ? [...selected][0] : rule.to;
  const row = raw.stencils.find(s => s.stencil_id === stencilId);
  for (const [k, v] of Object.entries(facts))
    if (!row?.attributes[k]?.split('|').includes(v)) delete facts[k];
  const changed = id !== stencilId || Object.keys(original).length !== Object.keys(facts).length ||
    Object.keys(original).some(k => original[k] !== facts[k]);
  if (!changed) return entry;
  return {
    ...entry,
    stencilId,
    attrs: facts,
    previousClassification: prior,
    name: entry.name === rule.name ? row.name : entry.name
  };
}
