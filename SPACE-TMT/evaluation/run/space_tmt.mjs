// Threats of the SPACE-TMT models as (element, technique) pairs. Usage: node run/space_tmt.mjs ROOT MODELS OUT CASE...
import {readFileSync, writeFileSync} from 'node:fs'; import {pathToFileURL} from 'node:url';
const [root, dir, out, ...cases] = process.argv.slice(2);
const kb = await import(pathToFileURL(root + '/web/kb_match.mjs')), read = p => JSON.parse(readFileSync(p, 'utf8'));
const roles = Object.fromEntries(read(root + '/web/kb/catalog.json').stencils.map(r => [r.stencil_id, r]));
const threats = kb.expandThreats(read(root + '/web/kb/threat_catalog.json').threats, roles);
for (const c of cases) for (const l of ['system', 'function']) {
  const m = read(`${dir}/${c}/${l}.space.json`), map = read(`${dir}/${c}/map.json`)[l];
  const issues = kb.diagramIssues(m, roles).map(i => i.message), hits = kb.kbMatches(m, roles, threats), pairs = {};
  for (const h of hits) { const at = map[h.instance.id]; if (!at) throw Error('unmapped ' + h.instance.name);
    const t = new Set(); for (const b of h.branches) for (const e of b.evidence) t.add(e[0]);
    for (const x of t) (pairs[at] ||= new Set()).add(x); }
  writeFileSync(`${out}/space_tmt_${l}_${c}.json`, JSON.stringify({case: c, threats: new Set(hits.map(h => h.threat.threat_id)).size,
    findings: hits.length, nodes: m.nodes.length, edges: m.edges.length, issues, pairs: Object.fromEntries(Object.entries(pairs).map(([k, v]) => [k, [...v].sort()]))}) + '\n');
  console.log(c, l, hits.length, 'issues', issues.length, issues.slice(0, 3));
}
