// Run in a browser console on https://sparta.aerospace.org .
// 1) extractCmSections(): for every SPARTA countermeasure (CMxxxx) page, the ID list of each mapping section.
//    -> M0_inputs/sparta/sparta_countermeasure_sections_v4.0.1.json.gz  (key "countermeasures")
// 2) extractNistIso(): for every NIST 800-53 control page SPARTA references, the ISO 27001 section.
//    -> M0_inputs/sparta/sparta_nist_iso_v4.0.1.json.gz  (key "controls")
// 3) extractSiteSections(): mapping sections of all seven SPARTA page types (see below).
//    -> M0_inputs/sparta/sparta_site_sections_v4.0.1.json.gz
// Section boundaries are taken from the raw HTML headings (<h1>-<h4>), not from the page layout.

const CM_SECTIONS = ['NIST Rev5 Controls', 'D3FEND Techniques', 'D3FEND Artifacts', 'ISO 27001', 'NASA Best Practice Guide',
  'ESA Space Shield Mitigation', 'Related MITRE EMB3D Mitigations', 'Related CSF 2.0', 'Related BSI Security Measures',
  'Techniques Addressed by Countermeasure', 'Space Threats Addressed by Countermeasure'];
const TEXT_ONLY = ['NASA Best Practice Guide', 'ESA Space Shield Mitigation', 'Related BSI Security Measures'];

function idOf(s, it) {
  if (TEXT_ONLY.includes(s)) return it.href ? null : it.text;
  if (!it.href) return null; const h = it.href;
  if (s === 'Techniques Addressed by Countermeasure') { const m = h.match(/\/technique\/([A-Z]+-\d{4})\/(?:(\d{2})\/)?/); return m ? m[1] + (m[2] ? '.' + m[2] : '') : null; }
  if (s === 'Space Threats Addressed by Countermeasure') { const m = h.match(/threats\/(SV-[A-Z]+-\d+)/); return m ? m[1] : null; }
  if (s === 'NIST Rev5 Controls') { const m = h.match(/references\/(.+)$/); return m ? m[1].replace(/\/(\d+)$/, '($1)') : null; }
  if (s === 'Related MITRE EMB3D Mitigations') { const m = h.match(/(MID-\d+)/); return m ? m[1] : h; }
  if (s === 'Related CSF 2.0') return h.split('/').filter(Boolean).pop().toUpperCase();
  return h.split('/').filter(Boolean).pop();   // ISO 27001, D3FEND Techniques, D3FEND Artifacts
}

async function extractCmSections(concurrency = 6) {
  const stix = await (await fetch('/download/STIX?f=latest')).json();
  const cms = stix.objects.filter(o => o.type === 'course-of-action' && /^CM\d{4}$/.test(o.x_mitre_id || '')).map(o => o.x_mitre_id);
  const out = {}; let i = 0;
  const work = async () => { while (i < cms.length) { const id = cms[i++];
    const h = await (await fetch('/countermeasures/' + id)).text();
    const hs = [...h.matchAll(/<h[1-4][^>]*>([\s\S]*?)<\/h[1-4]>/g)].map(m => ({ t: m[1].replace(/<[^>]+>/g, '').trim(), i: m.index }));
    const r = {};
    for (let k = 0; k < hs.length; k++) {
      if (!CM_SECTIONS.includes(hs[k].t)) continue;
      const seg = h.slice(hs[k].i, k + 1 < hs.length ? hs[k + 1].i : undefined);
      const items = [...seg.matchAll(/<(li|td)[^>]*>([\s\S]*?)<\/\1>/g)]
        .map(m => ({ text: m[2].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim(), href: (m[2].match(/href="([^"]+)"/) || [])[1] || null }))
        .filter(x => x.text);
      r[hs[k].t] = [...new Set(items.map(it => idOf(hs[k].t, it)).filter(Boolean))];
    }
    out[id] = r; } };
  await Promise.all(Array.from({ length: concurrency }, work));
  return { retrieved_utc: new Date().toISOString(), source: 'https://sparta.aerospace.org/countermeasures/<CM ID>', countermeasures: out };
}

async function extractNistIso(concurrency = 6) {
  const stix = await (await fetch('/download/STIX?f=latest')).json();
  const urls = new Set();
  stix.objects.forEach(o => (o.external_references || []).forEach(e => {
    if (e.source_name === 'sparta' && /\/countermeasures\/references\//.test(e.url || '')) urls.add(e.url.replace('https://sparta.aerospace.org', ''));
  }));
  const list = [...urls], out = {}; let i = 0;
  const work = async () => { while (i < list.length) { const u = list[i++];
    const h = await (await fetch(u)).text(); const k = h.indexOf('>ISO 27001</h'); let iso = null;
    if (k >= 0) { const e = h.indexOf('<h', k + 5); const seg = h.slice(k, e < 0 ? undefined : e);
      iso = [...new Set([...seg.matchAll(/href="\/countermeasures\/iso\/([^"]+)"/g)].map(m => m[1]))]; }
    out[u.replace('/countermeasures/references/', '').replace(/\/(\d+)$/, '($1)')] = iso; } };
  await Promise.all(Array.from({ length: concurrency }, work));
  return { retrieved_utc: new Date().toISOString(), source: 'https://sparta.aerospace.org/countermeasures/references/<control>', controls: out };
}

// 3) extractSiteSections(): for all seven SPARTA page types, the ID list of each mapping section.
//    -> M0_inputs/sparta/sparta_site_sections_v4.0.1.json.gz  (keys "pages", "errors", "headings")
//    Used to compare the same link as listed on two different page types.
//    Checked 2026-11-26: a rerun reproduced the stored file exactly (pages, errors, sparta_version; headings with the same counting rule).
//    A section runs from its heading (<h1>-<h4>) to the next heading. Every href inside it is normalised to an ID;
//    only IDs of the type that section lists are kept (this drops navigation and table links).
const SITE_SECTIONS = {
  technique: { 'Associated SPARTA Techniques': 'tech', 'Countermeasures': 'cm', 'Related Aerospace Threat ID': 'sv' },
  countermeasure: { 'Techniques Addressed by Countermeasure': 'tech', 'Space Threats Addressed by Countermeasure': 'sv' },
  space_threat: { 'Related SPARTA Countermeasures': 'cm', 'Related SPARTA Techniques and Sub-Techniques': 'tech' },
  d3fend_technique: { 'SPARTA Countermeasures Mapping': 'cm' },
  d3fend_artifact: { 'D3FEND Techniques': 'd3', 'SPARTA Countermeasures': 'cm' },
  iso: { 'NIST SP 800-53 Revision 5 Mapping': 'nist', 'SPARTA Countermeasures Mapping': 'cm' },
  nist_control: { 'Countermeasures Related to Control': 'cm', 'ISO 27001': 'iso', 'Space Threats Tagged by Control': 'sv' },
};

function siteId(href) {             // href -> [type, ID] or null; ISO and artifact IDs carry a prefix (ISO:, ART:)
  let p; try { p = new URL(href, location.origin).pathname; } catch (e) { return null; }
  let m;
  if ((m = p.match(/\/technique\/([A-Z]+-\d{4})(?:\/(\d{2}))?\/?$/))) return ['tech', m[1] + (m[2] ? '.' + m[2] : '')];
  if ((m = p.match(/\/countermeasures\/(CM\d{4})\/?$/))) return ['cm', m[1]];
  if ((m = p.match(/\/threats\/(SV-[A-Z]+-\d+)\/?$/))) return ['sv', m[1]];
  if ((m = p.match(/\/countermeasures\/references\/([A-Z]{2}-\d+)(?:\/(\d+))?\/?$/))) return ['nist', m[1] + (m[2] ? '(' + m[2] + ')' : '')];
  if ((m = p.match(/\/countermeasures\/iso\/([^/]+)\/?$/))) return ['iso', 'ISO:' + decodeURIComponent(m[1])];
  if ((m = p.match(/\/countermeasures\/d3fend\/techniques\/([^/]+)\/?$/))) return ['d3', decodeURIComponent(m[1])];
  if ((m = p.match(/\/countermeasures\/d3fend\/artifacts\/([^/]+)\/?$/))) return ['art', 'ART:' + decodeURIComponent(m[1])];
  return null;
}

function headingsOf(h) {
  return [...h.matchAll(/<h([1-4])[^>]*>([\s\S]*?)<\/h\1>/g)]
    .map(m => ({ level: +m[1], t: m[2].replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim(), i: m.index }));
}

async function extractSiteSections(concurrency = 6) {
  const stix = await (await fetch('/download/STIX?f=latest')).json();
  const coll = stix.objects.find(o => o.type === 'x-sparta-collection') || {};
  const rel = u => u.replace('https://sparta.aerospace.org', '');
  const lists = { technique: {}, countermeasure: {}, space_threat: {}, d3fend_technique: {}, d3fend_artifact: {}, iso: {}, nist_control: {} };
  for (const o of stix.objects) for (const e of (o.external_references || [])) {
    const u = rel(e.url || ''); const s = siteId(u); if (!s) continue;
    const [t, id] = s;
    if (t === 'tech' && e.source_name === 'sparta') lists.technique[id] = u;
    if (t === 'cm' && e.source_name === 'sparta') lists.countermeasure[id] = u;
    if (t === 'sv') lists.space_threat[id] = u;
    if (t === 'd3' && e.source_name === 'sparta') lists.d3fend_technique[id] = u;
    if (t === 'iso') lists.iso[id.slice(4)] = u;            // page keys without the ISO: prefix
  }
  // NIST control pages: every /countermeasures/references/ URL in STIX, keyed loosely (as in extractNistIso),
  // so that malformed URLs are kept and show up as pages that do not exist
  for (const o of stix.objects) for (const e of (o.external_references || [])) {
    const u = rel(e.url || ''); if (e.source_name !== 'sparta' || !u.startsWith('/countermeasures/references/')) continue;
    lists.nist_control[u.replace('/countermeasures/references/', '').replace(/\/$/, '').replace(/\/(\d+)$/, '($1)')] = u;
  }
  // artifact pages are not in STIX: take them from the "D3FEND Artifacts" section of every countermeasure page
  for (const [id, u] of Object.entries(lists.countermeasure)) {
    const h = await (await fetch(u)).text(); const hs = headingsOf(h);
    const k = hs.findIndex(x => x.t === 'D3FEND Artifacts'); if (k < 0) continue;
    const seg = h.slice(hs[k].i, k + 1 < hs.length ? hs[k + 1].i : undefined);
    for (const m of seg.matchAll(/href="([^"]+)"/g)) { const s = siteId(m[1]); if (s && s[0] === 'art') lists.d3fend_artifact[s[1].slice(4)] = rel(new URL(m[1], location.origin).href); }
  }
  const pages = {}, errors = {}, heads = {};
  for (const [type, map] of Object.entries(lists)) {
    pages[type] = {}; const cnt = {}; const keys = Object.keys(map); let i = 0;
    const work = async () => { while (i < keys.length) { const id = keys[i++];
      const r = await fetch(map[id]);
      const h = await r.text(); const hs = headingsOf(h);
      new Set(hs.map(x => x.t)).forEach(t => { cnt[t] = (cnt[t] || 0) + 1; });   // all <h1>-<h4>; the >=2 filter below drops page titles
      if (r.status >= 500) {   // server error: recorded, no sections; a 404 page is kept with no sections
        (errors[type] = errors[type] || []).push([id, r.status]); continue; }
      const out = {};
      for (let k = 0; k < hs.length; k++) {
        const want = SITE_SECTIONS[type][hs[k].t]; if (!want) continue;
        const seg = h.slice(hs[k].i, k + 1 < hs.length ? hs[k + 1].i : undefined);
        const ids = [];
        for (const m of seg.matchAll(/href="([^"]+)"/g)) { const s = siteId(m[1]); if (s && s[0] === want && !ids.includes(s[1])) ids.push(s[1]); }
        out[hs[k].t] = ids;
      }
      pages[type][id] = out; } };
    await Promise.all(Array.from({ length: concurrency }, work));
    heads[type] = { pages: keys.length, headings: Object.fromEntries(Object.entries(cnt).filter(([, v]) => v >= 2)) };
  }
  return { retrieved_utc: new Date().toISOString(),
    method: 'per page, every href inside a section (heading to next heading), kept only IDs of the type that section lists',
    errors, pages, sparta_version: (coll.x_sparta_version || '').replace(/^v/, '') || null, headings: heads,
    headings_note: 'Headings that appear on >=2 pages of each page type (page titles excluded). Counts = pages with that heading. Collected in the same browser session.' };
}
