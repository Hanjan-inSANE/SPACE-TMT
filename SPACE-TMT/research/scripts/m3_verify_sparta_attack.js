// Independently verify the DOM extractor by scanning the raw HTML with regular expressions.
// window.__check maps SPARTA IDs to the ATT&CK IDs in "Related MITRE ATT&CK TTPs",
// or null when the section is absent. Check href paths against data-subtechnique_id,
// identify links outside the section, and report repeated IDs.
async function verifySpartaAttack(concurrency = 6) {
  const stix = await (await fetch('/download/STIX?f=latest')).json();
  const list = stix.objects.filter(o => o.type === 'attack-pattern' && /^(REC|RD|IA|EX|PER|DE|LM|EXF|IMP)-\d{4}/.test(o.x_mitre_id))
    .map(o => ({ id: o.x_mitre_id, url: (o.external_references.find(e => e.source_name === 'sparta') || {}).url }));
  const res = {}, anom = []; let i = 0;
  const worker = async () => { while (i < list.length) { const t = list[i++]; const h = await (await fetch(t.url)).text();
    const k = h.indexOf('Related MITRE ATT&CK TTPs</h2>');
    if (k < 0) { res[t.id] = null; continue; }
    const end = h.indexOf('<h2', k + 10); const seg = h.slice(k, end < 0 ? undefined : end);
    const ids = [...seg.matchAll(/href="https:\/\/attack\.mitre\.org\/techniques\/([^"]+?)\/?"[^>]*data-subtechnique_id="([^"]+)"/g)]
      .map(m => { const a = m[1].replace('/', '.'), b = m[2].trim(); if (a !== b) anom.push([t.id, 'href/id mismatch', a, b]); return b; });
    if ((seg.match(/attack\.mitre\.org\/techniques\//g) || []).length !== ids.length) anom.push([t.id, 'count mismatch']);
    if (new Set(ids).size !== ids.length) anom.push([t.id, 'duplicate']);
    res[t.id] = ids; } };
  await Promise.all(Array.from({ length: concurrency }, worker));
  window.__check = res; return { n: Object.keys(res).length, anom };
}
