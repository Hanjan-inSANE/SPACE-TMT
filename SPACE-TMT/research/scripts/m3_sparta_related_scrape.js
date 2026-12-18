// Collect related ATT&CK, CWE, SPACE-SHIELD and EMB3D entries from SPARTA technique pages.
// Run in the browser console on sparta.aerospace.org. Read all attack-pattern objects
// (techniques and sub-techniques) from /download/STIX?f=latest.
// In the 2026-11-24 snapshot the heading "Related MITRE ATT&CK TTPs" shares
// a div.col container with anchors bearing data-subtechnique_id and href.
// window.__sparta_related stores the SPARTA version, collection time and technique
// records with IDs, names, URLs, sub-technique flags, tactics, section links and status.
async function scrapeSpartaRelated(concurrency = 6) {
  const r = await fetch('/download/STIX?f=latest');
  const disp = r.headers.get('content-disposition') || '';
  const stix = await r.json();
  const aps = stix.objects.filter(o => o.type === 'attack-pattern');
  const list = aps.map(o => {
    const ref = (o.external_references || []).find(e => e.source_name === 'sparta') || {};
    return { id: o.x_mitre_id, name: o.name, url: ref.url, is_sub: o.x_sparta_is_subtechnique === 'True',
             tactic: (o.kill_chain_phases || []).map(k => k.phase_name).join('|') };
  });
  const parse = (html) => {
    const doc = new DOMParser().parseFromString(html, 'text/html');
    const sections = {};
    for (const h of doc.querySelectorAll('h2')) {
      const head = h.textContent.trim();
      if (!/^Related /.test(head)) continue;
      const box = h.closest('div.col') || h.parentElement;
      sections[head] = [...box.querySelectorAll('a')].map(a => ({ id: (a.dataset.subtechnique_id || a.textContent).trim(), href: a.href }));
    }
    return sections;
  };
  let i = 0;
  const worker = async () => {
    while (i < list.length) {
      const t = list[i++];
      try { const res = await fetch(t.url); t.status = res.status; t.sections = parse(await res.text()); }
      catch (e) { t.status = 'ERR ' + e; t.sections = {}; }
    }
  };
  await Promise.all(Array.from({ length: concurrency }, worker));
  window.__sparta_related = { sparta_file: disp, retrieved_utc: new Date().toISOString(), techniques: list };
  return { n: list.length, errors: list.filter(t => t.status !== 200).length };
}
