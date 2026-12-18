// M3: SPARTA 기법 페이지의 모든 'Related …' 절을 원문 HTML 문자열에서 추출한다 (DOM 미사용).
// 절 경계 = 해당 <h2> 부터 다음 <h2 직전까지. sparta.aerospace.org 를 연 브라우저 콘솔에서 실행.
// 결과: window.__rel = {version, retrieved_utc, techniques: {SPARTA ID: {section: [...]}}}
//   - ATT&CK / SPACE-SHIELD / EMB3D / Aerospace Threat ID / BSI: data-subtechnique_id 값 목록
//   - CWE: [{cwe: 'CWE-311', priority: 2}]  (표의 열 번호 = Priority)
async function extractSpartaRelatedRaw(concurrency = 6) {
  const stix = await (await fetch('/download/STIX?f=latest')).json();
  const list = stix.objects.filter(o => o.type === 'attack-pattern' && /^(REC|RD|IA|EX|PER|DE|LM|EXF|IMP)-\d{4}/.test(o.x_mitre_id))
    .map(o => ({ id: o.x_mitre_id, url: (o.external_references.find(e => e.source_name === 'sparta') || {}).url }));
  const out = {}, anom = []; let i = 0;
  const sec = (h, title) => {
    const k = h.indexOf('>' + title + '</h2>');
    if (k < 0) return null;
    const end = h.indexOf('<h2', k + 5);
    return h.slice(k, end < 0 ? undefined : end);
  };
  const ids = s => [...s.matchAll(/data-subtechnique_id="([^"]*)"/g)].map(m => m[1].trim());
  const worker = async () => {
    while (i < list.length) {
      const t = list[i++];
      const h = await (await fetch(t.url)).text();
      const r = {};
      for (const title of ['Related MITRE ATT&CK TTPs', 'Related ESA SPACE-SHIELD TTPs', 'Related MITRE EMB3D Threats',
                           'Related Aerospace Threat ID', 'Related BSI Threats']) {
        const s = sec(h, title); r[title] = s === null ? null : ids(s);
      }
      const c = sec(h, 'Related CWE Classes');
      if (c === null) r['Related CWE Classes'] = null;
      else {
        const rows = [...c.matchAll(/<tr>([\s\S]*?)<\/tr>/g)].slice(1);  // 첫 행 = 머리글
        const cw = [];
        rows.forEach(row => [...row[1].matchAll(/<td>([\s\S]*?)<\/td>/g)].forEach((td, col) => {
          const m = td[1].match(/definitions\/(\d+)\.html/); if (m) cw.push({ cwe: 'CWE-' + m[1], priority: col + 1 });
        }));
        r['Related CWE Classes'] = cw;
      }
      out[t.id] = r;
    }
  };
  await Promise.all(Array.from({ length: concurrency }, worker));
  window.__rel = { version: stix.objects.find(o => o.type === 'x-sparta-collection' || o.type === 'x-mitre-collection')?.x_mitre_version || null,
                   retrieved_utc: new Date().toISOString(), techniques: out };
  return { n: Object.keys(out).length, anom };
}

// extractCweLabels(): the "Related CWE Classes" table of every technique page, with the link text as shown.
//   -> M0_inputs/sparta/sparta_cwe_labels_v4.0.1.json.gz  (key "techniques": {SPARTA ID: [[CWE ID from href, link text, Priority column]]})
//   Used to compare the CWE name SPARTA shows with the CWE entry the link points to. Run 2026-11-26; its (CWE, priority) lists
//   equal those of extractSpartaRelatedRaw() for all 226 pages.
async function extractCweLabels(concurrency = 6) {
  const st = await (await fetch('/download/STIX?f=latest')).json();
  const urls = new Set();
  for (const o of st.objects) for (const e of (o.external_references || []))
    if (e.source_name === 'sparta' && /\/technique\//.test(e.url || '')) urls.add(e.url.replace('https://sparta.aerospace.org', ''));
  const L = [...urls], T = {}; let i = 0;
  const work = async () => { while (i < L.length) { const u = L[i++]; const h = await (await fetch(u)).text();
    const m = u.match(/technique\/([A-Z]+-\d{4})(?:\/(\d{2}))?/); const tid = m[1] + (m[2] ? '.' + m[2] : ''); T[tid] = [];
    const k = h.indexOf('>Related CWE Classes<'); if (k < 0) continue;
    const e = h.indexOf('<h', k + 30); const seg = h.slice(k, e < 0 ? undefined : e);
    for (const tr of seg.matchAll(/<tr[^>]*>([\s\S]*?)<\/tr>/g)) { let col = 0;
      for (const td of tr[1].matchAll(/<td[^>]*>([\s\S]*?)<\/td>/g)) {
        const a = td[1].match(/href=['"][^'"]*definitions\/(\d+)\.html['"]/);
        const txt = td[1].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
        if (a) T[tid].push(['CWE-' + a[1], txt, col + 1]); col++; } } } };
  await Promise.all(Array.from({ length: concurrency }, work));
  return { retrieved_utc: new Date().toISOString(), source: 'https://sparta.aerospace.org/technique/<ID>/ section "Related CWE Classes"',
           method: 'every <td> of the section table: href CWE ID, link text as shown, column number = Priority', sparta_version: '4.0.1', techniques: T };
}
