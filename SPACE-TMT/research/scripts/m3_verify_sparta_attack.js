// M3 검증: m3_sparta_related_scrape.js(DOM 파서)와 독립된 방법(원문 HTML 문자열 + 정규식)으로
// 각 SPARTA 기법 페이지의 'Related MITRE ATT&CK TTPs' 절을 다시 추출한다. 결과 window.__check = {SPARTA ID: [ATT&CK ID] | null(절 없음)}
// 함께 확인: href 경로와 data-subtechnique_id 일치, 절 밖의 ATT&CK 링크(References 절 중복 표기) 여부, 중복 ID.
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
