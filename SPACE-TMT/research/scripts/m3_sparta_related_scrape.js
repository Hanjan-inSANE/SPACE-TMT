// M3-1: SPARTA 기법 페이지의 "Related ..." 절(ATT&CK, CWE, SPACE-SHIELD, EMB3D 등)을 자동 수집한다.
// 실행 위치: sparta.aerospace.org 페이지를 연 브라우저 콘솔 (작업공간에서는 사이트 접속이 막혀 있음).
// 입력: 같은 사이트의 STIX(/download/STIX?f=latest)에 있는 attack-pattern 전체(기법+하위기법).
// 구조 근거(2026-11-24 확인): 각 기법 페이지에 <h2>Related MITRE ATT&CK TTPs</h2>가 있고,
//   같은 div.col 안의 <a data-subtechnique_id="T1195.001" href="https://attack.mitre.org/...">가 연결 항목이다.
// 출력: window.__sparta_related = {sparta_version, retrieved_utc, techniques:[{id,name,url,is_sub,tactic,sections:{heading:[{id,href}]},status}]}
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
