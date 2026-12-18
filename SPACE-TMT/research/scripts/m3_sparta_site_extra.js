// SPARTA site data that is not in the STIX bundle (2026-11-28).
// Run in a browser tab opened on https://sparta.aerospace.org/sc-decomp (same origin needed for the POST).
// The results were stored as M0_inputs/sparta/sparta_sc_decomp_v4.0.1.json.gz and sparta_related_pages_v4.0.1.json.gz.

async function sha(t) {
  const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(t));
  return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
}

// Spacecraft Functional Decomposition: one POST /sc-decomp/load per subsystem node listed by loadData() on the page.
async function extractScDecomp() {
  const nodes = [...document.querySelectorAll('[onclick^="loadData("]')]
    .map(e => ({ num: e.getAttribute('onclick').match(/'([^']+)'/)[1], label: e.innerText.trim() }));
  const post = num => fetch('/sc-decomp/load', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8', 'X-Requested-With': 'XMLHttpRequest' },
    body: 'num=' + encodeURIComponent(num)
  });
  const out = [], errors = [];
  for (let i = 0; i < nodes.length; i += 6) {
    await Promise.all(nodes.slice(i, i + 6).map(async n => {
      try {
        const r = await post(n.num), t = await r.text();
        const d = document.createElement('div'); d.innerHTML = t;
        const firstCells = id => { const x = d.querySelector('#' + id); return x ? [...x.querySelectorAll('tbody tr')].map(tr => tr.children[0]?.innerText.trim()).filter(Boolean) : null; };
        // CWE table: one column per priority ("Priority 1" ... "Priority 4")
        let cwe = null; const cx = d.querySelector('#cweInfoDiv');
        if (cx) { cwe = []; let head = null;
          for (const tr of cx.querySelectorAll('tr')) { const cells = [...tr.children].map(c => c.innerText.trim());
            if (!head && cells.some(c => /^Priority \d/.test(c))) { head = cells; continue; }
            cells.forEach((c, j) => { if (c) cwe.push([(c.match(/^CWE-\d+/) || [c])[0], c, head ? head[j] : null]); }); } }
        const h = d.querySelector('h1,h2,h3,h4,h5'), title = h ? h.innerText.trim() : '';
        let description = ''; if (h) { let e = h.nextElementSibling; while (e && !/^H|BUTTON/.test(e.tagName) && !e.id) { description += e.innerText.trim() + ' '; e = e.nextElementSibling; } }
        if (!description) description = (d.innerText.split('SPARTA TTPs')[0] || '').replace(title, '').trim();
        out.push({ num: n.num, label: n.label, status: r.status, bytes: t.length, sha256: await sha(t), title, description: description.trim(),
          ttp: firstCells('ttpInfoDiv'), cm: firstCells('cmInfoDiv'), nist160v1: firstCells('vol1InfoDiv'), nist160v2: firstCells('vol2InfoDiv'), cwe });
      } catch (e) { errors.push([n.num, String(e)]); }
    }));
  }
  out.sort((a, b) => a.num.localeCompare(b.num, undefined, { numeric: true }));
  // definitions of the NIST SP 800-160 principles / techniques as shown (name -> text)
  const defs = { v1: {}, v2: {} };
  for (const o of [...out].sort((a, b) => ((b.nist160v1 || []).length + (b.nist160v2 || []).length) - ((a.nist160v1 || []).length + (a.nist160v2 || []).length)).slice(0, 12)) {
    const d = document.createElement('div'); d.innerHTML = await (await post(o.num)).text();
    for (const [k, id] of [['v1', 'vol1InfoDiv'], ['v2', 'vol2InfoDiv']])
      for (const tr of d.querySelectorAll('#' + id + ' tbody tr')) { const c = [...tr.children].map(x => x.innerText.trim()); if (c[0]) defs[k][c[0]] = c[1] || ''; }
  }
  return { retrieved_utc: new Date().toISOString(), method: 'POST /sc-decomp/load num=<node> for every loadData() node on /sc-decomp', nodes: out, errors, nist160_definitions: defs };
}

// Site pages with mapping tables that the STIX bundle does not carry: every <table> as rows of {tag, text, hrefs}.
async function extractRelatedPages() {
  const pages = ['/countermeasures/requirements', '/countermeasures/space-segment-control-tailoring', '/related-work/questionnaire',
                 '/related-work/risk-assessment', '/related-work/threats', '/related-work/threat-levels'];
  const out = { retrieved_utc: new Date().toISOString(), method: 'GET page; every <table> as rows of cells {text, hrefs}; headings before each table', pages: {} };
  for (const p of pages) {
    const t = await (await fetch(p)).text(); const d = new DOMParser().parseFromString(t, 'text/html'); const main = d.querySelector('main') || d.body;
    const tables = [...main.querySelectorAll('table')].map(tb => {
      let h = tb.previousElementSibling; const ctx = [];
      for (let k = 0; k < 4 && h; k++) { if (/^H\d|^P$|^DIV$/.test(h.tagName)) ctx.unshift(h.innerText.trim().replace(/\s+/g, ' ').slice(0, 300)); h = h.previousElementSibling; }
      const par = tb.closest('[id]');
      return { context: ctx, container_id: par ? par.id : null,
        rows: [...tb.querySelectorAll('tr')].map(tr => [...tr.children].map(c => ({ tag: c.tagName, text: c.innerText.trim().replace(/[ \t]+/g, ' '), hrefs: [...c.querySelectorAll('a')].map(a => a.getAttribute('href')) }))) };
    });
    out.pages[p] = { bytes: t.length, sha256: await sha(t), intro: main.innerText.replace(/\s+/g, ' ').slice(0, 3000), tables };
  }
  return out;
}

// Every table of every SPARTA entry page (2026-11-28) -> M0_inputs/sparta/sparta_page_tables_v4.0.1.json.gz
// Rows of requirement tables (heading ends in "Requirements") are identified by their first cell (SPR ID);
// rows of other tables by their first link to an entry page (nested sub-technique rows have no usable first cell).
async function extractPageTables() {
  const links = async (p, re) => { const d = new DOMParser().parseFromString(await (await fetch(p)).text(), 'text/html');
    return [...new Set([...d.querySelectorAll('a[href]')].map(a => a.getAttribute('href').replace(/\/+$/, '')).filter(h => re.test(h)))]; };
  const lists = {
    countermeasure: await links('/countermeasures/SPARTA', /^\/countermeasures\/CM\d{4}$/),
    space_threat: await links('/related-work/threats', /^\/related-work\/threats\/SV-[A-Z]{2,3}-\d+$/),
    nist_control: await links('/countermeasures/references', /^\/countermeasures\/references\/[A-Z]{2}-\d+(\/\d+)?$/),
    d3fend_technique: await links('/countermeasures/d3fend/techniques', /^\/countermeasures\/d3fend\/techniques\/D3-[A-Za-z0-9]+$/),
    iso: await links('/countermeasures/iso', /^\/countermeasures\/iso\/[A-Za-z0-9_]+$/),
    nasabpg: await links('/countermeasures/nasabpg', /^\/countermeasures\/nasabpg\/[A-Z]{2}-[A-Z]+-\d+$/),
    iob: await links('/related-work/iob', /^\/related-work\/iob\/[A-Z]{4}-\d+$/),
    tactic: await links('/tactic/SPARTA', /^\/tactic\/ST\d{4}$/),
    d3fend_tactic: await links('/countermeasures/d3fend/tactics', /^\/countermeasures\/d3fend\/tactic\/[A-Za-z]+$/) };
  const idOf = h => { let m;
    if ((m = h.match(/^\/technique\/([A-Z]{2,3}-\d{4})(?:\/(\d+))?\/?$/))) return m[1] + (m[2] ? '.' + m[2] : '');
    if ((m = h.match(/^\/countermeasures\/(CM\d{4})\/?$/))) return m[1];
    if ((m = h.match(/^\/related-work\/threats\/(SV-[A-Z]{2,3}-\d+)\/?$/))) return m[1];
    if ((m = h.match(/^\/countermeasures\/references\/([A-Z]{2}-\d+)(?:\/(\d+))?\/?$/))) return m[1] + (m[2] ? '(' + m[2] + ')' : '');
    if ((m = h.match(/^\/countermeasures\/d3fend\/techniques\/(D3-[A-Za-z0-9]+)\/?$/))) return m[1];
    if ((m = h.match(/^\/countermeasures\/nasabpg\/([A-Z]{2}-[A-Z]+-\d+)\/?$/))) return m[1];
    if ((m = h.match(/^\/countermeasures\/iso\/([A-Za-z0-9_]+)\/?$/))) return 'ISO:' + m[1];
    if ((m = h.match(/^\/related-work\/iob\/([A-Z]{4}-\d+)\/?$/))) return m[1];
    return null; };
  const out = { retrieved_utc: new Date().toISOString(), lists: Object.fromEntries(Object.entries(lists).map(([k, v]) => [k, v.length])), pages: {} };
  const all = Object.entries(lists).flatMap(([k, v]) => v.map(p => [k, p]));
  for (let i = 0; i < all.length; i += 8) await Promise.all(all.slice(i, i + 8).map(async ([k, p]) => {
    const r = await fetch(p), t = await r.text(), d = new DOMParser().parseFromString(t, 'text/html'), m = d.querySelector('main') || d.body, secs = {};
    for (const tb of m.querySelectorAll('table')) { if (tb.parentElement.closest('table')) continue;
      let h = tb.previousElementSibling, n = 0; while (h && !/^H\d/.test(h.tagName) && n < 6) { h = h.previousElementSibling; n++; }
      const name = h ? h.innerText.trim() : '(no heading)', s = secs[name] = secs[name] || { ids: [], no_link_rows: [] };
      for (const tr of [...tb.querySelectorAll('tr')].filter(tr => tr.closest('table') === tb && tr.querySelector('td'))) {
        const first = (tr.querySelector('td')?.innerText || '').trim();
        if (/Requirements$/.test(name)) { s.ids.push(first); continue; }
        const own = [...tr.querySelectorAll('a[href]')].filter(a => a.closest('table') === tb).map(a => a.getAttribute('href').replace(/\/+$/, '')).filter(x => x !== p).map(idOf).filter(Boolean);
        if (own.length) s.ids.push(own[0]); else s.no_link_rows.push(first.slice(0, 40)); } }
    out.pages[p] = { type: k, status: r.status, bytes: t.length, sha256: await sha(t), sections: secs }; }));
  return out;
}
