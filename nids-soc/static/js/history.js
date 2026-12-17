(() => {
  const { $, api, esc, num, dt, typeBadge, sevBadge, toast } = NIDS;
  let page = 1, pages = 1;
  const ids = { q: 'fQ', label: 'fLabel', risk: 'fRisk', detector: 'fDet', source: 'fSrc' };
  $('#fQ').value = new URLSearchParams(location.search).get('q') || '';
  const params = () => { const p = new URLSearchParams(); for (const [k, id] of Object.entries(ids)) { const v = $('#' + id).value.trim(); if (v) p.set(k, v); } return p; };
  async function load() {
    const p = params(); $('#exportBtn').href = '/api/flows/export.csv?' + p;
    p.set('page', page); p.set('per_page', 25);
    try {
      const d = await api('/api/flows?' + p); pages = d.pages;
      $('#body').innerHTML = d.items.length ? d.items.map(r => `<tr><td>${dt(r.ts)}</td><td class="mono">${esc(r.src_ip)}</td><td class="mono">${esc(r.dst_ip)}:${r.dst_port}</td><td>${esc(r.proto)}</td><td class="num">${num(r.packets)}</td><td class="num">${num(r.bytes)}</td><td>${typeBadge(r.final_label)}</td><td>${r.final_label === 'normal' ? '—' : sevBadge(r.risk)}</td><td>${esc(r.detector || '—')}</td><td class="mono">${esc(r.sig_rule || '—')}</td><td>${esc(r.ml_label)} <span class="muted small">${esc((r.ml_model || '').replace('_', ' '))}</span></td><td>${esc({ simulation: 'Simulation', capture: 'Live', csv: 'Import CSV', api: 'API' }[r.source] || r.source)}</td></tr>`).join('')
        : '<tr><td colspan="12" class="muted">Aucun résultat.</td></tr>';
      $('#total').textContent = `${num(d.total)} flux`; $('#pageInfo').textContent = `Page ${d.page} / ${pages}`;
      $('#prev').disabled = d.page <= 1; $('#next').disabled = d.page >= pages;
    } catch (e) { toast(e.message, 'err'); }
  }
  $('#filters').addEventListener('submit', e => { e.preventDefault(); page = 1; load(); });
  ['fLabel', 'fRisk', 'fDet', 'fSrc'].forEach(i => $('#' + i).addEventListener('change', () => { page = 1; load(); }));
  $('#prev').addEventListener('click', () => { page--; load(); }); $('#next').addEventListener('click', () => { page++; load(); });
  load();
})();
