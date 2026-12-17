(() => {
  const { $, $$, api, esc, num, dt, toast, typeBadge, sevBadge, STATUS, setOpenAlerts } = NIDS;
  let page = 1, pages = 1, sel = new Set(), timer;
  const q = () => new URLSearchParams({ page, per_page: 15, status: $('#fStatus').value, severity: $('#fSev').value, label: $('#fLabel').value, q: $('#fQ').value.trim() });
  async function load() {
    const d = await api('/api/alerts?' + q()); pages = d.pages; page = d.page;
    const bs = d.by_status, bsv = d.open_by_severity;
    $('#kpis').innerHTML = [['Ouvertes', bs.open || 0], ['Acquittées', bs.acknowledged || 0], ['Résolues', bs.resolved || 0], ['Faux positifs', bs.false_positive || 0], ['Critical ouvertes', bsv.critical || 0], ['High ouvertes', bsv.high || 0]].map(([l, v]) => `<div class="kpi"><span>${l}</span><b>${num(v)}</b></div>`).join('');
    setOpenAlerts(bs.open || 0);
    $('#body').innerHTML = d.items.length ? d.items.map(a => `<tr data-id="${a.id}"><td><input type="checkbox" class="sel" ${sel.has(a.id) ? 'checked' : ''} aria-label="Sélectionner l'alerte ${a.id}"></td><td>${dt(a.last_ts)}</td><td>${typeBadge(a.label)}</td><td class="mono">${esc(a.src_ip)}</td><td class="mono">${esc(a.dst_ip || '—')}</td><td class="wrap">${esc(a.detail)}</td><td class="num">${num(a.flow_count)}</td><td>${sevBadge(a.severity)}</td><td class="st-${a.status}">${STATUS[a.status]}</td>
      <td class="wrap" style="min-width:230px"><button class="btn ghost sm" data-s="acknowledged" ${a.status !== 'open' ? 'disabled' : ''}>Acquitter</button> <button class="btn ghost sm" data-s="resolved" ${a.status === 'resolved' ? 'disabled' : ''}>Résoudre</button> <button class="btn ghost sm" data-s="false_positive" ${a.status === 'false_positive' ? 'disabled' : ''}>Faux positif</button></td></tr>`).join('')
      : '<tr><td colspan="10" class="muted">Aucune alerte ne correspond aux filtres.</td></tr>';
    $('#pageInfo').textContent = `Page ${page} / ${pages} · ${num(d.total)} alerte(s)`;
    $('#prev').disabled = page <= 1; $('#next').disabled = page >= pages;
  }
  $('#body').addEventListener('click', async e => {
    const b = e.target.closest('button[data-s]'); if (!b) return;
    try { await api(`/api/alerts/${b.closest('tr').dataset.id}/status`, { method: 'POST', body: { status: b.dataset.s } }); toast('Alerte mise à jour', 'ok'); load(); } catch (er) { toast(er.message, 'err'); }
  });
  $('#body').addEventListener('change', e => { if (e.target.classList.contains('sel')) { const id = +e.target.closest('tr').dataset.id; e.target.checked ? sel.add(id) : sel.delete(id); } });
  $('#selAll').addEventListener('change', e => $$('.sel').forEach(c => { c.checked = e.target.checked; c.dispatchEvent(new Event('change', { bubbles: true })); }));
  async function bulk(status) {
    if (!sel.size) return toast('Sélectionnez au moins une alerte', 'err');
    try { const r = await api('/api/alerts/bulk', { method: 'POST', body: { ids: [...sel], status } }); toast(`${r.updated} alerte(s) mise(s) à jour`, 'ok'); sel.clear(); $('#selAll').checked = false; load(); } catch (e) { toast(e.message, 'err'); }
  }
  $('#ackAll').addEventListener('click', () => bulk('acknowledged')); $('#fpSel').addEventListener('click', () => bulk('false_positive'));
  ['fStatus', 'fSev', 'fLabel'].forEach(id => $('#' + id).addEventListener('change', () => { page = 1; load(); }));
  $('#fQ').addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => { page = 1; load(); }, 300); });
  $('#prev').addEventListener('click', () => { page--; load(); }); $('#next').addEventListener('click', () => { page++; load(); });
  NIDS.poll(load, 10000);
})();
