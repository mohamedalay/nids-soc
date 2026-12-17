(() => {
  const { $, api, esc, num, bytes, toast, poll, chart, typeBadge, sevBadge } = NIDS;
  let range = '24h', source = 'all';
  const PAL = ['#2f7bff', '#19d3da', '#8b5cf6', '#ff9f2e', '#22d36b'];
  async function load() {
    const d = await api(`/api/traffic?range=${range}&source=${source}`), t = d.totals;
    const flagged = d.classes.filter(c => c.label !== 'normal').reduce((a, c) => a + c.flows, 0);
    $('#kpis').innerHTML = [['Flux', num(t.n)], ['Paquets', num(t.pk)], ['Volume', bytes(t.b)], ['Flux chiffrés', t.n ? (t.tls / t.n * 100).toFixed(1) + '%' : '—'], ['Flux signalés', num(flagged)]].map(([l, v]) => `<div class="kpi"><span>${l}</span><b>${v}</b></div>`).join('');
    chart('cProto', { type: 'doughnut', data: { labels: d.protocols.map(p => p.proto.toUpperCase()), datasets: [{ data: d.protocols.map(p => p.flows), backgroundColor: PAL, borderColor: '#0a1a3a', borderWidth: 2 }] }, options: { cutout: '60%', plugins: { legend: { display: true, position: 'right', labels: { color: '#c9d7f3', boxWidth: 10 } } } } });
    chart('cTls', { type: 'doughnut', data: { labels: ['Chiffré (TLS)', 'En clair'], datasets: [{ data: [d.encrypted.flows, d.encrypted.clear_flows], backgroundColor: ['#19d3da', '#2f7bff'], borderColor: '#0a1a3a', borderWidth: 2 }] }, options: { cutout: '60%', plugins: { legend: { display: true, position: 'right', labels: { color: '#c9d7f3', boxWidth: 10 } } } } });
    $('#tlsNote').textContent = `Volume chiffré : ${bytes(d.encrypted.bytes)} · en clair : ${bytes(d.encrypted.clear_bytes)}. Analyse basée sur les métadonnées uniquement.`;
    chart('cSize', { type: 'bar', data: { labels: d.sizes.map(s => s.bucket + ' o'), datasets: [{ data: d.sizes.map(s => s.n), backgroundColor: '#2f7bff', borderRadius: 4 }] }, options: { scales: { y: { beginAtZero: true } } } });
    $('#talkers').innerHTML = d.top_talkers.map(r => `<tr><td class="mono">${esc(r.src_ip)}</td><td class="num">${num(r.flows)}</td><td class="num">${num(r.packets)}</td><td class="num">${bytes(r.bytes)}</td><td class="num ${r.flagged ? 'down' : ''}">${num(r.flagged)}</td></tr>`).join('') || '<tr><td colspan="5" class="muted">Aucune donnée</td></tr>';
    $('#ports').innerHTML = d.top_ports.map(r => `<tr><td>${r.port}</td><td>${esc(r.service || '—')}</td><td class="num">${num(r.flows)}</td><td class="num ${r.flagged ? 'down' : ''}">${num(r.flagged)}</td></tr>`).join('') || '<tr><td colspan="4" class="muted">Aucune donnée</td></tr>';
  }
  NIDS.bindRange(r => { range = r; load(); });
  $('#source').addEventListener('change', e => { source = e.target.value; load(); });
  $('#csvBtn').addEventListener('click', async () => {
    const f = $('#csvFile').files[0]; if (!f) return toast('Choisissez un fichier CSV', 'err');
    const fd = new FormData(); fd.append('file', f); $('#csvBtn').disabled = true;
    try {
      const r = await api('/api/flows/upload', { method: 'POST', form: fd });
      const by = Object.entries(r.by_label || {}).map(([k, v]) => `${typeBadge(k)} ${v}`).join(' &nbsp; ');
      $('#csvResult').innerHTML = `<div class="banner" style="margin-bottom:12px"><div><b>${num(r.flows)}</b> flux analysés · <b>${num(r.attacks)}</b> menaces · <b>${r.alerts_created}</b> alerte(s) créée(s) · ${r.pred_ms_per_flow} ms/flux (${esc(r.model)})${r.invalid ? ` · <span class="down">${r.invalid} ligne(s) invalide(s)</span>` : ''}<br>${by}</div></div>` +
        (r.errors && r.errors.length ? `<p class="muted small">Exemples d'erreurs : ${r.errors.map(e => `ligne ${e.row} : ${esc(e.error)}`).join(' ; ')}</p>` : '') +
        `<div class="tbl-wrap"><table><thead><tr><th>Source</th><th>Destination</th><th>Proto</th><th>Classe</th><th>Risque</th><th>Détecteur</th></tr></thead><tbody>${r.results.slice(0, 20).map(x => `<tr><td class="mono">${esc(x.src_ip)}</td><td class="mono">${esc(x.dst_ip)}:${x.dst_port}</td><td>${esc(x.proto)}</td><td>${typeBadge(x.final_label)}</td><td>${x.final_label === 'normal' ? '—' : sevBadge(x.risk)}</td><td>${esc(x.detector || '—')}</td></tr>`).join('')}</tbody></table></div>` +
        (r.flows > 20 ? '<p class="muted small">20 premières lignes affichées ; tout est dans Detection History (source « Import CSV »).</p>' : '');
      toast('Analyse terminée', 'ok'); load();
    } catch (e) { toast(e.message, 'err'); $('#csvResult').innerHTML = ''; } finally { $('#csvBtn').disabled = false; }
  });
  poll(load, 10000);
})();
