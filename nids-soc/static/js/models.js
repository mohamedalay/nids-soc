(() => {
  const { $, $$, api, esc, num, dtFull, toast, poll, chart, typeBadge } = NIDS;
  let data = null, trainTimer = null;
  const P = v => (v * 100).toFixed(1) + '%';
  const FH = { duration: 'Durée', proto_code: 'Protocole', dst_port: 'Port dest.', fwd_packets: 'Paquets →', bwd_packets: 'Paquets ←', fwd_bytes: 'Octets →', bwd_bytes: 'Octets ←', syn_count: 'SYN', rst_count: 'RST', pkt_size_mean: 'Taille moy.', pkt_rate: 'Paquets/s', byte_rate: 'Octets/s', bwd_ratio: 'Ratio retour', tls: 'TLS', src_conn_count: 'Conn. source', src_distinct_ports: 'Ports distincts', dst_conn_count: 'Conn. cible' };
  async function load() {
    data = await api('/api/models');
    $('#cards').innerHTML = data.models.map(m => `<article class="panel"><header><h2>${esc(m.label)}</h2><div class="right">${m.active ? '<span class="badge t-normal">Actif</span>' : ''}</div></header>
      <p class="muted small" style="margin-top:0">${esc(m.kind)}</p>
      ${m.headline ? `<div class="kpis" style="grid-template-columns:1fr 1fr"><div class="kpi"><span>Accuracy</span><b>${P(m.headline.accuracy)}</b></div><div class="kpi"><span>F1</span><b>${P(m.headline.f1)}</b></div></div>
      <p class="muted small">Entraîné le ${dtFull(m.trained_at)} en ${m.train_seconds.toFixed(1)} s · prédiction ${m.predict_ms_single.toFixed(2)} ms/flux<br>Métriques : ${esc(m.headline_kind)}${m.cv_f1_mean != null ? ` · F1 validation croisée ${P(m.cv_f1_mean)}` : ''}<br><span class="mono">${esc(JSON.stringify(m.params))}</span></p>`
      : '<div class="empty">Non entraîné</div>'}
      <button class="btn ${m.active ? 'ghost' : ''}" data-act="${m.name}" ${m.active || !m.loaded ? 'disabled' : ''}>${m.active ? 'Modèle actif' : 'Définir comme actif'}</button></article>`).join('');
    const ds = data.dataset && data.dataset.dataset;
    $('#dsInfo').innerHTML = ds ? `Dernier jeu de données : ${num(ds.n_flows)} flux (${num(ds.n_train)} entraînement / ${num(ds.n_test)} test), graine ${ds.seed}, découpage ${esc(ds.split)}. Classes : ${Object.entries(ds.class_counts).map(([k, v]) => `${typeBadge(k)} ${num(v)}`).join(' ')}` : '';
    $('#notice').innerHTML = data.models.some(m => m.loaded) ? '' : '<div class="banner warn">Aucun modèle n\'est encore entraîné. Lancez l\'entraînement ci-dessous (≈ 15 s).</div>';
    drawImp();
    if (data.job && data.job.state === 'running') watch();
  }
  function drawImp() {
    const m = data.models.find(x => x.name === $('#impModel').value), imp = (m && m.importance) || [];
    chart('cImp', { type: 'bar', data: { labels: imp.map(i => FH[i[0]] || i[0]), datasets: [{ data: imp.map(i => i[1] * 100), backgroundColor: '#19d3da', borderRadius: 4 }] }, options: { indexAxis: 'y', scales: { x: { beginAtZero: true, ticks: { callback: v => v + '%' } } } } });
  }
  function watch() {
    $('#trainProg').hidden = false; $('#trainBtn').disabled = true; clearInterval(trainTimer);
    trainTimer = setInterval(async () => {
      const j = await api('/api/jobs/train'); $('#trainProg').firstElementChild.style.width = j.progress + '%'; $('#trainMsg').textContent = j.message || '';
      if (j.state !== 'running') { clearInterval(trainTimer); $('#trainBtn').disabled = false; toast(j.state === 'done' ? 'Modèles entraînés' : (j.message || 'Erreur'), j.state === 'done' ? 'ok' : 'err'); load(); }
    }, 800);
  }
  $('#trainBtn').addEventListener('click', async () => {
    try { await api('/api/models/train', { method: 'POST', body: { n_flows: +$('#nFlows').value, seed: +$('#seed').value } }); watch(); } catch (e) { toast(e.message, 'err'); }
  });
  $('#cards').addEventListener('click', async e => {
    const b = e.target.closest('button[data-act]'); if (!b) return;
    try { await api('/api/models/active', { method: 'POST', body: { name: b.dataset.act } }); toast('Modèle actif modifié', 'ok'); load(); } catch (er) { toast(er.message, 'err'); }
  });
  $('#impModel').addEventListener('change', drawImp);
  const PRESETS = {
    web: { proto: 'tcp', src_ip: '192.168.1.20', dst_ip: '10.0.0.5', dst_port: 443, duration: 0.8, fwd_packets: 9, bwd_packets: 12, fwd_bytes: 1200, bwd_bytes: 9800, syn_count: 1, rst_count: 0, src_conn_count: 3, src_distinct_ports: 1, dst_conn_count: 12 },
    scan: { proto: 'tcp', src_ip: '203.0.113.9', dst_ip: '10.0.0.5', dst_port: 3306, duration: 0.001, fwd_packets: 1, bwd_packets: 0, fwd_bytes: 44, bwd_bytes: 0, syn_count: 1, rst_count: 0, src_conn_count: 60, src_distinct_ports: 58, dst_conn_count: 70 },
    syn: { proto: 'tcp', src_ip: '198.51.100.7', dst_ip: '10.0.0.10', dst_port: 80, duration: 0, fwd_packets: 2, bwd_packets: 0, fwd_bytes: 96, bwd_bytes: 0, syn_count: 2, rst_count: 0, src_conn_count: 4, src_distinct_ports: 1, dst_conn_count: 450 },
    ssh: { proto: 'tcp', src_ip: '203.0.113.30', dst_ip: '10.0.0.20', dst_port: 22, duration: 0.8, fwd_packets: 7, bwd_packets: 5, fwd_bytes: 900, bwd_bytes: 600, syn_count: 1, rst_count: 1, src_conn_count: 24, src_distinct_ports: 1, dst_conn_count: 26 } };
  $('#pPreset').addEventListener('change', e => { const p = PRESETS[e.target.value]; Object.entries(p).forEach(([k, v]) => { $('#predForm [name=' + k + ']').value = v; }); });
  $('#predForm').addEventListener('submit', async e => {
    e.preventDefault(); const body = {};
    new FormData(e.target).forEach((v, k) => { body[k] = ['proto', 'src_ip', 'dst_ip'].includes(k) ? v : Number(v); });
    try {
      const r = await api('/api/models/predict', { method: 'POST', body }), row = (n, l, c, ms) => `<tr><td>${esc(n)}</td><td>${l}</td><td class="num">${c}</td><td class="num">${ms}</td></tr>`;
      const NAMES = { random_forest: 'Random Forest', decision_tree: 'Decision Tree', isolation_forest: 'Isolation Forest' };
      $('#predBody').innerHTML = row('Signature-Based', typeBadge(r.signature.label) + (r.signature.rule ? ` <span class="mono muted">${r.signature.rule}</span>` : ''), '—', r.signature.ms) +
        Object.entries(r.models).map(([k, m]) => m.available ? row(NAMES[k], typeBadge(m.label), P(m.confidence), m.ms) : row(NAMES[k], '<span class="muted">non entraîné</span>', '—', '—')).join('');
    } catch (er) { toast(er.message, 'err'); }
  });
  load();
})();
