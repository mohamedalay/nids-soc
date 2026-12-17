(() => {
  const { $, api, esc, num, hms, toast, poll, chart, typeBadge, sevBadge, setOpenAlerts } = NIDS;
  let lastId = 0, rows = [], running = false;
  const mode = $('#mode'), start = $('#startBtn'), stop = $('#stopBtn');
  mode.addEventListener('change', () => { $('#captureBox').hidden = mode.value !== 'capture'; });

  function draw() {
    const only = $('#onlyAtt').checked, list = rows.filter(r => !only || r.final_label !== 'normal').slice(0, 60);
    $('#liveEmpty').hidden = list.length > 0;
    $('#liveBody').innerHTML = list.map(r => `<tr><td>${hms(r.ts)}</td><td class="mono">${esc(r.src_ip)}</td><td class="mono">${esc(r.dst_ip)}:${r.dst_port}</td><td>${esc(r.proto)}</td><td class="num">${num(r.packets)}</td><td class="num">${num(r.bytes)}</td><td>${typeBadge(r.final_label)}</td><td>${r.final_label === 'normal' ? '<span class="muted">—</span>' : sevBadge(r.risk)}</td><td>${esc(r.detector || '—')}</td><td><span class="badge" style="border-color:var(--line);color:var(--muted)">${r.source === 'simulation' ? 'Simulation' : r.source === 'capture' ? 'Live' : esc(r.source)}</span></td></tr>`).join('');
  }
  function status(m) {
    running = m.running;
    const b = $('#monBadge'); b.textContent = m.running ? (m.mode === 'capture' ? 'Capture live active' : 'Simulation active') : 'Arrêtée';
    b.className = 'badge ' + (m.running ? 't-normal' : 't-suspicious');
    start.disabled = m.running; stop.disabled = !m.running; mode.disabled = m.running; $('#scenario').disabled = m.running;
    $('#kFlows').textContent = num(m.flows); $('#kBatches').textContent = num(m.batches);
    if (m.last_error) toast('Erreur pipeline : ' + m.last_error, 'err');
  }
  async function tick() {
    const d = await api('/api/live?since_id=' + lastId);
    status(d.monitor); setOpenAlerts(d.open_alerts); $('#kAlerts').textContent = d.open_alerts;
    if (d.items.length) { rows = d.items.concat(rows).slice(0, 200); lastId = d.last_id; draw(); }
    const s = d.series, recent = s.filter(x => x.t >= d.now - 60).reduce((a, x) => a + x.flows, 0);
    $('#kRate').textContent = (recent / 60).toFixed(1);
    chart('cRate', { type: 'bar', data: { labels: s.map(x => hms(x.t)), datasets: [
      { label: 'Normal', data: s.map(x => x.flows - (x.attacks || 0)), backgroundColor: '#22d36b' }, { label: 'Menaces', data: s.map(x => x.attacks || 0), backgroundColor: '#ff3b4e' }] },
      options: { scales: { x: { stacked: true, ticks: { maxTicksLimit: 6, maxRotation: 0 } }, y: { stacked: true, beginAtZero: true } } } });
    $('#notice').innerHTML = d.models_ready ? '' : '<div class="banner warn">Aucun modèle ML entraîné : seules les signatures analysent le trafic. <div class="actions"><a class="btn" href="/models">Entraîner</a></div></div>';
  }
  start.addEventListener('click', async () => {
    try {
      const body = { mode: mode.value, scenario: $('#scenario').value, authorized: $('#authBox').checked };
      status(await api('/api/monitor/start', { method: 'POST', body })); toast('Surveillance démarrée', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  });
  stop.addEventListener('click', async () => { try { status(await api('/api/monitor/stop', { method: 'POST', body: {} })); toast('Surveillance arrêtée', 'ok'); } catch (e) { toast(e.message, 'err'); } });
  $('#onlyAtt').addEventListener('change', draw);
  api('/api/settings').then(s => { $('#scenario').value = s.settings.sim_scenario; });
  poll(tick, 2000);
})();
