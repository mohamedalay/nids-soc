(() => {
  const { $, $$, api, esc, num, compact, toast, poll, chart, spark, bindRange, typeBadge, sevBadge, hms, dtFull, COLORS, setOpenAlerts, TYPES } = NIDS;
  let range = '1h', source = 'all', last = null, busy = false;

  function delta(el, v, unit, badUp) {
    if (v == null) { el.innerHTML = ''; return; }
    const up = v > 0, flat = v === 0, good = flat ? null : (up !== badUp);
    el.innerHTML = `<span class="${flat ? 'flat' : good ? 'up' : 'down'}">${flat ? '•' : up ? '↑' : '↓'} ${up ? '+' : ''}${v}${unit}</span><small>vs période préc.</small>`;
  }
  function fmtTick(ms, rng) {
    const d = new Date(ms), p = n => String(n).padStart(2, '0');
    return rng === '7d' ? `${p(d.getDate())}/${p(d.getMonth() + 1)} ${p(d.getHours())}h` : `${p(d.getHours())}:${p(d.getMinutes())}`;
  }
  function render(d) {
    const c = d.cards;
    $('#vPk').textContent = num(c.packets); $('#vNo').textContent = c.normal_pct.toFixed(1) + '%';
    $('#vSu').textContent = c.susp_pct.toFixed(1) + '%'; $('#vAl').textContent = num(c.alerts);
    delta($('#dPk'), c.packets_delta, '%', false); delta($('#dNo'), c.normal_delta, ' pt', false);
    delta($('#dSu'), c.susp_delta, ' pt', true); delta($('#dAl'), c.alerts_delta, '%', true);
    const t = d.timeline, tot = t.normal.map((v, i) => v + t.suspicious[i] + t.critical[i]);
    spark('sPk', tot, '#2f7bff'); spark('sNo', t.spark_share, '#22d36b'); spark('sSu', t.spark_susp, '#ff3b4e'); spark('sAl', t.spark_alerts, '#8b5cf6');

    const ctx = $('#cTraffic').getContext('2d'), g = ctx.createLinearGradient(0, 0, 0, 250);
    g.addColorStop(0, 'rgba(34,211,107,.45)'); g.addColorStop(1, 'rgba(34,211,107,.02)');
    const ds = (label, data, color, fill) => ({ label, data, borderColor: color, backgroundColor: fill || 'transparent', fill: !!fill, tension: .4, borderWidth: 2, pointRadius: 0, pointHoverRadius: 4 });
    chart('cTraffic', { type: 'line', data: { labels: t.t.map(ms => fmtTick(ms, d.range)), datasets: [ds('Normal', t.normal, '#22d36b', g), ds('Suspicious', t.suspicious, '#ff9f2e'), ds('Critical', t.critical, '#ff3b4e')] },
      options: { interaction: { mode: 'index', intersect: false }, scales: { x: { ticks: { maxTicksLimit: 8, maxRotation: 0 }, grid: { color: 'rgba(70,130,255,.08)' } }, y: { beginAtZero: true, ticks: { callback: v => compact(v), maxTicksLimit: 5 } } } } });

    const order = ['normal', 'portscan', 'dos', 'suspicious', 'anomaly'], counts = d.distribution.counts, total = d.distribution.total;
    chart('cDonut', { type: 'doughnut', data: { labels: order.map(k => TYPES[k]), datasets: [{ data: order.map(k => counts[k] || 0), backgroundColor: order.map(k => COLORS[k]), borderColor: '#0a1a3a', borderWidth: 2 }] }, options: { cutout: '72%', animation: false } });
    $('#dnPct').textContent = total ? ((total - (counts.normal || 0)) / total * 100).toFixed(1) + '%' : '—';
    $('#dnLegend').innerHTML = order.map(k => `<div><i style="background:${COLORS[k]}"></i>${TYPES[k]}<b>${total ? ((counts[k] || 0) / total * 100).toFixed(1) : '0.0'}%</b></div>`).join('');

    const r = d.risk; $('#risk').dataset.level = r.level; $('#riskLvl').textContent = r.level.toUpperCase();
    $('#riskMsg').textContent = r.message; $('#riskSub').textContent = `${r.alerts_last_hour} alerte(s) sur la dernière heure`;

    $('#alertsBody').innerHTML = d.recent_alerts.length ? d.recent_alerts.map(a => `<tr><td>${hms(a.ts)}</td><td>${typeBadge(a.label)}</td><td class="mono">${esc(a.src_ip)}</td><td class="wrap">${esc(a.detail)}</td><td>${sevBadge(a.severity)}</td></tr>`).join('')
      : '<tr><td colspan="5" class="muted">Aucune alerte sur cette période.</td></tr>';

    const m = d.model;
    if (m) {
      chart('cGauge', { type: 'doughnut', data: { datasets: [{ data: [m.accuracy, 1 - m.accuracy], backgroundColor: ['#19d3da', '#0a1a3a'], borderWidth: 0 }] }, options: { cutout: '80%', animation: false, events: [] } });
      $('#gAcc').textContent = (m.accuracy * 100).toFixed(1) + '%'; $('#mPr').textContent = (m.precision * 100).toFixed(1) + '%';
      $('#mRe').textContent = (m.recall * 100).toFixed(1) + '%'; $('#mF1').textContent = (m.f1 * 100).toFixed(1) + '%';
      $('#mInfo').innerHTML = `<svg class="icon" viewBox="0 0 24 24"><path d="M5 12l5 5 9-10"/></svg> ${esc(m.name)} · entraîné le ${dtFull(m.trained_at)} <span>(jeu de test synthétique, ${esc(m.kind)})</span>`;
    } else { $('#gAcc').textContent = '—'; $('#mInfo').innerHTML = 'Aucun modèle entraîné. <a href="/models">Entraîner</a>'; }

    const on = d.monitor.running;
    $('#monPill').className = 'pill ' + (on ? 'on' : 'off');
    $('#monText').textContent = on ? 'Monitoring Active · ' + (d.monitor.mode === 'capture' ? 'capture live' : 'simulation labo') : 'Monitoring Paused';
    $('#monBtn').innerHTML = `<svg class="icon" viewBox="0 0 24 24">${on ? '<path d="M8 5v14"/><path d="M16 5v14"/>' : '<path d="M7 4l13 8-13 8z"/>'}</svg>`;
    setOpenAlerts(d.open_alerts); NIDS.sysOk(true);

    let n = '';
    if (!d.models_ready) n = `<div class="banner warn">Aucun modèle ML n'est entraîné : seules les signatures sont actives. <div class="actions"><a class="btn" href="/models">Entraîner les modèles</a></div></div>`;
    else if (!d.cards.flows && source === 'all' && range === '1h') n = `<div class="banner">Aucun flux analysé sur cette période. Lancez la surveillance (trafic de laboratoire simulé) ou générez un historique pour alimenter les graphiques.<div class="actions"><button class="btn green" id="nStart">Démarrer la surveillance</button><button class="btn ghost" id="nHist">Générer 7 jours d'historique labo</button></div></div>`;
    $('#notice').innerHTML = n;
    $('#nStart')?.addEventListener('click', toggleMonitor); $('#nHist')?.addEventListener('click', genHistory);
  }
  async function load() {
    if (busy) return; busy = true;
    try { last = await api(`/api/dashboard?range=${range}&source=${source}`); render(last); } finally { busy = false; }
  }
  async function toggleMonitor() {
    try {
      const run = last && last.monitor.running;
      await api(run ? '/api/monitor/stop' : '/api/monitor/start', { method: 'POST', body: run ? {} : { mode: 'simulation', scenario: 'mixed' } });
      toast(run ? 'Surveillance arrêtée' : 'Surveillance démarrée (simulation de laboratoire)', 'ok'); load();
    } catch (e) { toast(e.message, 'err'); }
  }
  async function genHistory() {
    try {
      await api('/api/data/demo-history', { method: 'POST', body: { days: 7 } });
      $('#notice').innerHTML = '<div class="banner">Génération de l\'historique de laboratoire…<div class="progress" style="flex:1;min-width:200px"><i id="hp"></i></div></div>';
      const t = setInterval(async () => {
        const j = await api('/api/jobs/history'); const b = $('#hp'); if (b) b.style.width = j.progress + '%';
        if (j.state !== 'running') { clearInterval(t); toast(j.state === 'done' ? 'Historique généré' : (j.message || 'Erreur'), j.state === 'done' ? 'ok' : 'err'); range = '7d'; $$('#rangeSeg button').forEach(x => x.classList.toggle('on', x.dataset.r === '7d')); load(); }
      }, 1000);
    } catch (e) { toast(e.message, 'err'); }
  }
  bindRange(r => { range = r; load(); });
  $('#source').addEventListener('change', e => { source = e.target.value; load(); });
  $('#monBtn').addEventListener('click', toggleMonitor);
  $('#searchForm') && null;
  poll(load, 5000);
})();
