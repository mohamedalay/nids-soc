/* Socle JS partagé : appels API (CSRF), formats, badges, graphiques, polling. */
(() => {
  const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const CSRF = document.body.dataset.csrf;
  async function api(path, o = {}) {
    const init = { method: o.method || 'GET', headers: {}, credentials: 'same-origin' };
    if (o.body !== undefined) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(o.body); }
    if (o.form) init.body = o.form;
    if (init.method !== 'GET') init.headers['X-CSRF-Token'] = CSRF;
    const r = await fetch(path, init);
    if (r.status === 401) { location.href = '/login'; throw new Error('Session expirée'); }
    let d = null; try { d = await r.json(); } catch (e) { /* pas de JSON */ }
    if (!r.ok) throw new Error((d && d.error) || `Erreur ${r.status}`);
    return d;
  }
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const num = n => n == null ? '—' : (Math.abs(n) >= 1e7 ? (n / 1e6).toFixed(1) + 'M' : Math.round(n).toLocaleString('en-US'));
  const compact = n => Math.abs(n) >= 1e6 ? (n / 1e6).toFixed(1).replace(/\.0$/, '') + 'M' : Math.abs(n) >= 1e3 ? (n / 1e3).toFixed(0) + 'K' : String(Math.round(n));
  const pct = (x, d = 1) => x == null ? '—' : (x * 100).toFixed(d) + '%';
  const bytes = n => { const u = ['o', 'Ko', 'Mo', 'Go', 'To']; let i = 0; n = n || 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return n.toFixed(i ? 1 : 0) + ' ' + u[i]; };
  const d2 = n => String(n).padStart(2, '0');
  const hms = ts => { const d = new Date(ts * 1000); return `${d2(d.getHours())}:${d2(d.getMinutes())}:${d2(d.getSeconds())}`; };
  const dt = ts => { const d = new Date(ts * 1000); return `${d2(d.getDate())}/${d2(d.getMonth() + 1)} ${hms(ts)}`; };
  const dtFull = ts => { const d = new Date(ts * 1000); return `${d2(d.getDate())}/${d2(d.getMonth() + 1)}/${d.getFullYear()} ${d2(d.getHours())}:${d2(d.getMinutes())}`; };
  const TYPES = { dos: 'DoS Attack', portscan: 'Port Scan', suspicious: 'Suspicious', anomaly: 'Anomaly', normal: 'Normal' };
  const COLORS = { normal: '#22d36b', portscan: '#ff9f2e', dos: '#ff3b4e', suspicious: '#b266ff', anomaly: '#19d3da' };
  const typeBadge = l => `<span class="badge t-${esc(l)}">${esc(TYPES[l] || l)}</span>`;
  const sevBadge = s => `<span class="badge s-${esc(s)}">${esc(s ? s[0].toUpperCase() + s.slice(1) : '')}</span>`;
  const STATUS = { open: 'Ouverte', acknowledged: 'Acquittée', resolved: 'Résolue', false_positive: 'Faux positif' };

  function toast(msg, type = '') {
    const t = document.createElement('div'); t.className = 'toast ' + type; t.textContent = msg;
    $('#toasts').appendChild(t); setTimeout(() => t.remove(), 4500);
  }
  function poll(fn, ms) {
    const run = async () => { if (document.hidden) return; try { await fn(); sysOk(true); } catch (e) { if (!/Session/.test(e.message)) sysOk(false); } };
    run(); return setInterval(run, ms);
  }
  function sysOk(ok) {
    const box = $('#sysbox'); if (!box) return;
    box.classList.toggle('off', !ok); $('#sysState').textContent = ok ? 'Online' : 'Offline';
    if (ok) { const n = new Date(); $('#sysTime').textContent = `${d2(n.getDate())}/${d2(n.getMonth() + 1)}/${n.getFullYear()} ${hms(n / 1000)}`; }
  }
  function setOpenAlerts(n) {
    const t = n > 99 ? '99+' : (n ? String(n) : '');
    $('#navAlerts').textContent = t; $('#bellCount').textContent = t;
  }

  Chart.defaults.color = '#8ba3cc'; Chart.defaults.borderColor = 'rgba(70,130,255,.14)';
  Chart.defaults.font.family = getComputedStyle(document.body).fontFamily; Chart.defaults.font.size = 11.5;
  Chart.defaults.plugins.legend.display = false; Chart.defaults.maintainAspectRatio = false;
  Chart.defaults.plugins.tooltip.backgroundColor = '#0c2250'; Chart.defaults.plugins.tooltip.borderColor = 'rgba(70,130,255,.4)';
  Chart.defaults.plugins.tooltip.borderWidth = 1;
  /** Crée le graphique, ou met à jour ses données si le canvas en porte déjà un (pas de ré-animation). */
  function chart(id, cfg) {
    const c = typeof id === 'string' ? document.getElementById(id) : id;
    if (c._c) { c._c.data = cfg.data; if (cfg.options) c._c.options = cfg.options; c._c.update('none'); return c._c; }
    return (c._c = new Chart(c, cfg));
  }
  function spark(id, data, color) {
    const c = document.getElementById(id), g = c.getContext('2d').createLinearGradient(0, 0, 0, 46);
    g.addColorStop(0, color + '66'); g.addColorStop(1, color + '00');
    chart(c, { type: 'line', data: { labels: data.map((_, i) => i), datasets: [{ data, borderColor: color, backgroundColor: g, fill: true, tension: .4, borderWidth: 1.6, pointRadius: 0 }] },
      options: { animation: false, plugins: { tooltip: { enabled: false } }, scales: { x: { display: false }, y: { display: false, beginAtZero: true } }, layout: { padding: 0 } } });
  }
  function bindRange(onChange, initial) {
    const seg = $('#rangeSeg'); if (!seg) return;
    $$('button', seg).forEach(b => b.addEventListener('click', () => { $$('button', seg).forEach(x => x.classList.remove('on')); b.classList.add('on'); onChange(b.dataset.r); }));
  }
  async function refreshAlertBadge() { try { const d = await api('/api/alerts?status=open&per_page=5'); setOpenAlerts(d.total); } catch (e) { /* ignoré */ } }

  $('#burger')?.addEventListener('click', () => $('#sidebar').classList.toggle('open'));
  document.addEventListener('click', e => { const s = $('#sidebar'); if (s.classList.contains('open') && !s.contains(e.target) && !e.target.closest('#burger')) s.classList.remove('open'); });
  if (document.body.dataset.page !== 'dashboard') { refreshAlertBadge(); setInterval(refreshAlertBadge, 20000); sysOk(true); }

  window.NIDS = { $, $$, api, esc, num, compact, pct, bytes, hms, dt, dtFull, TYPES, COLORS, STATUS, typeBadge, sevBadge, toast, poll, chart, spark, bindRange, setOpenAlerts, sysOk, refreshAlertBadge };
})();
