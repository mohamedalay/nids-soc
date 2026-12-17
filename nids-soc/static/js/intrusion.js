(() => {
  const { $, api, esc, num, hms, poll, chart, typeBadge, sevBadge, COLORS, TYPES } = NIDS;
  let range = '24h';
  const P = v => (v * 100).toFixed(1) + '%';
  async function load() {
    const d = await api('/api/intrusion?range=' + range);
    chart('cType', { type: 'doughnut', data: { labels: d.by_type.map(x => TYPES[x.label]), datasets: [{ data: d.by_type.map(x => x.n), backgroundColor: d.by_type.map(x => COLORS[x.label]), borderColor: '#0a1a3a', borderWidth: 2 }] }, options: { cutout: '60%', plugins: { legend: { display: true, position: 'right', labels: { color: '#c9d7f3', boxWidth: 10 } } } } });
    const DN = { signature: 'Signature seule', ml: 'ML seul', 'signature+ml': 'Signature + ML' };
    chart('cDet', { type: 'bar', data: { labels: d.by_detector.map(x => DN[x.detector] || x.detector), datasets: [{ data: d.by_detector.map(x => x.n), backgroundColor: ['#2f7bff', '#19d3da', '#8b5cf6'], borderRadius: 4 }] }, options: { scales: { y: { beginAtZero: true } } } });
    const a = d.agreement, cell = (v, c) => `<td style="background:${c}">${num(v)}</td>`;
    $('#agree').innerHTML = `<tr><th></th><th>ML : menace</th><th>ML : normal</th></tr><tr><th>Signature : menace</th>${cell(a.both_, 'rgba(255,59,78,.35)')}${cell(a.sig_only, 'rgba(255,159,46,.3)')}</tr><tr><th>Signature : normal</th>${cell(a.ml_only, 'rgba(25,211,218,.3)')}${cell(a.neither, 'rgba(34,211,107,.25)')}</tr>`;
    $('#rules').innerHTML = d.rules.map(r => `<tr><td class="mono">${r.id}</td><td>${typeBadge(r.label)}</td><td class="wrap">${esc(r.desc)}</td><td class="num">${r.threshold ?? '—'}</td><td>${r.enabled ? '<span class="up">Active</span>' : '<span class="muted">Désactivée</span>'}</td><td class="num">${num(r.hits)}</td></tr>`).join('');
    const t = d.truth, names = [['Signature-Based', t.signature], [`Anomaly / ML (${d.active_model.replace('_', ' ')})`, t.ml], ['Hybride (décision finale)', t.hybrid]];
    $('#truthNote').textContent = t.n_labeled ? `Évalué sur ${num(t.n_labeled)} flux avec étiquette connue (simulation / CSV avec true_label)` : '';
    $('#truth').innerHTML = t.n_labeled ? names.map(([n, m]) => `<tr><td>${esc(n)}</td><td class="num">${P(m.precision)}</td><td class="num">${P(m.recall)}</td><td class="num">${P(m.f1)}</td><td class="num">${num(m.fp)}</td><td class="num">${num(m.fn)}</td><td class="num">${P(m.fpr)}</td></tr>`).join('')
      : '<tr><td colspan="7" class="muted">Aucun flux étiqueté : lancez la simulation de laboratoire ou importez un CSV avec la colonne true_label.</td></tr>';
    if (t.n_labeled) chart('cTruth', { type: 'bar', data: { labels: names.map(n => n[0]), datasets: [['Précision', 'precision', '#2f7bff'], ['Rappel', 'recall', '#19d3da'], ['F1', 'f1', '#22d36b']].map(([l, k, c]) => ({ label: l, data: names.map(n => n[1][k] * 100), backgroundColor: c, borderRadius: 4 })) }, options: { plugins: { legend: { display: true, labels: { color: '#c9d7f3', boxWidth: 10 } } }, scales: { y: { beginAtZero: true, max: 100 } } } });
    $('#latest').innerHTML = d.latest.map(r => `<tr><td>${hms(r.ts)}</td><td>${typeBadge(r.final_label)}</td><td class="mono">${esc(r.src_ip)}</td><td class="mono">${esc(r.dst_ip)}:${r.dst_port}</td><td>${sevBadge(r.risk)}</td><td>${esc(r.detector)}</td><td class="mono">${esc(r.sig_rule || '—')}</td><td>${esc(r.ml_label)} <span class="muted small">(${r.ml_score != null ? r.ml_score.toFixed(2) : '—'})</span></td></tr>`).join('') || '<tr><td colspan="8" class="muted">Aucune détection sur cette période.</td></tr>';
  }
  NIDS.bindRange(r => { range = r; load(); });
  poll(load, 8000);
})();
