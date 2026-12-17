(() => {
  const { $, api, esc, num, chart, dtFull } = NIDS;
  const P = v => (v * 100).toFixed(2) + '%';
  let models = [], kind = 'binary';
  function heat(matrix, labels) {
    const max = Math.max(1, ...matrix.flat());
    return `<table class="cm"><tr><th></th>${labels.map(l => `<th>Prédit<br>${esc(l)}</th>`).join('')}</tr>` +
      matrix.map((row, i) => `<tr><th>Réel ${esc(labels[i])}</th>${row.map((v, j) => `<td style="background:${i === j ? `rgba(34,211,107,${.12 + .6 * v / max})` : `rgba(255,59,78,${v ? .25 + .5 * v / max : .05})`}">${num(v)}</td>`).join('')}</tr>`).join('') + '</table>';
  }
  function drawCm() {
    const m = models.find(x => x.name === $('#cmModel').value); if (!m) return;
    if (kind === 'binary') { $('#cmBox').innerHTML = heat(m.binary.confusion, ['normal', 'attaque']); $('#pcBox').innerHTML = `<p class="muted small">Faux positifs : ${num(m.binary.fp)} (trafic normal signalé à tort) · Faux négatifs : ${num(m.binary.fn)} (attaques manquées).</p>`; }
    else if (m.multi_confusion) {
      $('#cmBox').innerHTML = heat(m.multi_confusion, m.labels);
      $('#pcBox').innerHTML = `<div class="tbl-wrap"><table><thead><tr><th>Classe</th><th class="num">Precision</th><th class="num">Recall</th><th class="num">F1</th></tr></thead><tbody>${m.labels.map(l => `<tr><td>${esc(l)}</td><td class="num">${P(m.per_class[l].precision)}</td><td class="num">${P(m.per_class[l].recall)}</td><td class="num">${P(m.per_class[l].f1)}</td></tr>`).join('')}</tbody></table></div>`;
    } else { $('#cmBox').innerHTML = '<div class="empty">Ce modèle est binaire : pas de matrice multi-classes.</div>'; $('#pcBox').innerHTML = ''; }
  }
  async function load() {
    const d = await api('/api/models/performance'); models = d.models;
    if (!models.length) { $('#notice').innerHTML = '<div class="banner warn">Aucune métrique : entraînez d\'abord les modèles. <div class="actions"><a class="btn" href="/models">Entraîner</a></div></div>'; return; }
    $('#notice').innerHTML = '';
    const ds = d.dataset && d.dataset.dataset; $('#dsNote').textContent = ds ? `Jeu de test : ${num(ds.n_test)} flux synthétiques · graine ${ds.seed}` : '';
    $('#cmp').innerHTML = models.map(m => { const b = m.binary; return `<tr><td><b>${esc(m.label)}</b></td><td class="muted">${esc(m.kind)}</td><td class="num">${P(b.accuracy)}</td><td class="num">${P(b.precision)}</td><td class="num">${P(b.recall)}</td><td class="num">${P(b.f1)}</td><td class="num">${P(b.fpr)}</td><td class="num">${num(b.fp)}</td><td class="num">${num(b.fn)}</td><td class="num">${m.train_seconds ? m.train_seconds.toFixed(2) : '—'}</td><td class="num">${m.predict_ms_single < 0.001 ? '< 0.001' : m.predict_ms_single.toFixed(3)}</td></tr>`; }).join('');
    const col = ['#2f7bff', '#19d3da', '#22d36b', '#8b5cf6'];
    chart('cBars', { type: 'bar', data: { labels: models.map(m => m.label), datasets: [['accuracy', 'Accuracy'], ['precision', 'Precision'], ['recall', 'Recall'], ['f1', 'F1']].map(([k, l], i) => ({ label: l, data: models.map(m => +(m.binary[k] * 100).toFixed(2)), backgroundColor: col[i], borderRadius: 4 })) },
      options: { plugins: { legend: { display: true, labels: { color: '#c9d7f3', boxWidth: 10 } } }, scales: { y: { beginAtZero: true, max: 100 } } } });
    chart('cErr', { type: 'bar', data: { labels: models.map(m => m.label), datasets: [{ label: 'Faux positifs', data: models.map(m => m.binary.fp), backgroundColor: '#ff9f2e', borderRadius: 4 }, { label: 'Faux négatifs', data: models.map(m => m.binary.fn), backgroundColor: '#ff3b4e', borderRadius: 4 }] },
      options: { plugins: { legend: { display: true, labels: { color: '#c9d7f3', boxWidth: 10 } } }, scales: { y: { beginAtZero: true } } } });
    $('#cmModel').innerHTML = models.map(m => `<option value="${m.name}">${esc(m.label)}</option>`).join(''); drawCm();
  }
  $('#cmModel').addEventListener('change', drawCm);
  $('#cmKind').addEventListener('click', e => { const b = e.target.closest('button'); if (!b) return; kind = b.dataset.k; document.querySelectorAll('#cmKind button').forEach(x => x.classList.toggle('on', x === b)); drawCm(); });
  load();
})();
