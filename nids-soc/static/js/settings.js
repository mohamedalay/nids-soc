(() => {
  const { $, $$, api, toast, num } = NIDS;
  const NUM = ['window_seconds', 'sig_portscan_ports', 'sig_dos_conn', 'sig_brute_conn', 'sim_interval'], SW = ['sig_en_dos', 'sig_en_portscan', 'sig_en_brute', 'sig_en_badport'];
  async function load() {
    const d = await api('/api/settings'), s = d.settings;
    const LAB = { random_forest: 'Random Forest', decision_tree: 'Decision Tree', isolation_forest: 'Isolation Forest' };
    $('#active_model').innerHTML = d.models.length ? d.models.map(m => `<option value="${m}">${LAB[m]}</option>`).join('') : '<option value="">Aucun modèle entraîné</option>';
    if (d.models.length) $('#active_model').value = s.active_model;
    NUM.forEach(k => { $('#' + k).value = s[k]; }); SW.forEach(k => { $('#' + k).checked = s[k] === '1'; });
    $('#capture_interface').value = s.capture_interface; $('#capture_filter').value = s.capture_filter;
    $('#ifaces').innerHTML = d.interfaces.map(i => `<option value="${i.replace(/"/g, '')}">`).join('');
    $('#dbInfo').textContent = `Base : ${num(d.db_counts.flows)} flux · ${num(d.db_counts.alerts)} alertes. Connecté en tant que « ${d.user} ».`;
  }
  async function save(body, ok = 'Paramètres enregistrés') { try { await api('/api/settings', { method: 'POST', body }); toast(ok, 'ok'); load(); } catch (e) { toast(e.message, 'err'); } }
  $('#saveDet').addEventListener('click', () => { const b = {}; NUM.forEach(k => b[k] = +$('#' + k).value); SW.forEach(k => b[k] = $('#' + k).checked ? '1' : '0'); if ($('#active_model').value) b.active_model = $('#active_model').value; save(b); });
  $('#saveCap').addEventListener('click', () => save({ capture_interface: $('#capture_interface').value.trim(), capture_filter: $('#capture_filter').value.trim() }));
  $('#savePw').addEventListener('click', async () => {
    try { await api('/api/settings/password', { method: 'POST', body: { current: $('#pwCur').value, new: $('#pwNew').value } }); toast('Mot de passe modifié', 'ok'); $('#pwCur').value = $('#pwNew').value = ''; } catch (e) { toast(e.message, 'err'); }
  });
  $$('[data-purge]').forEach(b => b.addEventListener('click', async () => {
    if (!confirm('Supprimer définitivement ces données ? Action irréversible.')) return;
    try { await api('/api/data/purge', { method: 'POST', body: { scope: b.dataset.purge, confirm: true } }); toast('Données purgées', 'ok'); load(); } catch (e) { toast(e.message, 'err'); }
  }));
  $('#histBtn').addEventListener('click', async () => {
    try {
      await api('/api/data/demo-history', { method: 'POST', body: { days: +$('#histDays').value } }); $('#histProg').hidden = false; $('#histBtn').disabled = true;
      const t = setInterval(async () => { const j = await api('/api/jobs/history'); $('#histProg').firstElementChild.style.width = j.progress + '%'; $('#histMsg').textContent = j.message || '';
        if (j.state !== 'running') { clearInterval(t); $('#histBtn').disabled = false; toast(j.state === 'done' ? 'Historique généré' : j.message, j.state === 'done' ? 'ok' : 'err'); load(); } }, 1000);
    } catch (e) { toast(e.message, 'err'); }
  });
  load();
})();
