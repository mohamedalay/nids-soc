(async () => {
  const d = await NIDS.api('/api/about');
  document.getElementById('ver').innerHTML = [['NIDS', d.version], ['Python', d.python], ['Flask', d.flask], ['scikit-learn', d.sklearn], ['NumPy', d.numpy], ['pandas', d.pandas]].map(([k, v]) => `<dt>${k}</dt><dd>${NIDS.esc(v)}</dd>`).join('');
})();
