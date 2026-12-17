document.getElementById('eye').addEventListener('click', () => {
  const p = document.getElementById('p'); p.type = p.type === 'password' ? 'text' : 'password';
});
