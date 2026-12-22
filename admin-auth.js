const carrentServerOrigin = 'http://127.0.0.1:8000';
if (window.location.origin !== carrentServerOrigin) {
  window.location.replace(`${carrentServerOrigin}/admin-login.html${window.location.hash}`);
}

const form = document.querySelector('#admin-login-form');
const message = document.querySelector('#admin-message');

function showError(text) {
  message.textContent = text;
  message.className = 'form-message visible';
}

document.querySelector('.reveal-button').addEventListener('click', (event) => {
  const input = document.querySelector('#admin-password');
  const visible = input.type === 'password';
  input.type = visible ? 'text' : 'password';
  event.currentTarget.setAttribute('aria-label', visible ? 'Masquer le mot de passe' : 'Afficher le mot de passe');
});

fetch('/api/admin/session', { credentials: 'same-origin' })
  .then((response) => { if (response.ok) window.location.replace('admin.html'); })
  .catch(() => {});

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!form.reportValidity()) return;
  const submit = form.querySelector('.submit-button');
  submit.disabled = true;
  submit.innerHTML = 'Connexion en cours…';
  message.className = 'form-message';
  try {
    const response = await fetch('/api/admin/login', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: document.querySelector('#admin-email').value.trim(),
        password: document.querySelector('#admin-password').value,
      }),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'Connexion impossible.');
    window.location.replace('admin.html');
  } catch (error) {
    showError(error instanceof TypeError ? 'Serveur inaccessible. Lancez le serveur CarRent puis réessayez.' : error.message);
  } finally {
    submit.disabled = false;
    submit.innerHTML = 'Se connecter <span aria-hidden="true">→</span>';
  }
});
