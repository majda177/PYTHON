const carrentServerOrigin = 'http://127.0.0.1:8000';
if (window.location.origin !== carrentServerOrigin) {
  window.location.replace(`${carrentServerOrigin}/connexion.html${window.location.hash}`);
}

const forms = {
  login: document.querySelector('#login-form'),
  register: document.querySelector('#register-form'),
  forgot: document.querySelector('#forgot-form'),
};
const tabs = document.querySelector('#mode-tabs');
const message = document.querySelector('#form-message');
const title = document.querySelector('#form-title');
const subtitle = document.querySelector('#form-subtitle');

function showMessage(text, type = 'error') {
  message.textContent = text;
  message.className = `form-message show ${type}`;
}

function clearMessage() {
  message.textContent = '';
  message.className = 'form-message';
}

function setView(view) {
  clearMessage();
  Object.entries(forms).forEach(([name, form]) => form.classList.toggle('hidden', name !== view));
  tabs.classList.toggle('hidden', view === 'forgot');
  document.querySelectorAll('.mode-tab').forEach((tab) => {
    const active = tab.dataset.view === view;
    tab.classList.toggle('selected', active);
    tab.setAttribute('aria-selected', String(active));
  });
  const headings = {
    login: ['Bon retour !', 'Connectez-vous à votre compte pour continuer.'],
    register: ['Bienvenue chez CarRent', 'Créez votre compte client en quelques instants.'],
    forgot: ['Mot de passe oublié ?', 'Comment récupérer l’accès à votre compte.'],
  };
  [title.textContent, subtitle.textContent] = headings[view];
  history.replaceState(null, '', view === 'register' ? '#inscription' : view === 'forgot' ? '#mot-de-passe-oublie' : '#connexion');
}

document.querySelectorAll('[data-view]').forEach((button) => {
  button.addEventListener('click', () => setView(button.dataset.view));
});

document.querySelectorAll('.show-password').forEach((button) => {
  button.addEventListener('click', () => {
    const input = button.parentElement.querySelector('input');
    const reveal = input.type === 'password';
    input.type = reveal ? 'text' : 'password';
    button.setAttribute('aria-label', reveal ? 'Masquer le mot de passe' : 'Afficher le mot de passe');
  });
});

async function submitClientAuth(form, mode) {
  if (!form.reportValidity()) return;
  const submit = form.querySelector('.submit-button');
  const data = new FormData(form);
  const body = { email: String(data.get('email')).trim().toLowerCase(), password: String(data.get('password')) };
  if (mode === 'register') body.name = String(data.get('name')).trim();
  submit.disabled = true;
  submit.textContent = mode === 'register' ? 'Création du compte…' : 'Connexion…';
  clearMessage();
  try {
    const response = await fetch(`/api/client/${mode}`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    let result = {};
    try { result = await response.json(); } catch { /* A static file server returns an HTML 404 page. */ }
    if (response.status === 404) throw new Error('API introuvable : ferme ce serveur statique, puis lance demarrer_carrent.bat pour utiliser le serveur CarRent.');
    if (!response.ok) throw new Error(result.error || 'La demande n’a pas abouti.');
    window.location.href = 'client.html';
  } catch (error) {
    showMessage(error instanceof TypeError ? 'Le serveur CarRent ne répond pas. Démarrez le site avec demarrer_carrent.bat.' : error.message);
  } finally {
    submit.disabled = false;
    submit.innerHTML = mode === 'register' ? 'Créer mon compte <span aria-hidden="true">→</span>' : 'Se connecter <span aria-hidden="true">→</span>';
  }
}

forms.register.addEventListener('submit', (event) => {
  event.preventDefault();
  submitClientAuth(forms.register, 'register');
});

forms.login.addEventListener('submit', (event) => {
  event.preventDefault();
  submitClientAuth(forms.login, 'login');
});

const initialView = window.location.hash === '#inscription' ? 'register' : window.location.hash === '#mot-de-passe-oublie' ? 'forgot' : 'login';
setView(initialView);
