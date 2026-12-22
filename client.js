const views = {
  dashboard: document.querySelector('#dashboard-view'),
  reservations: document.querySelector('#reservations-view'),
  profile: document.querySelector('#profile-view'),
};
const pageTitle = document.querySelector('#page-title');
const titleIcon = document.querySelector('.title-icon');
const pageNames = { dashboard: ['Tableau de bord Client', '⌂'], reservations: ['Mes réservations', '▤'], profile: ['Mon profil', '♙'] };
const toast = document.querySelector('.toast');
const bookingDialog = document.querySelector('#booking-dialog');
const bookingForm = document.querySelector('#booking-form');
const startInput = document.querySelector('#booking-start');
const endInput = document.querySelector('#booking-end');
const bookingError = document.querySelector('#booking-error');
let selectedCar = null;
let selectedCarId = null;
let toastTimer;

function showSection(name) {
  Object.entries(views).forEach(([key, view]) => view.classList.toggle('hidden', key !== name));
  document.querySelectorAll('.side-link[data-section]').forEach((link) => link.classList.toggle('active', link.dataset.section === name));
  [pageTitle.textContent, titleIcon.textContent] = pageNames[name];
}

function localDateString(date) {
  const local = new Date(date.getTime() - date.getTimezoneOffset() * 60000);
  return local.toISOString().slice(0, 10);
}

function showToast(text) {
  toast.textContent = text;
  toast.classList.add('visible');
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => toast.classList.remove('visible'), 3200);
}

async function loadNotifications(markAsRead = false) {
  const dot = document.querySelector('.notification-dot');
  const list = document.querySelector('#notifications-list');
  try {
    const response = await fetch('/api/client/notifications', { credentials: 'same-origin' });
    if (!response.ok) throw new Error('Les notifications ne sont pas disponibles.');
    const { notifications, unread_count } = await response.json();
    dot.classList.toggle('hidden', unread_count === 0);
    list.replaceChildren();
    if (!notifications.length) {
      const empty = document.createElement('p'); empty.className = 'notifications-empty'; empty.textContent = 'Aucune notification pour le moment.'; list.append(empty);
    } else {
      notifications.forEach((notification) => {
        const item = document.createElement('article'); item.className = `notification-item${notification.read_at ? '' : ' unread'}`;
        const title = document.createElement('strong'); title.textContent = notification.title;
        const message = document.createElement('p'); message.textContent = notification.message;
        const timeLabel = document.createElement('small'); timeLabel.textContent = new Date(notification.created_at * 1000).toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' });
        item.append(title, message, timeLabel); list.append(item);
      });
    }
    if (markAsRead && unread_count > 0) {
      const marked = await fetch('/api/client/notifications/read', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      if (marked.ok) {
        dot.classList.add('hidden');
        list.querySelectorAll('.notification-item.unread').forEach((item) => item.classList.remove('unread'));
      }
    }
  } catch {
    if (!list.children.length) { const error = document.createElement('p'); error.className = 'notifications-empty'; error.textContent = 'Impossible de charger les notifications.'; list.append(error); }
  }
}

function makeCarCard(car) {
  const article = document.createElement('article');
  article.className = 'car-card';
  const imageUrl = car.image.startsWith('/uploads/') || /^https:\/\//i.test(car.image) ? car.image : `https://images.unsplash.com/${car.image}?auto=format&fit=crop&w=900&q=85`;
  article.innerHTML = `<div class="car-image-wrap"><img class="car-image" src="${imageUrl}" alt="${car.name}"><span class="car-category">${car.category}</span></div><div class="car-info"><h3></h3><p class="price">À partir de <strong></strong><span>/jour</span></p><p class="rating"><span>★</span> 4.7 <small>(avis clients)</small></p><p class="car-description hidden"></p><div class="card-actions"><button class="details-button outline-button" aria-expanded="false">Voir détails</button><button class="details-button reserve-button">Réserver <span>→</span></button></div></div>`;
  article.querySelector('h3').textContent = car.name;
  article.querySelector('.price strong').textContent = `${Number(car.daily_price).toLocaleString('fr-FR')} MAD`;
  article.querySelector('.car-description').textContent = car.description;
  const detailButton = article.querySelector('.outline-button');
  detailButton.dataset.car = car.name;
  const reserveButton = article.querySelector('.reserve-button');
  reserveButton.dataset.reserve = car.name;
  reserveButton.dataset.carId = String(car.id);
  reserveButton.dataset.price = String(car.daily_price);
  return article;
}

const catalogueFallback = [
  { name: 'Renault Clio', category: 'CITADINE', daily_price: 450, image: 'photo-1549317661-bd32c8ce0db2', description: 'Citadine compacte et économique, facile à conduire et à garer pour tous vos déplacements en ville.' },
  { name: 'Dacia Duster', category: 'SUV', daily_price: 600, image: 'photo-1519641471654-76ce0107ad1b', description: 'SUV spacieux et polyvalent, confortable pour les sorties en famille et les trajets hors de la ville.' },
  { name: 'Peugeot 208', category: 'CITADINE', daily_price: 480, image: 'photo-1494976388531-d1058494cdd8', description: 'Voiture au style moderne et à l’intérieur pratique pour les trajets quotidiens.' },
  { name: 'Toyota Corolla', category: 'BERLINE', daily_price: 650, image: 'photo-1590362891991-f776e747a588', description: 'Berline fiable et confortable, idéale pour parcourir de longues distances.' },
  { name: 'Hyundai Tucson', category: 'SUV', daily_price: 750, image: 'photo-1606664515524-ed2f786a0bd6', description: 'SUV généreux en espace et en confort pour voyager avec vos proches.' },
  { name: 'Volkswagen Golf', category: 'CONFORT', daily_price: 620, image: 'photo-1503376780353-7e6692767b70', description: 'Compacte polyvalente qui allie conduite agréable et confort.' },
];
const catalogueGrid = document.querySelector('#catalogue-grid');
catalogueGrid.replaceChildren(...catalogueFallback.map(makeCarCard));

async function loadCars() {
  try {
    const response = await fetch('/api/cars', { credentials: 'same-origin' });
    if (!response.ok) throw new Error();
    const { cars } = await response.json();
    const carByName = new Map(cars.map((car) => [car.name, car]));
    document.querySelectorAll('.car-card [data-reserve]').forEach((button) => {
      const car = carByName.get(button.dataset.reserve);
      if (car) {
        button.dataset.carId = String(car.id);
        button.dataset.price = String(car.daily_price);
      }
    });
    catalogueGrid.replaceChildren(...cars.filter((car) => !['BMW Série 3', 'Mercedes Classe C', 'Audi A4'].includes(car.name)).map(makeCarCard));
  } catch { /* The local catalogue remains visible if the API is unavailable. */ }
}

async function checkClientSession() {
  try {
    const response = await fetch('/api/client/session', { credentials: 'same-origin' });
    if (!response.ok) {
      window.location.replace('connexion.html');
      return;
    }
    const { client } = await response.json();
    const firstName = client.name.trim().split(/\s+/)[0] || 'Client';
    document.querySelector('#welcome-name').textContent = firstName;
    document.querySelector('#sidebar-name').textContent = firstName;
    document.querySelector('#avatar').textContent = firstName.charAt(0).toUpperCase();
    document.querySelector('#profile-avatar').textContent = firstName.charAt(0).toUpperCase();
    document.querySelector('#profile-name').textContent = client.name;
    document.querySelector('#profile-email').textContent = client.email;
    await Promise.all([loadCars(), renderReservations(), loadNotifications()]);
  } catch {
    window.location.replace('connexion.html');
  }
}

async function renderReservations() {
  const list = document.querySelector('#reservation-list');
  const empty = document.querySelector('#empty-reservations');
  try {
    const response = await fetch('/api/client/reservations', { credentials: 'same-origin' });
    if (!response.ok) throw new Error();
    const { reservations } = await response.json();
    list.replaceChildren();
    empty.classList.toggle('hidden', reservations.length > 0);
    reservations.forEach((reservation) => {
      const item = document.createElement('article');
      item.className = 'reservation-item';
      const details = document.createElement('div');
      const car = document.createElement('h3');
      car.textContent = reservation.car;
      const dates = document.createElement('p');
      dates.textContent = `Du ${reservation.start_date} au ${reservation.end_date} · ${reservation.days} jour(s) · ${Number(reservation.total_price).toLocaleString('fr-FR')} MAD`;
      details.append(car, dates);
      const status = document.createElement('span');
      const clientCancelled = reservation.status === 'declined' && Boolean(reservation.cancelled_by_client);
      status.className = `reservation-status status-${clientCancelled ? 'cancelled' : reservation.status}`;
      status.textContent = clientCancelled ? 'Réservation annulée' : ({ pending: 'En attente', approved: 'Validée', declined: 'Refusée' }[reservation.status] || reservation.status);
      item.append(details, status);
      if (reservation.status === 'approved') {
        const voucherBlock = document.createElement('div');
        voucherBlock.className = 'voucher-block';
        const voucher = document.createElement('button');
        voucher.type = 'button';
        voucher.className = 'details-button reserve-button voucher-download';
        voucher.dataset.downloadVoucher = reservation.id;
        voucher.textContent = 'Télécharger le bon de retrait';
        const instruction = document.createElement('small');
        instruction.className = 'voucher-instruction';
        instruction.textContent = 'Téléchargez ce bon et apportez-le à l’agence le jour du retrait pour récupérer votre voiture.';
        voucherBlock.append(voucher, instruction);
        item.append(voucherBlock);
      }
      if (['pending', 'approved'].includes(reservation.status)) {
        const cancel = document.createElement('button'); cancel.type = 'button'; cancel.className = 'details-button outline-button'; cancel.textContent = 'Annuler réservation'; cancel.dataset.cancelReservation = reservation.id;
        item.append(cancel);
      }
      list.append(item);
    });
  } catch {
    empty.classList.remove('hidden');
    list.replaceChildren();
  }
}

document.querySelector('#reservation-list').addEventListener('click', async (event) => {
  const voucher = event.target.closest('[data-download-voucher]');
  if (voucher) {
    voucher.disabled = true;
    try {
      const response = await fetch(`/api/client/reservations/${voucher.dataset.downloadVoucher}/voucher`, { credentials: 'same-origin' });
      if (!response.ok) {
        let message = 'Le téléchargement du bon a échoué.';
        try { message = (await response.json()).error || message; } catch { /* The server returned a non-JSON error. */ }
        throw new Error(message);
      }
      const file = await response.blob();
      if (file.type !== 'application/pdf' || file.size < 100) throw new Error('Le serveur n’a pas renvoyé un PDF valide.');
      const url = URL.createObjectURL(file);
      const link = document.createElement('a');
      link.href = url; link.download = `CarRent-reservation-${voucher.dataset.downloadVoucher}.pdf`;
      document.body.append(link); link.click(); link.remove(); window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (error) {
      showToast(error instanceof TypeError ? 'Connexion au serveur impossible. Vérifiez qu’il est démarré.' : error.message);
    } finally { voucher.disabled = false; }
    return;
  }
  const button = event.target.closest('[data-cancel-reservation]'); if (!button) return;
  if (!confirm('Confirmer l’annulation de cette réservation ?')) return;
  button.disabled = true;
  try {
    const response = await fetch(`/api/client/reservations/${button.dataset.cancelReservation}/cancel`, { method: 'POST', credentials: 'same-origin', headers: {'Content-Type':'application/json'}, body:'{}' });
    const result = await response.json(); if (!response.ok) throw new Error(result.error || 'Annulation impossible.');
    showToast('Réservation annulée.'); await renderReservations();
  } catch (error) { showToast(error.message || 'Serveur indisponible.'); button.disabled = false; }
});

document.querySelectorAll('.side-link[data-section]').forEach((link) => link.addEventListener('click', () => showSection(link.dataset.section)));
document.querySelectorAll('[data-go]').forEach((button) => button.addEventListener('click', () => showSection(button.dataset.go)));

const catalogueToggle = document.querySelector('#catalogue-toggle');
const catalogueView = document.querySelector('#catalogue-view');
catalogueToggle.addEventListener('click', () => {
  const expanded = catalogueView.classList.toggle('hidden') === false;
  catalogueToggle.setAttribute('aria-expanded', String(expanded));
  catalogueToggle.innerHTML = expanded ? 'Masquer le catalogue <span aria-hidden="true">↑</span>' : 'Afficher d’autres voitures <span aria-hidden="true">↓</span>';
  if (expanded) catalogueView.scrollIntoView({ behavior: 'smooth', block: 'start' });
});

document.addEventListener('click', (event) => {
  const button = event.target.closest('.outline-button[data-car]');
  if (!button) return;
  const description = button.closest('.car-info').querySelector('.car-description');
  const expanded = description.classList.toggle('hidden') === false;
  button.setAttribute('aria-expanded', String(expanded));
  button.textContent = expanded ? 'Moins de détails' : 'Voir détails';
});

document.addEventListener('click', (event) => {
  const button = event.target.closest('[data-reserve]');
  if (!button) return;
  selectedCar = button.dataset.reserve;
  selectedCarId = Number(button.dataset.carId);
  if (!selectedCarId) {
    showToast('Pour enregistrer une réservation, ouvrez le site avec demarrer_carrent.bat.');
    return;
  }
  document.querySelector('#booking-car-name').textContent = selectedCar;
  document.querySelector('#booking-daily-price').textContent = Number(button.dataset.price).toLocaleString('fr-FR');
  const today = new Date();
  const tomorrow = new Date(today);
  tomorrow.setDate(today.getDate() + 1);
  const dayAfter = new Date(today);
  dayAfter.setDate(today.getDate() + 2);
  startInput.min = localDateString(today);
  startInput.value = localDateString(tomorrow);
  endInput.min = localDateString(dayAfter);
  endInput.value = localDateString(dayAfter);
  bookingError.textContent = '';
  bookingDialog.showModal();
});

startInput.addEventListener('change', () => {
  const nextDay = new Date(`${startInput.value}T00:00:00`);
  nextDay.setDate(nextDay.getDate() + 1);
  endInput.min = localDateString(nextDay);
  if (endInput.value < endInput.min) endInput.value = endInput.min;
});

document.querySelector('.dialog-close').addEventListener('click', () => bookingDialog.close());
bookingDialog.addEventListener('click', (event) => { if (event.target === bookingDialog) bookingDialog.close(); });

bookingForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!bookingForm.reportValidity()) return;
  if (endInput.value <= startInput.value) {
    bookingError.textContent = 'La date de retour doit être après la date de prise en charge.';
    return;
  }
  const submit = bookingForm.querySelector('.dialog-submit');
  submit.disabled = true;
  bookingError.textContent = '';
  try {
    const response = await fetch('/api/client/reservations', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ car_id: selectedCarId, start_date: startInput.value, end_date: endInput.value }),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'La réservation n’a pas pu être enregistrée.');
    bookingDialog.close();
    await renderReservations();
    showSection('reservations');
    showToast('Votre demande a été envoyée à CarRent.');
  } catch (error) {
    bookingError.textContent = error instanceof TypeError ? 'Le serveur ne répond pas. Réessayez plus tard.' : error.message;
  } finally {
    submit.disabled = false;
  }
});

document.querySelector('#logout').addEventListener('click', async () => {
  try { await fetch('/api/client/logout', { method: 'POST', credentials: 'same-origin' }); }
  finally { window.location.href = 'connexion.html'; }
});

const notificationButton = document.querySelector('.notification');
const notificationsPanel = document.querySelector('#notifications-panel');
notificationButton.addEventListener('click', async () => {
  const open = notificationsPanel.classList.toggle('hidden') === false;
  notificationButton.setAttribute('aria-expanded', String(open));
  if (open) await loadNotifications(true);
});
document.addEventListener('click', (event) => {
  if (!event.target.closest('.notification-wrap')) {
    notificationsPanel.classList.add('hidden');
    notificationButton.setAttribute('aria-expanded', 'false');
  }
});
window.setInterval(() => { if (!document.hidden) loadNotifications(); }, 60_000);

checkClientSession();
