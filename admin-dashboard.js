const message = document.querySelector('#admin-page-message');
let messageTimer;

function notify(text, error = false) {
  message.textContent = text;
  message.className = `page-message visible${error ? ' error' : ''}`;
  window.clearTimeout(messageTimer);
  messageTimer = window.setTimeout(() => { message.className = 'page-message'; }, 3500);
}

async function checkAdminSession() {
  try {
    const response = await fetch('/api/admin/session', { credentials: 'same-origin' });
    if (!response.ok) {
      window.location.replace('admin-login.html');
      return false;
    }
    const result = await response.json();
    document.querySelector('#admin-name').textContent = result.admin.name;
    document.querySelector('#welcome-admin').textContent = result.admin.name;
    return true;
  } catch {
    window.location.replace('admin-login.html');
    return false;
  }
}

function drawChart(points) {
  const canvas = document.querySelector('#reservations-chart');
  const empty = document.querySelector('#chart-empty');
  const bounds = canvas.getBoundingClientRect();
  if (bounds.width < 1) return;
  const ratio = window.devicePixelRatio || 1;
  const width = bounds.width;
  const height = 220;
  canvas.width = Math.round(width * ratio);
  canvas.height = Math.round(height * ratio);
  canvas.style.height = `${height}px`;
  const ctx = canvas.getContext('2d');
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  ctx.clearRect(0, 0, width, height);
  const maxCount = Math.max(4, ...points.map((point) => point.count));
  const maxAxis = Math.ceil(maxCount / 2) * 2;
  const left = 30;
  const right = 12;
  const top = 12;
  const bottom = 34;
  const plotWidth = width - left - right;
  const plotHeight = height - top - bottom;
  ctx.font = '10px DM Sans, sans-serif';
  ctx.textAlign = 'right';
  ctx.textBaseline = 'middle';
  for (let tick = 0; tick <= maxAxis; tick += Math.max(1, Math.ceil(maxAxis / 4))) {
    const y = top + plotHeight - (tick / maxAxis) * plotHeight;
    ctx.strokeStyle = '#edf1f6';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(left, y);
    ctx.lineTo(width - right, y);
    ctx.stroke();
    ctx.fillStyle = '#8995a5';
    ctx.fillText(String(tick), left - 9, y);
  }
  const slot = plotWidth / points.length;
  const barWidth = Math.min(38, slot * 0.48);
  points.forEach((point, index) => {
    const x = left + slot * index + (slot - barWidth) / 2;
    const barHeight = (point.count / maxAxis) * plotHeight;
    const y = top + plotHeight - barHeight;
    const gradient = ctx.createLinearGradient(0, y, 0, top + plotHeight);
    gradient.addColorStop(0, '#398cf7');
    gradient.addColorStop(1, '#78b2ff');
    ctx.fillStyle = point.count ? gradient : '#dfe9f6';
    ctx.beginPath();
    ctx.roundRect(x, y, barWidth, Math.max(barHeight, 2), [5, 5, 0, 0]);
    ctx.fill();
    ctx.fillStyle = '#78879a';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'top';
    const month = new Date(`${point.month}-01T12:00:00`).toLocaleDateString('fr-FR', { month: 'short' }).replace('.', '');
    ctx.fillText(month, x + barWidth / 2, top + plotHeight + 10);
    if (point.count) {
      ctx.fillStyle = '#465a73';
      ctx.textBaseline = 'bottom';
      ctx.fillText(String(point.count), x + barWidth / 2, y - 4);
    }
  });
  empty.classList.toggle('hidden', points.some((point) => point.count > 0));
}

function renderReservations(rows) {
  const tbody = document.querySelector('#reservations-table');
  tbody.replaceChildren();
  document.querySelector('#reservation-count').textContent = `${rows.length} demande${rows.length === 1 ? '' : 's'}`;
  if (!rows.length) {
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 6;
    cell.className = 'table-empty';
    cell.textContent = 'Aucune réservation pour le moment.';
    row.append(cell);
    tbody.append(row);
    return;
  }
  rows.forEach((reservation) => {
    const row = document.createElement('tr');
    const clientCell = document.createElement('td');
    const clientName = document.createElement('strong');
    clientName.textContent = reservation.client_name;
    const clientEmail = document.createElement('small');
    clientEmail.textContent = reservation.client_email;
    clientCell.append(clientName, clientEmail);
    const carCell = document.createElement('td');
    carCell.textContent = reservation.car_name;
    const datesCell = document.createElement('td');
    datesCell.textContent = `${reservation.start_date} → ${reservation.end_date}`;
    const totalCell = document.createElement('td');
    totalCell.textContent = `${Number(reservation.total_price).toLocaleString('fr-FR')} MAD`;
    const statusCell = document.createElement('td');
    const status = document.createElement('span');
    const clientCancelled = reservation.status === 'declined' && Boolean(reservation.cancelled_by_client);
    status.className = `status-pill status-${clientCancelled ? 'cancelled' : reservation.status}`;
    status.textContent = clientCancelled ? 'Annulée par le client' : ({ pending: 'En attente', approved: 'Validée', declined: 'Refusée' }[reservation.status] || reservation.status);
    statusCell.append(status);
    const actionCell = document.createElement('td');
    if (reservation.status === 'pending') {
      const approve = document.createElement('button');
      approve.className = 'approve-button'; approve.type = 'button';
      approve.dataset.approve = String(reservation.id); approve.textContent = 'Valider';
      const decline = document.createElement('button');
      decline.className = 'approve-button refuse-button'; decline.type = 'button';
      decline.dataset.decline = String(reservation.id); decline.textContent = 'Refuser';
      const actions = document.createElement('div'); actions.className = 'reservation-actions';
      actions.append(approve, decline); actionCell.append(actions);
    } else {
      actionCell.textContent = '—';
      actionCell.className = 'muted-cell';
    }
    row.append(clientCell, carCell, datesCell, totalCell, statusCell, actionCell);
    tbody.append(row);
  });
}

async function loadDashboard() {
  try {
    const response = await fetch('/api/admin/dashboard', { credentials: 'same-origin' });
    if (response.status === 401) {
      window.location.replace('admin-login.html');
      return;
    }
    if (!response.ok) throw new Error('Les statistiques ne sont pas disponibles.');
    const data = await response.json();
    document.querySelector('#metric-reservations').textContent = data.metrics.reservations;
    document.querySelector('#metric-approved').textContent = `${data.metrics.approved} validées`;
    document.querySelector('#metric-pending').textContent = data.metrics.pending;
    document.querySelector('#metric-cars').textContent = data.metrics.cars;
    document.querySelector('#metric-clients').textContent = data.metrics.clients;
    renderReservations(data.reservations_list);
    drawChart(data.chart);
    await loadAdminCars();
  } catch (error) {
    notify(error.message || 'Impossible de charger le tableau de bord.', true);
  }
}

async function loadAdminCars() {
  const box = document.querySelector('#admin-car-list');
  const response = await fetch('/api/cars', { credentials: 'same-origin' });
  if (!response.ok) return;
  const { cars } = await response.json();
  box.replaceChildren();
  cars.forEach((car) => {
    const row = document.createElement('div'); row.className = 'admin-car-row';
    const label = document.createElement('span'); label.textContent = `${car.name} · ${car.daily_price} MAD/jour`;
    const edit = document.createElement('button'); edit.className = 'approve-button edit-car-button'; edit.textContent = 'Modifier'; edit.dataset.editCar = car.id; edit.dataset.price = car.daily_price; edit.dataset.image = car.image;
    const button = document.createElement('button'); button.className = 'approve-button delete-car-button'; button.textContent = 'Supprimer'; button.dataset.deleteCar = car.id;
    const actions = document.createElement('div'); actions.className = 'admin-car-actions'; actions.append(edit, button);
    row.append(label, actions); box.append(row);
  });
}

document.querySelector('#add-car-button').addEventListener('click', async () => {
  const name = prompt('Nom de la voiture :'); if (!name) return;
  const category = prompt('Catégorie (ex. SUV, CITADINE) :'); if (!category) return;
  const daily_price = prompt('Prix par jour en MAD :'); if (!daily_price) return;
  const image = prompt('Identifiant image Unsplash (ex. photo-1503376780353-7e6692767b70) :'); if (!image) return;
  const description = prompt('Description :'); if (!description) return;
  try {
    const response = await fetch('/api/admin/cars', { method: 'POST', credentials: 'same-origin', headers: {'Content-Type':'application/json'}, body: JSON.stringify({name, category, daily_price, image, description}) });
    const result = await response.json(); if (!response.ok) throw new Error(result.error || 'Ajout impossible.');
    notify('Voiture ajoutée au catalogue.'); await loadDashboard();
  } catch (error) { notify(error.message || 'Serveur indisponible.', true); }
});

const editCarDialog = document.querySelector('#edit-car-dialog');
const editCarForm = document.querySelector('#edit-car-form');
const editCarPrice = document.querySelector('#edit-car-price');
const editCarUrl = document.querySelector('#edit-car-url');
const editCarFile = document.querySelector('#edit-car-file');
const editCarError = document.querySelector('#edit-car-error');
let editingCarId = null;

document.querySelector('#admin-car-list').addEventListener('click', async (event) => {
  const edit = event.target.closest('[data-edit-car]');
  if (edit) {
    editingCarId = edit.dataset.editCar;
    editCarPrice.value = edit.dataset.price;
    editCarUrl.value = '';
    editCarFile.value = '';
    editCarError.textContent = '';
    document.querySelector('input[name="image-source"][value="keep"]').checked = true;
    editCarUrl.disabled = true; editCarFile.disabled = true;
    editCarDialog.showModal();
    return;
  }
  const button = event.target.closest('[data-delete-car]'); if (!button) return;
  if (!confirm('Supprimer cette voiture du catalogue ?')) return;
  const response = await fetch(`/api/admin/cars/${button.dataset.deleteCar}/delete`, {method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/json'}, body:'{}'});
  const result = await response.json(); if (!response.ok) { notify(result.error || 'Suppression impossible.', true); return; }
  notify('Voiture supprimée.'); await loadDashboard();
});

document.querySelectorAll('input[name="image-source"]').forEach((radio) => radio.addEventListener('change', () => {
  editCarUrl.disabled = radio.value !== 'internet' || !radio.checked;
  editCarFile.disabled = radio.value !== 'upload' || !radio.checked;
}));
document.querySelector('#edit-car-close').addEventListener('click', () => editCarDialog.close());
document.querySelector('#edit-car-cancel').addEventListener('click', () => editCarDialog.close());
editCarForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  editCarError.textContent = '';
  const source = editCarForm.elements['image-source'].value;
  const payload = { daily_price: editCarPrice.value, image: '', image_data: '' };
  let selectedFile = null;
  if (source === 'internet') {
    payload.image = editCarUrl.value.trim();
    if (!payload.image) { editCarError.textContent = 'Saisissez l’URL ou l’identifiant de l’image.'; return; }
  } else if (source === 'upload') {
    const file = editCarFile.files[0];
    if (!file) { editCarError.textContent = 'Choisissez une image sur votre PC.'; return; }
    if (file.size > 10_000_000) { editCarError.textContent = 'L’image doit faire moins de 10 Mo.'; return; }
    selectedFile = file;
  }
  const submit = editCarForm.querySelector('[type="submit"]'); submit.disabled = true;
  try {
    const requestOptions = {method:'POST', credentials:'same-origin', headers:{}, body:''};
    if (selectedFile) {
      requestOptions.headers['Content-Type'] = selectedFile.type;
      requestOptions.headers['X-Car-Price'] = editCarPrice.value;
      requestOptions.body = selectedFile;
    } else {
      requestOptions.headers['Content-Type'] = 'application/json';
      requestOptions.body = JSON.stringify(payload);
    }
    const response = await fetch(`/api/admin/cars/${editingCarId}/update`, requestOptions);
    const result = await response.json(); if (!response.ok) throw new Error(result.error || 'Modification impossible.');
    editCarDialog.close(); notify('Voiture modifiée.'); await loadDashboard();
  } catch (error) { editCarError.textContent = error instanceof TypeError ? 'Connexion au serveur impossible. Vérifiez qu’il est démarré et réessayez.' : error.message; }
  finally { submit.disabled = false; }
});

document.querySelector('#reservations-table').addEventListener('click', async (event) => {
  const button = event.target.closest('[data-approve], [data-decline]');
  if (!button) return;
  const isDecline = button.hasAttribute('data-decline');
  const reservationId = isDecline ? button.dataset.decline : button.dataset.approve;
  const rowButtons = button.closest('tr').querySelectorAll('button');
  rowButtons.forEach((rowButton) => { rowButton.disabled = true; });
  try {
    const response = await fetch(`/api/admin/reservations/${reservationId}/${isDecline ? 'decline' : 'approve'}`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || (isDecline ? 'Impossible de refuser cette demande.' : 'Impossible de valider cette demande.'));
    notify(isDecline ? 'Réservation refusée.' : 'Réservation validée.');
    await loadDashboard();
  } catch (error) {
    notify(error instanceof TypeError ? 'Le serveur ne répond pas.' : error.message, true);
    rowButtons.forEach((rowButton) => { rowButton.disabled = false; });
  }
});

document.querySelector('#admin-logout').addEventListener('click', async () => {
  try { await fetch('/api/admin/logout', { method: 'POST', credentials: 'same-origin' }); }
  finally { window.location.replace('admin-login.html'); }
});

document.querySelector('#dashboard-date').textContent = new Intl.DateTimeFormat('fr-FR', { dateStyle: 'long' }).format(new Date());
window.addEventListener('resize', () => { if (window.dashboardChartData) drawChart(window.dashboardChartData); });
const originalDrawChart = drawChart;
drawChart = (points) => { window.dashboardChartData = points; originalDrawChart(points); };

checkAdminSession().then((authenticated) => { if (authenticated) loadDashboard(); });
