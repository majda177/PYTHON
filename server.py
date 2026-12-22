"""CarRent local web server with server-side administrator authentication."""

from __future__ import annotations

import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import sys
import time
import unicodedata
from datetime import date, datetime, timedelta
from email.utils import formatdate
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parent
DATA_DIR = ROOT / "admin-data"
DATABASE = DATA_DIR / "admin.sqlite3"
UPLOAD_DIR = ROOT / "uploads"
HOST = "127.0.0.1"
PORT = int(os.environ.get("CARRENT_PORT", "8000"))
COOKIE_NAME = "carrent_admin_session"
CLIENT_COOKIE_NAME = "carrent_client_session"
COOKIE_SECURE = os.environ.get("CARRENT_COOKIE_SECURE", "0") == "1"
SESSION_SECRET = os.environ.get("CARRENT_SESSION_SECRET", "").encode("utf-8") or secrets.token_bytes(32)
SESSION_SECONDS = 8 * 60 * 60
PBKDF2_ROUNDS = 600_000
RATE_WINDOW = 15 * 60
RATE_LIMIT = 6
LOGIN_ATTEMPTS: dict[str, list[float]] = {}


def connect_db() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA foreign_keys=ON")
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            name TEXT NOT NULL,
            password_salt BLOB NOT NULL,
            password_hash BLOB NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS admin_sessions (
            token_hash TEXT PRIMARY KEY,
            admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
            expires_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS admin_sessions_expiry ON admin_sessions(expires_at);
        CREATE TABLE IF NOT EXISTS clients (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_salt BLOB NOT NULL,
            password_hash BLOB NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS client_sessions (
            token_hash TEXT PRIMARY KEY,
            client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
            expires_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS client_sessions_expiry ON client_sessions(expires_at);
        CREATE TABLE IF NOT EXISTS cars (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            category TEXT NOT NULL,
            daily_price INTEGER NOT NULL CHECK(daily_price > 0),
            image TEXT NOT NULL,
            description TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS reservations (
            id INTEGER PRIMARY KEY,
            client_id INTEGER NOT NULL REFERENCES clients(id),
            car_id INTEGER NOT NULL REFERENCES cars(id),
            start_date TEXT NOT NULL,
            end_date TEXT NOT NULL,
            days INTEGER NOT NULL CHECK(days > 0),
            total_price INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'approved', 'declined')),
            cancelled_by_client INTEGER NOT NULL DEFAULT 0 CHECK(cancelled_by_client IN (0, 1)),
            created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS reservations_dates ON reservations(car_id, start_date, end_date, status);
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY,
            client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
            reservation_id INTEGER NOT NULL REFERENCES reservations(id) ON DELETE CASCADE,
            type TEXT NOT NULL,
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            read_at INTEGER,
            UNIQUE(reservation_id, type)
        );
        CREATE INDEX IF NOT EXISTS notifications_client_unread ON notifications(client_id, read_at, created_at);
        """
    )
    reservation_columns = {row["name"] for row in connection.execute("PRAGMA table_info(reservations)")}
    if "cancelled_by_client" not in reservation_columns:
        connection.execute("ALTER TABLE reservations ADD COLUMN cancelled_by_client INTEGER NOT NULL DEFAULT 0 CHECK(cancelled_by_client IN (0, 1))")
        # Before admin refusals existed, declined reservations came from client cancellations.
        connection.execute("UPDATE reservations SET cancelled_by_client = 1 WHERE status = 'declined'")
    seed_cars = [
        ("BMW Série 3", "BERLINE", 800, "photo-1555215695-3004980ad54e", "Berline élégante et agréable à conduire, confortable en ville comme sur autoroute."),
        ("Mercedes Classe C", "CONFORT", 900, "photo-1618843479313-40f8afb4b4d8", "Berline raffinée, idéale pour les déplacements professionnels et les longs trajets."),
        ("Audi A4", "ÉLÉGANCE", 850, "photo-1603584173870-7f23fdae1b7a", "Berline moderne au design sportif et à la conduite souple."),
        ("Renault Clio", "CITADINE", 450, "photo-1549317661-bd32c8ce0db2", "Citadine compacte et économique, facile à conduire et à garer."),
        ("Dacia Duster", "SUV", 600, "photo-1519641471654-76ce0107ad1b", "SUV spacieux et polyvalent, confortable pour les sorties en famille."),
        ("Peugeot 208", "CITADINE", 480, "photo-1494976388531-d1058494cdd8", "Voiture au style moderne et à l’intérieur pratique pour les trajets quotidiens."),
        ("Toyota Corolla", "BERLINE", 650, "photo-1590362891991-f776e747a588", "Berline fiable et confortable, idéale pour parcourir de longues distances."),
        ("Hyundai Tucson", "SUV", 750, "photo-1606664515524-ed2f786a0bd6", "SUV généreux en espace et en confort pour voyager avec vos proches."),
        ("Volkswagen Golf", "CONFORT", 620, "photo-1503376780353-7e6692767b70", "Compacte polyvalente qui allie conduite agréable et confort."),
    ]
    connection.executemany(
        "INSERT OR IGNORE INTO cars(name, category, daily_price, image, description) VALUES (?, ?, ?, ?, ?)",
        seed_cars,
    )
    return connection


def password_hash(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)


def create_admin_from_terminal() -> int:
    import getpass

    email = input("Admin email: ").strip().lower()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        print("Invalid email address.")
        return 1
    name = input("Admin display name: ").strip() or "Administrator"
    password = getpass.getpass("Admin password (12 characters minimum): ")
    confirm = getpass.getpass("Confirm password: ")
    if len(password) < 12:
        print("Password must contain at least 12 characters.")
        return 1
    if not hmac.compare_digest(password, confirm):
        print("Passwords do not match.")
        return 1
    salt = secrets.token_bytes(16)
    digest = password_hash(password, salt)
    try:
        with connect_db() as db:
            db.execute(
                "INSERT INTO admins(email, name, password_salt, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
                (email, name, salt, digest, int(time.time())),
            )
    except sqlite3.IntegrityError:
        print("An admin with that email already exists. No account was created.")
        return 1
    print(f"Admin account created for {email}. Public admin registration is disabled.")
    return 0


def reset_admin_password(email: str) -> int:
    import getpass

    password = getpass.getpass("New admin password (12 characters minimum): ")
    confirm = getpass.getpass("Confirm password: ")
    if len(password) < 12:
        print("Password must contain at least 12 characters.")
        return 1
    if not hmac.compare_digest(password, confirm):
        print("Passwords do not match.")
        return 1
    salt = secrets.token_bytes(16)
    digest = password_hash(password, salt)
    with connect_db() as db:
        cursor = db.execute(
            "UPDATE admins SET password_salt = ?, password_hash = ? WHERE email = ? COLLATE NOCASE",
            (salt, digest, email.strip()),
        )
        if cursor.rowcount == 0:
            print("No admin account found with that email.")
            return 1
        db.execute("DELETE FROM admin_sessions WHERE admin_id = (SELECT id FROM admins WHERE email = ? COLLATE NOCASE)", (email.strip(),))
    print(f"Admin password updated for {email}. Existing sessions were revoked.")
    return 0


def signed_session(token: str) -> str:
    signature = hmac.new(SESSION_SECRET, token.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{token}.{signature}"


def reservation_voucher_pdf(reservation: sqlite3.Row) -> bytes:
    def pdf_text(value: object) -> str:
        text = unicodedata.normalize("NFKD", str(value)).encode("ascii", "ignore").decode("ascii")
        return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    lines = [
        ("CarRent", 24),
        ("BON DE CONFIRMATION DE RESERVATION", 16),
        (f"Reference : CR-{reservation['id']:06d}", 12),
        (f"Client : {reservation['client_name']}", 12),
        (f"E-mail : {reservation['client_email']}", 12),
        (f"Vehicule : {reservation['car']}", 12),
        (f"Date de retrait du vehicule : {reservation['start_date']}", 12),
        (f"Date de retour : {reservation['end_date']}", 12),
        (f"Duree : {reservation['days']} jour(s)", 12),
        (f"Montant estime : {int(reservation['total_price']):,} MAD".replace(",", " "), 12),
        ("Reservation validee par CarRent.", 12),
        ("Presentez ce bon a l'agence pour le retrait du vehicule.", 11),
        ("Localisation de l'agence : Ouarzazate, centre-ville,", 11),
        ("a cote de Carrefour Market.", 11),
        ("WhatsApp : +212 6 37 51 21 31", 11),
    ]
    commands = ["BT", "/F1 22 Tf", "50 790 Td", f"({pdf_text(lines[0][0])}) Tj", "/F1 15 Tf", "0 -42 Td"]
    commands.append(f"({pdf_text(lines[1][0])}) Tj")
    commands.extend(["/F1 12 Tf", "0 -36 Td"])
    for text, _ in lines[2:]:
        commands.extend([f"({pdf_text(text)}) Tj", "0 -27 Td"])
    commands.append("ET")
    stream = "\n".join(commands).encode("cp1252", "replace")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"\nendstream",
    ]
    pdf = bytearray(b"%PDF-1.4\n%CarRent\n")
    offsets = [0]
    for index, obj in enumerate(objects, start=1):
        offsets.append(len(pdf))
        pdf.extend(f"{index} 0 obj\n".encode("ascii") + obj + b"\nendobj\n")
    xref = len(pdf)
    pdf.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for offset in offsets[1:]:
        pdf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    pdf.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF".encode("ascii"))
    return bytes(pdf)


class CarRentHandler(BaseHTTPRequestHandler):
    server_version = "CarRentLocal/1.0"

    def log_message(self, fmt: str, *args: object) -> None:
        # Avoid writing submitted addresses or credentials to the terminal log.
        super().log_message(fmt, *args)

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def send_json(self, status: int, payload: dict[str, object], extra_headers: tuple[tuple[str, str], ...] = ()) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for key, value in extra_headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def read_json(self) -> dict[str, object] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length < 1 or length > 8_192:
            return None
        try:
            value = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None
        return value if isinstance(value, dict) else None

    def request_is_same_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        expected = f"http://{self.headers.get('Host', '')}"
        return hmac.compare_digest(origin.rstrip("/"), expected.rstrip("/"))

    def session_admin(self) -> sqlite3.Row | None:
        cookie_header = self.headers.get("Cookie", "")
        cookie = SimpleCookie()
        try:
            cookie.load(cookie_header)
            morsel = cookie.get(COOKIE_NAME)
            value = morsel.value if morsel else ""
            token, separator, signature = value.rpartition(".")
            if not separator or not token:
                return None
            expected = signed_session(token).rpartition(".")[2]
            if not hmac.compare_digest(signature, expected):
                return None
            token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
            with connect_db() as db:
                row = db.execute(
                    "SELECT admins.id, admins.email, admins.name FROM admin_sessions "
                    "JOIN admins ON admins.id = admin_sessions.admin_id "
                    "WHERE admin_sessions.token_hash = ? AND admin_sessions.expires_at > ?",
                    (token_hash, int(time.time())),
                ).fetchone()
            return row
        except (sqlite3.Error, ValueError, UnicodeEncodeError):
            return None

    def session_client(self) -> sqlite3.Row | None:
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
            morsel = cookie.get(CLIENT_COOKIE_NAME)
            value = morsel.value if morsel else ""
            token, separator, signature = value.rpartition(".")
            if not separator or not token:
                return None
            expected = signed_session(token).rpartition(".")[2]
            if not hmac.compare_digest(signature, expected):
                return None
            token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
            with connect_db() as db:
                row = db.execute(
                    "SELECT clients.id, clients.email, clients.name FROM client_sessions "
                    "JOIN clients ON clients.id = client_sessions.client_id "
                    "WHERE client_sessions.token_hash = ? AND client_sessions.expires_at > ?",
                    (token_hash, int(time.time())),
                ).fetchone()
            return row
        except (sqlite3.Error, ValueError, UnicodeEncodeError):
            return None

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/api/admin/session":
            admin = self.session_admin()
            if admin is None:
                self.send_json(401, {"ok": False})
            else:
                self.send_json(200, {"ok": True, "admin": {"name": admin["name"], "email": admin["email"]}})
            return
        if path == "/api/admin/dashboard":
            self.admin_dashboard()
            return
        if path == "/api/client/session":
            client = self.session_client()
            if client is None:
                self.send_json(401, {"ok": False})
            else:
                self.send_json(200, {"ok": True, "client": {"id": client["id"], "name": client["name"], "email": client["email"]}})
            return
        if path == "/api/client/reservations":
            self.client_reservations()
            return
        if path == "/api/client/notifications":
            self.client_notifications()
            return
        voucher_action = re.fullmatch(r"/api/client/reservations/(\d+)/voucher", path)
        if voucher_action:
            self.download_reservation_voucher(int(voucher_action.group(1)))
            return
        if path == "/api/cars":
            with connect_db() as db:
                cars = db.execute("SELECT id, name, category, daily_price, image, description FROM cars WHERE is_active = 1 ORDER BY id").fetchall()
            self.send_json(200, {"cars": [dict(car) for car in cars]})
            return
        self.serve_static(path)

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        reservation_action = re.fullmatch(r"/api/admin/reservations/(\d+)/(approve|decline)", path)
        cancel_action = re.fullmatch(r"/api/client/reservations/(\d+)/cancel", path)
        car_delete = re.fullmatch(r"/api/admin/cars/(\d+)/delete", path)
        car_update = re.fullmatch(r"/api/admin/cars/(\d+)/update", path)
        if path not in {"/api/admin/login", "/api/admin/logout", "/api/client/register", "/api/client/login", "/api/client/logout", "/api/client/reservations", "/api/client/notifications/read", "/api/admin/cars"} and not reservation_action and not cancel_action and not car_delete and not car_update:
            self.send_json(404, {"error": "Not found"})
            return
        if not self.request_is_same_origin():
            self.send_json(403, {"error": "Request rejected"})
            return
        if path == "/api/admin/login":
            self.login_admin()
        elif path == "/api/admin/logout":
            self.logout_admin()
        elif path == "/api/client/register":
            self.register_client()
        elif path == "/api/client/login":
            self.login_client()
        elif path == "/api/client/logout":
            self.logout_client()
        elif path == "/api/client/reservations":
            self.create_reservation()
        elif path == "/api/client/notifications/read":
            self.mark_client_notifications_read()
        elif path == "/api/admin/cars":
            self.create_car()
        elif reservation_action:
            if reservation_action.group(2) == "approve":
                self.approve_reservation(int(reservation_action.group(1)))
            else:
                self.decline_reservation(int(reservation_action.group(1)))
        elif cancel_action:
            self.cancel_reservation(int(cancel_action.group(1)))
        elif car_delete:
            self.delete_car(int(car_delete.group(1)))
        elif car_update:
            self.update_car(int(car_update.group(1)))

    def update_car(self, car_id: int) -> None:
        if self.session_admin() is None:
            self.send_json(401, {"error": "Accès Admin requis."}); return
        if self.headers.get("Content-Type", "").split(";", 1)[0].lower() in {"image/jpeg", "image/png", "image/webp"}:
            self.update_car_image(car_id)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 1 or length > 7_100_000:
                raise ValueError
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict): raise ValueError
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
            self.send_json(400, {"error": "Formulaire invalide."}); return
        image = str(data.get("image", "")).strip()[:120]
        upload = data.get("image_data")
        try:
            price = int(data.get("daily_price", 0))
        except (ValueError, TypeError):
            price = 0
        if price == 0:
            with connect_db() as db:
                current = db.execute("SELECT daily_price FROM cars WHERE id = ? AND is_active = 1", (car_id,)).fetchone()
            if current is None:
                self.send_json(404, {"error": "Voiture introuvable."}); return
            price = current["daily_price"]
        if image and not upload and not image.startswith("/uploads/") and not image.startswith("photo-") and not re.fullmatch(r"https://[^\s<>\"]+", image):
            self.send_json(400, {"error": "Collez un URL sécurisé (HTTPS) ou identifiant Unsplash valide."}); return
        if not upload and not image:
            with connect_db() as db:
                current = db.execute("SELECT image FROM cars WHERE id = ? AND is_active = 1", (car_id,)).fetchone()
            if current is None:
                self.send_json(404, {"error": "Voiture introuvable."}); return
            image = current["image"]
        if upload:
            match = re.fullmatch(r"data:image/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)", str(upload))
            if not match:
                self.send_json(400, {"error": "Choisissez une image JPG, PNG ou WebP."}); return
            try: image_bytes = __import__("base64").b64decode(match.group(2), validate=True)
            except ValueError:
                self.send_json(400, {"error": "Image invalide."}); return
            if not image_bytes or len(image_bytes) > 3_000_000:
                self.send_json(400, {"error": "L’image doit faire moins de 3 Mo."}); return
            extension = {"jpeg": "jpg", "png": "png", "webp": "webp"}[match.group(1)]
            UPLOAD_DIR.mkdir(exist_ok=True)
            filename = f"car-{car_id}-{secrets.token_hex(8)}.{extension}"
            (UPLOAD_DIR / filename).write_bytes(image_bytes)
            image = f"/uploads/{filename}"
        if not image or not 1 <= price <= 100000:
            self.send_json(400, {"error": "Saisissez un prix valide et un identifiant d’image."}); return
        with connect_db() as db:
            cur = db.execute("UPDATE cars SET image = ?, daily_price = ? WHERE id = ? AND is_active = 1", (image, price, car_id))
        if not cur.rowcount:
            self.send_json(404, {"error": "Voiture introuvable."}); return
        self.send_json(200, {"ok": True})

    def update_car_image(self, car_id: int) -> None:
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].lower()
        extension = {"image/jpeg": "jpg", "image/png": "png", "image/webp": "webp"}.get(content_type)
        try:
            length = int(self.headers.get("Content-Length", "0"))
            price = int(self.headers.get("X-Car-Price", "0"))
        except ValueError:
            self.send_json(400, {"error": "Prix ou fichier invalide."}); return
        if not extension or length < 1 or length > 10_000_000 or not 1 <= price <= 100000:
            self.send_json(400, {"error": "Image invalide ou trop volumineuse (10 Mo maximum)."}); return
        image_bytes = self.rfile.read(length)
        if len(image_bytes) != length:
            self.send_json(400, {"error": "Le transfert de l’image est incomplet."}); return
        signatures = {"jpg": b"\xff\xd8\xff", "png": b"\x89PNG\r\n\x1a\n", "webp": b"RIFF"}
        if not image_bytes.startswith(signatures[extension]) or (extension == "webp" and image_bytes[8:12] != b"WEBP"):
            self.send_json(400, {"error": "Le contenu du fichier ne correspond pas à son format."}); return
        UPLOAD_DIR.mkdir(exist_ok=True)
        filename = f"car-{car_id}-{secrets.token_hex(8)}.{extension}"
        try:
            (UPLOAD_DIR / filename).write_bytes(image_bytes)
            with connect_db() as db:
                cur = db.execute("UPDATE cars SET image = ?, daily_price = ? WHERE id = ? AND is_active = 1", (f"/uploads/{filename}", price, car_id))
        except (OSError, sqlite3.Error):
            self.send_json(500, {"error": "Impossible d’enregistrer l’image ou la voiture sur le serveur."}); return
        if not cur.rowcount:
            self.send_json(404, {"error": "Voiture introuvable."}); return
        self.send_json(200, {"ok": True})

    def create_car(self) -> None:
        if self.session_admin() is None:
            self.send_json(401, {"error": "Accès Admin requis."}); return
        data = self.read_json()
        if data is None:
            self.send_json(400, {"error": "Formulaire invalide."}); return
        name = str(data.get("name", "")).strip()[:100]
        category = str(data.get("category", "")).strip()[:40]
        image = str(data.get("image", "")).strip()[:120]
        description = str(data.get("description", "")).strip()[:500]
        try: price = int(data.get("daily_price", 0))
        except (ValueError, TypeError): price = 0
        if not name or not category or not image or not description or not 1 <= price <= 100000:
            self.send_json(400, {"error": "Complétez tous les champs avec un prix valide."}); return
        try:
            with connect_db() as db:
                cur = db.execute("INSERT INTO cars(name, category, daily_price, image, description) VALUES (?, ?, ?, ?, ?)", (name, category, price, image, description))
                car_id = cur.lastrowid
        except sqlite3.IntegrityError:
            self.send_json(409, {"error": "Une voiture avec ce nom existe déjà."}); return
        self.send_json(201, {"ok": True, "id": car_id})

    def delete_car(self, car_id: int) -> None:
        if self.session_admin() is None:
            self.send_json(401, {"error": "Accès Admin requis."}); return
        with connect_db() as db:
            cur = db.execute("UPDATE cars SET is_active = 0 WHERE id = ? AND is_active = 1", (car_id,))
        if not cur.rowcount: self.send_json(404, {"error": "Voiture introuvable."}); return
        self.send_json(200, {"ok": True})

    def cancel_reservation(self, reservation_id: int) -> None:
        client = self.session_client()
        if client is None:
            self.send_json(401, {"error": "Connectez-vous à votre compte client."}); return
        with connect_db() as db:
            cur = db.execute("UPDATE reservations SET status = 'declined', cancelled_by_client = 1 WHERE id = ? AND client_id = ? AND status IN ('pending', 'approved')", (reservation_id, client["id"]))
        if not cur.rowcount:
            self.send_json(409, {"error": "Cette réservation ne peut plus être annulée."}); return
        self.send_json(200, {"ok": True})

    def login_admin(self) -> None:
        data = self.read_json()
        if data is None:
            self.send_json(400, {"error": "Invalid request"})
            return
        email = str(data.get("email", "")).strip().lower()[:254]
        password = str(data.get("password", ""))[:1_024]
        remote = self.client_address[0] if self.client_address else "unknown"
        rate_key = f"{remote}:{email}"
        now = time.time()
        attempts = [stamp for stamp in LOGIN_ATTEMPTS.get(rate_key, []) if now - stamp < RATE_WINDOW]
        if len(attempts) >= RATE_LIMIT:
            LOGIN_ATTEMPTS[rate_key] = attempts
            self.send_json(429, {"error": "Trop de tentatives. Réessayez dans quelques minutes."})
            return
        try:
            with connect_db() as db:
                admin = db.execute("SELECT * FROM admins WHERE email = ?", (email,)).fetchone()
                if admin is None and db.execute("SELECT 1 FROM admins LIMIT 1").fetchone() is None:
                    self.send_json(
                        503,
                        {"error": "Aucun compte Admin n’est encore créé. Lancez creer_compte_admin.bat une seule fois."},
                    )
                    return
                # Always run PBKDF2, including unknown addresses, to reduce timing leaks.
                salt = admin["password_salt"] if admin else bytes(16)
                candidate = password_hash(password, salt)
                valid = admin is not None and hmac.compare_digest(candidate, admin["password_hash"])
                if valid:
                    token = secrets.token_urlsafe(32)
                    expires = int(now) + SESSION_SECONDS
                    db.execute("DELETE FROM admin_sessions WHERE expires_at <= ?", (int(now),))
                    db.execute(
                        "INSERT INTO admin_sessions(token_hash, admin_id, expires_at) VALUES (?, ?, ?)",
                        (hashlib.sha256(token.encode("ascii")).hexdigest(), admin["id"], expires),
                    )
                else:
                    token = ""
        except sqlite3.Error:
            self.send_json(503, {"error": "Authentification momentanément indisponible."})
            return
        if not valid:
            attempts.append(now)
            LOGIN_ATTEMPTS[rate_key] = attempts
            self.send_json(401, {"error": "E-mail ou mot de passe incorrect."})
            return
        LOGIN_ATTEMPTS.pop(rate_key, None)
        secure = "; Secure" if COOKIE_SECURE else ""
        cookie = f"{COOKIE_NAME}={signed_session(token)}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_SECONDS}{secure}"
        self.send_json(200, {"ok": True}, (("Set-Cookie", cookie),))

    def register_client(self) -> None:
        data = self.read_json()
        if data is None:
            self.send_json(400, {"error": "Formulaire invalide."})
            return
        name = str(data.get("name", "")).strip()[:100]
        email = str(data.get("email", "")).strip().lower()[:254]
        password = str(data.get("password", ""))
        if not name or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or len(password) < 8:
            self.send_json(400, {"error": "Vérifiez le nom, l’adresse e-mail et le mot de passe (8 caractères minimum)."})
            return
        salt = secrets.token_bytes(16)
        digest = password_hash(password, salt)
        now = int(time.time())
        token = secrets.token_urlsafe(32)
        try:
            with connect_db() as db:
                cursor = db.execute(
                    "INSERT INTO clients(name, email, password_salt, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
                    (name, email, salt, digest, now),
                )
                client_id = cursor.lastrowid
                db.execute(
                    "INSERT INTO client_sessions(token_hash, client_id, expires_at) VALUES (?, ?, ?)",
                    (hashlib.sha256(token.encode("ascii")).hexdigest(), client_id, now + SESSION_SECONDS),
                )
        except sqlite3.IntegrityError:
            self.send_json(409, {"error": "Un compte existe déjà avec cette adresse e-mail."})
            return
        except sqlite3.Error:
            self.send_json(503, {"error": "Création du compte momentanément indisponible."})
            return
        secure = "; Secure" if COOKIE_SECURE else ""
        cookie = f"{CLIENT_COOKIE_NAME}={signed_session(token)}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_SECONDS}{secure}"
        self.send_json(201, {"ok": True}, (("Set-Cookie", cookie),))

    def login_client(self) -> None:
        data = self.read_json()
        if data is None:
            self.send_json(400, {"error": "Formulaire invalide."})
            return
        email = str(data.get("email", "")).strip().lower()[:254]
        password = str(data.get("password", ""))[:1_024]
        try:
            with connect_db() as db:
                client = db.execute("SELECT * FROM clients WHERE email = ?", (email,)).fetchone()
                salt = client["password_salt"] if client else bytes(16)
                candidate = password_hash(password, salt)
                if client is None or not hmac.compare_digest(candidate, client["password_hash"]):
                    self.send_json(401, {"error": "E-mail ou mot de passe incorrect."})
                    return
                token = secrets.token_urlsafe(32)
                expires = int(time.time()) + SESSION_SECONDS
                db.execute("DELETE FROM client_sessions WHERE expires_at <= ?", (int(time.time()),))
                db.execute(
                    "INSERT INTO client_sessions(token_hash, client_id, expires_at) VALUES (?, ?, ?)",
                    (hashlib.sha256(token.encode("ascii")).hexdigest(), client["id"], expires),
                )
        except sqlite3.Error:
            self.send_json(503, {"error": "Connexion momentanément indisponible."})
            return
        secure = "; Secure" if COOKIE_SECURE else ""
        cookie = f"{CLIENT_COOKIE_NAME}={signed_session(token)}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_SECONDS}{secure}"
        self.send_json(200, {"ok": True}, (("Set-Cookie", cookie),))

    def logout_client(self) -> None:
        client = self.session_client()
        if client is not None:
            cookie = SimpleCookie()
            cookie.load(self.headers.get("Cookie", ""))
            morsel = cookie.get(CLIENT_COOKIE_NAME)
            if morsel:
                token = morsel.value.rpartition(".")[0]
                token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
                with connect_db() as db:
                    db.execute("DELETE FROM client_sessions WHERE token_hash = ?", (token_hash,))
        secure = "; Secure" if COOKIE_SECURE else ""
        cleared = f"{CLIENT_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}"
        self.send_json(200, {"ok": True}, (("Set-Cookie", cleared),))

    def create_reservation(self) -> None:
        client = self.session_client()
        if client is None:
            self.send_json(401, {"error": "Connectez-vous avant de réserver."})
            return
        data = self.read_json()
        if data is None:
            self.send_json(400, {"error": "Demande de réservation invalide."})
            return
        try:
            car_id = int(data.get("car_id", 0))
            start = date.fromisoformat(str(data.get("start_date", "")))
            end = date.fromisoformat(str(data.get("end_date", "")))
        except (ValueError, TypeError):
            self.send_json(400, {"error": "Choisissez des dates valides."})
            return
        days = (end - start).days
        if days < 1 or start < date.today() or days > 90:
            self.send_json(400, {"error": "La date de retour doit suivre la prise en charge (maximum 90 jours)."})
            return
        now = int(time.time())
        try:
            with connect_db() as db:
                car = db.execute("SELECT id, daily_price FROM cars WHERE id = ? AND is_active = 1", (car_id,)).fetchone()
                if car is None:
                    self.send_json(404, {"error": "Cette voiture n’est pas disponible au catalogue."})
                    return
                conflict = db.execute(
                    "SELECT 1 FROM reservations WHERE car_id = ? AND status IN ('pending', 'approved') "
                    "AND start_date < ? AND end_date > ? LIMIT 1",
                    (car_id, end.isoformat(), start.isoformat()),
                ).fetchone()
                if conflict:
                    self.send_json(409, {"error": "Une demande ou une réservation validée existe déjà pour cette voiture à ces dates."})
                    return
                cursor = db.execute(
                    "INSERT INTO reservations(client_id, car_id, start_date, end_date, days, total_price, status, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)",
                    (client["id"], car_id, start.isoformat(), end.isoformat(), days, days * car["daily_price"], now),
                )
                reservation_id = cursor.lastrowid
        except sqlite3.Error:
            self.send_json(503, {"error": "Enregistrement de la réservation momentanément indisponible."})
            return
        self.send_json(201, {"ok": True, "reservation": {"id": reservation_id, "days": days, "total_price": days * car["daily_price"], "status": "pending"}})

    def client_reservations(self) -> None:
        client = self.session_client()
        if client is None:
            self.send_json(401, {"error": "Connectez-vous à votre compte client."})
            return
        with connect_db() as db:
            rows = db.execute(
                "SELECT reservations.id, cars.name AS car, reservations.start_date, reservations.end_date, "
                "reservations.days, reservations.total_price, reservations.status, reservations.cancelled_by_client "
                "FROM reservations JOIN cars ON cars.id = reservations.car_id "
                "WHERE reservations.client_id = ? ORDER BY reservations.created_at DESC",
                (client["id"],),
            ).fetchall()
        self.send_json(200, {"reservations": [dict(row) for row in rows]})

    def client_notifications(self) -> None:
        client = self.session_client()
        if client is None:
            self.send_json(401, {"error": "Connectez-vous à votre compte client."})
            return
        with connect_db() as db:
            rows = db.execute(
                "SELECT id, reservation_id, title, message, created_at, read_at FROM notifications "
                "WHERE client_id = ? ORDER BY created_at DESC, id DESC LIMIT 50",
                (client["id"],),
            ).fetchall()
            unread = db.execute(
                "SELECT COUNT(*) FROM notifications WHERE client_id = ? AND read_at IS NULL",
                (client["id"],),
            ).fetchone()[0]
        self.send_json(200, {"notifications": [dict(row) for row in rows], "unread_count": unread})

    def mark_client_notifications_read(self) -> None:
        client = self.session_client()
        if client is None:
            self.send_json(401, {"error": "Connectez-vous à votre compte client."})
            return
        with connect_db() as db:
            db.execute(
                "UPDATE notifications SET read_at = ? WHERE client_id = ? AND read_at IS NULL",
                (int(time.time()), client["id"]),
            )
        self.send_json(200, {"ok": True})

    def download_reservation_voucher(self, reservation_id: int) -> None:
        client = self.session_client()
        if client is None:
            self.send_json(401, {"error": "Connectez-vous à votre compte client."})
            return
        try:
            with connect_db() as db:
                reservation = db.execute(
                    "SELECT reservations.id, clients.name AS client_name, clients.email AS client_email, "
                    "cars.name AS car, reservations.start_date, reservations.end_date, reservations.days, "
                    "reservations.total_price, reservations.status FROM reservations "
                    "JOIN clients ON clients.id = reservations.client_id "
                    "JOIN cars ON cars.id = reservations.car_id "
                    "WHERE reservations.id = ? AND reservations.client_id = ?",
                    (reservation_id, client["id"]),
                ).fetchone()
        except sqlite3.Error:
            self.send_json(503, {"error": "Impossible de lire la réservation. Réessayez dans quelques instants."})
            return
        if reservation is None:
            self.send_json(404, {"error": "Réservation introuvable."})
            return
        if reservation["status"] != "approved":
            self.send_json(409, {"error": "Le bon sera disponible après validation de la réservation."})
            return
        try:
            pdf = reservation_voucher_pdf(reservation)
        except (KeyError, TypeError, ValueError, UnicodeError) as error:
            print(f"Voucher generation failed for reservation {reservation_id}: {error}")
            self.send_json(500, {"error": "Le bon de réservation n’a pas pu être généré."})
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/pdf")
        self.send_header("Content-Disposition", f"attachment; filename=CarRent-reservation-{reservation_id}.pdf")
        self.send_header("Content-Length", str(len(pdf)))
        self.end_headers()
        self.wfile.write(pdf)

    def admin_dashboard(self) -> None:
        admin = self.session_admin()
        if admin is None:
            self.send_json(401, {"error": "Accès Admin requis."})
            return
        month_keys: list[str] = []
        today = date.today()
        current_index = today.year * 12 + today.month - 1
        for offset in reversed(range(6)):
            year, month_zero = divmod(current_index - offset, 12)
            month_keys.append(f"{year:04d}-{month_zero + 1:02d}")
        placeholders = ",".join("?" for _ in month_keys)
        with connect_db() as db:
            total_reservations = db.execute("SELECT COUNT(*) FROM reservations").fetchone()[0]
            pending = db.execute("SELECT COUNT(*) FROM reservations WHERE status = 'pending'").fetchone()[0]
            approved = db.execute("SELECT COUNT(*) FROM reservations WHERE status = 'approved'").fetchone()[0]
            cars_count = db.execute("SELECT COUNT(*) FROM cars WHERE is_active = 1").fetchone()[0]
            clients_count = db.execute("SELECT COUNT(*) FROM clients").fetchone()[0]
            rows = db.execute(
                "SELECT reservations.id, clients.name AS client_name, clients.email AS client_email, "
                "cars.name AS car_name, reservations.start_date, reservations.end_date, reservations.days, "
                "reservations.total_price, reservations.status, reservations.cancelled_by_client, reservations.created_at "
                "FROM reservations JOIN clients ON clients.id = reservations.client_id "
                "JOIN cars ON cars.id = reservations.car_id ORDER BY reservations.created_at DESC LIMIT 200"
            ).fetchall()
            graph_rows = db.execute(
                "SELECT strftime('%Y-%m', created_at, 'unixepoch', 'localtime') AS month, COUNT(*) AS total "
                f"FROM reservations WHERE strftime('%Y-%m', created_at, 'unixepoch', 'localtime') IN ({placeholders}) "
                "GROUP BY month",
                month_keys,
            ).fetchall()
        graph = {row["month"]: row["total"] for row in graph_rows}
        self.send_json(200, {
            "metrics": {"reservations": total_reservations, "pending": pending, "approved": approved, "cars": cars_count, "clients": clients_count},
            "chart": [{"month": key, "count": graph.get(key, 0)} for key in month_keys],
            "reservations_list": [dict(row) for row in rows],
        })

    def approve_reservation(self, reservation_id: int) -> None:
        if self.session_admin() is None:
            self.send_json(401, {"error": "Accès Admin requis."})
            return
        try:
            with connect_db() as db:
                reservation = db.execute("SELECT * FROM reservations WHERE id = ?", (reservation_id,)).fetchone()
                if reservation is None:
                    self.send_json(404, {"error": "Réservation introuvable."})
                    return
                if reservation["status"] != "pending":
                    self.send_json(409, {"error": "Cette réservation a déjà été traitée."})
                    return
                overlap = db.execute(
                    "SELECT 1 FROM reservations WHERE car_id = ? AND id <> ? AND status = 'approved' "
                    "AND start_date < ? AND end_date > ? LIMIT 1",
                    (reservation["car_id"], reservation_id, reservation["end_date"], reservation["start_date"]),
                ).fetchone()
                if overlap:
                    self.send_json(409, {"error": "La voiture est déjà validée pour des dates qui se chevauchent."})
                    return
                db.execute("UPDATE reservations SET status = 'approved' WHERE id = ?", (reservation_id,))
                car = db.execute("SELECT name FROM cars WHERE id = ?", (reservation["car_id"],)).fetchone()
                db.execute(
                    "INSERT INTO notifications(client_id, reservation_id, type, title, message, created_at) "
                    "VALUES (?, ?, 'reservation_approved', ?, ?, ?)",
                    (
                        reservation["client_id"], reservation_id, "Réservation validée",
                        f"Votre réservation pour {car['name']} est validée. Retrait prévu le {reservation['start_date']}.",
                        int(time.time()),
                    ),
                )
        except sqlite3.Error:
            self.send_json(503, {"error": "Validation momentanément indisponible."})
            return
        self.send_json(200, {"ok": True})

    def decline_reservation(self, reservation_id: int) -> None:
        if self.session_admin() is None:
            self.send_json(401, {"error": "Accès Admin requis."})
            return
        try:
            with connect_db() as db:
                reservation = db.execute(
                    "SELECT reservations.*, cars.name AS car_name FROM reservations "
                    "JOIN cars ON cars.id = reservations.car_id WHERE reservations.id = ?",
                    (reservation_id,),
                ).fetchone()
                if reservation is None:
                    self.send_json(404, {"error": "Réservation introuvable."})
                    return
                if reservation["status"] != "pending":
                    self.send_json(409, {"error": "Seules les demandes en attente peuvent être refusées."})
                    return
                db.execute("UPDATE reservations SET status = 'declined', cancelled_by_client = 0 WHERE id = ?", (reservation_id,))
                db.execute(
                    "INSERT INTO notifications(client_id, reservation_id, type, title, message, created_at) "
                    "VALUES (?, ?, 'reservation_declined', ?, ?, ?)",
                    (
                        reservation["client_id"], reservation_id, "Réservation refusée",
                        f"Votre demande pour {reservation['car_name']} du {reservation['start_date']} au {reservation['end_date']} a été refusée par l’agence.",
                        int(time.time()),
                    ),
                )
        except sqlite3.Error:
            self.send_json(503, {"error": "Refus momentanément indisponible."})
            return
        self.send_json(200, {"ok": True})

    def logout_admin(self) -> None:
        admin = self.session_admin()
        if admin is not None:
            cookie = SimpleCookie()
            cookie.load(self.headers.get("Cookie", ""))
            morsel = cookie.get(COOKIE_NAME)
            if morsel:
                token = morsel.value.rpartition(".")[0]
                token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
                with connect_db() as db:
                    db.execute("DELETE FROM admin_sessions WHERE token_hash = ?", (token_hash,))
        secure = "; Secure" if COOKIE_SECURE else ""
        cleared = f"{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}"
        self.send_json(200, {"ok": True}, (("Set-Cookie", cleared),))

    def serve_static(self, url_path: str) -> None:
        decoded = unquote(url_path)
        if decoded in {"", "/"}:
            decoded = "/index.html"
        candidate = (ROOT / decoded.lstrip("/")).resolve()
        try:
            relative = candidate.relative_to(ROOT)
        except ValueError:
            self.send_error(404)
            return
        if (
            not candidate.is_file()
            or candidate.name == "server.py"
            or any(part.startswith(".") or part == "admin-data" for part in relative.parts)
        ):
            self.send_error(404)
            return
        body = candidate.read_bytes()
        mime = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
        if mime.startswith("text/") or mime in {"application/javascript", "application/json"}:
            mime += "; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Last-Modified", formatdate(candidate.stat().st_mtime, usegmt=True))
        self.end_headers()
        self.wfile.write(body)


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "create-admin":
        return create_admin_from_terminal()
    if len(sys.argv) == 3 and sys.argv[1] == "reset-admin-password":
        return reset_admin_password(sys.argv[2])
    connect_db().close()
    print(f"CarRent running at http://{HOST}:{PORT}")
    print("Admin accounts can only be created locally with: python server.py create-admin")
    if not os.environ.get("CARRENT_SESSION_SECRET"):
        print("Note: sessions will be invalidated when the server restarts.")
    server = ThreadingHTTPServer((HOST, PORT), CarRentHandler)
    if "--open" in sys.argv:
        import webbrowser

        webbrowser.open(f"http://{HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nCarRent server stopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
