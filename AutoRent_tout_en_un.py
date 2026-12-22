"""CarRent local web server with server-side administrator authentication."""

from __future__ import annotations

import base64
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
        relative_name = decoded.lstrip("/")
        body = EMBEDDED_FILES.get(relative_name)
        if body is None:
            candidate = (ROOT / relative_name).resolve()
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
        mime = mimetypes.guess_type(relative_name)[0] or "application/octet-stream"
        if mime.startswith("text/") or mime in {"application/javascript", "application/json"}:
            mime += "; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Last-Modified", formatdate(time.time(), usegmt=True))
        self.end_headers()
        self.wfile.write(body)

EMBEDDED_FILES = {
    'index.html': r'''
<!doctype html>

<html lang="fr">

<head>

  <meta charset="utf-8">

  <meta name="viewport" content="width=device-width, initial-scale=1">

  <meta name="theme-color" content="#0b1420">

  <meta name="description" content="CarRent — louez la voiture idéale, simplement et en toute confiance.">

  <title>CarRent — Votre route commence ici</title>

  <link rel="preconnect" href="https://fonts.googleapis.com">

  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>

  <link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Manrope:wght@400;500;600;700;800&display=swap" rel="stylesheet">

  <link rel="stylesheet" href="style.css">

</head>

<body>

  <header class="topbar">

    <a class="brand" href="#accueil" aria-label="CarRent, accueil">

      <img class="brand-logo" src="assets/carrent-logo.png" alt="CarRent">

    </a>

    <button class="menu-toggle" aria-label="Ouvrir le menu" aria-expanded="false">☰</button>

    <nav class="navigation" aria-label="Navigation principale">

      <a class="nav-link active" href="#accueil">Accueil</a>

      <a class="nav-link" href="#voitures">Voitures</a>

      <a class="nav-link" href="#apropos">À propos</a>

      <a class="nav-link" href="#contact">Contact</a>

    </nav>

    <div class="header-actions">

      <a class="button button-small button-blue" href="http://127.0.0.1:8000/connexion.html">Espace Client <span aria-hidden="true">↗</span></a>

      <a class="button button-small button-outline" href="http://127.0.0.1:8000/admin-login.html">Espace Admin</a>

    </div>

  </header>



  <main>

    <section class="hero" id="accueil">

      <div class="hero-photo" role="img" aria-label="Voiture élégante sur une route de montagne au coucher du soleil"></div>

      <div class="hero-shade"></div>

      <div class="hero-content">

        <p class="eyebrow"><span class="eyebrow-dot"></span> La liberté au bout de la route</p>

        <h1>Louez la voiture<br>de vos <span>rêves.</span></h1>

        <p class="hero-subtitle">Simple. Rapide. Sécurisé.</p>

        <p class="hero-copy">Le trajet parfait commence avec la bonne voiture. Choisissez la vôtre et prenez la route en toute sérénité.</p>

        <a class="button button-blue hero-cta" href="http://127.0.0.1:8000/connexion.html">Trouver ma voiture <span aria-hidden="true">→</span></a>

      </div>

      <div class="hero-note"><span><strong>Votre prochaine aventure</strong><small>commence ici</small></span></div>

      <div class="hero-count"><span>01</span><i></i><span>03</span></div>

    </section>



    <section class="welcome" aria-label="Choisissez votre espace">

      <div class="welcome-heading"><span class="section-kicker">BIENVENUE CHEZ CARRENT</span><h2>Comment souhaitez-vous continuer ?</h2><p>Choisissez votre espace pour accéder aux services CarRent.</p></div>

      <div class="space-grid">

        <article class="space-card client-card" id="espace-client">

          <span class="space-icon client-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><circle class="icon-cutout" cx="12" cy="9" r="3"/><path class="icon-cutout" d="M6.5 18c.7-2.6 2.5-4 5.5-4s4.8 1.4 5.5 4"/></svg></span>

          <div><span class="card-kicker">VOUS VOULEZ PARTIR ?</span><h3>Espace Client</h3><p>Découvrez nos voitures et réservez celle qui vous correspond.</p></div>

          <a href="http://127.0.0.1:8000/connexion.html" class="button button-blue card-button">Se connecter <span aria-hidden="true">→</span></a>

          <span class="card-number">01</span>

        </article>

        <article class="space-card admin-card" id="espace-admin">

          <span class="space-icon admin-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M12 2 20 5v6c0 5.2-3.5 9-8 11-4.5-2-8-5.8-8-11V5l8-3Z"/><path class="icon-cutout" d="m8.5 12 2.2 2.2 4.8-5"/></svg></span>

          <div><span class="card-kicker">ACCÈS RÉSERVÉ</span><h3>Espace Admin</h3><p>Gérez les véhicules, les réservations et votre activité.</p></div>

          <a class="button button-dark card-button" href="http://127.0.0.1:8000/admin-login.html">Accéder à l’espace <span aria-hidden="true">→</span></a>

          <span class="card-number">02</span>

        </article>

      </div>

    </section>



    <section class="cars-section" id="voitures">

      <div class="section-heading"><div><span class="section-kicker">UNE VOITURE POUR CHAQUE TRAJET</span><h2>Choisissez votre prochaine escapade.</h2></div><a class="fleet-link" href="http://127.0.0.1:8000/connexion.html">Voir le catalogue <span aria-hidden="true">→</span></a></div>

      <div class="car-preview-grid">

        <article class="car-preview"><div class="car-art"><img src="https://images.unsplash.com/photo-1549317661-bd32c8ce0db2?auto=format&amp;fit=crop&amp;w=1000&amp;q=85" alt="Voiture citadine sur une route" loading="lazy"><span class="fleet-tag">VILLE</span></div><div class="car-preview-info"><div><h3>Citadines</h3><p>Agiles et économiques pour vos déplacements en ville.</p></div><a class="fleet-arrow" href="http://127.0.0.1:8000/connexion.html" aria-label="Découvrir les citadines">↗</a></div></article>

        <article class="car-preview"><div class="car-art"><img src="https://images.unsplash.com/photo-1519641471654-76ce0107ad1b?auto=format&amp;fit=crop&amp;w=1000&amp;q=85" alt="SUV prêt pour un voyage" loading="lazy"><span class="fleet-tag">ÉVASION</span></div><div class="car-preview-info"><div><h3 SUV</h3><p>De l’espace et du confort pour prendre la route.</p></div><a class="fleet-arrow" href="http://127.0.0.1:8000/connexion.html" aria-label="Découvrir les SUV">↗</a></div></article>

        <article class="car-preview"><div class="car-art"><img src="https://images.unsplash.com/photo-1590362891991-f776e747a588?auto=format&amp;fit=crop&amp;w=1000&amp;q=85" alt="Berline moderne" loading="lazy"><span class="fleet-tag">CONFORT</span></div><div class="car-preview-info"><div><h3>Berlines</h3><p>Une conduite confortable pour vos longs trajets.</p></div><a class="fleet-arrow" href="http://127.0.0.1:8000/connexion.html" aria-label="Découvrir les berlines">↗</a></div></article>

      </div>

    </section>



    <section class="about-section" id="apropos"><div><span class="section-kicker">À PROPOS D’CARRENT</span><h2>La location, en toute simplicité.</h2><p>CarRent vous accompagne pour trouver le véhicule adapté à vos envies et réserver en toute sérénité.</p></div><a href="https://wa.me/212637512131?text=Bonjour%2C%20je%20souhaite%20avoir%20des%20informations%20sur%20la%20location%20d%E2%80%99une%20voiture%20chez%20CarRent." target="_blank" rel="noopener noreferrer" class="text-link">Nous contacter <span aria-hidden="true">↗</span></a></section>

  </main>

  <footer id="contact"><a class="brand footer-brand" href="#accueil" aria-label="CarRent, accueil"><img class="brand-logo" src="assets/carrent-logo.png" alt="CarRent"></a><p>La route vous appartient.</p><a href="https://wa.me/212637512131?text=Bonjour%2C%20je%20souhaite%20avoir%20des%20informations%20sur%20la%20location%20d%E2%80%99une%20voiture%20chez%20CarRent." target="_blank" rel="noopener noreferrer">WhatsApp : 06 37 51 21 31</a><small>© 2026 CarRent. Tous droits réservés.</small></footer>

  <div class="toast" role="status" aria-live="polite"></div>

  <script src="script.js"></script>

</body>

</html>

''',
    'client.html': r'''
<!doctype html>

<html lang="fr">

<head>

  <meta charset="utf-8">

  <meta name="viewport" content="width=device-width, initial-scale=1">

  <meta name="theme-color" content="#111a2b">

  <title>Tableau de bord Client — CarRent</title>

  <link rel="preconnect" href="https://fonts.googleapis.com">

  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>

  <link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Manrope:wght@400;500;600;700;800&display=swap" rel="stylesheet">

  <link rel="stylesheet" href="client.css">

</head>

<body>

  <aside class="sidebar">

    <a class="brand" href="index.html" aria-label="Retour à l’accueil CarRent"><img class="brand-logo" src="assets/carrent-logo.png" alt="CarRent"></a>

    <a class="back-home" href="index.html"><span aria-hidden="true">←</span> Retour à l’accueil</a>

    <div class="profile-mini"><div class="avatar" id="avatar">C</div><p>Bonjour,<br><strong id="sidebar-name">Client</strong></p></div>

    <nav class="side-nav" aria-label="Espace client">

      <button class="side-link active" data-section="dashboard"><span class="side-icon" aria-hidden="true">⌂</span><span>Tableau de bord</span></button>

      <button class="side-link" data-section="reservations"><span class="side-icon" aria-hidden="true">▤</span><span>Mes réservations</span></button>

      <button class="side-link" data-section="profile"><span class="side-icon" aria-hidden="true">♙</span><span>Mon profil</span></button>

      <button class="side-link logout" id="logout"><span class="side-icon" aria-hidden="true">⇥</span><span>Déconnexion</span></button>

    </nav>

    <div class="sidebar-bottom">La route vous appartient.<span>© 2026 CarRent</span></div>

  </aside>



  <main class="main-area">

    <header class="main-header"><div class="page-title"><span class="title-icon" aria-hidden="true">⌂</span><h1 id="page-title">Tableau de bord Client</h1></div><div class="notification-wrap"><button class="notification" aria-label="Notifications" title="Notifications" aria-expanded="false" aria-controls="notifications-panel"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M18 9a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M10 21h4"/></svg><i class="notification-dot hidden"></i></button><section id="notifications-panel" class="notifications-panel hidden" aria-label="Notifications"><h2>Notifications</h2><div id="notifications-list"><p class="notifications-empty">Chargement…</p></div></section></div></header>

    <section class="dashboard-view content-view" id="dashboard-view">

      <div class="welcome-banner"><div><h2>Bienvenue <span id="welcome-name">Client</span> ! <span class="wave">👋</span></h2><p>Découvrez nos meilleures voitures et réservez dès maintenant.</p></div></div>

      <div class="section-heading"><div><h2>Nos voitures populaires</h2><p>Choisissez la voiture qui vous correspond.</p></div><span class="catalogue-label"><i></i> Sélection CarRent</span></div>

      <div class="car-grid">

        <article class="car-card">

          <div class="car-image-wrap"><img src="https://images.unsplash.com/photo-1555215695-3004980ad54e?auto=format&fit=crop&w=900&q=85" alt="Berline BMW Série 3 blanche" class="car-image"><span class="car-category">BERLINE</span></div>

          <div class="car-info"><h3>BMW Série 3</h3><p class="price">À partir de <strong>800 MAD</strong><span>/jour</span></p><p class="rating"><span>★</span> 4.8 <small>(120 avis)</small></p><p class="car-description hidden">Berline élégante et agréable à conduire, avec un intérieur confortable et une tenue de route parfaite pour les trajets en ville comme sur autoroute.</p><div class="card-actions"><button class="details-button outline-button" data-car="BMW Série 3" aria-expanded="false">Voir détails</button><button class="details-button reserve-button" data-reserve="BMW Série 3" data-price="800">Réserver <span>→</span></button></div></div>

        </article>

        <article class="car-card">

          <div class="car-image-wrap"><img src="https://images.unsplash.com/photo-1618843479313-40f8afb4b4d8?auto=format&fit=crop&w=900&q=85" alt="Berline Mercedes Classe C rouge" class="car-image"><span class="car-category">CONFORT</span></div>

          <div class="car-info"><h3>Mercedes Classe C</h3><p class="price">À partir de <strong>900 MAD</strong><span>/jour</span></p><p class="rating"><span>★</span> 4.7 <small>(98 avis)</small></p><p class="car-description hidden">Une berline raffinée qui associe confort et élégance, idéale pour les déplacements professionnels et les longs trajets en famille.</p><div class="card-actions"><button class="details-button outline-button" data-car="Mercedes Classe C" aria-expanded="false">Voir détails</button><button class="details-button reserve-button" data-reserve="Mercedes Classe C" data-price="900">Réserver <span>→</span></button></div></div>

        </article>

        <article class="car-card">

          <div class="car-image-wrap"><img src="https://images.unsplash.com/photo-1603584173870-7f23fdae1b7a?auto=format&fit=crop&w=900&q=85" alt="Berline Audi A4 noire" class="car-image"><span class="car-category">ÉLÉGANCE</span></div>

          <div class="car-info"><h3>Audi A4</h3><p class="price">À partir de <strong>850 MAD</strong><span>/jour</span></p><p class="rating"><span>★</span> 4.6 <small>(75 avis)</small></p><p class="car-description hidden">Berline moderne au design sportif, offrant une conduite souple et un habitacle confortable pour profiter de chaque déplacement.</p><div class="card-actions"><button class="details-button outline-button" data-car="Audi A4" aria-expanded="false">Voir détails</button><button class="details-button reserve-button" data-reserve="Audi A4" data-price="850">Réserver <span>→</span></button></div></div>

        </article>

      </div>

      <p class="demo-caption">Véhicules et tarifs affichés à titre de démonstration.</p>

      <div class="catalogue-toggle-wrap"><button class="catalogue-toggle" id="catalogue-toggle" type="button" aria-expanded="false" aria-controls="catalogue-view">Afficher d’autres voitures <span aria-hidden="true">↓</span></button></div>

      <section class="catalogue-view hidden" id="catalogue-view" aria-label="Catalogue complet de démonstration">

        <div class="catalogue-heading"><div><span class="section-kicker">CATALOGUE CARRENT</span><h2>Toutes nos voitures</h2><p>Choisissez votre prochaine voiture parmi notre sélection.</p></div><span class="catalogue-count">6 modèles</span></div>

        <div class="car-grid catalogue-grid" id="catalogue-grid">

          <article class="car-card"><div class="car-image-wrap"><img src="https://images.unsplash.com/photo-1549317661-bd32c8ce0db2?auto=format&amp;fit=crop&amp;w=900&amp;q=85" alt="Renault Clio" class="car-image"><span class="car-category">CITADINE</span></div><div class="car-info"><h3>Renault Clio</h3><p class="price">À partir de <strong>450 MAD</strong><span>/jour</span></p><p class="rating"><span>★</span> 4.7 <small>(avis clients)</small></p><p class="car-description hidden">Citadine compacte et économique, facile à conduire et à garer pour tous vos déplacements en ville.</p><div class="card-actions"><button class="details-button outline-button" data-car="Renault Clio" aria-expanded="false">Voir détails</button><button class="details-button reserve-button" data-reserve="Renault Clio" data-price="450">Réserver <span>→</span></button></div></div></article>

          <article class="car-card"><div class="car-image-wrap"><img src="https://images.unsplash.com/photo-1519641471654-76ce0107ad1b?auto=format&amp;fit=crop&amp;w=900&amp;q=85" alt="Dacia Duster" class="car-image"><span class="car-category">SUV</span></div><div class="car-info"><h3>Dacia Duster</h3><p class="price">À partir de <strong>600 MAD</strong><span>/jour</span></p><p class="rating"><span>★</span> 4.7 <small>(avis clients)</small></p><p class="car-description hidden">SUV spacieux et polyvalent, confortable pour les sorties en famille et les trajets hors de la ville.</p><div class="card-actions"><button class="details-button outline-button" data-car="Dacia Duster" aria-expanded="false">Voir détails</button><button class="details-button reserve-button" data-reserve="Dacia Duster" data-price="600">Réserver <span>→</span></button></div></div></article>

          <article class="car-card"><div class="car-image-wrap"><img src="https://images.unsplash.com/photo-1494976388531-d1058494cdd8?auto=format&amp;fit=crop&amp;w=900&amp;q=85" alt="Peugeot 208" class="car-image"><span class="car-category">CITADINE</span></div><div class="car-info"><h3>Peugeot 208</h3><p class="price">À partir de <strong>480 MAD</strong><span>/jour</span></p><p class="rating"><span>★</span> 4.7 <small>(avis clients)</small></p><p class="car-description hidden">Voiture au style moderne et à l’intérieur pratique pour les trajets quotidiens.</p><div class="card-actions"><button class="details-button outline-button" data-car="Peugeot 208" aria-expanded="false">Voir détails</button><button class="details-button reserve-button" data-reserve="Peugeot 208" data-price="480">Réserver <span>→</span></button></div></div></article>

          <article class="car-card"><div class="car-image-wrap"><img src="https://images.unsplash.com/photo-1590362891991-f776e747a588?auto=format&amp;fit=crop&amp;w=900&amp;q=85" alt="Toyota Corolla" class="car-image"><span class="car-category">BERLINE</span></div><div class="car-info"><h3>Toyota Corolla</h3><p class="price">À partir de <strong>650 MAD</strong><span>/jour</span></p><p class="rating"><span>★</span> 4.7 <small>(avis clients)</small></p><p class="car-description hidden">Berline fiable et confortable, idéale pour parcourir de longues distances.</p><div class="card-actions"><button class="details-button outline-button" data-car="Toyota Corolla" aria-expanded="false">Voir détails</button><button class="details-button reserve-button" data-reserve="Toyota Corolla" data-price="650">Réserver <span>→</span></button></div></div></article>

          <article class="car-card"><div class="car-image-wrap"><img src="https://images.unsplash.com/photo-1606664515524-ed2f786a0bd6?auto=format&amp;fit=crop&amp;w=900&amp;q=85" alt="Hyundai Tucson" class="car-image"><span class="car-category">SUV</span></div><div class="car-info"><h3>Hyundai Tucson</h3><p class="price">À partir de <strong>750 MAD</strong><span>/jour</span></p><p class="rating"><span>★</span> 4.7 <small>(avis clients)</small></p><p class="car-description hidden">SUV généreux en espace et en confort pour voyager avec vos proches.</p><div class="card-actions"><button class="details-button outline-button" data-car="Hyundai Tucson" aria-expanded="false">Voir détails</button><button class="details-button reserve-button" data-reserve="Hyundai Tucson" data-price="750">Réserver <span>→</span></button></div></div></article>

          <article class="car-card"><div class="car-image-wrap"><img src="https://images.unsplash.com/photo-1503376780353-7e6692767b70?auto=format&amp;fit=crop&amp;w=900&amp;q=85" alt="Volkswagen Golf" class="car-image"><span class="car-category">CONFORT</span></div><div class="car-info"><h3>Volkswagen Golf</h3><p class="price">À partir de <strong>620 MAD</strong><span>/jour</span></p><p class="rating"><span>★</span> 4.7 <small>(avis clients)</small></p><p class="car-description hidden">Compacte polyvalente qui allie conduite agréable et confort.</p><div class="card-actions"><button class="details-button outline-button" data-car="Volkswagen Golf" aria-expanded="false">Voir détails</button><button class="details-button reserve-button" data-reserve="Volkswagen Golf" data-price="620">Réserver <span>→</span></button></div></div></article>

        </div>

      </section>

    </section>



    <section class="content-view secondary-view hidden" id="reservations-view"><div class="inner-heading"><span class="section-kicker">VOTRE ACTIVITÉ</span><h2>Mes réservations</h2><p>Retrouvez ici vos demandes et locations.</p></div><div class="empty-state" id="empty-reservations"><span class="empty-icon">▤</span><h3>Aucune réservation pour le moment</h3><p>Quand vous réserverez une voiture, ses informations apparaîtront ici.</p><button class="details-button compact" data-go="dashboard">Découvrir les voitures <span>→</span></button></div><div class="reservation-list" id="reservation-list"></div></section>



    <section class="content-view secondary-view hidden" id="profile-view"><div class="inner-heading"><span class="section-kicker">VOS INFORMATIONS</span><h2>Mon profil</h2><p>Les informations de votre compte client.</p></div><div class="profile-card"><div class="profile-card-avatar" id="profile-avatar">C</div><div class="profile-data"><div><span>Nom complet</span><strong id="profile-name">—</strong></div><div><span>Adresse e-mail</span><strong id="profile-email">—</strong></div></div><span class="demo-badge">Compte démo</span></div></section>

  </main>

  <dialog class="booking-dialog" id="booking-dialog"><form id="booking-form"><button class="dialog-close" type="button" aria-label="Fermer">×</button><span class="section-kicker">DEMANDE DE RÉSERVATION</span><h2>Réserver <span id="booking-car-name">une voiture</span></h2><p class="dialog-intro">Choisissez vos dates de location.</p><label for="booking-start">Date de prise en charge</label><input id="booking-start" name="start" type="date" required><label for="booking-end">Date de retour</label><input id="booking-end" name="end" type="date" required><p class="booking-price">Tarif indicatif : <strong id="booking-daily-price">—</strong> MAD / jour</p><p class="booking-error" id="booking-error" role="status"></p><button class="details-button reserve-button dialog-submit" type="submit">Confirmer la demande <span>→</span></button><small class="demo-caption">Prototype : la demande reste enregistrée dans cet onglet.</small></form></dialog>

  <div class="toast" role="status" aria-live="polite"></div>

  <script src="client.js"></script>

</body>

</html>

''',
    'admin.html': r'''
<!doctype html>

<html lang="fr">

<head>

  <meta charset="utf-8">

  <meta name="viewport" content="width=device-width, initial-scale=1">

  <meta name="theme-color" content="#111a27">

  <title>Tableau de bord Admin — CarRent</title>

  <link rel="preconnect" href="https://fonts.googleapis.com">

  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>

  <link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Manrope:wght@400;500;600;700;800&display=swap" rel="stylesheet">

  <link rel="stylesheet" href="admin.css">

</head>

<body class="dashboard-page">

  <aside class="admin-sidebar"><a class="brand" href="index.html"><img class="brand-logo" src="assets/carrent-logo.png" alt="CarRent"></a><a class="admin-home-link" href="index.html">← Retour à l’accueil</a><div class="admin-side-label">GESTION</div><div class="admin-side-active"><span>▦</span> Tableau de bord</div><div class="admin-side-caption">Espace réservé aux administrateurs</div></aside>

  <div class="dashboard-shell">

    <header class="dashboard-topbar"><div class="admin-page-name"><span class="top-icon">▦</span><span>Tableau de bord Admin</span></div><div class="topbar-right"><span class="admin-badge">ADMIN</span><span id="admin-name">Admin</span><button id="admin-logout" class="logout-button">Déconnexion <span aria-hidden="true">↗</span></button></div></header>

    <main class="admin-dashboard">

      <div class="dashboard-heading"><div><span class="kicker dark-kicker">VUE D’ENSEMBLE</span><h1>Bonjour, <span id="welcome-admin">Admin</span></h1><p>Voici l’activité de votre service de location.</p></div><div><button class="approve-button" id="add-car-button" type="button">＋ Ajouter voiture</button> <span class="dashboard-date" id="dashboard-date"></span></div></div>

      <section class="panel reservations-panel"><div class="panel-heading reservations-heading"><div><h2>Gestion des voitures</h2><p>Supprimez une voiture du catalogue.</p></div></div><div id="admin-car-list" class="admin-car-list"></div></section>

      <div class="metrics-grid" id="metrics-grid" aria-live="polite">

        <article class="metric-card"><span class="metric-icon blue-icon">▤</span><div><p>Total réservations</p><strong id="metric-reservations">—</strong><small id="metric-approved">— validées</small></div></article>

        <article class="metric-card"><span class="metric-icon amber-icon">◷</span><div><p>À valider</p><strong id="metric-pending">—</strong><small>Demandes en attente</small></div></article>

        <article class="metric-card"><span class="metric-icon purple-icon">🚘</span><div><p>Voitures au catalogue</p><strong id="metric-cars">—</strong><small>Dans le parc automobile</small></div></article>

        <article class="metric-card"><span class="metric-icon green-icon"><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="9" cy="8" r="3"/><path d="M3.5 19v-1.5A4.5 4.5 0 0 1 8 13h2a4.5 4.5 0 0 1 4.5 4.5V19z"/><path d="M16 5.3a3 3 0 0 1 0 5.8M17 13a4 4 0 0 1 3.5 4v2"/></svg></span><div><p>Comptes clients</p><strong id="metric-clients">—</strong><small>Clients inscrits</small></div></article>

      </div>

      <section class="panel chart-panel"><div class="panel-heading"><div><h2>Évolution des réservations</h2><p>Nombre de demandes sur les 6 derniers mois</p></div><span class="chart-legend"><i></i> Réservations</span></div><div class="chart-wrap"><canvas id="reservations-chart" role="img" aria-label="Graphique des réservations par mois"></canvas><p id="chart-empty" class="chart-empty hidden">Aucune réservation pour le moment.</p></div></section>

      <section class="panel reservations-panel"><div class="panel-heading reservations-heading"><div><h2>Réservations des clients</h2><p>Consultez les demandes et validez celles qui sont prêtes.</p></div><span class="table-count" id="reservation-count">0 demandes</span></div><div class="table-scroll"><table><thead><tr><th>CLIENT</th><th>VOITURE</th><th>DATES</th><th>TOTAL</th><th>STATUT</th><th>ACTION</th></tr></thead><tbody id="reservations-table"><tr><td colspan="6" class="table-loading">Chargement des réservations…</td></tr></tbody></table></div></section>

      <a class="home-link" href="index.html">← Retour à l’accueil</a>

    </main>

  </div>

  <div id="admin-page-message" class="page-message" role="status" aria-live="polite"></div>

  <dialog id="edit-car-dialog" class="edit-car-dialog"><form id="edit-car-form"><button class="dialog-close" id="edit-car-close" type="button" aria-label="Fermer">×</button><h2>Modifier la voiture</h2><label for="edit-car-price">Prix par jour (MAD)</label><input id="edit-car-price" type="number" min="1" max="100000" required><fieldset><legend>Photo de la voiture</legend><label class="image-choice"><input type="radio" name="image-source" value="keep" checked> Conserver la photo actuelle</label><label class="image-choice"><input type="radio" name="image-source" value="internet"> Utiliser une image depuis Internet</label><input id="edit-car-url" type="url" placeholder="https://... ou identifiant Unsplash" disabled><label class="image-choice"><input type="radio" name="image-source" value="upload"> Importer une image depuis mon PC</label><input id="edit-car-file" type="file" accept="image/jpeg,image/png,image/webp" disabled><small>Formats JPG, PNG ou WebP, maximum 10 Mo.</small></fieldset><p id="edit-car-error" role="status"></p><div class="edit-car-actions"><button type="button" class="outline-button" id="edit-car-cancel">Annuler</button><button type="submit" class="approve-button">Enregistrer</button></div></form></dialog>

  <script src="admin-dashboard.js"></script>

</body>

</html>

''',
    'admin-login.html': r'''
<!doctype html>

<html lang="fr">

<head>

  <meta charset="utf-8">

  <meta name="viewport" content="width=device-width, initial-scale=1">

  <meta name="theme-color" content="#111a27">

  <title>Connexion Admin — CarRent</title>

  <link rel="preconnect" href="https://fonts.googleapis.com">

  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>

  <link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Manrope:wght@400;500;600;700;800&display=swap" rel="stylesheet">

  <link rel="stylesheet" href="admin.css">

</head>

<body class="auth-page">

  <header class="admin-topbar"><a class="brand" href="index.html"><img class="brand-logo" src="assets/carrent-logo.png" alt="CarRent"></a><a class="back-home" href="index.html"><span aria-hidden="true">←</span> Retour à l’accueil</a></header>

  <main class="admin-auth-layout">

    <section class="admin-visual"><div class="admin-photo"></div><div class="admin-photo-shade"></div><div class="visual-copy"><span class="kicker"><i></i> ACCÈS SÉCURISÉ</span><h1>Espace<br>Administration.</h1><p>Connectez-vous pour gérer l’activité CarRent.</p></div><span class="visual-caption">Réservé aux administrateurs autorisés</span></section>

    <section class="auth-side"><div class="auth-card"><div class="shield-icon" aria-hidden="true">✓</div><span class="kicker dark-kicker">ESPACE ADMIN</span><h2>Connexion administrateur</h2><p class="intro">Entrez les identifiants de votre compte autorisé.</p><div id="admin-message" class="form-message" role="status" aria-live="polite"></div>

      <form id="admin-login-form" novalidate><label for="admin-email">Adresse e-mail</label><div class="input-wrap"><span aria-hidden="true">✉</span><input id="admin-email" name="email" type="email" placeholder="admin@exemple.com" autocomplete="username" required></div><label for="admin-password">Mot de passe</label><div class="input-wrap"><span aria-hidden="true">▣</span><input id="admin-password" name="password" type="password" placeholder="Votre mot de passe" autocomplete="current-password" required><button class="reveal-button" type="button" aria-label="Afficher le mot de passe">◉</button></div><button class="submit-button" type="submit">Se connecter <span aria-hidden="true">→</span></button></form>

      <div class="security-note"><span>●</span><div><strong>Accès contrôlé</strong><p>Les comptes sont créés uniquement par le responsable du serveur. L’inscription publique est désactivée.</p></div></div><p class="access-help">Besoin d’un compte ou de réinitialiser un mot de passe ? Contactez le responsable du serveur.</p>

    </div><footer class="auth-footer">© 2026 CarRent <span>•</span> Accès privé</footer></section>

  </main>

  <script src="admin-auth.js"></script>

</body>

</html>

''',
    'connexion.html': r'''
<!doctype html>

<html lang="fr">

<head>

  <meta charset="utf-8">

  <meta name="viewport" content="width=device-width, initial-scale=1">

  <meta name="theme-color" content="#101a28">

  <title>Espace Client — CarRent</title>

  <link rel="preconnect" href="https://fonts.googleapis.com">

  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>

  <link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Manrope:wght@400;500;600;700;800&display=swap" rel="stylesheet">

  <link rel="stylesheet" href="auth.css">

</head>

<body>

  <header class="auth-topbar">

    <a class="brand" href="index.html" aria-label="CarRent, accueil"><img class="brand-logo" src="assets/carrent-logo.png" alt="CarRent"></a>

    <a class="back-link" href="index.html"><span aria-hidden="true">←</span> Retour à l’accueil</a>

  </header>

  <main class="auth-layout">

    <section class="auth-visual" aria-label="Bienvenue chez CarRent">

      <div class="visual-photo"></div><div class="visual-shade"></div>

      <a class="back-mobile" href="index.html">← Accueil</a>

      <div class="visual-copy"><span class="visual-kicker"><i></i> ESPACE CLIENT</span><h1>La route vous<br>appartient.</h1><p>Connectez-vous pour préparer votre prochain trajet en toute simplicité.</p></div>

      <div class="visual-foot">Votre prochaine aventure commence ici.</div>

    </section>

    <section class="auth-side">

      <div class="auth-card">

        <div class="mini-brand">CARRENT</div>

        <div class="auth-heading"><span class="section-kicker">VOTRE ESPACE PERSONNEL</span><h2 id="form-title">Bon retour !</h2><p id="form-subtitle">Connectez-vous à votre compte pour continuer.</p></div>

        <div class="mode-tabs" id="mode-tabs" role="tablist" aria-label="Choisir une action"><button class="mode-tab selected" type="button" data-view="login" role="tab" aria-selected="true">Connexion</button><button class="mode-tab" type="button" data-view="register" role="tab" aria-selected="false">Créer un compte</button></div>

        <div class="demo-note"><span aria-hidden="true">ⓘ</span><span>Vos informations de compte et réservations sont enregistrées dans la base CarRent.</span></div>

        <div class="form-message" id="form-message" role="status" aria-live="polite"></div>



        <form id="login-form" class="auth-form" novalidate>

          <label for="login-email">Adresse e-mail</label>

          <div class="input-wrap"><span class="input-icon" aria-hidden="true">✉</span><input id="login-email" name="email" type="email" placeholder="exemple@email.com" autocomplete="email" required></div>

          <div class="label-row"><label for="login-password">Mot de passe</label><button class="text-button" type="button" data-view="forgot">Mot de passe oublié ?</button></div>

          <div class="input-wrap"><span class="input-icon" aria-hidden="true">▣</span><input id="login-password" name="password" type="password" placeholder="Entrez votre mot de passe" autocomplete="current-password" required><button class="show-password" type="button" aria-label="Afficher le mot de passe">◉</button></div>

          <button class="submit-button" type="submit">Se connecter <span aria-hidden="true">→</span></button>

          <p class="switch-copy">Vous n’avez pas encore de compte ? <button class="text-button strong" type="button" data-view="register">Créer un compte</button></p>

        </form>



        <form id="register-form" class="auth-form hidden" novalidate>

          <label for="register-name">Nom complet</label>

          <div class="input-wrap"><span class="input-icon" aria-hidden="true">♙</span><input id="register-name" name="name" type="text" placeholder="Votre nom complet" autocomplete="name" required></div>

          <label for="register-email">Adresse e-mail</label>

          <div class="input-wrap"><span class="input-icon" aria-hidden="true">✉</span><input id="register-email" name="email" type="email" placeholder="exemple@email.com" autocomplete="email" required></div>

          <label for="register-password">Mot de passe <span class="label-hint">8 caractères minimum</span></label>

          <div class="input-wrap"><span class="input-icon" aria-hidden="true">▣</span><input id="register-password" name="password" type="password" placeholder="Choisissez un mot de passe" autocomplete="new-password" required><button class="show-password" type="button" aria-label="Afficher le mot de passe">◉</button></div>

          <button class="submit-button" type="submit">Créer mon compte <span aria-hidden="true">→</span></button>

          <p class="switch-copy">Vous avez déjà un compte ? <button class="text-button strong" type="button" data-view="login">Se connecter</button></p>

        </form>



        <div id="forgot-form" class="auth-form hidden">

          <button class="inline-back" type="button" data-view="login">← Retour à la connexion</button>

          <div class="reset-help">Pour protéger votre compte, contactez le responsable CarRent afin de réinitialiser votre mot de passe. La récupération par e-mail sera ajoutée avec le service d’envoi.</div>

        </div>

        <div class="secure-note"><span aria-hidden="true">✓</span> Un espace pensé pour vos déplacements</div>

      </div>

      <footer class="auth-footer">© 2026 CarRent <span>•</span> La route vous appartient.</footer>

    </section>

  </main>

  <script src="auth.js"></script>

</body>

</html>

''',
    'style.css': r'''
:root{--ink:#101a28;--muted:#687587;--blue:#2478f4;--pale:#eef3f9;--line:#e5eaf0;--white:#fff;--font:'DM Sans',sans-serif;--display:'Manrope',sans-serif}*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:84px}body{margin:0;color:var(--ink);background:#f7f9fc;font-family:var(--font);-webkit-font-smoothing:antialiased}a{color:inherit;text-decoration:none}.topbar{height:76px;padding:0 7.1%;display:flex;align-items:center;justify-content:space-between;background:#111a27;position:relative;z-index:5;color:white}.brand{display:flex;align-items:center;gap:8px;font:800 21px var(--display);letter-spacing:-1px}.brand>span:last-child>span{color:#8aa5c3}.brand-mark{width:34px;height:26px;display:grid;place-items:center;color:#c8d8e8}.brand-mark svg{width:34px;fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}.navigation,.header-actions{display:flex;align-items:center;gap:28px}.nav-link{font-size:12px;color:#d3d8e0;transition:color .2s}.nav-link:hover,.nav-link.active{color:#fff}.header-actions{gap:9px}.button{border:0;border-radius:9px;display:inline-flex;align-items:center;justify-content:center;gap:12px;font:600 13px var(--font);cursor:pointer;transition:transform .2s,background .2s,box-shadow .2s}.button:hover{transform:translateY(-2px)}.button-small{padding:10px 14px;font-size:11px}.button-blue{color:white;background:var(--blue);box-shadow:0 7px 18px #2478f42e}.button-blue:hover{background:#1268e5;box-shadow:0 9px 20px #2478f44d}.button-outline{border:1px solid #ffffff69;color:white;background:#ffffff0b}.button-outline:hover{background:#ffffff19}.menu-toggle{display:none;color:white;background:transparent;border:0;font-size:24px}.hero{height:530px;position:relative;overflow:hidden;isolation:isolate;color:white;background:#16212e}.hero-photo{position:absolute;z-index:-2;inset:0;background-image:url('https://images.unsplash.com/photo-1503376780353-7e6692767b70?auto=format&fit=crop&w=2000&q=85');background-position:center 57%;background-size:cover;transform:scale(1.015)}.hero-shade{position:absolute;z-index:-1;inset:0;background:linear-gradient(90deg,rgba(7,14,23,.86) 0%,rgba(9,16,26,.70) 32%,rgba(9,16,26,.22) 66%,rgba(9,16,26,.04) 100%),linear-gradient(0deg,rgba(10,17,27,.50),transparent 36%)}.hero-content{position:relative;max-width:1200px;margin:auto;padding:81px 36px 0}.eyebrow,.section-kicker,.card-kicker{font-size:10px;font-weight:700;letter-spacing:1.7px}.eyebrow{color:#d5dfeb;display:flex;gap:9px;align-items:center;margin:0 0 17px}.eyebrow-dot{width:7px;height:7px;border-radius:50%;background:#59a0ff;box-shadow:0 0 12px #59a0ff}.hero h1{font:800 clamp(43px,5.2vw,65px)/1.08 var(--display);letter-spacing:-2.9px;margin:0;max-width:520px}.hero h1 span{color:#61a6ff}.hero-subtitle{font-size:20px;font-weight:500;margin:18px 0 10px}.hero-copy{font-size:13px;line-height:1.75;color:#d0d5dd;max-width:365px;margin:0 0 25px}.hero-cta{padding:13px 18px}.hero-note{position:absolute;right:8%;bottom:38px;display:flex;gap:11px;align-items:center;padding:11px 15px;border:1px solid #ffffff3d;border-radius:10px;background:#1019258c;backdrop-filter:blur(12px)}.note-icon{color:#79b3ff;font-size:22px}.hero-note strong,.hero-note small{display:block;font-size:11px}.hero-note small{color:#c1c9d4;margin-top:3px}.hero-count{position:absolute;bottom:47px;left:7.4%;display:flex;gap:10px;align-items:center;font-size:10px;color:#e5ebf4}.hero-count span:first-child{color:white}.hero-count i{height:1px;width:39px;background:#92a8bf}.welcome{position:relative;margin:0 auto;padding:59px 7.4% 72px;background:#f7f9fc}.welcome-heading{text-align:center;margin-bottom:27px}.section-kicker{color:#7590ac}.welcome h2,.section-heading h2,.about-section h2{font:700 26px/1.25 var(--display);letter-spacing:-.8px;margin:9px 0}.welcome-heading p{color:var(--muted);font-size:13px;margin:7px 0 0}.space-grid{max-width:940px;margin:0 auto;display:grid;grid-template-columns:1fr 1fr;gap:20px}.space-card{position:relative;min-height:220px;padding:26px 28px 22px;border:1px solid #e7ebf1;border-radius:15px;background:#fff;box-shadow:0 14px 34px #19283a0c;display:flex;flex-direction:column;align-items:flex-start;overflow:hidden}.space-card:after{content:"";position:absolute;right:-37px;top:-46px;width:132px;height:132px;border-radius:50%;background:#f4f7fb;z-index:0}.space-card>*{position:relative;z-index:1}.space-icon{width:38px;height:38px;display:grid;place-items:center;border-radius:12px;margin-bottom:13px}.space-icon svg{width:22px;height:22px;fill:currentColor;stroke:currentColor;stroke-width:1.7}.client-icon{background:#e9f2ff;color:#2478f4}.admin-icon{background:#edf1f5;color:#617286}.space-icon .icon-cutout{fill:none;stroke:white;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}.client-icon .icon-cutout{fill:white;stroke:white}.card-kicker{font-size:8px;color:#8492a3;letter-spacing:1.35px}.space-card h3{font:700 19px var(--display);margin:5px 0 5px;letter-spacing:-.4px}.space-card p{max-width:300px;color:#748092;font-size:12px;line-height:1.6;margin:0}.card-button{padding:11px 15px;margin-top:auto;font-size:11px}.button-dark{background:#132033;color:white}.button-dark:hover{background:#223653}.card-number{position:absolute!important;right:20px;bottom:20px;color:#dbe1e9;font:700 23px var(--display)}.cars-section{padding:66px 7.4% 75px;background:white}.section-heading{max-width:940px;margin:0 auto 23px;display:flex;justify-content:space-between;align-items:flex-end}.section-heading h2{font-size:25px;margin-bottom:0}.coming-soon{color:#818c9a;font-size:11px}.coming-soon span{color:#4289f4;margin-left:4px}.car-preview-grid{max-width:940px;margin:auto;display:grid;grid-template-columns:repeat(3,1fr);gap:17px}.car-preview{overflow:hidden;border:1px solid var(--line);border-radius:12px;background:#fff}.car-art{height:145px;padding:13px 15px;display:flex;flex-direction:column;justify-content:space-between;overflow:hidden}.car-art>span:first-child{font-size:8px;font-weight:700;letter-spacing:1.4px;color:#fff}.car-art-one{background:linear-gradient(140deg,#becbdd,#52657a)}.car-art-two{background:linear-gradient(140deg,#829db4,#1e334b)}.car-art-three{background:linear-gradient(140deg,#d1bea1,#776653)}.car-silhouette{align-self:center;font-size:62px;filter:drop-shadow(0 10px 8px #1115);line-height:1;transform:scaleX(1.25)}.car-preview-info{padding:13px 15px;display:flex;align-items:center;justify-content:space-between}.car-preview-info h3{font:700 14px var(--display);margin:0 0 4px}.car-preview-info p{font-size:10px;color:var(--muted);margin:0}.soon-tag{font-size:9px;color:#5b81b2;background:#eff5fc;border-radius:20px;padding:6px 9px}.about-section{max-width:940px;margin:0 auto;padding:55px 0 59px;display:flex;gap:20px;align-items:center}.about-star{font-size:37px;color:#3987f3}.about-section>div{flex:1}.about-section h2{font-size:22px}.about-section p{max-width:590px;font-size:12px;line-height:1.8;color:var(--muted);margin:8px 0 0}.text-link{white-space:nowrap;color:#2478f4;font-size:12px;font-weight:700}footer{padding:24px 7.4%;display:flex;align-items:center;gap:24px;background:#111a27;color:white}footer .brand{font-size:17px}footer .brand-mark{width:25px}footer p,footer>a:not(.brand){font-size:11px;color:#c3cad3}footer p{flex:1}footer small{font-size:10px;color:#8f9aa8}.toast{position:fixed;z-index:10;bottom:25px;left:50%;transform:translate(-50%,15px);padding:12px 17px;background:#111a27;color:#fff;border-radius:9px;font-size:12px;box-shadow:0 10px 30px #0003;opacity:0;pointer-events:none;transition:.25s}.toast.visible{opacity:1;transform:translate(-50%,0)}
@media(max-width:800px){.topbar{padding:0 5%;height:68px}.navigation{gap:16px}.nav-link{font-size:11px}.header-actions{gap:6px}.button-small{padding:9px 10px;font-size:10px}.hero{height:500px}.hero-content{padding-left:7%;padding-top:82px}.hero-photo{background-position:59% center}.hero-shade{background:linear-gradient(90deg,#09111de8,#09111db3 42%,#09111d12 100%),linear-gradient(0deg,#09111d55,transparent 50%)}.welcome,.cars-section{padding-left:5%;padding-right:5%}.about-section{margin-left:5%;margin-right:5%}.space-card{padding:22px}.space-card p{max-width:250px}}
@media(max-width:620px){.topbar{height:64px}.brand{font-size:19px}.menu-toggle{display:block;margin-left:auto;margin-right:13px}.navigation{display:none;position:absolute;top:64px;left:0;right:0;padding:18px 6%;background:#111a27;flex-direction:column;align-items:flex-start;gap:18px;border-top:1px solid #ffffff1a}.navigation.open{display:flex}.header-actions{gap:6px}.button-small{font-size:9px;padding:9px 8px}.header-actions .button-blue span{display:none}.hero{height:492px}.hero-photo{background-position:62% center}.hero-shade{background:linear-gradient(90deg,#08111dde,#08111da8 62%,#08111d46),linear-gradient(0deg,#08111d66,transparent 45%)}.hero-content{padding:76px 7% 0}.hero h1{font-size:47px;letter-spacing:-2px}.hero-subtitle{font-size:17px}.hero-copy{max-width:305px;font-size:12px}.hero-note{right:6%;bottom:22px}.hero-count{left:7%;bottom:36px}.welcome{padding-top:48px;padding-bottom:55px}.welcome h2,.section-heading h2{font-size:21px}.welcome-heading p{font-size:12px}.space-grid{grid-template-columns:1fr;gap:13px}.space-card{min-height:205px}.cars-section{padding-top:52px;padding-bottom:55px}.section-heading{align-items:flex-start;gap:12px;flex-direction:column}.car-preview-grid{grid-template-columns:1fr;gap:12px}.car-art{height:160px}.about-section{padding:45px 0;align-items:flex-start}.about-star{font-size:26px}.about-section h2{font-size:20px}.about-section p{font-size:11px}.text-link{display:none}footer{padding:22px 6%;gap:13px;flex-wrap:wrap}footer p{flex-basis:40%;font-size:10px}footer small{width:100%}}

/* Refined fleet preview */
.cars-section{padding:76px 7.4% 82px;background:#f2f5f9}.cars-section .section-heading,.cars-section .car-preview-grid{max-width:1200px}.cars-section .section-heading{align-items:end;margin-bottom:25px}.cars-section .section-heading h2{font-size:30px;letter-spacing:-1.2px}.fleet-link{display:inline-flex;align-items:center;gap:12px;color:#1d68ce;font-size:12px;font-weight:700}.fleet-link span{display:grid;place-items:center;width:30px;height:30px;border-radius:50%;background:#e2edfc;font-size:16px;transition:transform .2s}.fleet-link:hover span,.fleet-arrow:hover{transform:translate(2px,-2px)}.cars-section .car-preview-grid{gap:20px}.cars-section .car-preview{border:1px solid #e2e8f0;border-radius:15px;box-shadow:0 10px 28px #1b2b3e0a;transition:transform .22s,box-shadow .22s}.cars-section .car-preview:hover{transform:translateY(-4px);box-shadow:0 18px 36px #1b2b3e16}.cars-section .car-art{height:220px;position:relative;padding:0;display:block;background:#dce4ed}.cars-section .car-art:after{content:'';position:absolute;inset:35% 0 0;background:linear-gradient(0deg,#0a1729a8,transparent);pointer-events:none}.cars-section .car-art img{width:100%;height:100%;display:block;object-fit:cover;transition:transform .45s}.cars-section .car-preview:hover .car-art img{transform:scale(1.035)}.fleet-tag{position:absolute;z-index:1;left:16px;top:15px;padding:7px 10px;border:1px solid #ffffff70;border-radius:20px;background:#101b2a66;color:white;font-size:8px;font-weight:700;letter-spacing:1.2px;backdrop-filter:blur(8px)}.cars-section .car-preview-info{min-height:92px;padding:17px 18px;gap:12px}.cars-section .car-preview-info h3{font-size:16px;margin-bottom:6px}.cars-section .car-preview-info p{max-width:270px;font-size:11px;line-height:1.5}.fleet-arrow{flex:0 0 34px;width:34px;height:34px;display:grid;place-items:center;border:1px solid #dce6f2;border-radius:50%;color:#2676df;background:#f5f9ff;font-size:17px;transition:transform .2s,background .2s}.fleet-arrow:hover{background:#e9f2ff}@media(max-width:620px){.cars-section{padding:52px 6% 58px}.cars-section .section-heading h2{font-size:23px}.cars-section .car-art{height:190px}.cars-section .car-preview-grid{gap:14px}.cars-section .car-preview-info{min-height:82px}}


.brand-logo{display:block;width:130px;height:30px;object-fit:contain;object-position:left center}.footer-brand .brand-logo{width:130px;height:30px}@media(max-width:620px){.brand-logo{width:112px;height:28px}}

''',
    'client.css': r'''
:root{--navy:#111b2b;--navy2:#1d2b41;--ink:#162237;--muted:#778497;--blue:#1878f5;--line:#e6ebf2;--font:'DM Sans',sans-serif;--display:'Manrope',sans-serif}*{box-sizing:border-box}body{margin:0;min-height:100vh;background:#f6f8fc;color:var(--ink);font-family:var(--font);-webkit-font-smoothing:antialiased}.sidebar{position:fixed;z-index:3;inset:0 auto 0 0;width:220px;display:flex;flex-direction:column;padding:21px 13px 16px;background:linear-gradient(165deg,#111b2c,#1b2a42);color:#fff;box-shadow:3px 0 18px #1020380d}.brand{height:37px;display:flex;align-items:center;gap:7px;padding:0 8px;color:#fff;text-decoration:none;font:800 19px var(--display);letter-spacing:-.7px}.brand-mark{width:28px;height:23px;color:#e7edf5}.brand-mark svg{width:28px;fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}.back-home{display:flex;align-items:center;gap:8px;margin:13px 3px 13px;padding:9px 10px;border:1px solid #ffffff20;border-radius:7px;color:#e3eaf2;font-size:10px;text-decoration:none;transition:.2s}.back-home:hover{background:#ffffff12;border-color:#ffffff42}.back-home span{font-size:13px}.profile-mini{display:flex;flex-direction:column;align-items:center;padding:17px 0 21px;border-bottom:1px solid #ffffff19}.avatar{width:59px;height:59px;display:grid;place-items:center;border:3px solid #ffffff1c;border-radius:50%;background:linear-gradient(145deg,#f4f7fc,#cbd8e9);color:#3b628d;font:700 25px var(--display);box-shadow:0 6px 15px #07101b44}.profile-mini p{text-align:center;margin:9px 0 0;color:#d6dfea;font-size:11px;line-height:1.45}.profile-mini strong{font-size:12px;color:white}.side-nav{display:flex;flex-direction:column;gap:5px;padding-top:16px}.side-link{width:100%;min-height:37px;padding:0 10px;display:flex;align-items:center;gap:10px;border:0;border-radius:7px;background:transparent;color:#d4deeb;text-align:left;font:500 10px var(--font);cursor:pointer;transition:.2s}.side-link:hover{background:#ffffff12}.side-link.active{color:#fff;background:linear-gradient(100deg,#1885ff,#1765e9);box-shadow:0 5px 13px #0768ef35}.side-icon{width:16px;text-align:center;font-size:16px;line-height:1}.side-link.logout{margin-top:4px;color:#d5deea}.sidebar-bottom{margin-top:auto;padding:12px 9px 0;border-top:1px solid #ffffff17;color:#b3c0cf;font-size:9px}.sidebar-bottom span{display:block;margin-top:5px;color:#8392a6;font-size:8px}.main-area{min-height:100vh;margin-left:220px;padding:0 34px 50px}.main-header{height:66px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid #e8edf3}.page-title{display:flex;align-items:center;gap:12px}.title-icon{width:31px;height:31px;display:grid;place-items:center;border-radius:9px;background:#e9f1ff;color:#1476f5;font-size:21px;font-weight:700}.page-title h1{margin:0;font:750 17px var(--display);letter-spacing:-.45px}.notification{position:relative;width:35px;height:35px;border:0;border-radius:9px;background:transparent;color:#30415a;font-size:19px;cursor:pointer}.notification:hover{background:#eaf0f8}.notification i{position:absolute;top:8px;right:8px;width:6px;height:6px;border-radius:50%;background:#237cf4;border:1px solid #f6f8fc}.dashboard-view,.secondary-view{max-width:1060px;margin:0 auto}.welcome-banner{position:relative;overflow:hidden;margin:3px 0 25px;padding:18px 20px;border:1px solid #dce8fa;border-radius:10px;background:linear-gradient(105deg,#e6efff,#eaf2ff 68%,#dfebff)}.welcome-banner:after{content:"";position:absolute;right:32px;top:-54px;width:160px;height:160px;border:1px solid #b8d0f577;border-radius:50%;box-shadow:0 0 0 19px #bfd4f32a,0 0 0 41px #bfd4f318}.welcome-banner h2{position:relative;z-index:1;margin:0 0 5px;font:750 17px var(--display);letter-spacing:-.5px}.wave{font-size:15px}.welcome-banner p{position:relative;z-index:1;margin:0;color:#40536d;font-size:11px}.welcome-sparkle{position:absolute;z-index:1;right:65px;top:21px;color:#6c9de0;font-size:22px}.section-heading{display:flex;align-items:flex-end;justify-content:space-between;margin-bottom:14px}.section-heading h2,.inner-heading h2{margin:0;font:750 17px var(--display);letter-spacing:-.4px}.section-heading p{margin:4px 0 0;color:var(--muted);font-size:10px}.catalogue-label{display:flex;align-items:center;gap:6px;color:#74859a;font-size:9px}.catalogue-label i{width:6px;height:6px;border-radius:50%;background:#4caf84}.car-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:15px}.car-card{min-width:0;overflow:hidden;border:1px solid #e7ecf3;border-radius:11px;background:#fff;box-shadow:0 4px 14px #15243a08;transition:transform .2s,box-shadow .2s}.car-card:hover{transform:translateY(-3px);box-shadow:0 10px 25px #15243a12}.car-image-wrap{height:155px;position:relative;overflow:hidden;background:linear-gradient(145deg,#eff3f8,#dce4ed)}.car-image{width:100%;height:100%;display:block;object-fit:cover;transition:transform .35s}.car-card:hover .car-image{transform:scale(1.04)}.car-category{position:absolute;top:10px;left:10px;padding:5px 7px;border:1px solid #ffffff8a;border-radius:4px;background:#ffffffdc;color:#58687c;font-size:7px;font-weight:700;letter-spacing:.8px;backdrop-filter:blur(6px)}.car-info{padding:12px 12px 13px}.car-info h3{margin:0 0 6px;font:750 13px var(--display);letter-spacing:-.2px}.price{margin:0;color:#657286;font-size:9px}.price strong{color:#26364c;font-size:10px}.price span{margin-left:2px;color:#7e8a99}.rating{margin:9px 0 12px;color:#34455b;font-size:10px;font-weight:600}.rating>span{color:#f5a900;font-size:14px;vertical-align:-1px;margin-right:2px}.rating small{color:#8994a3;font-size:9px;font-weight:400}.details-button{width:100%;height:34px;display:flex;align-items:center;justify-content:center;gap:10px;border:0;border-radius:7px;background:#1479f6;color:white;font:600 10px var(--font);cursor:pointer;box-shadow:0 4px 10px #1479f624;transition:.2s}.details-button:hover{background:#0969e6}.details-button span{font-size:14px;line-height:1}.demo-caption{text-align:right;margin:11px 2px 0;color:#99a3b0;font-size:8px}.hidden{display:none!important}.secondary-view{padding-top:26px}.inner-heading{margin-bottom:21px}.section-kicker{color:#8395aa;font-size:8px;font-weight:700;letter-spacing:1.3px}.inner-heading h2{margin:7px 0 5px;font-size:22px}.inner-heading p{margin:0;color:var(--muted);font-size:11px}.empty-state{min-height:240px;padding:38px 20px;display:flex;flex-direction:column;align-items:center;justify-content:center;border:1px solid var(--line);border-radius:11px;background:#fff;text-align:center}.empty-icon{width:43px;height:43px;display:grid;place-items:center;border-radius:13px;background:#edf4ff;color:#3782ea;font-size:22px}.empty-state h3{margin:13px 0 5px;font:700 14px var(--display)}.empty-state p{margin:0 0 15px;color:var(--muted);font-size:10px}.details-button.compact{width:auto;padding:0 13px}.profile-card{max-width:600px;padding:24px;display:flex;align-items:center;gap:20px;border:1px solid var(--line);border-radius:11px;background:#fff}.profile-card-avatar{width:58px;height:58px;flex:0 0 58px;display:grid;place-items:center;border-radius:50%;background:#e9f1ff;color:#2d6cb8;font:700 22px var(--display)}.profile-data{flex:1;display:grid;gap:14px}.profile-data>div span,.profile-data>div strong{display:block}.profile-data>div span{margin-bottom:4px;color:#8793a3;font-size:9px}.profile-data>div strong{font-size:11px}.demo-badge{align-self:flex-start;padding:6px 9px;border-radius:20px;background:#f0f5fc;color:#627d9f;font-size:8px}.toast{position:fixed;z-index:10;right:22px;bottom:20px;padding:12px 16px;border-radius:8px;background:#17263b;color:white;font-size:11px;box-shadow:0 8px 25px #111b2b3d;opacity:0;transform:translateY(8px);pointer-events:none;transition:.2s}.toast.visible{opacity:1;transform:translateY(0)}
@media(max-width:950px){.sidebar{width:195px}.main-area{margin-left:195px;padding:0 24px 40px}.car-grid{gap:10px}.car-image-wrap{height:135px}.car-info{padding:11px 10px}.car-info h3{font-size:12px}}
@media(max-width:680px){.sidebar{width:66px;padding:14px 7px 11px;align-items:center}.brand{padding:0;justify-content:center;font-size:0}.brand-mark,.brand-mark svg{width:32px;height:24px}.back-home{width:43px;height:36px;justify-content:center;padding:0;font-size:0}.back-home span{font-size:17px}.profile-mini{width:100%;padding:15px 0}.avatar{width:42px;height:42px;font-size:18px}.profile-mini p{display:none}.side-nav{width:100%;align-items:center}.side-link{width:43px;height:40px;min-height:40px;padding:0;justify-content:center}.side-link>span:last-child{display:none}.side-icon{font-size:19px}.sidebar-bottom{width:100%;padding:10px 0 0;text-align:center;font-size:0}.sidebar-bottom:before{content:"✦";font-size:13px;color:#94accb}.sidebar-bottom span{display:none}.main-area{margin-left:66px;padding:0 16px 35px}.main-header{height:58px}.page-title{gap:8px}.title-icon{width:28px;height:28px}.page-title h1{font-size:13px}.welcome-banner{padding:16px;margin-bottom:22px}.welcome-banner h2{font-size:15px}.welcome-banner p{max-width:255px;font-size:10px;line-height:1.5}.welcome-banner:after{right:-60px}.welcome-sparkle{right:20px}.section-heading{align-items:flex-start;gap:10px;flex-direction:column}.catalogue-label{display:none}.car-grid{grid-template-columns:1fr;gap:12px}.car-card{display:grid;grid-template-columns:minmax(120px,42%) 1fr;min-height:152px}.car-image-wrap{height:100%;min-height:152px}.car-info{display:flex;flex-direction:column;align-items:flex-start;padding:13px 12px}.car-info h3{font-size:13px}.price{font-size:9px}.rating{margin:9px 0 auto}.details-button{height:31px}.demo-caption{text-align:left}.profile-card{padding:17px;gap:12px;flex-wrap:wrap}.profile-card-avatar{width:45px;height:45px;flex-basis:45px}.profile-data{min-width:calc(100% - 60px)}.demo-badge{margin-left:57px}.empty-state{min-height:220px;padding:25px 16px}}

.catalogue-toggle-wrap{display:flex;justify-content:center;margin:19px 0 10px}.catalogue-toggle{min-height:36px;display:inline-flex;align-items:center;justify-content:center;gap:10px;padding:0 15px;border:1px solid #cbdcf1;border-radius:7px;background:#fff;color:#176bd0;font:600 10px var(--font);cursor:pointer;transition:.2s}.catalogue-toggle:hover{border-color:#8cb4e8;background:#f0f6ff}.catalogue-toggle span{font-size:14px}.catalogue-view{scroll-margin-top:18px;margin:32px 0 0;padding-top:23px;border-top:1px solid #e4eaf2}.catalogue-heading{display:flex;align-items:flex-end;justify-content:space-between;margin-bottom:15px}.catalogue-heading h2{margin:6px 0 4px;font:750 18px var(--display)}.catalogue-heading p{margin:0;color:var(--muted);font-size:10px}.catalogue-count{padding:6px 9px;border-radius:18px;background:#edf4fe;color:#5d7ea6;font-size:9px}.catalogue-grid{row-gap:16px}
.reservation-status.status-pending{background:#fff4df;color:#a77a2d}.reservation-status.status-approved{background:#eaf7ef;color:#38825b}.reservation-status.status-declined{background:#fff0ef;color:#b34b44}

.card-actions{width:100%;display:grid;grid-template-columns:1fr 1fr;gap:7px;margin-top:1px}.card-actions .details-button{height:32px;padding:0 5px;gap:5px;white-space:nowrap;font-size:9px}.outline-button{border:1px solid #dce5f1;background:#fff;color:#37516f;box-shadow:none}.outline-button:hover{border-color:#98b9e7;background:#f3f7fd;color:#1c65bd}.reserve-button{background:#1479f6}.car-description{margin:-3px 0 10px;color:#66758a;font-size:9px;line-height:1.55}.booking-dialog{width:min(420px,calc(100% - 30px));padding:25px;border:1px solid #e3eaf3;border-radius:14px;background:#fff;color:var(--ink);box-shadow:0 24px 90px #101b2b44}.booking-dialog::backdrop{background:#0b1727a8;backdrop-filter:blur(3px)}.booking-dialog form{position:relative;display:flex;flex-direction:column}.dialog-close{position:absolute;top:-12px;right:-10px;width:30px;height:30px;border:0;border-radius:50%;background:#f0f3f7;color:#59677a;font-size:20px;cursor:pointer}.booking-dialog h2{margin:8px 0 3px;font:750 20px var(--display)}.dialog-intro{margin:0 0 17px;color:var(--muted);font-size:11px}.booking-dialog label{margin:10px 0 6px;font-size:10px;font-weight:700}.booking-dialog input{height:40px;padding:0 10px;border:1px solid #dfe6ef;border-radius:7px;color:#27364b;font:11px var(--font)}.booking-dialog input:focus{outline:2px solid #287cf244;border-color:#287cf2}.booking-price{margin:15px 0 5px;color:#69788c;font-size:10px}.booking-price strong{color:#172940}.booking-error{min-height:0;margin:0;color:#be413a;font-size:10px}.booking-error:not(:empty){margin:7px 0}.dialog-submit{margin-top:8px}.booking-dialog .demo-caption{margin-top:11px;text-align:center;font-size:8px;color:#929ead}.reservation-list{display:grid;gap:10px}.reservation-item{display:flex;align-items:center;justify-content:space-between;gap:15px;padding:16px 18px;border:1px solid var(--line);border-radius:10px;background:#fff}.reservation-item h3{margin:0 0 5px;font:700 12px var(--display)}.reservation-item p{margin:0;color:var(--muted);font-size:10px}.reservation-status{padding:6px 9px;border-radius:20px;background:#fff5e5;color:#99702e;font-size:9px;white-space:nowrap}

.reservation-item .details-button{padding:8px 10px;font-size:9px;white-space:nowrap}.reservation-item .details-button:disabled{opacity:.6}


.voucher-download{text-decoration:none;white-space:nowrap}.reservation-item{flex-wrap:wrap}


.voucher-block{display:grid;justify-items:start;gap:7px;max-width:270px}.voucher-download{text-decoration:none;white-space:nowrap}.voucher-instruction{color:var(--muted);font-size:9px;line-height:1.5}.reservation-item{flex-wrap:wrap}


.brand-logo{display:block;width:130px;height:30px;object-fit:contain;object-position:left center}


.brand-logo{display:block;width:130px;height:30px;object-fit:contain;object-position:left center}.notification-wrap{position:relative}.notification svg{width:19px;height:19px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}.notification-dot.hidden{display:none}.notifications-panel{position:absolute;z-index:8;top:43px;right:0;width:min(340px,calc(100vw - 30px));max-height:390px;overflow:auto;padding:15px;border:1px solid var(--line);border-radius:12px;background:white;box-shadow:0 16px 40px #17263b24}.notifications-panel h2{margin:0 0 10px;font:700 14px var(--display)}.notifications-empty{margin:0;padding:12px 4px;color:var(--muted);font-size:11px}.notification-item{padding:11px 9px;border-top:1px solid #edf0f4;border-radius:6px}.notification-item.unread{background:#f2f7ff}.notification-item strong{display:block;font-size:11px;color:var(--ink)}.notification-item p{margin:5px 0;color:#5e6d80;font-size:10px;line-height:1.5}.notification-item small{color:#8a97a7;font-size:9px}.notification[aria-expanded=true]{background:#eaf0f8}


.reservation-status.status-cancelled{background:#f0f2f5;color:#697789}

''',
    'admin.css': r'''
:root{--ink:#142136;--muted:#78869a;--navy:#111a27;--blue:#2479f3;--font:'DM Sans',sans-serif;--display:'Manrope',sans-serif}*{box-sizing:border-box}body{margin:0;color:var(--ink);font-family:var(--font);-webkit-font-smoothing:antialiased}a{text-decoration:none;color:inherit}.auth-page{min-height:100vh;background:#f5f7fa}.admin-topbar,.dashboard-topbar{height:70px;display:flex;align-items:center;justify-content:space-between;padding:0 6.5%;background:var(--navy);color:white}.brand{display:flex;align-items:center;gap:8px;color:white;font:800 20px var(--display);letter-spacing:-.8px}.brand>span:last-child>span{color:#93aac5}.brand-mark{color:#d8e5f2;font-size:20px}.back-home{font-size:11px;color:#d1dbe7}.back-home span{margin-right:5px}.back-home:hover,.home-link:hover{color:#76b1ff}.admin-auth-layout{min-height:calc(100vh - 70px);display:grid;grid-template-columns:minmax(330px,1fr) minmax(460px,1fr)}.admin-visual{position:relative;min-height:calc(100vh - 70px);overflow:hidden;display:flex;align-items:center;padding:8%;background:#17263a;color:#fff}.admin-photo,.admin-photo-shade{position:absolute;inset:0}.admin-photo{background:url('https://images.unsplash.com/photo-1503376780353-7e6692767b70?auto=format&fit=crop&w=1400&q=85') center/cover}.admin-photo-shade{background:linear-gradient(90deg,#09121ee8,#09121d8b 72%,#09121d40),linear-gradient(0deg,#09121d66,transparent 80%)}.visual-copy,.visual-caption{position:relative}.visual-copy{margin-top:-18px}.kicker{font-size:9px;font-weight:700;letter-spacing:1.7px;color:#e3edf7}.kicker i{display:inline-block;width:7px;height:7px;margin-right:7px;border-radius:50%;background:#6eaeff;box-shadow:0 0 11px #6eaeff}.visual-copy h1{font:800 clamp(36px,4vw,54px)/1.1 var(--display);letter-spacing:-2px;margin:18px 0 12px}.visual-copy p{font-size:12px;color:#d6e0eb}.visual-caption{position:absolute;bottom:25px;left:8%;font-size:9px;color:#d1dce8}.auth-side{display:flex;flex-direction:column;align-items:center;justify-content:center;padding:30px 30px 18px}.auth-card{width:min(100%,390px);padding:14px 0}.shield-icon{width:44px;height:44px;margin:0 auto 13px;display:grid;place-items:center;border-radius:14px;background:#eaf2ff;color:#287cf2;font-size:20px;font-weight:700}.dark-kicker{color:#8b9bb0}.auth-card>.kicker{text-align:center;display:block}.auth-card h2{text-align:center;margin:8px 0 6px;font:750 23px var(--display);letter-spacing:-.7px}.intro{text-align:center;margin:0 0 23px;color:#7a8797;font-size:11px}.auth-card form{display:flex;flex-direction:column}.auth-card label{margin:13px 0 7px;color:#344256;font-size:10px;font-weight:700}.input-wrap{height:43px;display:flex;align-items:center;gap:9px;padding:0 11px;border:1px solid #dfe5ed;border-radius:8px;background:#fff}.input-wrap:focus-within{border-color:#82b5fa;box-shadow:0 0 0 3px #2479f31b}.input-wrap>span{color:#92a0b0;font-size:13px}.input-wrap input{width:100%;height:100%;border:0;outline:0;background:transparent;color:#172337;font:11px var(--font)}.input-wrap input::placeholder{color:#a4afbc}.reveal-button{border:0;background:transparent;color:#8594a5;font-size:14px;cursor:pointer}.submit-button{height:44px;margin-top:22px;border:0;border-radius:8px;background:#2479f3;color:#fff;font:700 11px var(--font);cursor:pointer;box-shadow:0 7px 17px #2479f32b;transition:.2s}.submit-button:hover{background:#176be2;transform:translateY(-1px)}.submit-button:disabled{opacity:.72;cursor:wait}.submit-button span{padding-left:8px;font-size:14px}.security-note{display:flex;gap:10px;margin-top:22px;padding:12px;border:1px solid #e2eaf4;border-radius:8px;background:#f8fafd}.security-note>span{padding-top:2px;color:#48a47b;font-size:10px}.security-note strong{font-size:10px}.security-note p{margin:4px 0 0;color:#748298;font-size:9px;line-height:1.55}.access-help{text-align:center;margin:14px 0 0;color:#8792a0;font-size:9px;line-height:1.6}.form-message{display:none;padding:10px 11px;margin:-10px 0 13px;border-radius:7px;background:#fff0ef;color:#b3433c;font-size:10px;line-height:1.5}.form-message.visible{display:block}.auth-footer{margin-top:18px;color:#929cab;font-size:9px}.auth-footer span{padding:0 5px}.dashboard-page{min-height:100vh;background:#f5f7fb}.dashboard-topbar{height:66px}.topbar-right{display:flex;align-items:center;gap:15px;font-size:10px;color:#e0e6ed}.admin-badge{padding:6px 8px;border:1px solid #ffffff32;border-radius:5px;color:#b6cce4;font-size:8px;font-weight:700;letter-spacing:.7px}.logout-button{padding:8px 10px;border:1px solid #ffffff42;border-radius:6px;background:#ffffff08;color:#fff;font:600 9px var(--font);cursor:pointer}.logout-button:hover{background:#ffffff17}.admin-dashboard{max-width:1050px;margin:0 auto;padding:55px 30px}.dashboard-heading h1{margin:7px 0 5px;font:750 27px var(--display);letter-spacing:-1px}.dashboard-heading p{margin:0;color:#738196;font-size:11px}.dashboard-heading strong{color:#31425a}.admin-cards{display:grid;grid-template-columns:repeat(3,1fr);gap:15px;margin:27px 0}.admin-card{min-height:205px;padding:20px;border:1px solid #e4eaf1;border-radius:11px;background:white;box-shadow:0 5px 16px #18263a07}.admin-card-icon{width:35px;height:35px;margin-bottom:17px;display:grid;place-items:center;border-radius:10px;font-size:16px}.blue-icon{background:#eaf2ff;color:#317de2}.purple-icon{background:#f1ecff;color:#7d62ca}.green-icon{background:#eaf7f0;color:#45956c}.admin-card>.kicker{display:block;font-size:8px}.admin-card h2{margin:6px 0;font:700 14px var(--display)}.admin-card p{min-height:35px;margin:0;color:#778498;font-size:10px;line-height:1.6}.coming-soon{display:inline-block;margin-top:12px;padding:6px 8px;border-radius:20px;background:#f0f4f9;color:#72839a;font-size:8px}.home-link{color:#2875d7;font-size:10px;font-weight:600}.page-message{display:none}.admin-dashboard{min-height:calc(100vh - 66px);}.admin-dashboard .home-link{display:inline-block}.admin-dashboard .home-link:hover{text-decoration:underline}
@media(max-width:760px){.admin-auth-layout{grid-template-columns:.8fr 1.2fr}.admin-visual{padding:7%}.auth-side{padding:25px 22px}.admin-cards{grid-template-columns:1fr}.admin-card{min-height:170px}.dashboard-topbar,.admin-topbar{padding:0 5%}}
.admin-sidebar{position:fixed;inset:0 auto 0 0;width:218px;padding:20px 13px;display:flex;flex-direction:column;background:linear-gradient(165deg,#111b2c,#1b2a42);color:white}.admin-sidebar .brand{margin-bottom:13px}.admin-home-link{padding:9px 10px;border:1px solid #ffffff20;border-radius:7px;color:#e0e8f2;font-size:10px}.admin-home-link:hover{background:#ffffff10}.admin-side-label{margin:28px 10px 8px;color:#8496ab;font-size:8px;font-weight:700;letter-spacing:1.3px}.admin-side-active{padding:11px 10px;border-radius:7px;background:linear-gradient(100deg,#1885ff,#1765e9);color:white;font-size:10px}.admin-side-active span{margin-right:8px;font-size:14px}.admin-side-caption{margin:auto 9px 10px;color:#95a4b6;font-size:9px;line-height:1.5}.dashboard-shell{width:calc(100% - 218px);min-height:100vh;margin-left:218px}.dashboard-shell .dashboard-topbar{height:64px;padding:0 30px;border-bottom:1px solid #e6ebf1;background:#fff;color:#293b51}.admin-page-name{display:flex;align-items:center;gap:10px;font:700 13px var(--display)}.top-icon{width:29px;height:29px;display:grid;place-items:center;border-radius:8px;background:#eaf2ff;color:#2778df;font-size:16px}.dashboard-shell .topbar-right{color:#46566b}.dashboard-shell .admin-badge{border-color:#dce7f5;background:#f2f6fc;color:#53749f}.dashboard-shell .logout-button{border-color:#dbe2eb;background:white;color:#46566b}.dashboard-shell .logout-button:hover{background:#f3f6fa}.admin-dashboard{max-width:1190px;min-height:calc(100vh - 64px);padding:29px 30px 42px}.dashboard-heading{display:flex;align-items:flex-end;justify-content:space-between;margin-bottom:19px}.dashboard-heading h1{font-size:23px;margin-top:5px}.dashboard-heading p{font-size:10px}.dashboard-date{padding:7px 10px;border:1px solid #e6ebf2;border-radius:7px;background:white;color:#748297;font-size:9px}.metrics-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:14px}.metric-card{min-height:94px;display:flex;align-items:center;gap:12px;padding:14px;border:1px solid #e6ebf2;border-radius:10px;background:#fff;box-shadow:0 4px 14px #18263a05}.metric-icon{width:37px;height:37px;flex:0 0 37px;display:grid;place-items:center;border-radius:11px;font-size:16px}.blue-icon{background:#eaf2ff;color:#317de2}.amber-icon{background:#fff3db;color:#c28a20}.purple-icon{background:#f1ecff;color:#7d62ca}.green-icon{background:#eaf7f0;color:#45956c}.metric-card p{margin:0 0 3px;color:#78869a;font-size:9px}.metric-card strong{display:block;color:#1b2a40;font:750 22px var(--display);line-height:1.15}.metric-card small{display:block;margin-top:3px;color:#92a0af;font-size:8px}.panel{margin-bottom:13px;border:1px solid #e5eaf1;border-radius:10px;background:#fff;box-shadow:0 4px 15px #18263a05}.chart-panel{padding:17px 18px 9px}.panel-heading{display:flex;align-items:center;justify-content:space-between;gap:12px}.panel-heading h2{margin:0;font:700 13px var(--display)}.panel-heading p{margin:4px 0 0;color:#8995a4;font-size:9px}.chart-legend{display:flex;align-items:center;gap:6px;color:#748398;font-size:8px}.chart-legend i{width:7px;height:7px;border-radius:50%;background:#398cf7}.chart-wrap{position:relative;height:220px;margin-top:9px}.chart-wrap canvas{width:100%;display:block}.chart-empty{position:absolute;inset:0;display:grid;place-items:center;color:#a0aab7;font-size:10px;pointer-events:none}.reservations-panel{overflow:hidden}.reservations-heading{padding:16px 18px}.table-count{padding:6px 9px;border-radius:20px;background:#eff5fd;color:#6a82a2;font-size:8px;white-space:nowrap}.table-scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;text-align:left;white-space:nowrap}thead{background:#f8fafd}th{padding:10px 13px;color:#8793a3;font-size:8px;font-weight:700;letter-spacing:.55px}td{padding:12px 13px;border-top:1px solid #edf0f4;color:#45546a;font-size:9px}td strong,td small{display:block}td strong{color:#26364d;font-size:9px}td small{margin-top:3px;color:#8794a4;font-size:8px}.table-loading,.table-empty{height:70px;text-align:center;color:#8794a4}.status-pill{display:inline-block;padding:5px 8px;border-radius:20px;background:#fff4df;color:#a77a2d;font-size:8px}.status-approved{background:#eaf7ef;color:#38825b}.approve-button{padding:6px 10px;border:0;border-radius:6px;background:#1879f4;color:#fff;font:600 8px var(--font);cursor:pointer}.approve-button:hover{background:#0868e6}.approve-button:disabled{opacity:.6;cursor:wait}.muted-cell{color:#a2adba}.dashboard-shell>.admin-dashboard>.home-link{display:inline-block;margin-top:3px}.page-message{position:fixed;right:22px;bottom:20px;z-index:20;max-width:min(390px,calc(100vw - 30px));padding:11px 15px;border-radius:8px;background:#18324e;color:#fff;font-size:10px;box-shadow:0 9px 25px #152a4433;opacity:0;transform:translateY(8px);pointer-events:none;transition:.2s}.page-message.visible{display:block;opacity:1;transform:translateY(0)}.page-message.error{background:#9d3832}.hidden{display:none!important}
@media(max-width:1050px){.metrics-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.dashboard-shell .admin-dashboard{padding:25px 20px}.admin-sidebar{width:190px}.dashboard-shell{width:calc(100% - 190px);margin-left:190px}}
@media(max-width:650px){.admin-sidebar{width:58px;padding:13px 6px;align-items:center}.admin-sidebar .brand{font-size:0;padding:0}.admin-sidebar .brand-mark{font-size:22px}.admin-home-link{width:40px;height:35px;padding:8px 0;text-align:center;font-size:0}.admin-home-link:first-letter{font-size:15px}.admin-side-label,.admin-side-caption{display:none}.admin-side-active{width:40px;margin-top:15px;padding:10px 0;text-align:center;font-size:0}.admin-side-active span{margin:0;font-size:16px}.dashboard-shell{width:calc(100% - 58px);margin-left:58px}.dashboard-shell .dashboard-topbar{height:57px;padding:0 12px}.admin-page-name{font-size:10px;gap:6px}.top-icon{width:25px;height:25px}.dashboard-shell .topbar-right{gap:6px}.dashboard-shell .topbar-right>span:not(.admin-badge){display:none}.dashboard-shell .logout-button{padding:7px;font-size:8px}.dashboard-shell .admin-badge{font-size:7px}.dashboard-shell .admin-dashboard{padding:21px 12px 34px}.dashboard-heading{align-items:flex-start;gap:8px}.dashboard-heading h1{font-size:19px}.dashboard-heading p{max-width:220px;font-size:9px;line-height:1.5}.dashboard-date{font-size:8px;padding:6px}.metrics-grid{gap:8px}.metric-card{min-height:78px;gap:8px;padding:10px}.metric-icon{width:30px;height:30px;flex-basis:30px;font-size:13px}.metric-card p{font-size:8px}.metric-card strong{font-size:18px}.metric-card small{font-size:7px}.chart-panel{padding:13px 10px 7px}.chart-wrap{height:190px}.reservations-heading{padding:13px 11px}.panel-heading h2{font-size:11px}.panel-heading p{font-size:8px}th,td{padding:10px 9px;font-size:8px}.table-count{font-size:7px}.home-link{font-size:9px}}

.metric-icon svg{width:21px;height:21px;fill:none;stroke:currentColor;stroke-width:1.55;stroke-linecap:round;stroke-linejoin:round}


.brand-mark svg{display:block;width:27px;height:20px;fill:none;stroke:currentColor;stroke-width:1.6;stroke-linecap:round;stroke-linejoin:round}


.admin-car-list{padding:0 18px 12px}.admin-car-row{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:10px 0;border-top:1px solid #edf0f4;color:#45546a;font-size:10px}.delete-car-button{background:#b84942}.delete-car-button:hover{background:#9f3933}


.admin-car-actions{display:flex;gap:7px}.edit-car-button{background:#5879a3}.edit-car-button:hover{background:#42658f}


.edit-car-dialog{width:min(460px,calc(100% - 28px));padding:24px;border:1px solid #e3eaf3;border-radius:14px;background:#fff;color:#1b2a40;box-shadow:0 24px 90px #101b2b44}.edit-car-dialog::backdrop{background:#0b1727a8;backdrop-filter:blur(3px)}.edit-car-dialog form{position:relative;display:grid;gap:10px}.edit-car-dialog h2{margin:0 0 4px;font:700 19px var(--display)}.edit-car-dialog label,.edit-car-dialog legend{font-size:11px;font-weight:600}.edit-car-dialog input[type=number],.edit-car-dialog input[type=url],.edit-car-dialog input[type=file]{width:100%;padding:9px;border:1px solid #dfe6ef;border-radius:7px;font:11px var(--font)}.edit-car-dialog fieldset{display:grid;gap:9px;margin:4px 0;padding:12px;border:1px solid #e5eaf1;border-radius:8px}.edit-car-dialog .image-choice{display:flex;align-items:center;gap:8px}.edit-car-dialog small{color:#8794a4}.edit-car-dialog #edit-car-error{min-height:0;margin:0;color:#b84942;font-size:10px}.edit-car-dialog .edit-car-actions{display:flex;justify-content:flex-end;gap:8px}.edit-car-dialog .dialog-close{position:absolute;top:-14px;right:-10px;border:0;border-radius:50%;width:28px;height:28px;background:#f0f3f7;font-size:19px;cursor:pointer}


.brand-logo{display:block;width:130px;height:30px;object-fit:contain;object-position:left center}


.status-pill.status-declined{background:#fff0ef;color:#b34b44}.status-pill.status-cancelled{background:#f0f2f5;color:#697789}.reservation-actions{display:flex;gap:5px}.reservation-actions .approve-button{padding:6px 8px}.refuse-button{background:#bf514a}.refuse-button:hover{background:#a93e38}

''',
    'auth.css': r'''
:root{--ink:#111c2b;--muted:#778395;--line:#e3e8ef;--blue:#287cf2;--font:'DM Sans',sans-serif;--display:'Manrope',sans-serif}*{box-sizing:border-box}body{margin:0;min-height:100vh;background:#f5f7fa;color:var(--ink);font-family:var(--font);-webkit-font-smoothing:antialiased}a{color:inherit;text-decoration:none}.auth-topbar{height:70px;padding:0 6.5%;display:flex;align-items:center;justify-content:space-between;background:#111a27;color:white}.brand{display:flex;align-items:center;gap:8px;font:800 20px var(--display);letter-spacing:-.8px}.brand>span:last-child>span{color:#92a8c0}.brand-mark{width:34px;height:24px;color:#d8e5f2}.brand-mark svg{width:34px;fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}.back-link{font-size:12px;color:#c8d1dc}.back-link span{margin-right:5px}.auth-layout{min-height:calc(100vh - 70px);display:grid;grid-template-columns:minmax(340px,1fr) minmax(460px,1fr)}.auth-visual{position:relative;overflow:hidden;color:white;background:#101a26;min-height:calc(100vh - 70px);display:flex;align-items:flex-end;padding:8%}.visual-photo,.visual-shade{position:absolute;inset:0}.visual-photo{background:url('https://images.unsplash.com/photo-1503376780353-7e6692767b70?auto=format&fit=crop&w=1400&q=85') center/cover;transform:scale(1.02)}.visual-shade{background:linear-gradient(0deg,#08111de8 0%,#08111d8a 39%,#08111d12 100%),linear-gradient(90deg,#09111d50,#09111d08)}.visual-copy,.visual-foot,.back-mobile{position:relative}.visual-kicker{font-size:9px;letter-spacing:1.8px;font-weight:700;color:#e0e8f1}.visual-kicker i{display:inline-block;width:7px;height:7px;margin-right:7px;border-radius:50%;background:#65a7ff;box-shadow:0 0 12px #65a7ff}.visual-copy h1{font:800 clamp(38px,4vw,56px)/1.13 var(--display);letter-spacing:-2px;margin:18px 0 12px}.visual-copy p{max-width:350px;color:#d1d9e3;font-size:13px;line-height:1.8;margin:0}.visual-foot{position:absolute;bottom:30px;left:8%;font-size:11px;color:#d9e2ed}.visual-foot span{color:#71adff;margin-right:7px}.auth-side{display:flex;flex-direction:column;align-items:center;justify-content:center;padding:35px 30px 20px}.auth-card{width:min(100%,440px);padding:10px 0}.mini-brand{display:none}.auth-heading{text-align:center;margin-bottom:22px}.section-kicker{color:#8497ac;font-size:9px;font-weight:700;letter-spacing:1.5px}.auth-heading h2{font:750 27px var(--display);letter-spacing:-1px;margin:8px 0 5px}.auth-heading p{font-size:12px;color:#7c8999;margin:0}.mode-tabs{display:grid;grid-template-columns:1fr 1fr;padding:4px;background:#ebeff4;border-radius:9px;margin-bottom:16px}.mode-tab{border:0;border-radius:7px;padding:10px 5px;background:transparent;color:#778395;font:600 11px var(--font);cursor:pointer}.mode-tab.selected{background:white;color:#172337;box-shadow:0 2px 7px #13223812}.demo-note{display:flex;gap:8px;align-items:flex-start;padding:9px 11px;margin-bottom:16px;background:#f1f6fc;color:#65788f;border-radius:7px;font-size:10px;line-height:1.5}.demo-note>span:first-child{color:#3a83ec;font-weight:700}.auth-form{display:flex;flex-direction:column}.auth-form.hidden{display:none}.auth-form>label,.label-row>label{font-size:11px;font-weight:600;color:#303d4e;margin-bottom:7px}.auth-form>.input-wrap+label,.auth-form>.label-row{margin-top:13px}.label-row{display:flex;align-items:center;justify-content:space-between;margin-bottom:7px}.label-row>label{margin:0}.text-button{padding:0;border:0;background:transparent;color:#287cf2;font:600 10px var(--font);cursor:pointer}.text-button:hover,.back-link:hover,.inline-back:hover{color:#72adff}.input-wrap{height:43px;display:flex;align-items:center;gap:9px;padding:0 12px;border:1px solid #dfe5ed;border-radius:8px;background:#fff;transition:border .2s,box-shadow .2s}.input-wrap:focus-within{border-color:#80b2f8;box-shadow:0 0 0 3px #287cf21b}.input-icon{font-size:14px;color:#94a1b1}.input-wrap input{width:100%;height:100%;outline:0;border:0;background:transparent;color:#172337;font:12px var(--font)}.input-wrap input::placeholder{color:#a6afbc}.show-password{border:0;background:transparent;color:#8c9aaa;cursor:pointer;font-size:14px}.submit-button{height:44px;width:100%;margin-top:20px;padding:0 15px;display:flex;align-items:center;justify-content:center;gap:12px;border:0;border-radius:8px;background:#287cf2;color:white;font:700 12px var(--font);cursor:pointer;box-shadow:0 7px 17px #287cf22b;transition:background .2s,transform .2s}.submit-button:hover{background:#146bea;transform:translateY(-1px)}.switch-copy{text-align:center;font-size:10px;color:#7b8796;margin:15px 0 0}.strong{font-size:10px}.secure-note{padding-top:19px;margin-top:19px;border-top:1px solid #edf0f4;text-align:center;font-size:10px;color:#8591a0}.secure-note span{color:#39a77a;margin-right:5px}.auth-footer{margin-top:19px;color:#929cab;font-size:9px}.auth-footer span{margin:0 5px}.form-message{display:none;margin:0 0 12px;padding:10px 12px;border-radius:7px;font-size:11px;line-height:1.5}.form-message.show{display:block}.form-message.error{background:#fff0ef;color:#b4443d}.form-message.success{background:#edf9f2;color:#28784e}.label-hint{font-size:9px;font-weight:400;color:#909baa;margin-left:4px}.inline-back{align-self:flex-start;margin:0 0 17px;padding:0;border:0;background:transparent;color:#287cf2;font:600 10px var(--font);cursor:pointer}.reset-help{font-size:10px;line-height:1.6;color:#8490a0;margin:11px 0 0}.back-mobile{display:none}
@media(max-width:800px){.auth-layout{grid-template-columns:.8fr 1.2fr}.auth-visual{padding:7%}.visual-copy h1{font-size:42px}.auth-side{padding:28px 23px}.auth-card{max-width:400px}}
@media(max-width:620px){.auth-topbar{height:60px;padding:0 6%}.brand{font-size:18px}.back-link{font-size:10px}.auth-layout{min-height:calc(100vh - 60px);display:block}.auth-visual{min-height:150px;height:150px;padding:0;background:#101a26}.visual-photo{background-position:center 58%}.visual-shade{background:linear-gradient(90deg,#08111dc9,#08111d6b)}.visual-copy{align-self:center;margin-left:7%;padding-top:10px}.visual-kicker{font-size:8px}.visual-copy h1{font-size:27px;line-height:1.05;letter-spacing:-.7px;margin:7px 0 0}.visual-copy p,.visual-foot{display:none}.back-mobile{display:block;position:absolute;right:6%;top:17px;font-size:10px;color:white}.auth-side{min-height:calc(100vh - 210px);padding:26px 22px 18px}.auth-card{padding:0;max-width:420px}.auth-heading{margin-bottom:17px}.auth-heading h2{font-size:24px}.mode-tab{padding:9px 4px}.auth-footer{margin:14px 0 0}}

.brand-logo{display:block;width:130px;height:30px;object-fit:contain;object-position:left center}

''',
    'script.js': r'''
const menuButton = document.querySelector('.menu-toggle');
const navigation = document.querySelector('.navigation');
const toast = document.querySelector('.toast');
let toastTimer;

menuButton.addEventListener('click', () => {
  const open = navigation.classList.toggle('open');
  menuButton.setAttribute('aria-expanded', String(open));
  menuButton.setAttribute('aria-label', open ? 'Fermer le menu' : 'Ouvrir le menu');
});

navigation.querySelectorAll('a').forEach((link) => {
  link.addEventListener('click', () => {
    navigation.classList.remove('open');
    menuButton.setAttribute('aria-expanded', 'false');
  });
});

''',
    'client.js': r'''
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
''',
    'admin-dashboard.js': r'''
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
''',
    'admin-auth.js': r'''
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
''',
    'auth.js': r'''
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
''',
    'assets/carrent-logo.png': base64.b64decode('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'),
}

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
