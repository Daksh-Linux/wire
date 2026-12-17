#!/usr/bin/env python3
"""wire - self-hosted device-to-device transfer server (standard library only).

Multi-user: anyone who signs up gets their own account. Each account can
register multiple devices (PC, phone, etc). Sending a file or text to a
device stores it on this server; the receiving device picks it up next time
it's online. Text always goes through this relay. Files first try a direct
WebRTC connection between the two devices (fast, and skips the server
entirely when both are on the same network) - this server only relays the
brief offer/answer/ICE handshake for that (see SIGNALS below), never the
file bytes themselves. If a direct connection can't be made in time (different
networks, receiver not online right now, etc.) the file falls back to the
same store-and-forward relay as text.

Run:
    python server.py

Configure with environment variables:
    WIRE_PORT    port to listen on          (default: 8765)
    WIRE_HOST    bind address               (default: 127.0.0.1)

Storage layout (both next to this file):
    users.json          {username: {salt, hash}}
    users/<username>/    that user's own directory (devices/transfers live
                          here once we build them in later milestones)
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import socket
import sys
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote, quote

# The only non-stdlib dependency in this whole project - Web Push (notifying
# a device even when wire isn't open) needs real ECDH+AES-GCM encryption and
# VAPID JWT signing, which isn't something to hand-roll. Push is a soft
# feature though: if pywebpush isn't installed, or the VAPID key files below
# don't exist, notify_device() just quietly no-ops - everything else in wire
# works the same either way.
try:
    from pywebpush import webpush, WebPushException
except ImportError:
    webpush = None
    WebPushException = Exception

HERE = os.path.dirname(os.path.abspath(__file__))
USERS_ROOT = os.path.join(HERE, "users")
HOST = os.environ.get("WIRE_HOST", "127.0.0.1")
PORT = int(os.environ.get("WIRE_PORT", "8765"))

# --- push notifications -----------------------------------------------
VAPID_PRIVATE_KEY_FILE = os.path.join(HERE, "vapid_private_key.pem")
VAPID_PUBLIC_KEY_FILE = os.path.join(HERE, "vapid_public_key.txt")
VAPID_CLAIMS = {"sub": os.environ.get("WIRE_PUSH_CONTACT", "mailto:contact@example.invalid")}  # required by the VAPID spec - lets a push
                                                     # service contact the sender in case of abuse


def _load_vapid_public_key():
    try:
        with open(VAPID_PUBLIC_KEY_FILE, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return None


VAPID_PUBLIC_KEY = _load_vapid_public_key()
PUSH_AVAILABLE = bool(webpush and VAPID_PUBLIC_KEY and os.path.isfile(VAPID_PRIVATE_KEY_FILE))

# --- accounts ---------------------------------------------------------
USERS_FILE = os.path.join(HERE, "users.json")
USERS_LOCK = threading.Lock()

USERNAME_RE = re.compile(r"^[a-z0-9_-]{3,20}$")
RESERVED_USERNAMES = {"api", "login", "signup", "static", "index", "assets"}

SESSION_COOKIE = "wire_session"
SESSION_TTL = 60 * 60 * 24 * 30  # 30 days
PBKDF2_ITERATIONS = 200_000
MAX_BODY_SIZE = 2 * 1024 * 1024   # 2MB - plenty for any JSON API body (signup/login/devices/text)
MAX_FILE_SIZE = 100 * 1024 * 1024  # 100MB - separate, much larger cap for raw file uploads only
LOCKOUT_THRESHOLD = 8       # failed logins from one IP before it's locked out
LOCKOUT_SECONDS = 300
SIGNUP_MAX_PER_HOUR = 5     # signups from one IP per hour - this is an open-signup
                            # site with no email verification, so this is the main
                            # brake on someone scripting mass account creation

# Everything below is in-memory only: sessions and failed-login/signup counts
# all reset when the server restarts. That just means everyone has to log
# back in after a deploy - acceptable trade-off for staying dependency-free
# (no external session store), same call glyph made.
SESSIONS = {}
SESSIONS_LOCK = threading.Lock()
FAILED = {}
FAILED_LOCK = threading.Lock()
SIGNUPS = {}
SIGNUPS_LOCK = threading.Lock()


def valid_username(name):
    return bool(USERNAME_RE.match(name or "")) and name not in RESERVED_USERNAMES


def _hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return salt, digest


def load_users():
    if not os.path.exists(USERS_FILE):
        return {}
    with open(USERS_FILE, encoding="utf-8") as f:
        return json.load(f)


def save_users(users):
    # write-then-rename so a crash/kill mid-write can never truncate/corrupt the one file
    # that holds every account's credentials - os.replace is atomic on POSIX
    tmp = USERS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(users, f)
    os.replace(tmp, USERS_FILE)


def user_dir(username):
    return os.path.join(USERS_ROOT, username)


def create_user(username, password):
    """Returns False if the username is already taken."""
    salt, digest = _hash_password(password)
    with USERS_LOCK:
        users = load_users()
        if username in users:
            return False
        users[username] = {"salt": salt.hex(), "hash": digest.hex()}
        save_users(users)
    os.makedirs(user_dir(username), exist_ok=True)
    return True


def check_user_password(username, password):
    entry = load_users().get(username)
    if not entry:
        return False
    _, digest = _hash_password(password, bytes.fromhex(entry["salt"]))
    # compare_digest instead of == so a wrong guess can't be timed to leak how much of it matched
    return hmac.compare_digest(digest.hex(), entry["hash"])


def delete_user(username):
    """Remove Wire data and local sessions for this account."""
    with USERS_LOCK:
        users = load_users()
        users.pop(username, None)
        save_users(users)
    d = user_dir(username)
    if os.path.isdir(d):
        shutil.rmtree(d, ignore_errors=True)
    with SESSIONS_LOCK:
        for token in [t for t, s in SESSIONS.items() if s["user"] == username]:
            del SESSIONS[token]


def new_session(username):
    token = secrets.token_hex(32)
    with SESSIONS_LOCK:
        SESSIONS[token] = {"user": username, "expiry": time.time() + SESSION_TTL}
    return token


def session_user(token):
    if not token:
        return None
    with SESSIONS_LOCK:
        entry = SESSIONS.get(token)
        if not entry:
            return None
        if entry["expiry"] < time.time():
            del SESSIONS[token]
            return None
        return entry["user"]


def drop_session(token):
    with SESSIONS_LOCK:
        SESSIONS.pop(token, None)


def note_failure(ip):
    with FAILED_LOCK:
        count, _ = FAILED.get(ip, (0, 0))
        count += 1
        until = time.time() + LOCKOUT_SECONDS if count >= LOCKOUT_THRESHOLD else 0
        FAILED[ip] = (count, until)


def is_locked(ip):
    with FAILED_LOCK:
        count, until = FAILED.get(ip, (0, 0))
        if count >= LOCKOUT_THRESHOLD and time.time() < until:
            return True
        if until and time.time() >= until:
            FAILED.pop(ip, None)
        return False


def clear_failures(ip):
    with FAILED_LOCK:
        FAILED.pop(ip, None)


def is_signup_locked(ip):
    with SIGNUPS_LOCK:
        attempts = [t for t in SIGNUPS.get(ip, []) if time.time() - t < 3600]
        SIGNUPS[ip] = attempts
        return len(attempts) >= SIGNUP_MAX_PER_HOUR


def note_signup_attempt(ip):
    with SIGNUPS_LOCK:
        SIGNUPS.setdefault(ip, []).append(time.time())


# --- devices ------------------------------------------------------------
# One devices.json per user, right next to where their transfers.json will
# live later. Same "read the whole file, modify, write the whole file back"
# approach as users.json - fine at personal scale (a handful of devices per
# account), and simpler than any kind of per-record database.
DEVICES_LOCK = threading.Lock()
DEVICE_NAME_MAX = 60


def devices_file(username):
    return os.path.join(user_dir(username), "devices.json")


def load_devices(username):
    path = devices_file(username)
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def save_devices(username, devices):
    path = devices_file(username)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(devices, f)
    os.replace(tmp, path)


def add_device(username, name, kind):
    device = {
        "id": secrets.token_hex(16),
        "name": (name or "device").strip()[:DEVICE_NAME_MAX],
        "kind": kind if kind in ("desktop", "phone", "other") else "other",
        "created": int(time.time()),
        "last_seen": int(time.time()),
    }
    with DEVICES_LOCK:
        devices = load_devices(username)
        devices.append(device)
        save_devices(username, devices)
    return device


def rename_device(username, device_id, name):
    with DEVICES_LOCK:
        devices = load_devices(username)
        for d in devices:
            if d["id"] == device_id:
                d["name"] = (name or "device").strip()[:DEVICE_NAME_MAX]
                save_devices(username, devices)
                return d
    return None


def remove_device(username, device_id):
    with DEVICES_LOCK:
        devices = load_devices(username)
        remaining = [d for d in devices if d["id"] != device_id]
        if len(remaining) == len(devices):
            return False
        save_devices(username, remaining)
    return True


def touch_device(username, device_id):
    """Bumps last_seen for the device making the current request. Silently
    does nothing if the device id is missing/unknown - this is a best-effort
    freshness signal, not something worth erroring a request over."""
    if not device_id:
        return
    with DEVICES_LOCK:
        devices = load_devices(username)
        for d in devices:
            if d["id"] == device_id:
                d["last_seen"] = int(time.time())
                save_devices(username, devices)
                return


def find_device(username, device_id):
    for d in load_devices(username):
        if d["id"] == device_id:
            return d
    return None


def device_name(username, device_id):
    d = find_device(username, device_id)
    return d["name"] if d else "a device"


def set_push_subscription(username, device_id, subscription):
    """subscription is the raw object PushManager.subscribe() returns in the
    browser (endpoint + encryption keys), or None to unsubscribe. Returns
    False if the device doesn't exist."""
    with DEVICES_LOCK:
        devices = load_devices(username)
        for d in devices:
            if d["id"] == device_id:
                d["push_subscription"] = subscription
                save_devices(username, devices)
                return True
    return False


def notify_device(username, device_id, title, body):
    """Best-effort: silently does nothing if push isn't configured, the
    device has no subscription, or the push itself fails for a reason that
    doesn't need surfacing to the sender (their transfer already succeeded
    either way - a missed notification isn't worth failing the request over).
    A live tab still gets the transfer via the normal 2s poll regardless."""
    if not PUSH_AVAILABLE:
        return
    device = find_device(username, device_id)
    if not device or not device.get("push_subscription"):
        return
    try:
        webpush(
            subscription_info=device["push_subscription"],
            data=json.dumps({"title": title, "body": body}),
            vapid_private_key=VAPID_PRIVATE_KEY_FILE,
            vapid_claims=dict(VAPID_CLAIMS),
        )
    except WebPushException as err:
        status = getattr(err.response, "status_code", None)
        if status in (404, 410):
            # the push service says this subscription is gone for good
            # (browser data cleared, permission revoked, etc.) - drop it so
            # future sends don't keep retrying a dead endpoint
            set_push_subscription(username, device_id, None)
    except Exception:
        # a DNS hiccup, timeout, or anything else pywebpush doesn't wrap as
        # WebPushException - the transfer itself already succeeded and the
        # sender's response doesn't depend on this, so a delivery failure
        # here should never be able to take the request down with it
        pass


# --- transfers -----------------------------------------------------------
# One transfers.json per user - it holds transfers going *to* any of that
# user's devices (the sender might be a different device on the same
# account, but it's always the same account, so one file per user is
# enough - there's no cross-account transfer in this design).
TRANSFERS_LOCK = threading.Lock()
TRANSFER_TEXT_MAX = 10_000  # characters - generous for pasted text/links, not a file replacement
TRANSFER_MAX_AGE = 14 * 24 * 60 * 60       # 14 days - caps how long an abandoned device's
                                            # inbox can grow before it's swept away
TRANSFER_STORAGE_CAP = 500 * 1024 * 1024   # 500MB per user across all pending file transfers


def transfers_file(username):
    return os.path.join(user_dir(username), "transfers.json")


def load_transfers(username):
    path = transfers_file(username)
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def save_transfers(username, transfers):
    path = transfers_file(username)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(transfers, f)
    os.replace(tmp, path)


def add_text_transfer(username, from_device_id, to_device_id, text):
    transfer = {
        "id": secrets.token_hex(16),
        "from_device_id": from_device_id,
        "to_device_id": to_device_id,
        "type": "text",
        "text": text,
        "filename": None,
        "size": len(text.encode("utf-8")),
        "mime": None,
        "created": int(time.time()),
        "status": "pending",
    }
    with TRANSFERS_LOCK:
        transfers = load_transfers(username)
        transfers.append(transfer)
        save_transfers(username, transfers)
    return transfer


def add_file_transfer(username, from_device_id, to_device_id, filename, size, mime,
                       transfer_id=None, status="pending"):
    transfer = {
        "id": transfer_id or secrets.token_hex(16),
        "from_device_id": from_device_id,
        "to_device_id": to_device_id,
        "type": "file",
        "text": None,
        "filename": (filename or "file")[:255],
        "size": size,
        # for an in-progress upload this tracks how much has actually
        # landed on disk so far, purely for showing a progress bar on the
        # receiving end - it has no bearing on whether the file can be
        # downloaded, that's gated entirely by "status"
        "bytes_received": size if status == "pending" else 0,
        "mime": mime or "application/octet-stream",
        "created": int(time.time()),
        "status": status,
    }
    with TRANSFERS_LOCK:
        transfers = load_transfers(username)
        transfers.append(transfer)
        save_transfers(username, transfers)
    return transfer


def update_transfer_progress(username, transfer_id, bytes_received):
    with TRANSFERS_LOCK:
        transfers = load_transfers(username)
        for t in transfers:
            if t["id"] == transfer_id:
                t["bytes_received"] = bytes_received
                save_transfers(username, transfers)
                return


def finalize_file_transfer(username, transfer_id):
    """Flips a fully-written upload from 'uploading' to 'pending' - this is
    the single moment it becomes downloadable. _serve_download refuses
    anything that isn't 'pending', so this flag is the actual safety
    boundary, not just when the record was created."""
    with TRANSFERS_LOCK:
        transfers = load_transfers(username)
        for t in transfers:
            if t["id"] == transfer_id:
                t["status"] = "pending"
                t["bytes_received"] = t["size"]
                save_transfers(username, transfers)
                return t
    return None


def transfer_payload_path(username, transfer_id):
    return os.path.join(user_dir(username), "transfers", transfer_id, "payload")


def find_transfer(username, transfer_id):
    for t in load_transfers(username):
        if t["id"] == transfer_id:
            return t
    return None


def pending_transfers(username, device_id):
    # despite the name (kept for the API's sake), this includes
    # in-progress uploads too, so the receiving device can show a progress
    # bar for them - only "pending" ones are actually downloadable
    return [t for t in load_transfers(username)
            if t["to_device_id"] == device_id and t["status"] in ("uploading", "pending")]


def user_transfer_storage_used(username):
    return sum(t["size"] for t in load_transfers(username) if t["type"] == "file")


def purge_expired_transfers(username):
    """Removes any transfer older than TRANSFER_MAX_AGE, whether or not it was
    ever picked up. Nothing in this app ever marks a transfer 'delivered' -
    dismissing one removes it outright - so anything still sitting in
    transfers.json this old means the receiving device never came back for
    it. Called on server start and cheaply on every transfer-list poll, so
    a forgotten transfer can't grow the disk forever."""
    now = time.time()
    with TRANSFERS_LOCK:
        transfers = load_transfers(username)
        keep = [t for t in transfers if now - t["created"] <= TRANSFER_MAX_AGE]
        expired = [t for t in transfers if now - t["created"] > TRANSFER_MAX_AGE]
        if expired:
            save_transfers(username, keep)
    for t in expired:
        shutil.rmtree(os.path.join(user_dir(username), "transfers", t["id"]), ignore_errors=True)


def remove_transfer(username, transfer_id):
    with TRANSFERS_LOCK:
        transfers = load_transfers(username)
        remaining = [t for t in transfers if t["id"] != transfer_id]
        if len(remaining) == len(transfers):
            return False
        save_transfers(username, remaining)
    # harmless no-op for text transfers, which never had a payload dir to begin with
    shutil.rmtree(os.path.join(user_dir(username), "transfers", transfer_id), ignore_errors=True)
    return True


# --- webrtc signaling (P2P handshake relay) -------------------------------
# Purely in-memory, ephemeral mailboxes for passing WebRTC offers/answers/ICE
# candidates between two of a user's own devices, so a file transfer can try
# to go directly device-to-device before falling back to the relay transfer
# above. Like SESSIONS, this resets on restart - fine, since a lost signal
# just means that one P2P attempt falls back to the relay, nothing is lost.
SIGNALS = {}
SIGNALS_LOCK = threading.Lock()
SIGNAL_QUEUE_MAX = 100  # per (user, device) - caps a mailbox nobody's draining
SIGNAL_KINDS = {"offer", "answer", "candidate", "bye"}


def queue_signal(username, to_device_id, message):
    with SIGNALS_LOCK:
        key = (username, to_device_id)
        queue = SIGNALS.setdefault(key, [])
        queue.append(message)
        if len(queue) > SIGNAL_QUEUE_MAX:
            del queue[:len(queue) - SIGNAL_QUEUE_MAX]


def drain_signals(username, device_id):
    with SIGNALS_LOCK:
        return SIGNALS.pop((username, device_id), [])


# systemd reads a leading "<N>" on each stderr line as a syslog priority
# (SyslogLevelPrefix, on by default), and that prefix is the only reason these
# lines land in `journalctl -p err` rather than being filed as plain info.
# Skipped when not running under systemd so an interactive run stays readable.
LOG_ERR = 3
LOG_WARNING = 4
UNDER_JOURNALD = bool(os.environ.get("JOURNAL_STREAM"))


def log_line(priority, text):
    prefix = "<%d>" % priority if UNDER_JOURNALD else ""
    sys.stderr.write("%s%s\n" % (prefix, text))
    sys.stderr.flush()


class Handler(BaseHTTPRequestHandler):
    server_version = "wire/1.0"
    _error_logged = False

    def log_message(self, *args):
        pass  # keep the console quiet

    def log_request(self, code="-", size="-"):
        # Successful requests stay quiet; failures are the whole point of
        # keeping a journal. wire answers its own errors with _json(..., 4xx)
        # -> send_response(), so this - not log_error() - is where nearly
        # every real failure surfaces. 5xx is ours, 4xx is the caller's.
        if self._error_logged:
            return  # send_error() already logged this one
        try:
            code = int(code)
        except (TypeError, ValueError):
            return
        if code < 400:
            return
        log_line(LOG_ERR if code >= 500 else LOG_WARNING,
                 "%s %s -> %d" % (self.address_string(),
                                  getattr(self, "requestline", "?"), code))

    def log_error(self, fmt, *args):
        # Only the base class comes through here: malformed request lines,
        # unsupported methods, read timeouts - failures that happen before a
        # handler ever runs.
        log_line(LOG_ERR, "%s %s" % (self.address_string(), fmt % args))

    def send_error(self, code, message=None, explain=None):
        # send_error() logs once via log_error() and then again via
        # send_response() -> log_request(). Keep it to one line per failure.
        self._error_logged = True
        try:
            BaseHTTPRequestHandler.send_error(self, code, message, explain)
        finally:
            self._error_logged = False

    def _json(self, obj, code=200, headers=None):
        payload = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        for key, value in (headers or []):
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            return {}

    def _reject_oversized(self, limit=MAX_BODY_SIZE):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > limit:
            self._json({"error": "request too large"}, 413)
            return True
        return False

    def _redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.end_headers()

    def _session_token(self):
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        cookie = SimpleCookie()
        cookie.load(raw)
        morsel = cookie.get(SESSION_COOKIE)
        return morsel.value if morsel else None

    def _current_user(self):
        user = session_user(self._session_token())
        return user

    def _device_id(self):
        return self.headers.get("X-Device-Id")

    def _set_cookie_header(self, token):
        return ("Set-Cookie", "%s=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d" %
                (SESSION_COOKIE, token, SESSION_TTL))

    def _clear_cookie_header(self):
        return ("Set-Cookie", "%s=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0" % SESSION_COOKIE)

    def _auth_headers(self, username, token):
        headers = [self._set_cookie_header(token)]
        return headers

    def _logout_headers(self):
        headers = [self._clear_cookie_header()]
        return headers

    def _serve_index(self):
        path = os.path.join(HERE, "index.html")
        try:
            with open(path, "rb") as f:
                data = f.read()
            ctype = "text/html; charset=utf-8"
        except OSError:
            data = b"index.html was not found next to server.py"
            ctype = "text/plain; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")  # never cache HTML - always fetch fresh
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _serve_auth_page(self, filename, mode):
        # login.html renders both the login and signup forms; the __MODE__
        # marker tells its JS which copy/fields to show.
        path = os.path.join(HERE, filename)
        try:
            with open(path, encoding="utf-8") as f:
                html = f.read()
        except OSError:
            html = "<p>%s was not found next to server.py</p>" % filename
        html = html.replace("__MODE__", mode)
        data = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _serve_static(self, url_path):
        # map URL path to a file inside the app directory - strip leading slash and block traversal
        safe = url_path.lstrip("/").replace("..", "")
        full = os.path.join(HERE, safe)
        if not os.path.isfile(full):
            return self._json({"error": "not found"}, 404)
        ext = os.path.splitext(full)[1].lower()
        ctypes = {
            ".json": "application/json; charset=utf-8",
            ".js":   "text/javascript; charset=utf-8",
            ".html": "text/html; charset=utf-8",
            ".png":  "image/png",
            ".svg":  "image/svg+xml",
            ".ico":  "image/x-icon",
        }
        ctype = ctypes.get(ext, "application/octet-stream")
        with open(full, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_HEAD(self):
        if self.path.partition("?")[0] not in ('/', '/index.html', '/login'):
            self.send_error(501, "HEAD is supported on entry routes only")
            return
        self.do_GET()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        user = self._current_user()

        if path == "/login":
            if user:
                return self._redirect("/")
            return self._serve_auth_page("login.html", "login")
        if path == "/signup":
            if user:
                return self._redirect("/")
            return self._serve_auth_page("login.html", "signup")
        if path == "/manifest.json" or path.startswith("/icons/"):
            # public on purpose - the PWA manifest/icons have to load on /login too,
            # before anyone has a session
            return self._serve_static(path)
        if path in ("/", "/index.html"):
            if not user:
                return self._redirect("/login")
            return self._serve_index()
        if not user:
            return self._json({"error": "unauthorized"}, 401)
        touch_device(user, self._device_id())
        if path == "/api/me":
            return self._json({"username": user})
        if path == "/api/devices":
            return self._json(load_devices(user))
        if path == "/api/push/vapid-public-key":
            return self._json({"key": VAPID_PUBLIC_KEY, "available": PUSH_AVAILABLE})
        if path == "/api/transfers":
            qs = parse_qs(parsed.query)
            device_id = (qs.get("device_id") or [None])[0]
            if not device_id:
                return self._json({"error": "device_id required"}, 400)
            purge_expired_transfers(user)
            return self._json(pending_transfers(user, device_id))
        if path == "/api/signal":
            qs = parse_qs(parsed.query)
            device_id = (qs.get("device_id") or [None])[0]
            if not device_id:
                return self._json({"error": "device_id required"}, 400)
            return self._json(drain_signals(user, device_id))
        match = re.match(r"^/api/transfers/([0-9a-f]+)/download$", path)
        if match:
            return self._serve_download(user, match.group(1))
        # fall back to serving static files (manifest, sw.js, icons, etc.)
        self._serve_static(path)

    def _serve_download(self, user, transfer_id):
        transfer = find_transfer(user, transfer_id)
        if not transfer or transfer["type"] != "file":
            return self._json({"error": "not found"}, 404)
        if transfer["status"] != "pending":
            # this is the actual safety boundary against downloading a
            # still-uploading file - the record being visible at all (for
            # progress display) is no longer enough on its own to allow this
            return self._json({"error": "still uploading"}, 425)
        path = transfer_payload_path(user, transfer_id)
        if not os.path.isfile(path):
            return self._json({"error": "not found"}, 404)
        # RFC 5987 encoding so a non-ASCII filename (e.g. "café.jpg") survives the header
        disposition = "attachment; filename*=UTF-8''" + quote(transfer["filename"])
        self.send_response(200)
        self.send_header("Content-Type", transfer["mime"])
        self.send_header("Content-Length", str(os.path.getsize(path)))
        self.send_header("Content-Disposition", disposition)
        self.end_headers()
        with open(path, "rb") as f:
            shutil.copyfileobj(f, self.wfile)

    def _handle_file_upload(self, content_type):
        # Checked before reading any of the body, same reasoning as
        # _reject_oversized: refuse a too-big upload by its declared
        # Content-Length instead of reading gigabytes just to throw them away.
        if self._reject_oversized(MAX_FILE_SIZE):
            return
        user = self._current_user()
        if not user:
            return self._json({"error": "unauthorized"}, 401)
        to_device_id = self.headers.get("X-To-Device-Id")
        devices = load_devices(user)
        if not any(d["id"] == to_device_id for d in devices):
            return self._json({"error": "unknown device"}, 400)
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return self._json({"error": "empty file"}, 400)
        if user_transfer_storage_used(user) + length > TRANSFER_STORAGE_CAP:
            return self._json({"error": "storage limit reached - ask the recipient to "
                                         "download or dismiss some pending transfers"}, 413)
        # the filename travels as a header, and HTTP headers are ASCII-only, so
        # the browser encodeURIComponent()s it and we decode it back here
        filename = unquote(self.headers.get("X-Filename") or "file")

        # The record is created right away (status "uploading") so the
        # receiving device can show a live progress bar - but that's ALL
        # visibility buys it. _serve_download refuses anything that isn't
        # "pending" (see the check there), so there's no way to actually
        # download a partial file no matter what a client tries - the
        # in-progress record is purely a progress signal, not permission to
        # download. finalize_file_transfer() is the only thing that ever
        # flips it to "pending", and that only happens after every byte is
        # confirmed written below.
        transfer = add_file_transfer(user, self._device_id(), to_device_id, filename, length,
                                      content_type, status="uploading")
        payload_path = transfer_payload_path(user, transfer["id"])
        os.makedirs(os.path.dirname(payload_path), exist_ok=True)
        remaining = length
        received = 0
        last_update = time.monotonic()
        try:
            with open(payload_path, "wb") as f:
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    f.write(chunk)
                    remaining -= len(chunk)
                    received += len(chunk)
                    now = time.monotonic()
                    if now - last_update >= 0.5:  # throttle - don't rewrite transfers.json on every 64KB chunk
                        update_transfer_progress(user, transfer["id"], received)
                        last_update = now
        except Exception:
            # A real connection reset/timeout raises here instead of read()
            # gracefully returning b"" - over the internet (not a fast local
            # LAN) that's the far more likely way a large upload dies
            # partway through. Treat it exactly like a short read.
            remaining = 1
        if remaining > 0:
            # the connection gave us fewer bytes than it promised in
            # Content-Length (e.g. dropped mid-upload) - the file on disk is
            # a truncated, corrupt copy. Remove the record entirely (not
            # just leave it "uploading" forever) and clean up the partial
            # file.
            remove_transfer(user, transfer["id"])
            try:
                return self._json({"error": "upload was interrupted, try again"}, 400)
            except Exception:
                return  # the connection that dropped mid-upload is gone too - nothing to notify

        final = finalize_file_transfer(user, transfer["id"])
        notify_device(user, to_device_id, "wire",
                      filename + " from " + device_name(user, self._device_id()))
        return self._json(final, 201)

    def do_POST(self):
        path = urlparse(self.path).path
        content_type = self.headers.get("Content-Type") or ""

        # A file upload is a POST to the same /api/transfers URL as a text send,
        # but with a raw binary body instead of JSON - anything that isn't
        # application/json here is treated as a file. It gets its own (much
        # larger) size cap, checked before the JSON-sized _reject_oversized
        # below ever runs.
        if path == "/api/transfers" and not content_type.startswith("application/json"):
            return self._handle_file_upload(content_type)

        if self._reject_oversized():
            return
        ip = self.client_address[0]

        if path == "/api/auth/signup":
            if is_signup_locked(ip):
                return self._json({"error": "too many accounts created from this network, try again later"}, 429)
            data = self._read_body()
            username = (data.get("username") or "").strip().lower()
            password = data.get("password") or ""
            if not valid_username(username):
                return self._json({"error": "username must be 3-20 characters: lowercase letters, numbers, - or _"}, 400)
            if len(password) < 8:
                return self._json({"error": "password must be at least 8 characters"}, 400)
            note_signup_attempt(ip)
            if not create_user(username, password):
                return self._json({"error": "that username is already taken"}, 400)
            token = new_session(username)
            return self._json({"ok": True}, headers=self._auth_headers(username, token))

        if path == "/api/auth/login":
            if is_locked(ip):
                return self._json({"error": "too many attempts, try again in a few minutes"}, 429)
            data = self._read_body()
            username = (data.get("username") or "").strip().lower()
            password = data.get("password") or ""
            if check_user_password(username, password):
                clear_failures(ip)
                token = new_session(username)
                return self._json({"ok": True}, headers=self._auth_headers(username, token))
            note_failure(ip)
            time.sleep(1)  # slow down brute-force guessing
            return self._json({"error": "wrong username or password"}, 401)

        if path == "/api/auth/logout":
            drop_session(self._session_token())
            return self._json({"ok": True}, headers=self._logout_headers())

        user = self._current_user()
        if not user:
            return self._json({"error": "unauthorized"}, 401)

        if path == "/api/devices":
            data = self._read_body()
            device = add_device(user, data.get("name"), data.get("kind"))
            return self._json(device, 201)

        match = re.match(r"^/api/devices/([0-9a-f]+)/push-subscription$", path)
        if match:
            subscription = self._read_body()
            if not set_push_subscription(user, match.group(1), subscription):
                return self._json({"error": "not found"}, 404)
            return self._json({"ok": True})

        if path == "/api/transfers":
            data = self._read_body()
            if data.get("type") != "text":
                return self._json({"error": "unsupported transfer type"}, 400)
            to_device_id = data.get("to_device_id")
            devices = load_devices(user)
            if not any(d["id"] == to_device_id for d in devices):
                return self._json({"error": "unknown device"}, 400)
            text = (data.get("text") or "").strip()
            if not text:
                return self._json({"error": "text can't be empty"}, 400)
            if len(text) > TRANSFER_TEXT_MAX:
                return self._json({"error": "text is too long"}, 400)
            transfer = add_text_transfer(user, self._device_id(), to_device_id, text)
            notify_device(user, to_device_id, "wire",
                           "New text from " + device_name(user, self._device_id()))
            return self._json(transfer, 201)

        if path == "/api/signal":
            data = self._read_body()
            to_device_id = data.get("to_device_id")
            kind = data.get("kind")
            if kind not in SIGNAL_KINDS:
                return self._json({"error": "invalid signal kind"}, 400)
            devices = load_devices(user)
            if not any(d["id"] == to_device_id for d in devices):
                return self._json({"error": "unknown device"}, 400)
            queue_signal(user, to_device_id, {
                "from_device_id": self._device_id(),
                "kind": kind,
                "session_id": data.get("session_id"),
                "payload": data.get("payload"),
            })
            return self._json({"ok": True})

        self._json({"error": "not found"}, 404)

    def do_PUT(self):
        if self._reject_oversized():
            return
        user = self._current_user()
        if not user:
            return self._json({"error": "unauthorized"}, 401)
        path = urlparse(self.path).path

        match = re.match(r"^/api/devices/([0-9a-f]+)$", path)
        if match:
            data = self._read_body()
            device = rename_device(user, match.group(1), data.get("name"))
            if not device:
                return self._json({"error": "not found"}, 404)
            return self._json(device)

        self._json({"error": "not found"}, 404)

    def do_DELETE(self):
        user = self._current_user()
        if not user:
            return self._json({"error": "unauthorized"}, 401)
        path = urlparse(self.path).path

        match = re.match(r"^/api/devices/([0-9a-f]+)$", path)
        if match:
            if not remove_device(user, match.group(1)):
                return self._json({"error": "not found"}, 404)
            self.send_response(204)
            self.end_headers()
            return

        match = re.match(r"^/api/devices/([0-9a-f]+)/push-subscription$", path)
        if match:
            if not set_push_subscription(user, match.group(1), None):
                return self._json({"error": "not found"}, 404)
            self.send_response(204)
            self.end_headers()
            return

        match = re.match(r"^/api/transfers/([0-9a-f]+)$", path)
        if match:
            if not remove_transfer(user, match.group(1)):
                return self._json({"error": "not found"}, 404)
            self.send_response(204)
            self.end_headers()
            return

        if path == "/api/auth/account":
            data = self._read_body()
            password = data.get("password") or ""
            # re-check the password even though there's already a valid session - this is
            # an irreversible action, so it gets its own confirmation
            if not check_user_password(user, password):
                time.sleep(1)  # same brute-force slowdown as login
                return self._json({"error": "wrong password"}, 401)
            delete_user(user)
            return self._json({"ok": True}, headers=self._logout_headers())

        self._json({"error": "not found"}, 404)


def lan_ip():
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))  # no packets sent; just picks the route
        ip = sock.getsockname()[0]
        sock.close()
        return ip
    except OSError:
        return "127.0.0.1"


def purge_all_expired_transfers():
    if not os.path.isdir(USERS_ROOT):
        return
    for username in os.listdir(USERS_ROOT):
        if os.path.isdir(os.path.join(USERS_ROOT, username)):
            purge_expired_transfers(username)


def main():
    os.makedirs(USERS_ROOT, exist_ok=True)
    purge_all_expired_transfers()
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    ip = lan_ip()
    print("")
    print("  wire")
    print("  users : %s" % USERS_ROOT)
    print("  local : http://%s:%d" % (ip, PORT))
    print("  open that URL in a browser on any device on your network")
    print("  ctrl-c to stop")
    print("")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n  bye")
        httpd.shutdown()


if __name__ == "__main__":
    main()
