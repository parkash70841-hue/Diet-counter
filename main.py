import os
import json
import re
import base64
import logging
import time
import threading
import sqlite3
from contextlib import closing
from functools import wraps
from io import BytesIO
from PIL import Image, ImageOps
from flask import Flask, request, jsonify, make_response, session
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash, check_password_hash
from google import genai

app = Flask(__name__)
# Render sits behind one trusted reverse proxy. Only trust forwarded client IP
# and scheme headers from that proxy; do not trust forwarded host headers.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=0, x_port=0, x_prefix=0)
# A stable SECRET_KEY and PostgreSQL DATABASE_URL must be configured in Render
# before enabling persistent accounts. Guest tracking remains browser-local.
_secret_key = os.environ.get('SECRET_KEY', '').strip()
_database_url = os.environ.get('DATABASE_URL', '').strip()
if _database_url and len(_secret_key) < 32:
    raise RuntimeError('SECRET_KEY must be configured (at least 32 characters) when DATABASE_URL is enabled.')
app.secret_key = _secret_key or None  # Guest mode can run without account sessions.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE', 'true').lower() == 'true',
    PERMANENT_SESSION_LIFETIME=60 * 60 * 24 * 30,
    SESSION_REFRESH_EACH_REQUEST=False,
)
if _database_url.startswith('postgres://'):
    _database_url = 'postgresql://' + _database_url[len('postgres://'):]
_db_ready = False
_db_init_lock = threading.Lock()

class UserRecord:
    def __init__(self, row):
        self.id, self.username, self.display_name, self.password_hash, self.is_active = row
    def public_dict(self):
        return {'id': self.id, 'username': self.username, 'display_name': self.display_name}

def db_connect(initialize_schema=False):
    if not _database_url:
        raise RuntimeError('DATABASE_URL is not configured')
    if _database_url.startswith('sqlite:///'):
        path = _database_url[len('sqlite:///'):]
        conn = sqlite3.connect(path)
        conn.execute('PRAGMA foreign_keys=ON')
        return conn
    if _database_url.startswith(('postgresql://', 'postgresql+psycopg://')):
        import psycopg
        from psycopg.rows import tuple_row
        url = _database_url.replace('postgresql+psycopg://', 'postgresql://', 1)
        conn = psycopg.connect(url, row_factory=tuple_row)
        # Create the isolated schema only during database initialization. Every
        # connection still selects it, but ordinary requests never run DDL.
        try:
            if initialize_schema:
                conn.execute('CREATE SCHEMA IF NOT EXISTS pshdiet')
            conn.execute('SET search_path TO pshdiet, public')
        except Exception:
            conn.close()
            raise
        return conn
    raise RuntimeError('DATABASE_URL must use PostgreSQL or SQLite')

def db_execute(conn, sql, params=()):
    if isinstance(conn, sqlite3.Connection):
        return conn.execute(sql.replace('%s', '?'), params)
    return conn.execute(sql, params)

def ensure_database():
    global _db_ready
    if not _database_url or _db_ready:
        return
    with _db_init_lock:
        if _db_ready:
            return
        conn = db_connect(initialize_schema=True)
        try:
            if isinstance(conn, sqlite3.Connection):
                db_execute(conn, '''CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username VARCHAR(24) NOT NULL UNIQUE,
                    display_name VARCHAR(60) NOT NULL,
                    password_hash VARCHAR(255) NOT NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    is_active BOOLEAN NOT NULL DEFAULT 1
                )''')
            else:
                db_execute(conn, '''CREATE TABLE IF NOT EXISTS users (
                    id BIGSERIAL PRIMARY KEY,
                    username VARCHAR(24) NOT NULL UNIQUE,
                    display_name VARCHAR(60) NOT NULL,
                    password_hash VARCHAR(255) NOT NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    is_active BOOLEAN NOT NULL DEFAULT TRUE
                )''')
            db_execute(conn, '''CREATE TABLE IF NOT EXISTS auth_rate_limits (
                rate_key VARCHAR(255) PRIMARY KEY,
                window_start BIGINT NOT NULL,
                hit_count INTEGER NOT NULL
            )''')
            if isinstance(conn, sqlite3.Connection):
                db_execute(conn, '''CREATE TABLE IF NOT EXISTS recipe_submissions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    title VARCHAR(100) NOT NULL,
                    content TEXT NOT NULL,
                    status VARCHAR(16) NOT NULL DEFAULT 'pending',
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
                )''')
            else:
                db_execute(conn, '''CREATE TABLE IF NOT EXISTS recipe_submissions (
                    id BIGSERIAL PRIMARY KEY,
                    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    title VARCHAR(100) NOT NULL,
                    content TEXT NOT NULL,
                    status VARCHAR(16) NOT NULL DEFAULT 'pending',
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )''')
            conn.commit()
            _db_ready = True
        finally:
            conn.close()

@app.before_request
def initialize_database_once():
    if _database_url:
        try:
            ensure_database()
        except Exception:
            app.logger.exception('Database initialization failed')
            if request.path.startswith('/api/auth/'):
                return jsonify({'error': 'Account services are temporarily unavailable. Guest tracking remains available.'}), 503

@app.before_request
def protect_account_posts():
    # Same-origin protection for account mutations. Honor Render's forwarded
    # scheme when present, without trusting arbitrary forwarded host headers.
    if request.path in {'/api/auth/register', '/api/auth/login', '/api/auth/logout', '/api/auth/account', '/api/recipes', '/api/admin/recipes'} and request.method in {'POST', 'DELETE'}:
        from urllib.parse import urlsplit
        source = request.headers.get('Origin') or request.headers.get('Referer')
        if not source:
            return jsonify({'error': 'Request origin could not be verified.'}), 403
        try:
            parsed = urlsplit(source)
            expected_host = (request.host or '').lower().rstrip('.')
            supplied_host = (parsed.netloc or '').lower().rstrip('.')
            if not parsed.hostname or supplied_host != expected_host:
                return jsonify({'error': 'Cross-origin request blocked.'}), 403
            forwarded_proto = request.headers.get('X-Forwarded-Proto', '').split(',')[0].strip().lower()
            expected_scheme = forwarded_proto if forwarded_proto in {'http', 'https'} else request.scheme.lower()
            if parsed.scheme.lower() != expected_scheme:
                return jsonify({'error': 'Request origin scheme could not be verified.'}), 403
            if parsed.username or parsed.password:
                return jsonify({'error': 'Request origin could not be verified.'}), 403
        except Exception:
            return jsonify({'error': 'Request origin could not be verified.'}), 403

app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024  # hard cap for all incoming requests
app.config['MAX_FORM_MEMORY_SIZE'] = 256 * 1024
app.logger.setLevel(logging.INFO)
_memory_rate_limits = {}
_memory_rate_lock = threading.Lock()

def rate_limit(max_requests, window_seconds=60, shared=False):
    # Public/guest AI endpoints use a bounded per-worker in-memory limiter so
    # they remain available even when optional account storage is unavailable.
    # Account endpoints opt into the database-backed shared limiter.
    def decorate(func):
        @wraps(func)
        def wrapped(*args, **kwargs):
            now = int(time.time())
            bucket = now - (now % window_seconds)
            ip = request.remote_addr or 'unknown'
            rate_key = f"{ip}:{request.endpoint or request.path}"

            if not shared:
                key = (rate_key, bucket)
                with _memory_rate_lock:
                    expired = [k for k in _memory_rate_limits if k[1] != bucket]
                    for old_key in expired:
                        _memory_rate_limits.pop(old_key, None)
                    count = _memory_rate_limits.get(key, 0) + 1
                    _memory_rate_limits[key] = count
                    if len(_memory_rate_limits) > 10000:
                        _memory_rate_limits.clear()
                        _memory_rate_limits[key] = count
            else:
                if not _database_url:
                    return jsonify({'error': 'Account protection is temporarily unavailable.'}), 503
                conn = None
                try:
                    conn = db_connect()
                    row = db_execute(conn, '''INSERT INTO auth_rate_limits (rate_key, window_start, hit_count)
                        VALUES (%s, %s, 1)
                        ON CONFLICT (rate_key) DO UPDATE SET
                            window_start = excluded.window_start,
                            hit_count = CASE
                                WHEN auth_rate_limits.window_start = excluded.window_start
                                THEN auth_rate_limits.hit_count + 1
                                ELSE 1
                            END
                        RETURNING hit_count''', (rate_key, bucket)).fetchone()
                    conn.commit()
                    count = row[0]
                except Exception:
                    if conn is not None:
                        conn.rollback()
                    app.logger.exception('Authentication rate limiter failed')
                    return jsonify({'error': 'Account protection is temporarily unavailable.'}), 503
                finally:
                    if conn is not None:
                        conn.close()

            if count > max_requests:
                return jsonify({'error': 'Too many requests. Please wait before trying again.'}), 429
            return func(*args, **kwargs)
        return wrapped
    return decorate

AI_MODEL = os.environ.get('GEMINI_MODEL', 'gemini-3.5-flash-lite')

# Keep one live Gemini client per worker. Creating short-lived clients for each
# request can leave the SDK transport closed while a request is being sent.
_gemini_client = None
_gemini_client_key = None

def get_client():
    global _gemini_client, _gemini_client_key
    key = os.environ.get("GEMINI_API_KEY")
    if not key:
        raise ValueError("GEMINI_API_KEY is missing in Render Environment Variables.")
    if _gemini_client is None or _gemini_client_key != key:
        # Do not close this client after an individual request; it is reused
        # for subsequent requests handled by this Gunicorn worker.
        _gemini_client = genai.Client(api_key=key)
        _gemini_client_key = key
        app.logger.info("Initialized Gemini client (model=%s)", AI_MODEL)
    return _gemini_client

def parse_ai_json(response):
    raw = getattr(response, "text", None)
    if not raw or not raw.strip():
        raise ValueError("Gemini returned an empty response. Check model access and safety filters.")
    raw = raw.strip()
    if raw.startswith("```"):
        raw = raw.split("\n", 1)[-1]
        if raw.endswith("```"):
            raw = raw[:-3]
    raw = raw.strip()
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        start, end = raw.find("{"), raw.rfind("}")
        if start >= 0 and end > start:
            return json.loads(raw[start:end + 1])
        raise ValueError("Gemini response was not valid JSON.")

@app.after_request
def add_security_headers(response):
    # The app contains inline CSS/JS, so a strict CSP needs a separate frontend refactor.
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    response.headers.setdefault('Permissions-Policy', 'camera=(self), microphone=(), geolocation=()')
    response.headers.setdefault('Cross-Origin-Resource-Policy', 'same-origin')
    response.headers.setdefault('Content-Security-Policy', "default-src 'self' https: data:; img-src 'self' https: data:; style-src 'self' 'unsafe-inline' https:; script-src 'self' 'unsafe-inline' https:; connect-src 'self' https:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
    if request.is_secure or request.headers.get('X-Forwarded-Proto', '').lower() == 'https':
        response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    if request.path in {'/scan_food', '/parse_text_food', '/coach_chat'}:
        response.headers['Cache-Control'] = 'no-store'
    return response

@app.errorhandler(413)
def request_too_large(_error):
    return jsonify({'error': 'Request is too large. Please use a smaller image.'}), 413

@app.errorhandler(429)
def rate_limit_exceeded(_error):
    return jsonify({'error': 'Too many requests. Please wait a minute and try again.'}), 429

HTML_TEMPLATE = r'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="theme-color" content="#09090b">
    <link rel="manifest" href="/manifest.json">
    <title>PSH Diet | AI Nutrition & Fitness Tracker</title>
    <style>
        :root {
            --bg: #09090b;
            --surface: #141417;
            --surface-2: #1e1e24;
            --border: #27272a;
            --red: #ef4444;
            --red-dark: #b91c1c;
            --red-soft: rgba(239, 68, 68, 0.15);
            --text: #fafafa;
            --muted: #a1a1aa;
        }
        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            -webkit-tap-highlight-color: transparent;
        }
        html, body {
            background: var(--bg);
            color: var(--text);
            line-height: 1.4;
        }
        body {
            padding-bottom: 100px;
        }
        button, a, [data-action] {
            touch-action: manipulation;
        }

        /* Off-screen file input so mobile browsers/WebViews always allow programmatic clicks */
        #camInput, #galleryInput {
            position: fixed;
            left: -9999px;
            top: 0;
            width: 1px;
            height: 1px;
            opacity: 0.001;
        }

        /* TOAST & NETWORK BAR */
        #toast {
            position: fixed;
            top: -70px;
            left: 50%;
            transform: translateX(-50%);
            z-index: 2000;
            background: #18181b;
            color: #fff;
            border: 1px solid var(--border);
            border-left: 4px solid var(--red);
            padding: 0.7rem 1.2rem;
            border-radius: 999px;
            font-size: 0.84rem;
            font-weight: 700;
            box-shadow: 0 12px 30px rgba(0, 0, 0, 0.75);
            transition: top 0.3s ease;
            white-space: nowrap;
        }
        #toast.visible { top: 16px; }
        #slowNetBar {
            display: none;
            background: rgba(239, 68, 68, 0.18);
            border-bottom: 1px solid rgba(239, 68, 68, 0.45);
            color: #fca5a5;
            text-align: center;
            font-size: 0.78rem;
            font-weight: 700;
            padding: 0.45rem 1rem;
        }

        /* HEADER */
        .app-header {
            position: sticky;
            top: 0;
            z-index: 50;
            background: rgba(9, 9, 11, 0.94);
            backdrop-filter: blur(12px);
            border-bottom: 1px solid rgba(39, 39, 42, 0.6);
        }
        .header-inner {
            max-width: 520px;
            margin: 0 auto;
            padding: 0.8rem 1rem;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }
        .btn-coach {
            background: var(--surface);
            border: 1px solid rgba(239, 68, 68, 0.45);
            color: #fff;
            padding: 0.46rem 1rem;
            border-radius: 999px;
            font-size: 0.84rem;
            font-weight: 700;
            display: inline-flex;
            align-items: center;
            gap: 0.45rem;
            cursor: pointer;
        }
        .header-badges {
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }
        .pill-badge {
            background: var(--surface);
            border: 1px solid var(--border);
            padding: 0.44rem 0.78rem;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 800;
            display: inline-flex;
            align-items: center;
            gap: 0.3rem;
            cursor: pointer;
        }

        /* 7-DAY DATE STRIP */
        .week-bar {
            max-width: 520px;
            margin: 0 auto;
            padding: 0.75rem 1rem 0.35rem;
            display: grid;
            grid-template-columns: repeat(7, 1fr);
            gap: 0.3rem;
        }
        .day-item {
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 0.4rem;
            padding: 0.48rem 0.2rem;
            border-radius: 24px;
            border: 1px solid transparent;
            cursor: pointer;
        }
        .day-item .d-name { font-size: 0.72rem; color: var(--muted); font-weight: 600; }
        .day-item .d-num {
            width: 32px;
            height: 32px;
            border-radius: 50%;
            background: var(--surface);
            border: 1px solid var(--border);
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 0.82rem;
            font-weight: 700;
        }
        .day-item.active {
            background: var(--red-soft);
            border-color: rgba(239, 68, 68, 0.4);
        }
        .day-item.active .d-name { color: #fff; }
        .day-item.active .d-num {
            background: var(--red);
            border-color: var(--red);
            color: #fff;
        }

        /* MAIN LAYOUT */
        .main-wrap {
            max-width: 520px;
            margin: 0 auto;
            padding: 0.25rem 1rem;
        }
        .sec-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin: 1.15rem 0 0.6rem;
        }
        .sec-header h2 { font-size: 1.15rem; font-weight: 800; }
        .sec-link { font-size: 0.82rem; color: var(--muted); font-weight: 600; cursor: pointer; }
        .panel {
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 20px;
            padding: 1.25rem;
            margin-bottom: 0.85rem;
        }

        /* BUDGET */
        .budget-grid {
            display: grid;
            grid-template-columns: 76px 1fr 76px;
            align-items: center;
            text-align: center;
        }
        .b-stat-label { font-size: 0.76rem; color: var(--muted); }
        .b-stat-num { font-size: 1.35rem; font-weight: 800; margin: 0.15rem 0; }
        .b-stat-unit { font-size: 0.72rem; color: var(--muted); }
        .arc-box { position: relative; width: 184px; height: 108px; margin: 0 auto; }
        .arc-center-text { position: absolute; bottom: 4px; left: 0; right: 0; text-align: center; }
        .goal-chip {
            display: inline-block;
            margin: 0.7rem auto 1.1rem;
            padding: 0.44rem 1.05rem;
            border-radius: 999px;
            background: var(--surface-2);
            border: 1px solid var(--border);
            color: #fff;
            font-size: 0.8rem;
            font-weight: 700;
            cursor: pointer;
        }
        .macros-grid {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 0.8rem;
            padding-top: 1rem;
            border-top: 1px solid var(--border);
            text-align: left;
        }
        .macro-lbl { font-size: 0.78rem; color: var(--muted); }
        .macro-val { font-size: 0.85rem; font-weight: 800; margin: 0.2rem 0 0.38rem; }
        .bar-track { height: 5px; background: #27272a; border-radius: 999px; overflow: hidden; }
        .bar-fill { height: 100%; background: var(--red); width: 0%; transition: width 0.35s ease; }

        /* EATEN */
        .eaten-banner {
            background: linear-gradient(180deg, #b91c1c 0%, #450a0a 100%);
            border: 1px solid rgba(239, 68, 68, 0.45);
            border-radius: 22px;
            padding: 1.5rem 1.2rem;
            text-align: center;
            position: relative;
            overflow: hidden;
            margin-bottom: 0.85rem;
        }
        .eaten-banner::after {
            content: "";
            position: absolute;
            bottom: 0;
            left: -10%;
            width: 120%;
            height: 50%;
            background: rgba(9, 9, 11, 0.36);
            border-radius: 50% 50% 0 0;
            pointer-events: none;
        }
        .btn-log-now {
            position: relative;
            z-index: 2;
            width: 82%;
            max-width: 260px;
            padding: 0.88rem 1.2rem;
            border-radius: 999px;
            background: #09090b;
            color: #fff;
            border: 1px solid rgba(255, 255, 255, 0.14);
            font-size: 0.96rem;
            font-weight: 800;
            cursor: pointer;
            box-shadow: 0 8px 22px rgba(0, 0, 0, 0.5);
        }

        /* MEAL ITEMS */
        .meal-item {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 0.65rem;
            padding: 0.85rem 0;
            border-bottom: 1px solid var(--border);
        }
        .meal-item:last-child { border-bottom: none; }
        .meal-title { font-size: 0.92rem; font-weight: 700; word-break: break-word; }
        .meal-sub { font-size: 0.75rem; color: var(--muted); margin-top: 0.15rem; }
        .stepper-box {
            display: inline-flex;
            align-items: center;
            gap: 0.55rem;
            margin-top: 0.45rem;
            padding: 0.25rem 0.5rem;
            border-radius: 999px;
            background: var(--surface-2);
            border: 1px solid var(--border);
        }
        .step-btn {
            width: 28px;
            height: 28px;
            border-radius: 50%;
            border: none;
            background: #27272a;
            color: #fff;
            font-size: 1rem;
            font-weight: 900;
            cursor: pointer;
            display: inline-flex;
            align-items: center;
            justify-content: center;
        }
        .step-btn:active { background: var(--red); }
        .remove-btn {
            width: 32px;
            height: 32px;
            border-radius: 50%;
            background: var(--red-soft);
            border: 1px solid rgba(239, 68, 68, 0.3);
            color: var(--red);
            font-size: 1.15rem;
            font-weight: 800;
            cursor: pointer;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }
        .btn-soft-red {
            width: 100%;
            padding: 0.82rem;
            border-radius: 999px;
            background: var(--red-soft);
            border: 1px solid rgba(239, 68, 68, 0.35);
            color: var(--red);
            font-size: 0.88rem;
            font-weight: 800;
            cursor: pointer;
            margin-top: 0.85rem;
        }

        /* WATER */
        .water-cups {
            display: grid;
            grid-template-columns: repeat(8, 1fr);
            gap: 0.42rem;
            margin: 1rem 0 0.85rem;
        }
        .cup {
            height: 42px;
            border-radius: 3px 3px 8px 8px;
            background: #e4e4e7;
            color: var(--red);
            font-weight: 900;
            font-size: 1.05rem;
            display: flex;
            align-items: center;
            justify-content: center;
            cursor: pointer;
        }
        .cup.active { background: var(--red); color: #fff; }

        /* WEIGHT & CALENDAR */
        .btn-update-wt {
            background: var(--red-soft);
            border: 1px solid rgba(239, 68, 68, 0.4);
            color: var(--red);
            padding: 0.56rem 1rem;
            border-radius: 999px;
            font-size: 0.84rem;
            font-weight: 800;
            cursor: pointer;
            white-space: nowrap;
        }
        .cal-box {
            margin-top: 0.9rem;
            padding: 0.9rem;
            border-radius: 14px;
            background: var(--surface-2);
            border: 1px solid var(--border);
        }
        .cal-grid {
            display: grid;
            grid-template-columns: repeat(7, 1fr);
            gap: 0.25rem;
            margin-top: 0.65rem;
            text-align: center;
        }
        .cal-h { font-size: 0.65rem; color: var(--muted); font-weight: 700; }
        .cal-d {
            font-size: 0.72rem;
            padding: 0.32rem 0;
            border-radius: 7px;
            background: rgba(255, 255, 255, 0.03);
            color: var(--muted);
            font-weight: 600;
        }
        .cal-d.today { border: 1px solid #fff; color: #fff; font-weight: 800; }
        .cal-d.goal-day { background: var(--red); color: #fff; font-weight: 900; }

        /* MOOD */
        .mood-list { display: flex; justify-content: center; gap: 0.85rem; margin: 0.4rem 0 0.85rem; }
        .mood-btn {
            width: 50px;
            height: 50px;
            border-radius: 16px;
            background: var(--surface-2);
            border: 1px solid var(--border);
            font-size: 1.5rem;
            display: flex;
            align-items: center;
            justify-content: center;
            cursor: pointer;
        }
        .mood-btn.selected {
            border-color: var(--red);
            background: var(--red-soft);
            transform: scale(1.08);
        }

        /* BOTTOM NAV */
        .bottom-bar {
            position: fixed;
            bottom: 0;
            left: 0;
            right: 0;
            height: 68px;
            z-index: 60;
            background: #0d0d10;
            border-top: 1px solid var(--border);
            display: flex;
            align-items: center;
            justify-content: space-around;
        }
        .tab-link {
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 0.25rem;
            color: var(--muted);
            text-decoration: none;
            font-size: 0.7rem;
            font-weight: 600;
            width: 60px;
        }
        .tab-link.active { color: var(--red); }
        .scan-fab {
            width: 58px;
            height: 58px;
            border-radius: 50%;
            background: var(--red);
            color: #fff;
            border: 4px solid var(--bg);
            margin-top: -26px;
            display: flex;
            align-items: center;
            justify-content: center;
            box-shadow: 0 6px 20px rgba(239, 68, 68, 0.45);
            cursor: pointer;
        }

        /* SHEETS & ONBOARDING */
        .overlay {
            display: none;
            position: fixed;
            inset: 0;
            z-index: 200;
            background: rgba(0, 0, 0, 0.85);
            backdrop-filter: blur(6px);
            align-items: flex-end;
            justify-content: center;
        }
        .sheet {
            width: 100%;
            max-width: 520px;
            max-height: 88vh;
            overflow-y: auto;
            background: var(--surface);
            border-top: 1px solid var(--border);
            border-radius: 26px 26px 0 0;
            padding: 1.3rem 1.2rem 1.8rem;
        }
        #setupScreen {
            display: none;
            position: fixed;
            inset: 0;
            z-index: 500;
            background: var(--bg);
            overflow-y: auto;
            padding: 1.2rem 1rem 3rem;
        }
        .setup-card {
            max-width: 440px;
            margin: 0.5rem auto;
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 22px;
            padding: 1.5rem 1.25rem;
        }
        .field-lbl { display: block; font-size: 0.78rem; color: var(--muted); font-weight: 700; margin-bottom: 0.35rem; }
        .field-inp {
            width: 100%;
            background: var(--bg);
            border: 1px solid var(--border);
            color: #fff;
            padding: 0.8rem 0.9rem;
            border-radius: 12px;
            font-size: 0.95rem;
            margin-bottom: 0.9rem;
            outline: none;
        }
        .field-inp:focus { border-color: var(--red); }
        .mode-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 0.5rem; margin-bottom: 1rem; }
        .mode-opt {
            background: var(--bg);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 0.75rem 0.35rem;
            text-align: center;
            cursor: pointer;
        }
        .mode-opt.active { background: var(--red-soft); border-color: var(--red); }
        .btn-primary {
            width: 100%;
            padding: 0.9rem;
            border-radius: 14px;
            border: none;
            background: var(--red);
            color: #fff;
            font-size: 0.95rem;
            font-weight: 800;
            cursor: pointer;
            box-shadow: 0 4px 0 var(--red-dark);
        }

        /* FOOD SHEET & CHAT */
        .search-bar {
            display: flex;
            align-items: center;
            gap: 0.6rem;
            background: var(--bg);
            border: 1px solid var(--border);
            border-radius: 999px;
            padding: 0.75rem 1rem;
            margin-bottom: 1rem;
        }
        .search-bar input { width: 100%; background: none; border: none; color: #fff; outline: none; font-size: 0.92rem; }
        .tabs-row {
            display: flex;
            gap: 1.1rem;
            border-bottom: 1px solid var(--border);
            padding-bottom: 0.6rem;
            margin-bottom: 1rem;
            font-size: 0.85rem;
            font-weight: 700;
        }
        .tab-opt { color: var(--muted); cursor: pointer; padding-bottom: 0.3rem; }
        .tab-opt.active { color: var(--red); border-bottom: 2px solid var(--red); }
        .quick-actions { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.55rem; margin-bottom: 1.1rem; }
        .qa-card {
            background: var(--surface-2);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 0.85rem 0.3rem;
            text-align: center;
            font-size: 0.74rem;
            font-weight: 700;
            cursor: pointer;
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 0.4rem;
        }
        .preset-card {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 0.6rem;
            background: var(--surface-2);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 0.75rem 0.9rem;
            margin-bottom: 0.6rem;
        }
        .add-circle {
            width: 34px;
            height: 34px;
            border-radius: 50%;
            background: #27272a;
            border: 1px solid var(--border);
            color: var(--red);
            font-size: 1.25rem;
            font-weight: 800;
            cursor: pointer;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }
        .coach-banner {
            display: flex;
            align-items: center;
            gap: 0.75rem;
            padding: 0.85rem 1rem;
            border-radius: 16px;
            background: linear-gradient(135deg, #241012, #18181c);
            border: 1px solid rgba(239, 68, 68, 0.35);
            margin-bottom: 0.85rem;
        }
        .coach-icon {
            width: 42px;
            height: 42px;
            border-radius: 14px;
            background: linear-gradient(135deg, #ef4444, #991b1b);
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 1.25rem;
            font-weight: 900;
            flex-shrink: 0;
        }
        .chat-box {
            max-height: 42vh;
            overflow-y: auto;
            display: flex;
            flex-direction: column;
            gap: 0.75rem;
            padding-bottom: 0.75rem;
            margin-bottom: 0.6rem;
        }
        .msg-ai {
            align-self: flex-start;
            max-width: 92%;
            background: var(--surface-2);
            border: 1px solid var(--border);
            border-left: 3px solid var(--red);
            padding: 0.85rem 1rem;
            border-radius: 4px 16px 16px 16px;
            font-size: 0.86rem;
            line-height: 1.5;
        }
        .msg-user {
            align-self: flex-end;
            max-width: 82%;
            background: linear-gradient(135deg, #ef4444, #b91c1c);
            padding: 0.7rem 1rem;
            border-radius: 16px 16px 4px 16px;
            font-size: 0.86rem;
            font-weight: 600;
        }
        .chips-scroll { display: flex; gap: 0.45rem; overflow-x: auto; padding-bottom: 0.6rem; margin-bottom: 0.5rem; }
        .chips-scroll::-webkit-scrollbar { display: none; }
        .chip-btn {
            white-space: nowrap;
            background: var(--surface-2);
            border: 1px solid var(--border);
            color: #e4e4e7;
            font-size: 0.75rem;
            font-weight: 600;
            padding: 0.42rem 0.8rem;
            border-radius: 999px;
            cursor: pointer;
            flex-shrink: 0;
        }
        .loader {
            display: none;
            margin: 1rem auto;
            width: 32px;
            height: 32px;
            border: 3px solid #27272a;
            border-top-color: var(--red);
            border-radius: 50%;
            animation: spin 0.8s linear infinite;
        }
        @keyframes spin { to { transform: rotate(360deg); } }
        .page { display: none; }
        .page.active { display: block; }

        /* CREATOR FOOTER WITH INSTAGRAM ICON */
        .footer-credit { text-align: center; padding: 1rem 0 0.5rem; }
        .footer-credit a {
            display: inline-flex;
            align-items: center;
            gap: 0.5rem;
            background: var(--surface);
            border: 1px solid var(--border);
            color: #fff;
            text-decoration: none;
            padding: 0.48rem 1rem;
            border-radius: 999px;
            font-size: 0.8rem;
            font-weight: 700;
        }
        .ig-icon-wrap {
            width: 20px;
            height: 20px;
            border-radius: 6px;
            background: radial-gradient(circle at 30% 107%, #fdf497 0%, #fdf497 5%, #fd5949 45%, #d6249f 60%, #285AEB 90%);
            display: inline-flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }

        /* AI Coach: compact, modern chat treatment */
        .coach-banner { border-radius:20px; padding:0.9rem; background:radial-gradient(circle at 0% 0%,rgba(239,68,68,.20),transparent 58%),linear-gradient(135deg,#211216,#141418); box-shadow:0 10px 28px rgba(0,0,0,.18); }
        .coach-icon { border-radius:15px; box-shadow:0 5px 18px rgba(239,68,68,.25); }
        .chat-box { max-height:48vh; min-height:190px; gap:0.65rem; padding:0.25rem 0.1rem 0.85rem; }
        .msg-ai { max-width:88%; border:1px solid rgba(255,255,255,.07); border-left:2px solid var(--red); border-radius:5px 18px 18px 18px; padding:0.8rem 0.95rem; line-height:1.55; box-shadow:0 5px 18px rgba(0,0,0,.12); }
        .msg-user { max-width:84%; border-radius:18px 5px 18px 18px; padding:0.75rem 0.95rem; background:linear-gradient(135deg,#ef4444,#b91c1c); box-shadow:0 5px 18px rgba(239,68,68,.16); }
        .chips-scroll { display:flex; gap:0.5rem; overflow-x:auto; padding:0.2rem 0 0.8rem; scrollbar-width:none; }
        .chips-scroll::-webkit-scrollbar { display:none; }
        .chip-btn { border:1px solid rgba(239,68,68,.28); background:rgba(239,68,68,.07); color:#f4d6da; border-radius:999px; padding:0.55rem 0.8rem; white-space:nowrap; font-size:0.75rem; font-weight:700; }
        #coachInp { min-width:0; background:#111114 !important; border:1px solid #34343b !important; border-radius:16px !important; padding:0.85rem 1rem !important; }
        #btnSendCoach { width:44px; min-width:44px; height:44px; padding:0 !important; border-radius:15px !important; font-size:0 !important; }
        #btnSendCoach:after { content:'↑'; font-size:1.35rem; }


        #pageTracker .budget-grid,#pageTracker .arc-box,#pageTracker .goal-chip,#pageTracker .macros-grid,#btnModeBadge{display:none!important}
        /* PSH Diet feature hub */
        .hub-wrap{max-width:560px;margin:0 auto;padding:1rem 1rem 7rem}
        .hub-tabs{display:flex;gap:.45rem;overflow:auto;margin:0 0 1rem;scrollbar-width:none}
        .hub-tabs button,.hub-action{background:#18181d;color:#f4f4f5;border:1px solid #34343b;border-radius:12px;padding:.65rem .85rem;font-weight:750;white-space:nowrap}
        .hub-tabs button.active,.hub-action.primary{background:#b91c1c;border-color:#ef4444;color:#fff}
        .hub-card{background:#151519;border:1px solid #303037;border-radius:18px;padding:1rem;margin:.7rem 0}
        .hub-card h3{margin:0 0 .55rem;font-size:1rem}.hub-muted{color:#a1a1aa;font-size:.8rem;line-height:1.5}
        .hub-input,.hub-textarea{width:100%;box-sizing:border-box;background:#09090b;color:#fff;border:1px solid #3f3f46;border-radius:12px;padding:.8rem;margin:.35rem 0 .65rem;font:inherit}
        .hub-textarea{min-height:90px;resize:vertical}.hub-grid{display:grid;grid-template-columns:1fr 1fr;gap:.6rem}
        .hub-item{display:flex;justify-content:space-between;align-items:center;gap:.6rem;padding:.7rem 0;border-bottom:1px solid #303037}
        .hub-item:last-child{border:0}.hub-pill{font-size:.7rem;color:#fecaca;background:#451a1a;border-radius:999px;padding:.25rem .55rem}
        .hub-section{display:none}.hub-section.active{display:block}
        .hub-top-actions{display:flex;gap:.5rem;flex-wrap:wrap;margin:.5rem 0}
        #pshCameraLayer{display:none;position:fixed;inset:0;z-index:1000;background:#050505;padding:1rem;align-items:center;justify-content:center}
        #pshCameraLayer .cam-panel{width:100%;max-width:520px;background:#151519;border:1px solid #38383f;border-radius:20px;padding:1rem}
        #pshCameraVideo{width:100%;max-height:58vh;object-fit:cover;background:#000;border-radius:14px}
        .hub-stat{font-size:1.35rem;font-weight:850}.hub-danger{background:#451a1a!important;border-color:#7f1d1d!important}
        @media(min-width:700px){.hub-wrap{padding-top:1.5rem}.hub-grid{grid-template-columns:repeat(3,1fr)}}

    </style>
</head>
<body>

    <div id="toast">Saved!</div>
    <input type="file" id="camInput" accept="image/*" capture="environment">
    <input type="file" id="galleryInput" accept="image/*">

    <div id="setupScreen"><div class="setup-card"><div style="display:flex;align-items:center;gap:.5rem;margin-bottom:.8rem"><span style="background:var(--red);color:#fff;font-size:.72rem;font-weight:900;padding:.2rem .45rem;border-radius:6px">PSH</span><span style="font-size:.78rem;font-weight:700;color:var(--red);text-transform:uppercase">Welcome</span></div><h2 style="font-size:1.3rem;font-weight:800;margin-bottom:.25rem">Set up your profile</h2><p style="font-size:.8rem;color:var(--muted);margin-bottom:1rem">Choose a display name. You can change it later in Profile & Settings. No body measurements or weight goals are needed.</p><label class="field-lbl" for="inpName">Display name</label><input type="text" id="inpName" class="field-inp" placeholder="Your name" maxlength="60"><input type="hidden" id="inpHeight" value="170"><input type="hidden" id="inpWeight" value="65"><input type="hidden" id="inpGoalWeight" value="65"><input type="hidden" id="inpTargetDate" value=""><div id="bmiBox" style="display:none"><span id="bmiPreviewVal"></span><span id="bmiPreviewStatus"></span></div><button type="button" id="btnSaveSetup" class="btn-primary">Continue</button></div></div>
    <header class="app-header">
        <div class="header-inner">
            <button type="button" id="btnOpenCoach" class="btn-coach"><span style="color:var(--red); font-size:1rem;">✦</span> AI Coach</button>
            <div class="header-badges">
                <div class="pill-badge" id="btnModeBadge" style="color:var(--red);">👑 <span id="lblMode">BULK</span></div>
                <div class="pill-badge">🔥 <span id="lblStreak">1</span></div>
            </div>
        </div>
        <div id="slowNetBar">⚠️ Slow internet connection detected — AI scans may take a few extra seconds.</div>
    </header>

    <main id="pageTracker" class="page active">
        <div class="week-bar" id="weekBar"></div>
        <div class="main-wrap">
            <div class="sec-header" style="margin-top:0.2rem;"><h2>Budget</h2><span class="sec-link" id="lblGreeting">Hi, Athlete</span></div>
            <div class="panel" style="text-align:center;">
                <div class="budget-grid">
                    <div><div class="b-stat-label">🍴 Eaten</div><div class="b-stat-num" id="valEaten">0</div><div class="b-stat-unit">kcal</div></div>
                    <div class="arc-box">
                        <svg width="184" height="108" viewBox="0 0 184 108">
                            <path d="M 16 96 A 76 76 0 0 1 168 96" fill="none" stroke="#27272a" stroke-width="13" stroke-linecap="round"/>
                            <path id="gaugeProgressPath" d="M 16 96 A 76 76 0 0 1 168 96" fill="none" stroke="#ef4444" stroke-width="13" stroke-linecap="round" stroke-dasharray="239" stroke-dashoffset="0"/>
                        </svg>
                        <div class="arc-center-text">
                            <div style="font-size:0.76rem; color:var(--muted);">Remaining</div>
                            <div style="font-size:2rem; font-weight:800; line-height:1.1;" id="valRemaining">0</div>
                            <div style="font-size:0.72rem; color:var(--muted);">kcal</div>
                        </div>
                    </div>
                    <div><div class="b-stat-label">🔥 Burned</div><div class="b-stat-num" id="valBurned">0</div><div class="b-stat-unit">kcal</div></div>
                </div>
                <div class="goal-chip" id="btnEditGoal">Goal: <span id="valGoalCal">0</span> kcal &rsaquo;</div>
                <div class="macros-grid">
                    <div><div class="macro-lbl">Carb</div><div class="macro-val"><span id="valCarb">0</span> / <span id="goalCarb">0</span> g</div><div class="bar-track"><div class="bar-fill" id="barCarb"></div></div></div>
                    <div><div class="macro-lbl">Protein</div><div class="macro-val"><span id="valProt">0</span> / <span id="goalProt">0</span> g</div><div class="bar-track"><div class="bar-fill" id="barProt"></div></div></div>
                    <div><div class="macro-lbl">Fat</div><div class="macro-val"><span id="valFat">0</span> / <span id="goalFat">0</span> g</div><div class="bar-track"><div class="bar-fill" id="barFat"></div></div></div>
                </div>
            </div>

            <div class="sec-header"><h2>Eaten</h2><span class="sec-link" id="btnEatenMore">More &rsaquo;</span></div>
            <div id="emptyEatenCard" class="eaten-banner">
                <svg width="72" height="62" viewBox="0 0 80 70" style="margin-bottom:0.6rem; position:relative; z-index:2;">
                    <path d="M40 16 C32 10, 16 14, 16 32 C16 48, 30 56, 40 54 C50 56, 64 48, 64 32 C64 14, 48 10, 40 16 Z" fill="#fca5a5" stroke="#09090b" stroke-width="2.5"/>
                    <path d="M40 16 C42 8, 49 6, 52 10 C48 14, 43 15, 40 16 Z" fill="#ffffff" stroke="#09090b" stroke-width="2"/>
                    <path d="M29 30 Q32 33 35 30" fill="none" stroke="#09090b" stroke-width="2.2" stroke-linecap="round"/>
                    <path d="M45 30 Q48 33 51 30" fill="none" stroke="#09090b" stroke-width="2.2" stroke-linecap="round"/>
                    <path d="M36 37 Q40 41 44 37" fill="none" stroke="#09090b" stroke-width="2.2" stroke-linecap="round"/>
                    <path d="M26 44 Q40 54 54 44 Z" fill="#ffffff" stroke="#09090b" stroke-width="2.2"/>
                </svg>
                <div style="font-size:1.05rem; font-weight:800; margin-bottom:0.95rem; position:relative; z-index:2;">Log your first meal of the day</div>
                <button type="button" id="btnLogNow" class="btn-log-now">Log Now</button>
            </div>
            <div id="filledEatenCard" class="panel" style="display:none;"><div id="mealsContainer"></div><button type="button" id="btnLogAnother" class="btn-soft-red">+ Log Another Meal</button></div>

            <div class="sec-header"><h2>Burned</h2><span class="sec-link" id="btnBurnMore">More &rsaquo;</span></div>
            <div class="panel">
                <div style="font-size:0.8rem; color:var(--muted);">Calories Burned</div>
                <div style="font-size:1.55rem; font-weight:800; margin:0.2rem 0 0.85rem; padding-bottom:0.85rem; border-bottom:1px solid var(--border);"><span id="valBurnedCard">0</span> <span style="font-size:0.95rem; font-weight:700;">kcal</span></div>
                <div style="display:flex; align-items:center; gap:0.85rem;">
                    <div style="width:42px; height:42px; border-radius:12px; background:var(--red-soft); border:1px solid rgba(239,68,68,0.3); display:flex; align-items:center; justify-content:center; font-size:1.25rem; flex-shrink:0;">🏃</div>
                    <div style="flex:1;">
                        <div style="font-size:0.76rem; color:var(--muted);">Walk / Workout</div>
                        <div style="display:flex; justify-content:space-between; align-items:baseline; margin:0.15rem 0 0.35rem;"><strong style="font-size:0.92rem;" id="lblWorkoutText">0 kcal burned</strong><span style="font-size:0.74rem; color:var(--muted);">Goal: 400 kcal</span></div>
                        <div class="bar-track"><div class="bar-fill" id="barBurn"></div></div>
                    </div>
                </div>
                <button type="button" id="btnAddWorkout" class="btn-soft-red">+ Add Workout</button>
            </div>

            <div class="sec-header"><h2>Water</h2><span class="sec-link" id="btnFillWater">More &rsaquo;</span></div>
            <div class="panel">
                <div style="font-size:0.8rem; color:var(--muted);">Today's Intake</div>
                <div style="font-size:1.6rem; font-weight:800; margin-top:0.2rem;"><span id="valWaterOz">0</span> <span style="font-size:0.95rem; font-weight:700;">fl oz</span></div>
                <div class="water-cups" id="waterCupsBox"></div>
                <div style="border-top:1px solid var(--border); padding-top:0.7rem; font-size:0.8rem; color:var(--muted);">Goal: <strong style="color:#fff;">64 fl oz</strong></div>
            </div>

            <div class="sec-header"><h2>Weight</h2><span class="sec-link" id="btnWeightMore">More &rsaquo;</span></div>
            <div class="panel">
                <div style="display:flex; justify-content:space-between; align-items:center; gap:0.5rem; padding-bottom:0.9rem; border-bottom:1px solid var(--border);">
                    <div><div style="font-size:0.8rem; color:var(--muted);">Current Weight</div><div style="font-size:1.65rem; font-weight:800; margin:0.15rem 0;"><span id="valCurWeight">0</span> <span style="font-size:0.95rem; font-weight:700;">kg</span></div><div style="font-size:0.78rem; color:var(--muted);">BMI: <span id="valBmiSmall">0</span></div></div>
                    <button type="button" id="btnUpdateWeight" class="btn-update-wt">+ Update Weight</button>
                </div>
                <div style="display:flex; justify-content:space-between; align-items:center; padding-top:0.85rem; font-size:0.82rem;">
                    <span style="color:var(--muted);">Goal Weight: <strong style="color:#fff;" id="valGoalWeight">0 kg</strong></span>
                    <span style="color:var(--muted);"><span id="lblGainLose">Weight to Gain</span>: <strong style="color:#fff;" id="valWeightDiff">0 kg</strong></span>
                </div>
                <div class="cal-box">
                    <div style="display:flex; justify-content:space-between; align-items:center; font-size:0.78rem;"><span>📅 Target Date: <strong style="color:#fff;" id="lblTargetDate">--</strong></span><span style="color:var(--red); font-weight:800;" id="lblDaysLeft">0 days left</span></div>
                    <div class="cal-grid" id="targetCalGrid"></div>
                </div>
            </div>

            <div class="sec-header"><h2>Mood</h2><span class="sec-link" id="lblMoodStatus">Select mood</span></div>
            <div class="panel" style="text-align:center;">
                <div style="font-size:0.95rem; font-weight:700; margin-bottom:0.8rem;">How are you feeling right now?</div>
                <div class="mood-list" id="moodList">
                    <div class="mood-btn" data-mood="Energized 🔥">🔥</div>
                    <div class="mood-btn" data-mood="Great 😊">😊</div>
                    <div class="mood-btn" data-mood="Neutral 😐">😐</div>
                    <div class="mood-btn" data-mood="Tired 😴">😴</div>
                </div>
                <button type="button" id="btnLogMood" class="btn-soft-red" style="margin-top:0.2rem;">+ Log Feeling</button>
            </div>

            <div class="footer-credit">
                <a href="https://instagram.com/prksh.fitness" target="_blank">
                    <span class="ig-icon-wrap">
                        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.4"><rect x="2" y="2" width="20" height="20" rx="5" ry="5"></rect><path d="M16 11.37A4 4 0 1 1 12.63 8 4 4 0 0 1 16 11.37z"></path><line x1="17.5" y1="6.5" x2="17.51" y2="6.5"></line></svg>
                    </span>
                    <span>Built by prksh.fitness</span>
                </a>
            </div>
        </div>
    </main>

    <section id="pageHistory" class="page">
        <div class="main-wrap">
            <div class="sec-header" style="margin-top:0.2rem;"><h2>Progress & History</h2><span class="sec-link" id="btnResetAll" style="color:var(--red);">Reset All</span></div>
            <p style="font-size:0.8rem; color:var(--muted); margin-bottom:1rem;">Everyday breakdown of your scanned and logged meals.</p>
            <div id="historyList"></div>
        </div>
    </section>


    <section id="pageHub" class="page">
      <div class="hub-wrap">
        <div class="sec-header"><h2>PSH Diet Hub</h2><span class="sec-link">Your tools</span></div>
        <div class="hub-tabs" id="hubTabs">
          <button class="active" data-hub="recipes">Recipes</button><button data-hub="kitchen">My Kitchen</button><button data-hub="planner">Meal Planner</button><button data-hub="insights">Insights</button><button data-hub="settings">Profile & Settings</button>
        </div>
        <div id="hub-recipes" class="hub-section active">
          <div class="hub-card"><h3>Recipe Hub</h3><p class="hub-muted">Find balanced meal ideas, save recipes, and submit your own recipe idea for review. Nutrition estimates are approximate.</p>
            <input id="recipeSearch" class="hub-input" placeholder="Search recipes or ingredients"><div class="hub-top-actions"><button class="hub-action primary" id="btnGenerateRecipe">Generate recipe idea</button><button class="hub-action" id="btnNewRecipe">Submit a recipe</button></div><div id="recipeResults"></div>
          </div>
          <div class="hub-card"><h3>Saved recipes</h3><div id="savedRecipes"></div></div>
          <div class="hub-card" id="recipeSubmitBox" style="display:none"><h3>Submit recipe for review</h3><input id="submitRecipeName" class="hub-input" placeholder="Recipe name"><textarea id="submitRecipeText" class="hub-textarea" placeholder="Ingredients and preparation steps"></textarea><button id="btnSubmitRecipe" class="hub-action primary">Save submission</button><p class="hub-muted">Submissions are saved on this device as drafts; public moderation and cross-device publishing are not connected yet.</p></div>
        </div>
        <div id="hub-kitchen" class="hub-section">
          <div class="hub-card"><h3>My Kitchen / Pantry</h3><p class="hub-muted">Track ingredients you have available.</p><input id="pantryName" class="hub-input" placeholder="Ingredient (e.g. oats)"><div class="hub-grid"><input id="pantryQty" class="hub-input" placeholder="Quantity"><input id="pantryExpiry" type="date" class="hub-input"></div><button id="btnAddPantry" class="hub-action primary">Add ingredient</button><div id="pantryList"></div></div>
        </div>
        <div id="hub-planner" class="hub-section">
          <div class="hub-card"><h3>Meal Planner</h3><p class="hub-muted">Plan regular meals without calorie targets or restrictive rules.</p><input id="planDate" type="date" class="hub-input"><div class="hub-grid"><select id="planMeal" class="hub-input"><option>Breakfast</option><option>Lunch</option><option>Snack</option><option>Dinner</option></select><input id="planFood" class="hub-input" placeholder="Meal idea"></div><button id="btnAddPlan" class="hub-action primary">Add to plan</button><div id="mealPlanList"></div><button id="btnGrocery" class="hub-action">Build grocery list from pantry gaps</button><div id="groceryList"></div></div>
        </div>
        <div id="hub-insights" class="hub-section">
          <div class="hub-card"><h3>Food log insights</h3><p class="hub-muted">A simple summary of your logged activity. These are records, not health or body-composition scores.</p><div class="hub-grid"><div><div class="hub-muted">Days with logs</div><div class="hub-stat" id="insightDays">0</div></div><div><div class="hub-muted">Meals logged</div><div class="hub-stat" id="insightMeals">0</div></div><div><div class="hub-muted">Recipes saved</div><div class="hub-stat" id="insightSaved">0</div></div></div><div id="achievementList"></div></div>
        </div>
        <div id="hub-settings" class="hub-section">
          <div class="hub-card"><h3>Profile</h3><label class="hub-muted">Display name</label><input id="settingsName" class="hub-input" placeholder="Your name"><button id="btnSaveProfile" class="hub-action primary">Save profile</button></div>
          <div class="hub-card"><h3>Optional account</h3><p class="hub-muted">Guest tracking stays on this device. Accounts are optional and require the server database to be available.</p><div id="accountStatus" class="hub-muted">Checking account status…</div><input id="accountUsername" class="hub-input" placeholder="Username (3–24 letters, numbers, underscores)"><input id="accountDisplay" class="hub-input" placeholder="Display name"><input id="accountPassword" type="password" class="hub-input" placeholder="Password (12–128 characters)"><div class="hub-top-actions"><button id="btnRegister" class="hub-action primary">Create account</button><button id="btnLogin" class="hub-action">Log in</button><button id="btnLogout" class="hub-action">Log out</button></div><p id="accountMessage" class="hub-muted" aria-live="polite"></p></div>
          <div class="hub-card"><h3>Privacy & data</h3><div class="hub-top-actions"><button id="btnExportData" class="hub-action">Export my data</button><button id="btnNotifications" class="hub-action">Enable reminders</button><button id="btnDeleteData" class="hub-action hub-danger">Delete local data</button><button id="btnDeleteAccount" class="hub-action hub-danger">Delete account</button></div><p class="hub-muted">Export downloads a JSON copy. Delete removes this browser's PSH Diet profile, food history, custom foods, pantry, plans and saved recipes. It does not delete a server account.</p><a href="/privacy" style="color:#fca5a5">Privacy information</a></div>
        </div>
      </div>
    </section>
    <div id="pshCameraLayer"><div class="cam-panel"><h3 style="margin:.2rem 0 .8rem">Live Food Scanner</h3><video id="pshCameraVideo" autoplay playsinline></video><canvas id="pshCameraCanvas" hidden></canvas><div class="hub-top-actions"><button id="btnCaptureFood" class="hub-action primary">Capture & analyse</button><button id="btnCloseCamera" class="hub-action">Close camera</button></div><p id="cameraStatus" class="hub-muted">Camera access stays active only while this scanner is open.</p><div id="cameraResult" class="hub-muted"></div></div></div>

    <nav class="bottom-bar">
        <a href="javascript:void(0)" class="tab-link active" id="navTracker"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"></path></svg><span>Tracker</span></a>
        <a href="javascript:void(0)" class="tab-link" id="navFasting"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 16 14"></polyline></svg><span>Planner</span></a>
        <div class="scan-fab" id="fabCamera"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"></path><circle cx="12" cy="13" r="4"></circle></svg></div>
        <a href="javascript:void(0)" class="tab-link" id="navRecipes"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 8h1a4 4 0 0 1 0 8h-1"></path><path d="M2 8h16v9a4 4 0 0 1-4 4H6a4 4 0 0 1-4-4V8z"></path></svg><span>Hub</span></a>
        <a href="javascript:void(0)" class="tab-link" id="navProgress"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><path d="M8 14s1.5 2 4 2 4-2 4-2"></path></svg><span>Progress</span></a>
    </nav>

    <div class="overlay" id="foodOverlay">
        <div class="sheet">
            <div style="width:40px; height:4px; background:#3f3f46; border-radius:4px; margin:0 auto 1rem;"></div>
            <div class="search-bar">
                <span style="color:var(--muted);">🔍</span>
                <input type="text" id="foodSearch" placeholder="Search any food & press Enter (e.g. Rajma Chawal, Oats)...">
                <button type="button" id="btnSearchGo" style="background:var(--red); color:#fff; border:none; border-radius:999px; padding:0.35rem 0.7rem; font-size:0.75rem; font-weight:800; cursor:pointer; flex-shrink:0;">AI Find</button>
                <button type="button" id="btnClearSearch" style="display:none; background:none; border:none; color:var(--muted); font-size:1.2rem; cursor:pointer;">&times;</button>
            </div>
            <div class="tabs-row">
                <div class="tab-opt active" data-tab="forYou">👍 For You</div>
                <div class="tab-opt" data-tab="manual">✍️ Manual Add</div>
                <div class="tab-opt" data-tab="history">History</div>
                <div class="tab-opt" data-tab="myFood">My Food</div>
            </div>
            <div class="quick-actions">
                <div class="qa-card" id="qaScan"><span>📷</span><span>Take photo</span></div>
                <div class="qa-card" id="qaGallery"><span>🖼️</span><span>Gallery</span></div>
                <div class="qa-card" id="qaManual"><span>✍️</span><span>Manual Add</span></div>
                <div class="qa-card" id="qaSay"><span>🎙️</span><span>Say Food</span></div>
                <div class="qa-card" id="qaBarcode"><span>║▌║</span><span>Label</span></div>
            </div>
            <div id="sheetListArea"></div>
        </div>
    </div>

    <div class="overlay" id="mainOverlay">
        <div class="sheet">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.85rem;"><h3 id="modalHeadTitle" style="font-size:1.1rem; font-weight:800;">PSH Diet</h3><button type="button" id="btnCloseModal" style="background:none; border:none; color:#fff; font-size:1.6rem; cursor:pointer; padding:0 0.4rem;">&times;</button></div>
            <div class="loader" id="modalSpinner"></div>
            <div id="modalContent"></div>
        </div>
    </div>

    <script>
        // Diagnostic listener is deliberately separate so it can catch syntax errors in the app script below.
        window.addEventListener('error', function(event) {
            var message = event && event.message ? event.message : 'Script failed to load or parse';
            var line = event && event.lineno ? ' (line ' + event.lineno + ')' : '';
            var box = document.getElementById('psh-js-diagnostic');
            if (!box) {
                box = document.createElement('div');
                box.id = 'psh-js-diagnostic';
                box.style.cssText = 'position:fixed;left:8px;right:8px;top:8px;z-index:99999;background:#7f1d1d;color:#fff;padding:12px;border:2px solid #fca5a5;border-radius:10px;font:14px/1.4 monospace;white-space:pre-wrap;overflow-wrap:anywhere;';
                document.body.appendChild(box);
            }
            box.textContent = 'PSH Diet JavaScript error' + line + ': ' + message;
        });
        window.addEventListener('unhandledrejection', function(event) {
            var reason = event && event.reason;
            var message = reason && reason.message ? reason.message : String(reason || 'Unknown promise rejection');
            var box = document.getElementById('psh-js-diagnostic');
            if (!box) {
                box = document.createElement('div');
                box.id = 'psh-js-diagnostic';
                box.style.cssText = 'position:fixed;left:8px;right:8px;top:8px;z-index:99999;background:#7f1d1d;color:#fff;padding:12px;border:2px solid #fca5a5;border-radius:10px;font:14px/1.4 monospace;white-space:pre-wrap;overflow-wrap:anywhere;';
                document.body.appendChild(box);
            }
            box.textContent = 'PSH Diet async JavaScript error: ' + message;
        });
    </script>
    <script>
        window.addEventListener('error', function(event) {
            var message = event && event.message ? event.message : 'Unknown JavaScript error';
            var line = event && event.lineno ? ' (line ' + event.lineno + ')' : '';
            var box = document.getElementById('psh-js-diagnostic');
            if (!box) {
                box = document.createElement('div');
                box.id = 'psh-js-diagnostic';
                box.style.cssText = 'position:fixed;left:8px;right:8px;top:8px;z-index:99999;background:#7f1d1d;color:#fff;padding:12px;border:2px solid #fca5a5;border-radius:10px;font:14px/1.4 monospace;white-space:pre-wrap;overflow-wrap:anywhere;';
                document.body.appendChild(box);
            }
            box.textContent = 'PSH Diet JavaScript error' + line + ': ' + message;
        });
        window.addEventListener('unhandledrejection', function(event) {
            var reason = event && event.reason;
            var message = reason && reason.message ? reason.message : String(reason || 'Unknown promise rejection');
            var box = document.getElementById('psh-js-diagnostic');
            if (!box) {
                box = document.createElement('div');
                box.id = 'psh-js-diagnostic';
                box.style.cssText = 'position:fixed;left:8px;right:8px;top:8px;z-index:99999;background:#7f1d1d;color:#fff;padding:12px;border:2px solid #fca5a5;border-radius:10px;font:14px/1.4 monospace;white-space:pre-wrap;overflow-wrap:anywhere;';
                document.body.appendChild(box);
            }
            box.textContent = 'PSH Diet async JavaScript error: ' + message;
        });
        (function() {
            function localDateKey(date) {
                var d = date || new Date();
                return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
            }
            var TODAY = localDateKey();
            var activeDate = TODAY;
            var goalMode = 'bulk';
            var profile = JSON.parse(localStorage.getItem('pshdiet_profile')) || null;
            var historyData = JSON.parse(localStorage.getItem('pshdiet_history')) || {};
            var customFoods = JSON.parse(localStorage.getItem('pshdiet_custom_foods')) || [];
            var chatHistory = [];
            var visiblePresets = [];
            var pendingItems = [];

            var DEFAULT_FOODS = [
                { name: "Whole Wheat Roti (1 medium)", calories: 104, protein: 3.5, carbs: 20, fats: 0.5 },
                { name: "Paneer Bhurji / Raw Paneer (100g)", calories: 265, protein: 18, carbs: 3, fats: 20 },
                { name: "Chicken Breast Grilled (150g)", calories: 248, protein: 46, carbs: 0, fats: 5.4 },
                { name: "Boiled Whole Eggs (2 large)", calories: 155, protein: 13, carbs: 1.1, fats: 11 },
                { name: "Whey Protein Scoop (1 scoop)", calories: 120, protein: 24, carbs: 3, fats: 1.5 },
                { name: "Dal Tadka / Yellow Dal (1 bowl)", calories: 180, protein: 9, carbs: 26, fats: 4.5 },
                { name: "White / Brown Rice Cooked (1 bowl)", calories: 205, protein: 4.2, carbs: 45, fats: 0.4 },
                { name: "Rolled Oats with Milk (1 bowl)", calories: 290, protein: 12, carbs: 46, fats: 6 },
                { name: "Brown Bread (1 slice)", calories: 75, protein: 3, carbs: 14, fats: 1 },
                { name: "Banana (1 medium)", calories: 105, protein: 1.3, carbs: 27, fats: 0.4 },
                { name: "Peanut Butter (1 tbsp / 16g)", calories: 95, protein: 4, carbs: 3, fats: 8 },
                { name: "Full Cream Milk (1 glass / 250ml)", calories: 155, protein: 8, carbs: 12, fats: 8.5 }
            ];

            function ensureDay(key) {
                if (!historyData[key]) historyData[key] = { burned: 0, waterCups: 0, meals: [], mood: '' };
                if (!Array.isArray(historyData[key].meals)) historyData[key].meals = [];
            }
            ensureDay(activeDate);

            function persist() {
                localStorage.setItem('pshdiet_profile', JSON.stringify(profile));
                localStorage.setItem('pshdiet_history', JSON.stringify(historyData));
                localStorage.setItem('pshdiet_custom_foods', JSON.stringify(customFoods));
            }

            function toast(msg) {
                var el = document.getElementById('toast');
                el.innerText = msg;
                el.classList.add('visible');
                setTimeout(function() { el.classList.remove('visible'); }, 2300);
            }

            function triggerCameraPicker() {
                var inp = document.getElementById('camInput');
                if (!inp) return;
                inp.value = '';
                if (typeof inp.showPicker === 'function') {
                    try {
                        inp.showPicker();
                        return;
                    } catch (err) {}
                }
                inp.click();
            }
            function triggerGalleryPicker() {
                var inp = document.getElementById('galleryInput');
                if (!inp) return;
                inp.value = '';
                if (typeof inp.showPicker === 'function') {
                    try { inp.showPicker(); return; } catch (err) {}
                }
                inp.click();
            }

            function updateNetStatus() {
                var bar = document.getElementById('slowNetBar');
                if (!navigator.onLine) {
                    bar.innerText = '📡 Offline — connect to internet to use AI Food Scanner & Coach.';
                    bar.style.display = 'block';
                    return;
                }
                var conn = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
                if (conn && (conn.effectiveType === '2g' || conn.effectiveType === 'slow-2g' || (conn.downlink && conn.downlink < 0.8))) {
                    bar.innerText = '⚠️ Slow internet connection detected — AI scans may take a few extra seconds.';
                    bar.style.display = 'block';
                    return;
                }
                bar.style.display = 'none';
            }
            window.addEventListener('online', updateNetStatus);
            window.addEventListener('offline', updateNetStatus);
            if (navigator.connection) navigator.connection.addEventListener('change', updateNetStatus);
            updateNetStatus();

            async function safeFetch(url, options, onSlow) {
                updateNetStatus();
                var timer = setTimeout(function() {
                    var bar = document.getElementById('slowNetBar');
                    bar.innerText = '⏳ Slow internet connection — still waiting for server response...';
                    bar.style.display = 'block';
                    if (onSlow) onSlow();
                }, 4500);
                try {
                    var res = await fetch(url, options);
                    clearTimeout(timer);
                    updateNetStatus();
                    return res;
                } catch (err) {
                    clearTimeout(timer);
                    updateNetStatus();
                    throw err;
                }
            }

            function renderWeekBar() {
                var bar = document.getElementById('weekBar');
                var names = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
                var now = new Date();
                var sunday = new Date(now);
                sunday.setDate(now.getDate() - now.getDay());
                var html = '';
                for (var i = 0; i < 7; i++) {
                    var d = new Date(sunday);
                    d.setDate(sunday.getDate() + i);
                    var key = localDateKey(d);
                    html += '<div class="day-item ' + (key === activeDate ? 'active' : '') + '" data-date="' + key + '"><span class="d-name">' + names[d.getDay()] + '</span><div class="d-num">' + d.getDate() + '</div></div>';
                }
                bar.innerHTML = html;
            }
            document.getElementById('weekBar').addEventListener('click', function(e) {
                var item = e.target.closest('.day-item');
                if (!item) return;
                activeDate = item.dataset.date;
                ensureDay(activeDate);
                renderWeekBar();
                renderDashboard();
            });

            function syncCurrentDay() {
                var currentDate = localDateKey();
                if (currentDate === TODAY) return;
                TODAY = currentDate;
                activeDate = TODAY;
                ensureDay(activeDate);
                persist();
                renderWeekBar();
                renderDashboard();
                if (typeof renderHistoryView === 'function') renderHistoryView();
            }
            // Keep the dashboard on the new local day, including when the app stays open overnight.
            window.setInterval(syncCurrentDay, 30000);
            window.addEventListener('focus', syncCurrentDay);
            document.addEventListener('visibilitychange', function() {
                if (!document.hidden) syncCurrentDay();
            });

            function setModeUI(m) {
                goalMode = m;
                document.querySelectorAll('.mode-opt').forEach(function(el) {
                    el.classList.toggle('active', el.dataset.mode === m);
                });
            }
            document.querySelectorAll('.mode-opt').forEach(function(el) {
                el.addEventListener('click', function() { setModeUI(el.dataset.mode); });
            });

            function updateBmiPreview() {
                var h = Number(document.getElementById('inpHeight').value);
                var w = Number(document.getElementById('inpWeight').value);
                if (h > 80 && w > 20) {
                    var bmi = (w / ((h / 100) * (h / 100))).toFixed(1);
                    var st = bmi < 18.5 ? 'Underweight' : bmi < 25 ? 'Healthy Weight' : bmi < 30 ? 'Overweight' : 'Obese';
                    document.getElementById('bmiBox').style.display = 'block';
                    document.getElementById('bmiPreviewVal').innerText = bmi;
                    document.getElementById('bmiPreviewStatus').innerText = st;
                }
            }
            document.getElementById('inpHeight').addEventListener('input', updateBmiPreview);
            document.getElementById('inpWeight').addEventListener('input', updateBmiPreview);

            function openSetup(prefill) {
                var def = new Date();
                def.setDate(def.getDate() + 60);
                document.getElementById('inpTargetDate').value = (prefill && prefill.targetDate) || def.toISOString().split('T')[0];
                if (prefill) {
                    document.getElementById('inpName').value = prefill.name || '';
                    document.getElementById('inpHeight').value = prefill.height || '';
                    document.getElementById('inpWeight').value = prefill.weight || '';
                    document.getElementById('inpGoalWeight').value = prefill.goalWeight || '';
                    setModeUI(prefill.goalMode || 'bulk');
                    updateBmiPreview();
                }
                document.getElementById('setupScreen').style.display = 'block';
            }

            document.getElementById('btnSaveSetup').addEventListener('click', function() {
                var name = document.getElementById('inpName').value.trim() || 'Guest';
                var tDate = new Date(); tDate.setDate(tDate.getDate() + 1);
                profile = {name:name, goalMode:'balanced', height:0, weight:0, goalWeight:0, targetDate:tDate.getFullYear()+'-'+String(tDate.getMonth()+1).padStart(2,'0')+'-'+String(tDate.getDate()).padStart(2,'0'), bmi:0, goalCal:2000, protGoal:0, carbGoal:0, fatGoal:0};
                persist(); document.getElementById('setupScreen').style.display='none'; renderWeekBar(); renderDashboard(); toast('Profile saved.');
            });

            function renderCalendar() {
                if (!profile || !profile.targetDate) return;
                var target = new Date(profile.targetDate + 'T00:00:00');
                var now = new Date();
                now.setHours(0, 0, 0, 0);
                var daysLeft = Math.max(0, Math.ceil((target - now) / 86400000));
                document.getElementById('lblTargetDate').innerText = target.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
                document.getElementById('lblDaysLeft').innerText = daysLeft + ' days left';
                var y = target.getFullYear(), m = target.getMonth();
                var firstDay = new Date(y, m, 1).getDay();
                var totalDays = new Date(y, m + 1, 0).getDate();
                var goalDayNum = target.getDate();

                var html = ['S','M','T','W','T','F','S'].map(function(h) { return '<div class="cal-h">' + h + '</div>'; }).join('');
                for (var i = 0; i < firstDay; i++) html += '<div></div>';
                for (var d = 1; d <= totalDays; d++) {
                    var ds = y + '-' + String(m+1).padStart(2,'0') + '-' + String(d).padStart(2,'0');
                    var cls = ds === TODAY ? 'today' : d === goalDayNum ? 'goal-day' : '';
                    html += '<div class="cal-d ' + cls + '">' + d + '</div>';
                }
                document.getElementById('targetCalGrid').innerHTML = html;
            }

            function renderDashboard() {
                if (!profile) return;
                ensureDay(activeDate);
                var day = historyData[activeDate];
                document.getElementById('lblGreeting').innerText = 'Hi, ' + (profile.name || 'Athlete');
                document.getElementById('lblMode').innerText = (profile.goalMode || 'BULK').toUpperCase();
                document.getElementById('lblStreak').innerText = Object.keys(historyData).length;
                document.getElementById('lblMoodStatus').innerText = day.mood || 'Select mood';
                document.querySelectorAll('.mood-btn').forEach(function(b) {
                    b.classList.toggle('selected', b.dataset.mood === day.mood);
                });

                var eaten = 0, carb = 0, prot = 0, fat = 0;
                day.meals.forEach(function(m) {
                    var q = Number(m.qty) || 1;
                    eaten += (Number(m.baseCal !== undefined ? m.baseCal : m.calories) || 0) * q;
                    carb += (Number(m.baseCarb !== undefined ? m.baseCarb : m.carbs) || 0) * q;
                    prot += (Number(m.baseProt !== undefined ? m.baseProt : m.protein) || 0) * q;
                    fat += (Number(m.baseFat !== undefined ? m.baseFat : m.fats) || 0) * q;
                });

                var totalBudget = profile.goalCal + day.burned;
                var remaining = Math.max(0, totalBudget - eaten);
                document.getElementById('valEaten').innerText = Math.round(eaten);
                document.getElementById('valBurned').innerText = day.burned;
                document.getElementById('valBurnedCard').innerText = day.burned;
                document.getElementById('valRemaining').innerText = Math.round(remaining);
                document.getElementById('valGoalCal').innerText = profile.goalCal;
                document.getElementById('gaugeProgressPath').style.strokeDashoffset = (239 * (1 - Math.min(1, remaining / Math.max(1, totalBudget)))).toFixed(1);

                document.getElementById('valCarb').innerText = Math.round(carb);
                document.getElementById('goalCarb').innerText = profile.carbGoal;
                document.getElementById('valProt').innerText = Math.round(prot);
                document.getElementById('goalProt').innerText = profile.protGoal;
                document.getElementById('valFat').innerText = Math.round(fat);
                document.getElementById('goalFat').innerText = profile.fatGoal;
                document.getElementById('barCarb').style.width = Math.min(100, (carb / profile.carbGoal) * 100) + '%';
                document.getElementById('barProt').style.width = Math.min(100, (prot / profile.protGoal) * 100) + '%';
                document.getElementById('barFat').style.width = Math.min(100, (fat / profile.fatGoal) * 100) + '%';

                var emptyCard = document.getElementById('emptyEatenCard');
                var filledCard = document.getElementById('filledEatenCard');
                var container = document.getElementById('mealsContainer');
                if (!day.meals.length) {
                    emptyCard.style.display = 'block';
                    filledCard.style.display = 'none';
                } else {
                    emptyCard.style.display = 'none';
                    filledCard.style.display = 'block';
                    container.innerHTML = day.meals.map(function(m, idx) {
                        var q = Number(m.qty) || 1;
                        var bCal = Number(m.baseCal !== undefined ? m.baseCal : m.calories) || 0;
                        var bProt = Number(m.baseProt !== undefined ? m.baseProt : m.protein) || 0;
                        var bCarb = Number(m.baseCarb !== undefined ? m.baseCarb : m.carbs) || 0;
                        var bFat = Number(m.baseFat !== undefined ? m.baseFat : m.fats) || 0;
                        return '<div class="meal-item"><div style="flex:1; min-width:0;"><div class="meal-title">' + m.name + '</div><div class="meal-sub">P: ' + (Math.round(bProt*q*10)/10) + 'g • C: ' + (Math.round(bCarb*q*10)/10) + 'g • F: ' + (Math.round(bFat*q*10)/10) + 'g</div><div class="stepper-box"><button type="button" class="step-btn" data-action="dec" data-idx="' + idx + '">−</button><span style="font-size:0.8rem; font-weight:800; min-width:34px; text-align:center;">' + q + 'x</span><button type="button" class="step-btn" data-action="inc" data-idx="' + idx + '">+</button></div></div><div style="display:flex; align-items:center; gap:0.55rem; flex-shrink:0;"><strong style="color:var(--red); font-size:0.94rem;">' + Math.round(bCal*q) + ' kcal</strong><button type="button" class="remove-btn" data-action="del" data-idx="' + idx + '">&times;</button></div></div>';
                    }).join('');
                }

                document.getElementById('lblWorkoutText').innerText = day.burned + ' kcal burned';
                document.getElementById('barBurn').style.width = Math.min(100, (day.burned / 400) * 100) + '%';
                document.getElementById('valWaterOz').innerText = day.waterCups * 8;
                var cupsHtml = '';
                for (var i = 0; i < 8; i++) {
                    cupsHtml += '<div class="cup ' + (i < day.waterCups ? 'active' : '') + '" data-cup="' + (i+1) + '">' + (i === day.waterCups ? '+' : '') + '</div>';
                }
                document.getElementById('waterCupsBox').innerHTML = cupsHtml;

                document.getElementById('valCurWeight').innerText = profile.weight;
                document.getElementById('valGoalWeight').innerText = profile.goalWeight + ' kg';
                document.getElementById('valBmiSmall').innerText = profile.bmi;
                document.getElementById('lblGainLose').innerText = profile.goalWeight >= profile.weight ? 'Weight to Gain' : 'Weight to Lose';
                document.getElementById('valWeightDiff').innerText = Math.abs(profile.goalWeight - profile.weight).toFixed(1) + ' kg';
                renderCalendar();
            }

            document.getElementById('mealsContainer').addEventListener('click', function(e) {
                var btn = e.target.closest('[data-action]');
                if (!btn) return;
                var idx = Number(btn.dataset.idx), act = btn.dataset.action, day = historyData[activeDate], meal = day.meals[idx];
                if (!meal) return;
                if (act === 'del') {
                    day.meals.splice(idx, 1);
                    persist();
                    renderDashboard();
                    toast('Meal removed');
                    return;
                }
                if (meal.baseCal === undefined) {
                    var oldQ = Number(meal.qty) || 1;
                    meal.baseCal = (Number(meal.calories) || 0) / oldQ;
                    meal.baseProt = (Number(meal.protein) || 0) / oldQ;
                    meal.baseCarb = (Number(meal.carbs) || 0) / oldQ;
                    meal.baseFat = (Number(meal.fats) || 0) / oldQ;
                }
                var nextQty = Math.round(((Number(meal.qty) || 1) + (act === 'inc' ? 0.5 : -0.5)) * 10) / 10;
                if (nextQty <= 0) {
                    day.meals.splice(idx, 1);
                    toast('Meal removed');
                } else {
                    meal.qty = nextQty;
                    meal.calories = Math.round(meal.baseCal * nextQty);
                    meal.protein = Math.round(meal.baseProt * nextQty * 10) / 10;
                    meal.carbs = Math.round(meal.baseCarb * nextQty * 10) / 10;
                    meal.fats = Math.round(meal.baseFat * nextQty * 10) / 10;
                    toast('Updated to ' + nextQty + 'x');
                }
                persist();
                renderDashboard();
            });

            document.getElementById('waterCupsBox').addEventListener('click', function(e) {
                var cup = e.target.closest('.cup');
                if (!cup) return;
                var n = Number(cup.dataset.cup), day = historyData[activeDate];
                day.waterCups = (day.waterCups === n) ? n - 1 : n;
                persist();
                renderDashboard();
            });
            document.getElementById('btnFillWater').addEventListener('click', function() {
                historyData[activeDate].waterCups = 8;
                persist();
                renderDashboard();
                toast('64 fl oz goal done!');
            });
            document.getElementById('moodList').addEventListener('click', function(e) {
                var btn = e.target.closest('.mood-btn');
                if (!btn) return;
                historyData[activeDate].mood = btn.dataset.mood;
                persist();
                renderDashboard();
                toast('Mood: ' + btn.dataset.mood);
            });
            document.getElementById('btnLogMood').addEventListener('click', function() {
                toast(historyData[activeDate].mood ? 'Saved: ' + historyData[activeDate].mood : 'Tap an emoji above first');
            });

            function showPage(pageId, navId) {
                document.querySelectorAll('.page').forEach(function(p) { p.classList.remove('active'); });
                document.getElementById(pageId).classList.add('active');
                document.querySelectorAll('.tab-link').forEach(function(t) { t.classList.remove('active'); });
                if (navId) document.getElementById(navId).classList.add('active');
                if (pageId === 'pageHistory') renderHistoryView();
                window.scrollTo(0, 0);
            }
            document.getElementById('navTracker').addEventListener('click', function() { showPage('pageTracker', 'navTracker'); });
            document.getElementById('navProgress').addEventListener('click', function() { showPage('pageHub', 'navProgress'); activateHub('insights'); });
            document.getElementById('navRecipes').addEventListener('click', function() { showPage('pageHub', 'navRecipes'); activateHub('recipes'); });
            document.getElementById('navFasting').addEventListener('click', function() { showPage('pageHub', 'navFasting'); activateHub('planner'); });
            // Live camera handler is attached by the PSH feature module after the main app script.
            ['btnModeBadge', 'btnEditGoal', 'btnUpdateWeight', 'btnWeightMore'].forEach(function(id) {
                document.getElementById(id).addEventListener('click', function() { openSetup(profile); });
            });

            function openFoodSheet(tab) {
                document.getElementById('foodOverlay').style.display = 'flex';
                document.getElementById('foodSearch').value = '';
                document.getElementById('btnClearSearch').style.display = 'none';
                renderSheetTab(tab || 'forYou');
            }
            function closeFoodSheet() { document.getElementById('foodOverlay').style.display = 'none'; }
            document.getElementById('foodOverlay').addEventListener('click', function(e) { if (e.target.id === 'foodOverlay') closeFoodSheet(); });
            ['btnLogNow', 'btnLogAnother', 'btnEatenMore'].forEach(function(id) {
                document.getElementById(id).addEventListener('click', function() { openFoodSheet('forYou'); });
            });
            document.querySelectorAll('.tab-opt').forEach(function(t) {
                t.addEventListener('click', function() { renderSheetTab(t.dataset.tab); });
            });
            document.getElementById('qaScan').addEventListener('click', function() { closeFoodSheet(); document.getElementById('fabCamera').click(); });
            document.getElementById('qaGallery').addEventListener('click', function() { closeFoodSheet(); triggerGalleryPicker(); });
            document.getElementById('qaManual').addEventListener('click', function() { renderSheetTab('manual'); });
            document.getElementById('qaSay').addEventListener('click', function() { renderSheetTab('sayFood'); });
            document.getElementById('qaBarcode').addEventListener('click', function() { closeFoodSheet(); triggerCameraPicker(); });

            function renderManualForm(area, defaultName) {
                area.innerHTML = '<div style="background:var(--surface-2); border:1px solid var(--border); padding:1rem; border-radius:16px;">' +
                    '<div style="font-weight:800; font-size:0.95rem; margin-bottom:0.3rem;">✍️ Manual Food Entry & Quantity</div>' +
                    '<p style="font-size:0.76rem; color:var(--muted); margin-bottom:0.8rem;">Type any food name & macros (or tap AI Auto-Fill) and adjust quantity before logging.</p>' +
                    '<div style="display:flex; gap:0.45rem; margin-bottom:0.6rem;">' +
                        '<input type="text" id="qlName" class="field-inp" value="' + (defaultName || '') + '" placeholder="Food Name (e.g. Paneer Tikka, Dal, Oats)" style="margin-bottom:0; flex:1;">' +
                        '<button type="button" id="btnAiFillManual" style="background:var(--red-soft); border:1px solid rgba(239,68,68,0.4); color:var(--red); padding:0 0.75rem; border-radius:12px; font-size:0.76rem; font-weight:800; cursor:pointer; white-space:nowrap;">✦ AI Fill</button>' +
                    '</div>' +
                    '<div style="display:grid; grid-template-columns:1fr 1fr; gap:0.6rem; margin-top:0.6rem;">' +
                        '<input type="number" id="qlCal" class="field-inp" placeholder="Calories per 1x (kcal)" style="margin-bottom:0.5rem;">' +
                        '<input type="number" id="qlProt" class="field-inp" placeholder="Protein per 1x (g)" style="margin-bottom:0.5rem;">' +
                        '<input type="number" id="qlCarb" class="field-inp" placeholder="Carbs per 1x (g)" style="margin-bottom:0.5rem;">' +
                        '<input type="number" id="qlFat" class="field-inp" placeholder="Fats per 1x (g)" style="margin-bottom:0.5rem;">' +
                    '</div>' +
                    '<div style="display:flex; align-items:center; justify-content:space-between; background:var(--bg); border:1px solid var(--border); padding:0.55rem 0.75rem; border-radius:12px; margin:0.6rem 0 0.85rem;">' +
                        '<span style="font-size:0.82rem; color:var(--muted); font-weight:700;">Quantity:</span>' +
                        '<div class="stepper-box" style="margin-top:0;">' +
                            '<button type="button" class="step-btn" id="manQtyDec">−</button>' +
                            '<span id="manQtyLabel" style="font-size:0.86rem; font-weight:900; min-width:36px; text-align:center;">1x</span>' +
                            '<button type="button" class="step-btn" id="manQtyInc">+</button>' +
                        '</div>' +
                    '</div>' +
                    '<button type="button" id="btnPreviewManual" class="btn-soft-red" style="margin-top:0; margin-bottom:0.6rem;">Adjust & Preview Item</button>' +
                    '<button type="button" id="btnSubmitQuick" class="btn-primary">+ Save & Log to Daily Tracker</button>' +
                '</div>';

                var manQty = 1;
                function syncManQty() {
                    document.getElementById('manQtyLabel').innerText = manQty + 'x';
                }
                document.getElementById('manQtyDec').addEventListener('click', function() {
                    manQty = Math.max(0.5, Math.round((manQty - 0.5) * 10) / 10);
                    syncManQty();
                });
                document.getElementById('manQtyInc').addEventListener('click', function() {
                    manQty = Math.round((manQty + 0.5) * 10) / 10;
                    syncManQty();
                });

                document.getElementById('btnAiFillManual').addEventListener('click', async function() {
                    var nm = document.getElementById('qlName').value.trim();
                    if (!nm) { toast('Type a food name first'); return; }
                    var fillBtn = document.getElementById('btnAiFillManual');
                    fillBtn.innerText = '...';
                    try {
                        var res = await safeFetch('/parse_text_food', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ text: nm })
                        });
                        var data = await res.json();
                        var first = (data.items && data.items[0]) || data;
                        if (first && !data.error) {
                            document.getElementById('qlCal').value = first.calories || 0;
                            document.getElementById('qlProt').value = first.protein || 0;
                            document.getElementById('qlCarb').value = first.carbs || 0;
                            document.getElementById('qlFat').value = first.fats || 0;
                            toast('AI filled macros for ' + nm);
                        }
                    } catch (e) {
                        toast('Could not auto-fill — enter macros manually');
                    }
                    fillBtn.innerText = '✦ AI Fill';
                });

                function readManualItem() {
                    var name = document.getElementById('qlName').value.trim();
                    var cal = Number(document.getElementById('qlCal').value || 0);
                    var prot = Number(document.getElementById('qlProt').value || 0);
                    var carb = Number(document.getElementById('qlCarb').value || 0);
                    var fat = Number(document.getElementById('qlFat').value || 0);
                    if (!name || cal <= 0) {
                        toast('Enter food name and calories');
                        return null;
                    }
                    return { name: name, calories: cal, protein: prot, carbs: carb, fats: fat, qty: manQty };
                }

                document.getElementById('btnPreviewManual').addEventListener('click', function() {
                    var it = readManualItem();
                    if (it) openMultiAdjuster([it]);
                });

                document.getElementById('btnSubmitQuick').addEventListener('click', function() {
                    var it = readManualItem();
                    if (!it) return;
                    customFoods.unshift({ name: it.name, calories: it.calories, protein: it.protein, carbs: it.carbs, fats: it.fats });
                    pushMeal(it, it.qty);
                    closeFoodSheet();
                });
            }

            function renderSheetTab(tab) {
                document.querySelectorAll('.tab-opt').forEach(function(t) { t.classList.toggle('active', t.dataset.tab === tab); });
                var area = document.getElementById('sheetListArea');
                if (tab === 'forYou') drawPresetList(customFoods.concat(DEFAULT_FOODS));
                else if (tab === 'manual') {
                    renderManualForm(area, document.getElementById('foodSearch').value.trim());
                } else if (tab === 'myFood') {
                    if (!customFoods.length) area.innerHTML = '<p style="text-align:center; color:var(--muted); font-size:0.84rem; padding:1rem 0;">No custom foods yet. Use Manual Add to save one.</p>';
                    else drawPresetList(customFoods);
                } else if (tab === 'history') {
                    var past = [];
                    Object.values(historyData).forEach(function(d) {
                        (d.meals || []).forEach(function(m) {
                            past.push({
                                name: m.name,
                                calories: m.baseCal !== undefined ? m.baseCal : m.calories,
                                protein: m.baseProt !== undefined ? m.baseProt : m.protein,
                                carbs: m.baseCarb !== undefined ? m.baseCarb : m.carbs,
                                fats: m.baseFat !== undefined ? m.baseFat : m.fats
                            });
                        });
                    });
                    if (!past.length) area.innerHTML = '<p style="text-align:center; color:var(--muted); font-size:0.84rem; padding:1rem 0;">No meal history yet.</p>';
                    else drawPresetList(past.slice(-12).reverse());
                } else if (tab === 'sayFood') {
                    area.innerHTML = '<div style="background:var(--surface-2); border:1px solid var(--border); padding:1rem; border-radius:16px;"><div style="font-weight:800; font-size:0.95rem; margin-bottom:0.3rem;">🎙️ Describe Any Food</div><p style="font-size:0.78rem; color:var(--muted); margin-bottom:0.8rem;">AI finds any food you type and lets you adjust the quantity of each item.</p><input type="text" id="sayInp" class="field-inp" placeholder="e.g. 2 paneer paratha with 1 cup curd" style="margin-bottom:0.7rem;"><button type="button" id="btnRunSay" class="btn-primary">Find Food & Adjust Quantity</button></div>';
                    document.getElementById('btnRunSay').addEventListener('click', function() {
                        var q = document.getElementById('sayInp').value.trim();
                        if (q) runTextFoodAI(q);
                    });
                }
            }

            function drawPresetList(list, query) {
                query = query || '';
                visiblePresets = list;
                var area = document.getElementById('sheetListArea');
                var html = '';
                if (query.trim().length > 0) {
                    html += '<div class="preset-card" style="border-color:rgba(239,68,68,0.45); background:rgba(239,68,68,0.08);" id="aiSearchRow"><div><div style="font-weight:800; font-size:0.88rem;">✦ AI Find Any Food: "' + query + '"</div><div style="font-size:0.74rem; color:var(--muted);">Look up nutrition & adjust quantity</div></div><button type="button" class="add-circle" style="background:var(--red); color:#fff;">&rarr;</button></div>';
                }
                if (list.length === 0 && query.trim().length > 0) {
                    html += '<p style="text-align:center; color:var(--muted); font-size:0.8rem; padding:0.5rem 0;">Not in saved list — tap <strong>AI Find</strong> above to look up "' + query + '".</p>';
                }
                html += list.map(function(item, i) {
                    return '<div class="preset-card" data-pidx="' + i + '"><div style="flex:1; cursor:pointer;"><div style="font-weight:700; font-size:0.88rem;">' + item.name + '</div><div style="font-size:0.74rem; color:var(--muted); margin-top:0.15rem;"><span style="color:var(--red);">✔</span> ' + item.calories + ' kcal • P: ' + item.protein + 'g • C: ' + item.carbs + 'g • F: ' + item.fats + 'g</div></div><button type="button" class="add-circle">+</button></div>';
                }).join('');
                area.innerHTML = html;
                var aiRow = document.getElementById('aiSearchRow');
                if (aiRow) aiRow.addEventListener('click', function() { runTextFoodAI(query); });
            }

            document.getElementById('sheetListArea').addEventListener('click', function(e) {
                var card = e.target.closest('[data-pidx]');
                if (!card) return;
                var item = visiblePresets[Number(card.dataset.pidx)];
                if (item) openMultiAdjuster([item]);
            });

            function runSearchQuery() {
                var q = document.getElementById('foodSearch').value.trim();
                if (!q) { toast('Type any food name to search'); return; }
                runTextFoodAI(q);
            }

            document.getElementById('foodSearch').addEventListener('input', function(e) {
                var q = e.target.value;
                document.getElementById('btnClearSearch').style.display = q.length > 0 ? 'block' : 'none';
                var filtered = customFoods.concat(DEFAULT_FOODS).filter(function(f) {
                    return f.name.toLowerCase().indexOf(q.toLowerCase()) !== -1;
                });
                drawPresetList(filtered, q);
            });
            document.getElementById('foodSearch').addEventListener('keydown', function(e) {
                if (e.key === 'Enter') {
                    e.preventDefault();
                    runSearchQuery();
                }
            });
            document.getElementById('btnSearchGo').addEventListener('click', runSearchQuery);
            document.getElementById('btnClearSearch').addEventListener('click', function() {
                document.getElementById('foodSearch').value = '';
                document.getElementById('btnClearSearch').style.display = 'none';
                renderSheetTab('forYou');
            });

            function pushMeal(item, qty, silent) {
                ensureDay(activeDate);
                var q = Number(qty) || 1;
                var bCal = Number(item.baseCal !== undefined ? item.baseCal : item.calories) || 0;
                var bProt = Number(item.baseProt !== undefined ? item.baseProt : item.protein) || 0;
                var bCarb = Number(item.baseCarb !== undefined ? item.baseCarb : item.carbs) || 0;
                var bFat = Number(item.baseFat !== undefined ? item.baseFat : item.fats) || 0;
                historyData[activeDate].meals.push({
                    name: String(item.name || 'Meal'), qty: q, baseCal: bCal, baseProt: bProt, baseCarb: bCarb, baseFat: bFat,
                    calories: Math.round(bCal * q), protein: Math.round(bProt * q * 10) / 10,
                    carbs: Math.round(bCarb * q * 10) / 10, fats: Math.round(bFat * q * 10) / 10
                });
                persist();
                renderDashboard();
                if (!silent) toast('Logged ' + q + 'x ' + item.name + '!');
            }

            function openModal(title, showSpinner) {
                document.getElementById('mainOverlay').style.display = 'flex';
                document.getElementById('modalHeadTitle').innerText = title;
                document.getElementById('modalSpinner').style.display = showSpinner ? 'block' : 'none';
                document.getElementById('modalContent').innerHTML = '';
            }
            function closeModal() { document.getElementById('mainOverlay').style.display = 'none'; }
            document.getElementById('btnCloseModal').addEventListener('click', closeModal);
            document.getElementById('mainOverlay').addEventListener('click', function(e) { if (e.target.id === 'mainOverlay') closeModal(); });

            function openMultiAdjuster(items) {
                closeFoodSheet();
                pendingItems = items.map(function(it) {
                    return { name: it.name, calories: Number(it.calories || 0), protein: Number(it.protein || 0), carbs: Number(it.carbs || 0), fats: Number(it.fats || 0), qty: Number(it.qty || 1) };
                });
                openModal(pendingItems.length > 1 ? 'Adjust ' + pendingItems.length + ' Food Quantities' : 'Adjust Quantity • ' + pendingItems[0].name, false);
                drawPendingItems();
            }

            function drawPendingItems() {
                var tCal = 0, tProt = 0, tCarb = 0, tFat = 0;
                var rows = pendingItems.map(function(it, idx) {
                    var c = Math.round(it.calories * it.qty), p = Math.round(it.protein * it.qty * 10) / 10, cb = Math.round(it.carbs * it.qty * 10) / 10, f = Math.round(it.fats * it.qty * 10) / 10;
                    tCal += c; tProt += p; tCarb += cb; tFat += f;
                    return '<div style="background:var(--surface-2); border:1px solid var(--border); border-radius:14px; padding:0.85rem; margin-bottom:0.65rem;"><div style="display:flex; justify-content:space-between; align-items:flex-start; gap:0.5rem;"><div><div style="font-weight:800; font-size:0.92rem;">' + it.name + '</div><div style="font-size:0.74rem; color:var(--muted); margin-top:0.15rem;"><strong style="color:var(--red);">' + c + ' kcal</strong> • P: ' + p + 'g • C: ' + cb + 'g • F: ' + f + 'g</div></div><div class="stepper-box" style="margin-top:0;"><button type="button" class="step-btn" data-pact="dec" data-pidx="' + idx + '">−</button><span style="font-size:0.82rem; font-weight:800; min-width:34px; text-align:center;">' + it.qty + 'x</span><button type="button" class="step-btn" data-pact="inc" data-pidx="' + idx + '">+</button></div></div></div>';
                }).join('');
                var body = document.getElementById('modalContent');
                body.innerHTML = '<p style="font-size:0.78rem; color:var(--muted); margin-bottom:0.45rem;">AI nutrition values are estimates; portion size, recipe and added oil/ghee can change them.</p><p style="font-size:0.78rem; color:var(--muted); margin-bottom:0.75rem;">Adjust each food quantity (− / +) before logging to your daily tracker:</p><div id="pendingListWrap">' + rows + '</div><div style="display:grid; grid-template-columns:repeat(4,1fr); gap:0.5rem; text-align:center; background:#18181d; border:1px solid rgba(239,68,68,0.3); padding:0.75rem; border-radius:12px; margin:0.85rem 0 1rem;"><div><div style="font-size:0.68rem; color:var(--muted);">Total Cal</div><strong>' + Math.round(tCal) + '</strong></div><div><div style="font-size:0.68rem; color:var(--muted);">Protein</div><strong style="color:var(--red);">' + (Math.round(tProt*10)/10) + 'g</strong></div><div><div style="font-size:0.68rem; color:var(--muted);">Carbs</div><strong>' + (Math.round(tCarb*10)/10) + 'g</strong></div><div><div style="font-size:0.68rem; color:var(--muted);">Fats</div><strong>' + (Math.round(tFat*10)/10) + 'g</strong></div></div><button type="button" id="btnConfirmPending" class="btn-primary">+ Log ' + pendingItems.length + ' Item' + (pendingItems.length > 1 ? 's' : '') + ' (' + Math.round(tCal) + ' kcal)</button>';
                document.getElementById('pendingListWrap').addEventListener('click', function(e) {
                    var btn = e.target.closest('[data-pact]');
                    if (!btn) return;
                    var idx = Number(btn.dataset.pidx), next = Math.round((pendingItems[idx].qty + (btn.dataset.pact === 'inc' ? 0.5 : -0.5)) * 10) / 10;
                    if (next <= 0) {
                        pendingItems.splice(idx, 1);
                        if (!pendingItems.length) { closeModal(); return; }
                    } else pendingItems[idx].qty = next;
                    drawPendingItems();
                });
                document.getElementById('btnConfirmPending').addEventListener('click', function() {
                    pendingItems.forEach(function(it) { pushMeal(it, it.qty, true); });
                    toast('Logged ' + pendingItems.length + ' item' + (pendingItems.length > 1 ? 's' : '') + '!');
                    closeModal();
                });
            }

            async function runTextFoodAI(text) {
                closeFoodSheet();
                openModal('Finding "' + text + '"...', true);
                try {
                    var res = await safeFetch('/parse_text_food', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ text: text })
                    }, function() {
                        document.getElementById('modalContent').innerHTML = '<p style="text-align:center; font-size:0.8rem; color:#fca5a5;">Slow internet connection — still looking up food...</p>';
                    });
                    var data = await res.json();
                    document.getElementById('modalSpinner').style.display = 'none';
                    if (data.error) { document.getElementById('modalContent').innerHTML = '<p style="color:var(--red);">' + data.error + '</p>'; return; }
                    openMultiAdjuster(data.items || [data]);
                } catch (err) {
                    document.getElementById('modalSpinner').style.display = 'none';
                    document.getElementById('modalContent').innerHTML = '<p style="color:var(--red);">Slow or offline internet connection. Please check your signal and retry.</p>';
                }
            }

            // Compress every captured/selected photo on the device before uploading it.
            // The original camera image is never sent to the server.
            function compressFoodPhoto(file) {
                return new Promise(function(resolve, reject) {
                    var reader = new FileReader();
                    reader.onerror = function() { reject(new Error('Could not read the photo.')); };
                    reader.onload = function(ev) {
                        var img = new Image();
                        img.onerror = function() { reject(new Error('This photo format could not be opened.')); };
                        img.onload = async function() {
                            try {
                                var maxEdge = 1280, quality = 0.78, blob = null;
                                var canvas = document.createElement('canvas');
                                var scale = Math.min(1, maxEdge / Math.max(img.width, img.height));
                                canvas.width = Math.max(1, Math.round(img.width * scale));
                                canvas.height = Math.max(1, Math.round(img.height * scale));
                                var ctx = canvas.getContext('2d', { alpha: false });
                                ctx.fillStyle = '#ffffff';
                                ctx.fillRect(0, 0, canvas.width, canvas.height);
                                ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
                                // Try progressively lower JPEG quality; reduce dimensions if needed.
                                for (var attempt = 0; attempt < 8; attempt++) {
                                    blob = await new Promise(function(done) { canvas.toBlob(done, 'image/jpeg', quality); });
                                    if (blob && blob.size <= 450 * 1024) break;
                                    if (quality > 0.5) quality -= 0.08;
                                    else {
                                        canvas.width = Math.max(480, Math.round(canvas.width * 0.82));
                                        canvas.height = Math.max(480, Math.round(canvas.height * 0.82));
                                        ctx = canvas.getContext('2d', { alpha: false });
                                        ctx.fillStyle = '#ffffff'; ctx.fillRect(0, 0, canvas.width, canvas.height);
                                        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
                                        quality = 0.62;
                                    }
                                }
                                if (!blob) throw new Error('Photo compression failed.');
                                var fr = new FileReader();
                                fr.onerror = function() { reject(new Error('Could not prepare the compressed photo.')); };
                                fr.onload = function() { resolve({ dataUrl: fr.result, originalSize: file.size, compressedSize: blob.size }); };
                                fr.readAsDataURL(blob);
                            } catch (err) { reject(err); }
                        };
                        img.src = ev.target.result;
                    };
                    reader.readAsDataURL(file);
                });
            }

            async function handleFoodPhotoChange(e) {
                var file = e.target.files && e.target.files[0];
                if (!file) return;
                openModal('Compressing Photo...', true);
                try {
                    var compressed = await compressFoodPhoto(file);
                    var before = (compressed.originalSize / 1024).toFixed(0);
                    var after = (compressed.compressedSize / 1024).toFixed(0);
                    document.getElementById('modalHeadTitle').innerText = 'AI Identifying Food...';
                    document.getElementById('modalContent').innerHTML = '<p style="text-align:center;font-size:0.78rem;color:var(--muted);">Photo optimized: ' + before + ' KB → ' + after + ' KB</p>';
                    safeFetch('/scan_food', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ image: compressed.dataUrl })
                    }, function() {
                        document.getElementById('modalContent').innerHTML = '<p style="text-align:center; font-size:0.82rem; color:#fca5a5;">⚠️ Slow internet connection — AI is identifying your food, please wait...</p>';
                    }).then(async function(res) {
                        var raw = await res.text();
                        document.getElementById('modalSpinner').style.display = 'none';
                        try {
                            var data = JSON.parse(raw);
                            if (data.error) { document.getElementById('modalContent').innerHTML = '<p style="color:var(--red); font-size:0.85rem;">' + data.error + '</p>'; return; }
                            openMultiAdjuster(data.items || [data]);
                        } catch (pe) {
                            document.getElementById('modalContent').innerHTML = '<p style="color:var(--red); font-size:0.85rem;">Server error (' + res.status + ')</p>';
                        }
                    }).catch(function() {
                        document.getElementById('modalSpinner').style.display = 'none';
                        document.getElementById('modalContent').innerHTML = '<p style="color:var(--red); font-size:0.85rem;">⚠️ Slow or offline internet connection. Check your signal and try again.</p>';
                    });
                } catch (err) {
                    document.getElementById('modalSpinner').style.display = 'none';
                    document.getElementById('modalContent').innerHTML = '<p style="color:var(--red);font-size:0.85rem;">' + String(err.message || 'Could not prepare photo.') + '</p>';
                } finally {
                    e.target.value = '';
                }
            }
            document.getElementById('camInput').addEventListener('change', handleFoodPhotoChange);
            document.getElementById('galleryInput').addEventListener('change', handleFoodPhotoChange);

            function openWorkoutSheet() {
                openModal('🔥 Log Burned Calories', false);
                document.getElementById('modalContent').innerHTML = '<label class="field-lbl">Workout / Activity Name</label><input type="text" id="inpWkName" class="field-inp" placeholder="e.g. 60 min Powerlifting / Walk"><label class="field-lbl">Calories Burned (kcal)</label><input type="number" id="inpWkCal" class="field-inp" placeholder="e.g. 300"><button type="button" id="btnSaveWk" class="btn-primary">+ Add Burned Calories</button>';
                document.getElementById('btnSaveWk').addEventListener('click', function() {
                    var kcal = Number(document.getElementById('inpWkCal').value || 0);
                    if (kcal > 0) {
                        historyData[activeDate].burned += kcal;
                        persist();
                        renderDashboard();
                        closeModal();
                        toast('+' + kcal + ' kcal burned added!');
                    }
                });
            }
            document.getElementById('btnAddWorkout').addEventListener('click', openWorkoutSheet);
            document.getElementById('btnBurnMore').addEventListener('click', openWorkoutSheet);

            function renderHistoryView() {
                document.getElementById('historyList').innerHTML = Object.keys(historyData).sort().reverse().map(function(date) {
                    var d = historyData[date];
                    var cal = d.meals.reduce(function(s, m) { return s + (Number(m.calories) || 0); }, 0);
                    var p = Math.round(d.meals.reduce(function(s, m) { return s + (Number(m.protein) || 0); }, 0) * 10) / 10;
                    var c = Math.round(d.meals.reduce(function(s, m) { return s + (Number(m.carbs) || 0); }, 0) * 10) / 10;
                    var f = Math.round(d.meals.reduce(function(s, m) { return s + (Number(m.fats) || 0); }, 0) * 10) / 10;
                    return '<div class="panel"><div style="display:flex; justify-content:space-between; align-items:center; padding-bottom:0.5rem; margin-bottom:0.6rem; border-bottom:1px solid var(--border);"><strong>' + (date === TODAY ? 'Today (' + date + ')' : date) + '</strong><strong style="color:var(--red);">' + cal + ' kcal</strong></div><div style="display:flex; justify-content:space-between; font-size:0.8rem; color:var(--muted); margin-bottom:0.6rem;"><span>Protein: <strong style="color:#fff;">' + p + 'g</strong></span><span>Carbs: <strong style="color:#fff;">' + c + 'g</strong></span><span>Fats: <strong style="color:#fff;">' + f + 'g</strong></span></div>' + (!d.meals.length ? '<div style="font-size:0.78rem; color:var(--muted);">No meals logged</div>' : d.meals.map(function(m) { return '<div style="font-size:0.82rem; padding:0.25rem 0;">• ' + (m.qty || 1) + 'x ' + m.name + ' (' + m.calories + ' kcal, ' + m.protein + 'g P)</div>'; }).join('')) + '</div>';
                }).join('');
            }
            document.getElementById('btnResetAll').addEventListener('click', function() {
                historyData = {};
                ensureDay(TODAY);
                activeDate = TODAY;
                persist();
                renderWeekBar();
                renderDashboard();
                renderHistoryView();
                toast('All history reset to 0');
            });

            function formatReply(txt) {
                return txt.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
                    .replace(/###\\s*(.+)/g, '<div style="font-weight:800; color:var(--red); margin:0.55rem 0 0.25rem;">$1</div>')
                    .replace(/\*\*(.+?)\*\*/g, '<strong style="color:#fff;">$1</strong>')
                    .replace(/^\*\s+(.+)/gm, '<div style="padding-left:0.75rem; margin:0.2rem 0;">• $1</div>')
                    .replace(/\\n/g, '<br>');
            }
            function drawChat() {
                var box = document.getElementById('chatStream');
                if (!box) return;
                box.innerHTML = chatHistory.map(function(m) {
                    if (m.role === 'user') return '<div class="msg-user">' + m.text + '</div>';
                    if (m.role === 'typing') return '<div class="msg-ai">Thinking...</div>';
                    return '<div class="msg-ai">' + formatReply(m.text) + '</div>';
                }).join('');
                box.scrollTop = box.scrollHeight;
            }
            async function sendChat(msgText) {
                var inp = document.getElementById('coachInp'), q = (msgText || inp.value).trim();
                if (!q) return;
                inp.value = '';
                chatHistory.push({ role: 'user', text: q }, { role: 'typing', text: '' });
                drawChat();
                try {
                    var res = await safeFetch('/coach_chat', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ message: q, profile: profile, todayMeals: historyData[activeDate].meals })
                    }, function() {
                        chatHistory = chatHistory.filter(function(m) { return m.role !== 'typing'; });
                        chatHistory.push({ role: 'ai', text: '⚠️ *Slow internet connection — still generating your reply...*' });
                        drawChat();
                    });
                    var data = await res.json();
                    chatHistory = chatHistory.filter(function(m) { return m.role !== 'typing' && m.text.indexOf('Slow internet connection') === -1; });
                    chatHistory.push({ role: 'ai', text: data.reply });
                    drawChat();
                } catch (err) {
                    chatHistory = chatHistory.filter(function(m) { return m.role !== 'typing'; });
                    chatHistory.push({ role: 'ai', text: '⚠️ **Slow or offline internet connection.** Please check your network and retry.' });
                    drawChat();
                }
            }
            document.getElementById('btnOpenCoach').addEventListener('click', function() {
                openModal('✦ PSH Diet AI Coach', false);
                if (!chatHistory.length) {
                    var nm = profile ? profile.name : 'Athlete';
                    var md = profile ? (profile.goalMode || 'bulk').toUpperCase() : 'BULK';
                    var cl = profile ? profile.goalCal : 0;
                    chatHistory.push({ role: 'ai', text: 'Hey **' + nm + '**! I’m your PSH nutrition assistant. Ask me about your meals, food choices or nutrition today.' });
                }
                document.getElementById('modalContent').innerHTML = '<div class="coach-banner"><div class="coach-icon">✦</div><div><div style="font-weight:850; font-size:0.96rem;">PSH AI Coach</div><div style="font-size:0.74rem; color:var(--muted); margin-top:2px;">Nutrition help, without the long lectures</div></div><div style="margin-left:auto; color:#4ade80; font-size:0.7rem; font-weight:800;">● READY</div></div><div class="chat-box" id="chatStream"></div><div style="font-size:0.68rem; color:var(--muted); font-weight:800; letter-spacing:.08em; margin:0 0 .45rem .15rem;">QUICK ASK</div><div class="chips-scroll" id="coachChips"><button type="button" class="chip-btn" data-q="Give me a quick summary of my meals today.">Today’s meals</button><button type="button" class="chip-btn" data-q="Suggest a balanced meal idea.">Meal ideas</button><button type="button" class="chip-btn" data-q="What are some good protein-rich foods?">Protein foods</button></div><div style="display:flex; gap:0.55rem; align-items:center;"><input type="text" id="coachInp" placeholder="Message your coach..." autocomplete="off"><button type="button" id="btnSendCoach" aria-label="Send message">Send</button></div>';
                drawChat();
                document.getElementById('coachChips').addEventListener('click', function(e) {
                    var c = e.target.closest('[data-q]');
                    if (c) sendChat(c.dataset.q);
                });
                document.getElementById('btnSendCoach').addEventListener('click', function() { sendChat(); });
                document.getElementById('coachInp').addEventListener('keydown', function(e) { if (e.key === 'Enter') sendChat(); });
            });

            if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js');
            if (!profile || !profile.name) openSetup(profile);
            else {
                renderWeekBar();
                renderDashboard();
            }
        })();
    </script>

<script>
(function(){
 const $=id=>document.getElementById(id); const read=(k,d)=>{try{return JSON.parse(localStorage.getItem(k))??d}catch(e){return d}};
 const write=(k,v)=>localStorage.setItem(k,JSON.stringify(v));
 let pantry=read('pshdiet_pantry',[]), plans=read('pshdiet_plans',{}), saved=read('pshdiet_saved_recipes',[]), submissions=read('pshdiet_recipe_submissions',[]);
 document.querySelectorAll('#pageTracker .sec-header').forEach(h=>{const label=(h.querySelector('h2')?.textContent||'').trim();if(label==='Weight'||label==='Budget'||label==='Burned'){h.style.display='none';if(h.nextElementSibling)h.nextElementSibling.style.display='none';}});
 function msg(t){const el=$('accountMessage'); if(el)el.textContent=t; const toast=$('toast');if(toast){toast.textContent=t;toast.classList.add('visible');setTimeout(()=>toast.classList.remove('visible'),2400)}}
 window.activateHub=function(key){document.querySelectorAll('.hub-section').forEach(x=>x.classList.remove('active'));const el=$('hub-'+key);if(el)el.classList.add('active');document.querySelectorAll('#hubTabs button').forEach(b=>b.classList.toggle('active',b.dataset.hub===key));if(key==='kitchen')renderPantry();if(key==='planner')renderPlans();if(key==='insights')renderInsights();if(key==='settings'){const p=read('pshdiet_profile',{});$('settingsName').value=p.name||'';checkAccount();}};
 $('hubTabs').addEventListener('click',e=>{const b=e.target.closest('[data-hub]');if(b)activateHub(b.dataset.hub)});
 function renderPantry(){ $('pantryList').innerHTML=pantry.length?pantry.map((x,i)=>`<div class="hub-item"><span>${esc(x.name)} <small class="hub-muted">${esc(x.qty||'')}</small></span><span><small class="hub-pill">${x.expiry?'Exp '+esc(x.expiry):'In pantry'}</small> <button class="hub-action" data-del-pantry="${i}">×</button></span></div>`).join(''):'<p class="hub-muted">Your pantry is empty.</p>'; }
 function renderPlans(){const d=$('planDate').value||new Date().toISOString().slice(0,10);$('planDate').value=d;const rows=plans[d]||[];$('mealPlanList').innerHTML=rows.length?rows.map((x,i)=>`<div class="hub-item"><span><b>${esc(x.meal)}</b> · ${esc(x.food)}</span><button class="hub-action" data-del-plan="${i}">×</button></div>`).join(''):'<p class="hub-muted">No meals planned for this date.</p>';}
 let communityRecipes=[];async function loadCommunityRecipes(){try{const r=await fetch('/api/recipes');const d=await r.json();communityRecipes=d.recipes||[];renderRecipes();}catch(e){communityRecipes=[];}} function renderRecipes(){const q=($('recipeSearch').value||'').toLowerCase();const base=[{name:'Dal, rice & seasonal vegetables',desc:'A familiar balanced meal with pulses, grains and vegetables.'},{name:'Paneer and vegetable wrap',desc:'Paneer, vegetables and curd in a roti wrap.'},{name:'Oats, milk and banana bowl',desc:'A simple breakfast with oats, milk and fruit.'},{name:'Chana chaat',desc:'Chickpeas with cucumber, tomato, lemon and spices.'}];const all=base.concat(communityRecipes.map(x=>({name:x.title,desc:x.content})),saved);$('recipeResults').innerHTML=all.filter(x=>(x.name+' '+(x.desc||'')).toLowerCase().includes(q)).map((x,i)=>`<div class="hub-item"><div><b>${esc(x.name)}</b><div class="hub-muted">${esc(x.desc||'Saved recipe')}</div></div><button class="hub-action" data-save-recipe="${i}">Save</button></div>`).join('')||'<p class="hub-muted">No matching recipes.</p>'; $('savedRecipes').innerHTML=saved.length?saved.map((x,i)=>`<div class="hub-item"><span>${esc(x.name)}</span><button class="hub-action" data-remove-recipe="${i}">Remove</button></div>`).join(''):'<p class="hub-muted">No saved recipes yet.</p>'; }
 function renderInsights(){const hist=read('pshdiet_history',{});let days=0,meals=0;Object.values(hist).forEach(d=>{if(d&&Array.isArray(d.meals)&&d.meals.length){days++;meals+=d.meals.length}});$('insightDays').textContent=days;$('insightMeals').textContent=meals;$('insightSaved').textContent=saved.length;const achievements=[['First entry',meals>=1,'Log your first meal'],['Consistent logger',days>=7,'Log meals on seven different days'],['Recipe collector',saved.length>=3,'Save three recipes'],['Kitchen organiser',pantry.length>=5,'Add five pantry ingredients']];$('achievementList').innerHTML='<h3 style="margin-top:1rem">Achievements</h3>'+achievements.map(a=>`<div class="hub-item"><span>${a[1]?'✓':'○'} ${a[0]}<div class="hub-muted">${a[2]}</div></span><span class="hub-pill">${a[1]?'Unlocked':'In progress'}</span></div>`).join('');}
 function esc(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
 $('btnAddPantry').addEventListener('click',()=>{const name=$('pantryName').value.trim();if(!name)return msg('Enter an ingredient first.');pantry.push({name,qty:$('pantryQty').value.trim(),expiry:$('pantryExpiry').value});write('pshdiet_pantry',pantry);$('pantryName').value='';$('pantryQty').value='';renderPantry();msg('Ingredient added.');});
 $('pantryList').addEventListener('click',e=>{const b=e.target.closest('[data-del-pantry]');if(b){pantry.splice(+b.dataset.delPantry,1);write('pshdiet_pantry',pantry);renderPantry();}});
 $('btnAddPlan').addEventListener('click',()=>{const d=$('planDate').value,food=$('planFood').value.trim();if(!food)return msg('Enter a meal idea.');(plans[d]||(plans[d]=[])).push({meal:$('planMeal').value,food});write('pshdiet_plans',plans);$('planFood').value='';renderPlans();});
 $('mealPlanList').addEventListener('click',e=>{const b=e.target.closest('[data-del-plan]');if(b){const d=$('planDate').value;plans[d].splice(+b.dataset.delPlan,1);write('pshdiet_plans',plans);renderPlans();}});$('planDate').addEventListener('change',renderPlans);
 $('btnGrocery').addEventListener('click',()=>{const planned=Object.values(plans).flat().map(x=>x.food.toLowerCase());const have=pantry.map(x=>x.name.toLowerCase());const missing=[...new Set(planned.filter(x=>!have.some(h=>x.includes(h)||h.includes(x))))];$('groceryList').innerHTML='<h3>Suggested shopping notes</h3>'+(missing.length?missing.map(x=>`<div class="hub-item">${esc(x)}</div>`).join(''):'<p class="hub-muted">No obvious gaps from meal names and pantry entries.</p>');});
 $('recipeSearch').addEventListener('input',renderRecipes);$('btnNewRecipe').addEventListener('click',()=>$('recipeSubmitBox').style.display='block');
 $('btnSubmitRecipe').addEventListener('click',()=>{const name=$('submitRecipeName').value.trim(),text=$('submitRecipeText').value.trim();if(!name||!text)return msg('Add a recipe name and details.');(async()=>{try{const ar=await fetch('/api/auth/status');const ad=await ar.json();if(ad.authenticated){const rr=await fetch('/api/recipes',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({title:name,content:text})});const rd=await rr.json();if(!rr.ok)throw new Error(rd.error||'Submission failed');msg('Recipe submitted for moderation.');}else{submissions.push({name,text,status:'Local draft',created:new Date().toISOString()});write('pshdiet_recipe_submissions',submissions);msg('Saved as a local draft. Sign in to submit for community review.');}$('submitRecipeName').value='';$('submitRecipeText').value='';$('recipeSubmitBox').style.display='none';}catch(err){msg(err.message||'Could not submit recipe.');}})();});
 $('recipeResults').addEventListener('click',e=>{const b=e.target.closest('[data-save-recipe]');if(!b)return;const q=($('recipeSearch').value||'').toLowerCase();const base=[{name:'Dal, rice & seasonal vegetables',desc:'A familiar balanced meal with pulses, grains and vegetables.'},{name:'Paneer and vegetable wrap',desc:'Paneer, vegetables and curd in a roti wrap.'},{name:'Oats, milk and banana bowl',desc:'A simple breakfast with oats, milk and fruit.'},{name:'Chana chaat',desc:'Chickpeas with cucumber, tomato, lemon and spices.'}];const x=base.concat(saved).filter(x=>(x.name+' '+(x.desc||'')).toLowerCase().includes(q))[+b.dataset.saveRecipe];if(x&&!saved.some(y=>y.name===x.name)){saved.push(x);write('pshdiet_saved_recipes',saved);renderRecipes();msg('Recipe saved.');}});
 $('savedRecipes').addEventListener('click',e=>{const b=e.target.closest('[data-remove-recipe]');if(b){saved.splice(+b.dataset.removeRecipe,1);write('pshdiet_saved_recipes',saved);renderRecipes();}});
 $('btnGenerateRecipe').addEventListener('click',async()=>{const q=$('recipeSearch').value.trim()||'simple balanced Indian meal';$('recipeResults').innerHTML='<p class="hub-muted">Creating a recipe idea…</p>';try{const r=await fetch('/coach_chat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({message:'Suggest one practical, balanced recipe for: '+q+'. Give a short name, ingredients and simple steps. Avoid restrictive diet advice.',profile:{},todayMeals:[]})});const d=await r.json();$('recipeResults').innerHTML='<div class="hub-card"><b>AI recipe idea</b><p class="hub-muted" style="white-space:pre-wrap">'+esc(d.reply||d.error||'Unavailable')+'</p><button id="btnSaveAiRecipe" class="hub-action">Save this idea</button></div>';const btn=$('btnSaveAiRecipe');if(btn)btn.onclick=()=>{saved.push({name:q,desc:d.reply||''});write('pshdiet_saved_recipes',saved);renderRecipes();msg('Recipe idea saved.');};}catch(e){$('recipeResults').textContent='Could not generate a recipe. Try again later.';}});
 $('btnSaveProfile').addEventListener('click',()=>{const p=read('pshdiet_profile',{});p.name=$('settingsName').value.trim()||'Guest';write('pshdiet_profile',p);msg('Profile saved.');});
 async function checkAccount(){try{const r=await fetch('/api/auth/status');const d=await r.json();$('accountStatus').textContent=d.authenticated?'Signed in as @'+d.user.username:'Guest mode · this device only';}catch(e){$('accountStatus').textContent='Account status unavailable. Guest mode remains available.';}}
 async function accountAction(path){const body={username:$('accountUsername').value.trim(),password:$('accountPassword').value};if(path.endsWith('register'))body.display_name=$('accountDisplay').value.trim()||body.username;try{const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});const d=await r.json();msg(d.error|| (d.authenticated||d.created?'Account action successful.':'Request complete.'));checkAccount();}catch(e){msg('Account service unavailable. Guest mode remains available.');}}
 $('btnRegister').addEventListener('click',()=>accountAction('/api/auth/register'));$('btnLogin').addEventListener('click',()=>accountAction('/api/auth/login'));$('btnLogout').addEventListener('click',async()=>{try{await fetch('/api/auth/logout',{method:'POST'});msg('Logged out.');checkAccount();}catch(e){msg('Could not log out right now.');}});
 $('btnExportData').addEventListener('click',()=>{const keys=['pshdiet_profile','pshdiet_history','pshdiet_custom_foods','pshdiet_pantry','pshdiet_plans','pshdiet_saved_recipes','pshdiet_recipe_submissions'];const data={exportedAt:new Date().toISOString()};keys.forEach(k=>data[k]=read(k,null));const a=document.createElement('a'),url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}));a.href=url;a.download='psh-diet-export.json';a.click();URL.revokeObjectURL(url);});
 $('btnDeleteData').addEventListener('click',()=>{if(!confirm('Delete all PSH Diet data stored in this browser? Export first if needed.'))return;['pshdiet_profile','pshdiet_history','pshdiet_custom_foods','pshdiet_pantry','pshdiet_plans','pshdiet_saved_recipes','pshdiet_recipe_submissions'].forEach(k=>localStorage.removeItem(k));msg('Local data deleted. Reloading…');setTimeout(()=>location.reload(),700);});
 $('btnDeleteAccount').addEventListener('click',async()=>{if(!confirm('Permanently delete your PSH Diet account and submitted recipes? This cannot be undone.'))return;try{const r=await fetch('/api/auth/account',{method:'DELETE'});const d=await r.json();msg(d.error||'Account deleted.');checkAccount();}catch(e){msg('Account deletion is unavailable.');}});
 $('btnNotifications').addEventListener('click',async()=>{if(!('Notification'in window)){msg('This browser does not support notifications.');return;}const p=await Notification.requestPermission();msg(p==='granted'?'Notifications enabled. Reminder scheduling is not configured yet.':'Notification permission not granted.');});
 // Live camera: stop tracks on close, compress before sending to the existing food-analysis endpoint.
 let stream=null;async function openCamera(){if(!navigator.mediaDevices?.getUserMedia){msg('Live camera is unavailable; use the photo button instead.');document.getElementById('camInput').click();return;}try{stream=await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:'environment'}},audio:false});$('pshCameraVideo').srcObject=stream;$('pshCameraLayer').style.display='flex';$('cameraStatus').textContent='Camera ready. Capture a clear food photo.';}catch(e){msg('Camera permission unavailable. You can use gallery upload.');document.getElementById('camInput').click();}}
 function closeCamera(){if(stream){stream.getTracks().forEach(t=>t.stop());stream=null;}$('pshCameraVideo').srcObject=null;$('pshCameraLayer').style.display='none';}
 $('fabCamera').removeEventListener('click',window.__pshOldCameraHandler||(()=>{}));$('fabCamera').addEventListener('click',openCamera);$('btnCloseCamera').addEventListener('click',closeCamera);
 $('btnCaptureFood').addEventListener('click',async()=>{const v=$('pshCameraVideo'),c=$('pshCameraCanvas');if(!v.videoWidth)return msg('Wait for the camera preview.');const scale=Math.min(1,1280/v.videoWidth);c.width=Math.round(v.videoWidth*scale);c.height=Math.round(v.videoHeight*scale);c.getContext('2d').drawImage(v,0,0,c.width,c.height);const data=c.toDataURL('image/jpeg',.78);$('cameraStatus').textContent='Analysing food…';$('btnCaptureFood').disabled=true;try{const r=await fetch('/scan_food',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({image:data})});const d=await r.json();$('cameraResult').innerHTML=d.items?d.items.map(x=>`<div class="hub-item"><b>${esc(x.name)}</b><span class="hub-muted">Food identified · review before logging</span></div>`).join(''):'<p>'+esc(d.error||'Could not identify food.')+'</p>';$('cameraStatus').textContent='Review the estimate, then add the food using the manual tracker if needed.';}catch(e){$('cameraStatus').textContent='Scanner request failed. Try again or use manual entry.';}finally{$('btnCaptureFood').disabled=false;}});
 // Coach voice input/output controls.
 const originalOpenCoach=$('btnOpenCoach').onclick;
 $('btnOpenCoach').addEventListener('click',()=>setTimeout(()=>{const row=$('coachInp')?.parentElement;if(!row||$('btnVoiceCoach'))return;const mic=document.createElement('button');mic.id='btnVoiceCoach';mic.type='button';mic.textContent='🎙';mic.title='Speak your question';mic.style.cssText='height:44px;border-radius:14px;border:1px solid #444;background:#202027;color:white;padding:0 .8rem';row.insertBefore(mic,$('btnSendCoach'));mic.onclick=()=>{const SR=window.SpeechRecognition||window.webkitSpeechRecognition;if(!SR){msg('Speech recognition is not supported in this browser.');return;}const rec=new SR();rec.lang='en-IN';rec.onresult=e=>{$('coachInp').value=e.results[0][0].transcript;};rec.start();};const speaker=document.createElement('button');speaker.id='btnVoiceOutput';speaker.type='button';speaker.textContent='🔈';speaker.title='Toggle spoken AI replies';speaker.dataset.enabled='false';speaker.style.cssText=mic.style.cssText;row.insertBefore(speaker,$('btnSendCoach'));speaker.onclick=()=>{speaker.dataset.enabled=speaker.dataset.enabled==='true'?'false':'true';speaker.textContent=speaker.dataset.enabled==='true'?'🔊':'🔈';msg(speaker.dataset.enabled==='true'?'Voice replies enabled.':'Voice replies disabled.');};const stream=$('chatStream');if(stream&&!stream.dataset.voiceObserver){const observer=new MutationObserver(()=>{const enabled=$('btnVoiceOutput')?.dataset.enabled==='true';const last=stream.querySelector('.msg-ai:last-child');if(enabled&&last&&last.textContent.trim()&&last.textContent!=='Thinking...'&&'speechSynthesis'in window){speechSynthesis.cancel();const u=new SpeechSynthesisUtterance(last.textContent);u.lang='en-IN';speechSynthesis.speak(u);}});observer.observe(stream,{childList:true,subtree:true});stream.dataset.voiceObserver='1';}},50));
 document.addEventListener('click',e=>{const t=e.target;if(t&&t.id==='btnSendCoach'){setTimeout(()=>{const last=document.querySelector('#chatStream .msg-ai:last-child');if(last&&'speechSynthesis'in window){const utter=new SpeechSynthesisUtterance(last.textContent);utter.lang='en-IN';speechSynthesis.cancel();speechSynthesis.speak(utter);}},900);}});
 $('planDate').value=new Date().toISOString().slice(0,10);renderRecipes();loadCommunityRecipes();renderPantry();renderPlans();renderInsights();checkAccount();
})();
</script>

    <div style="max-width:520px;margin:1.5rem auto;padding:0 1rem 1rem;text-align:center;font-size:.78rem;color:#a1a1aa;"><a href="/privacy" style="color:#fca5a5;text-decoration:underline;">Privacy & Data Information</a></div>
</body>
</html>'''

def find_user_by_id(user_id):
    conn = db_connect()
    try:
        row = db_execute(conn, 'SELECT id, username, display_name, password_hash, is_active FROM users WHERE id=%s', (user_id,)).fetchone()
        return UserRecord(row) if row else None
    finally:
        conn.close()

@app.route('/api/auth/status', methods=['GET'])
def auth_status():
    if not app.secret_key:
        return jsonify({'authenticated': False, 'mode': 'guest'})
    user_id = session.get('user_id')
    if not user_id or not _database_url:
        return jsonify({'authenticated': False, 'mode': 'guest'})
    try:
        user = find_user_by_id(user_id)
    except Exception:
        app.logger.exception('Account status lookup failed')
        return jsonify({'authenticated': False, 'mode': 'guest'})
    if not user or not user.is_active:
        session.clear()
        return jsonify({'authenticated': False, 'mode': 'guest'})
    return jsonify({'authenticated': True, 'mode': 'account', 'user': user.public_dict()})

@app.route('/api/auth/register', methods=['POST'])
@rate_limit(5, 300, shared=True)
def auth_register():
    if not app.secret_key:
        return jsonify({'error': 'Account security is not configured. Guest mode is still available.'}), 503
    if not _database_url:
        return jsonify({'error': 'Account publishing is not configured yet. Guest mode is still available.'}), 503
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'Please send a valid JSON request.'}), 400
    username = str(data.get('username', '')).strip().lower()
    display_name = str(data.get('display_name', '')).strip()
    password = data.get('password', '')
    if not re.fullmatch(r'[a-z0-9_]{3,24}', username):
        return jsonify({'error': 'Username must be 3–24 characters using letters, numbers or underscores.'}), 400
    if not display_name or len(display_name) > 60:
        return jsonify({'error': 'Display name must be 1–60 characters.'}), 400
    if not isinstance(password, str) or len(password) < 12 or len(password) > 128:
        return jsonify({'error': 'Password must be between 12 and 128 characters.'}), 400
    conn = None
    try:
        conn = db_connect()
        db_execute(conn, 'INSERT INTO users (username, display_name, password_hash) VALUES (%s, %s, %s)',
                   (username, display_name, generate_password_hash(password, method='scrypt')))
        conn.commit()
        row = db_execute(conn, 'SELECT id, username, display_name, password_hash, is_active FROM users WHERE username=%s', (username,)).fetchone()
        user = UserRecord(row)
    except Exception as exc:
        if conn is not None:
            conn.rollback()
        if 'unique' in str(exc).lower() or 'duplicate' in str(exc).lower():
            return jsonify({'error': 'That username is already taken.'}), 409
        app.logger.exception('Account registration failed')
        return jsonify({'error': 'Account services are temporarily unavailable. Please try again.'}), 503
    finally:
        if conn is not None:
            conn.close()
    session.clear()
    session['user_id'] = user.id
    session.permanent = True
    return jsonify({'created': True, 'user': user.public_dict()}), 201

@app.route('/api/auth/login', methods=['POST'])
@rate_limit(8, 300, shared=True)
def auth_login():
    if not app.secret_key:
        return jsonify({'error': 'Account security is not configured. Guest mode is still available.'}), 503
    if not _database_url:
        return jsonify({'error': 'Account publishing is not configured yet. Guest mode is still available.'}), 503
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'Please send a valid JSON request.'}), 400
    username = str(data.get('username', '')).strip().lower()
    password = data.get('password', '')
    if not isinstance(password, str) or len(password) > 128:
        return jsonify({'error': 'Invalid username or password.'}), 401
    try:
        conn = db_connect()
        try:
            row = db_execute(conn, 'SELECT id, username, display_name, password_hash, is_active FROM users WHERE username=%s', (username,)).fetchone()
        finally:
            conn.close()
    except Exception:
        app.logger.exception('Account login database lookup failed')
        return jsonify({'error': 'Account services are temporarily unavailable. Please try again.'}), 503
    user = UserRecord(row) if row else None
    if not user or not user.is_active or not check_password_hash(user.password_hash, password):
        return jsonify({'error': 'Invalid username or password.'}), 401
    session.clear()
    session['user_id'] = user.id
    session.permanent = True
    return jsonify({'authenticated': True, 'user': user.public_dict()})

@app.route('/api/auth/account', methods=['DELETE'])
def delete_account():
    if not app.secret_key or not _database_url or not session.get('user_id'):
        return jsonify({'error': 'You must be signed in to delete an account.'}), 401
    conn = None
    try:
        conn = db_connect()
        db_execute(conn, 'DELETE FROM users WHERE id=%s', (session['user_id'],))
        conn.commit()
        session.clear()
        return jsonify({'deleted': True})
    except Exception:
        if conn is not None:
            conn.rollback()
        app.logger.exception('Account deletion failed')
        return jsonify({'error': 'Account deletion is temporarily unavailable.'}), 503
    finally:
        if conn is not None:
            conn.close()

@app.route('/api/recipes', methods=['GET', 'POST'])
def recipes_api():
    if request.method == 'GET':
        if not _database_url:
            return jsonify({'recipes': [], 'mode': 'guest'})
        conn = None
        try:
            conn = db_connect()
            rows = db_execute(conn, "SELECT id, title, content, created_at FROM recipe_submissions WHERE status='published' ORDER BY created_at DESC LIMIT 100").fetchall()
            return jsonify({'recipes': [{'id':r[0], 'title':r[1], 'content':r[2], 'created_at':str(r[3])} for r in rows]})
        except Exception:
            app.logger.exception('Published recipe retrieval failed')
            return jsonify({'error':'Recipe hub is temporarily unavailable.'}), 503
        finally:
            if conn is not None: conn.close()
    user_id = session.get('user_id')
    if not user_id or not _database_url:
        return jsonify({'error':'Sign in to submit a community recipe. Guest drafts can be saved on this device.'}), 401
    data = request.get_json(silent=True)
    if not isinstance(data, dict): return jsonify({'error':'Invalid recipe submission.'}), 400
    title = str(data.get('title','')).strip()
    content = str(data.get('content','')).strip()
    if not title or len(title)>100 or not content or len(content)>5000:
        return jsonify({'error':'Recipe title is required (max 100 characters) and details must be 1–5,000 characters.'}), 400
    conn=None
    try:
        conn=db_connect()
        cur=db_execute(conn,"INSERT INTO recipe_submissions (user_id,title,content,status) VALUES (%s,%s,%s,'pending')",(user_id,title,content))
        conn.commit()
        return jsonify({'submitted':True,'status':'pending','message':'Your recipe was submitted for moderation.'}),201
    except Exception:
        if conn is not None: conn.rollback()
        app.logger.exception('Recipe submission failed')
        return jsonify({'error':'Recipe submission is temporarily unavailable.'}),503
    finally:
        if conn is not None: conn.close()

@app.route('/api/admin/recipes', methods=['GET', 'POST'])
def moderate_recipes():
    if not session.get('user_id') or not _database_url:
        return jsonify({'error':'Moderator sign-in required.'}),401
    moderator_names={x.strip().lower() for x in os.environ.get('RECIPE_MODERATOR_USERNAMES','').split(',') if x.strip()}
    conn=None
    try:
        conn=db_connect()
        row=db_execute(conn,'SELECT username FROM users WHERE id=%s',(session['user_id'],)).fetchone()
        if not row or row[0].lower() not in moderator_names:
            return jsonify({'error':'Moderator access is not enabled for this account.'}),403
        if request.method=='GET':
            rows=db_execute(conn,"SELECT id,title,content,created_at FROM recipe_submissions WHERE status='pending' ORDER BY created_at ASC LIMIT 100").fetchall()
            return jsonify({'pending':[{'id':r[0],'title':r[1],'content':r[2],'created_at':str(r[3])} for r in rows]})
        data=request.get_json(silent=True)
        if not isinstance(data,dict) or not isinstance(data.get('id'),int) or data.get('action') not in {'publish','reject'}:
            return jsonify({'error':'Provide a recipe id and publish/reject action.'}),400
        status='published' if data['action']=='publish' else 'rejected'
        cur=db_execute(conn,"UPDATE recipe_submissions SET status=%s WHERE id=%s AND status='pending'",(status,data['id']))
        conn.commit()
        if getattr(cur,'rowcount',0)!=1: return jsonify({'error':'Pending recipe not found.'}),404
        return jsonify({'updated':True,'status':status})
    except Exception:
        if conn is not None: conn.rollback()
        app.logger.exception('Recipe moderation failed')
        return jsonify({'error':'Moderation is temporarily unavailable.'}),503
    finally:
        if conn is not None: conn.close()

@app.route('/api/auth/logout', methods=['POST'])
def auth_logout():
    if not app.secret_key:
        return jsonify({'logged_out': True})
    session.clear()
    return jsonify({'logged_out': True})

@app.route('/')
def index():
    return HTML_TEMPLATE

@app.route('/manifest.json')
def manifest():
    return jsonify({
        "name": "PSH Diet - Smart Nutrition & Macro Tracker",
        "short_name": "PSH Diet",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#09090b",
        "theme_color": "#ef4444",
        "icons": [
            {
                "src": "https://cdn-icons-png.flaticon.com/512/2921/2921822.png",
                "sizes": "512x512",
                "type": "image/png"
            }
        ]
    })

@app.route('/sw.js')
def service_worker():
    js = "self.addEventListener('install',()=>self.skipWaiting());self.addEventListener('activate',e=>e.waitUntil(clients.claim()));self.addEventListener('fetch',e=>{});"
    return js, 200, {'Content-Type': 'application/javascript'}

@app.route('/privacy')
def privacy_policy():
    html = """<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><meta name='theme-color' content='#09090b'><title>PSH Diet Privacy</title><style>body{margin:0;background:#09090b;color:#fafafa;font:16px/1.6 system-ui,sans-serif}main{max-width:760px;margin:36px auto;padding:24px}h1,h2{line-height:1.2}h2{margin-top:28px;color:#fca5a5}a{color:#fca5a5}p,li{color:#d4d4d8}</style></head><body><main><h1>PSH Diet — Privacy & Data Information</h1><p><strong>Last updated: 10 December 2026</strong></p><p>PSH Diet is a nutrition tracking web app. This page explains what information the app handles and where it is stored.</p><h2>Information stored on your device</h2><p>Your profile, food log, custom foods, pantry, meal plans, saved recipes and history are stored in your browser's local storage on the device you use. They are not automatically synced to a PSH Diet account or across devices. Anyone with access to your unlocked device or browser profile may be able to view this information.</p><h2>Information sent for AI features</h2><p>When you use AI food text analysis, AI Coach or food-photo analysis, the relevant text, profile/meal context, or selected food image is sent to the PSH Diet server. The server sends the required prompt or image to the Google Gemini API to generate a response. Do not submit information you do not want processed by these services. The Gemini API provider's terms and privacy documentation also apply to that processing.</p><h2>Photos</h2><p>Food photos submitted for analysis are processed in memory by the server and are not intentionally saved as user photo files by PSH Diet. Avoid including faces, addresses, documents or other unrelated personal information in food photos.</p><h2>Service and security data</h2><p>The hosting provider may process technical information such as IP address, request time and error logs to operate and protect the service. Personal tracking remains available in guest mode. Optional username/password accounts are available only when server-side database configuration is working. Signed-in recipe submissions are stored on the server as pending moderation; publication requires an authorized moderator configured by the service owner. Guest recipe drafts remain on this device. Use a unique password and do not reuse passwords from other services.</p><h2>Your choices and deletion</h2><ul><li>You can clear PSH Diet's locally stored information by clearing this site's data/storage in your browser settings.</li><li>Clearing browser data may permanently erase your locally stored food history and profile. Export or otherwise save anything you need first, Use the Export my data control in Profile & Settings before clearing storage.</li><li>You can avoid sending information to AI services by not using the AI features.</li></ul><h2>Children and sensitive information</h2><p>Do not use PSH Diet to submit highly sensitive personal information. If you are under the age required by the applicable service terms, use the service only with the permission and involvement of a parent or guardian where required.</p><h2>Changes and contact</h2><p>This notice may be updated as the app changes. For questions about this app, contact the developer through <a href='https://www.instagram.com/prksh.fitness/'>@prksh.fitness</a>.</p><p><a href='/'>Return to PSH Diet</a></p></main></body></html>"""
    return make_response(html, 200, {'Content-Type': 'text/html; charset=utf-8'})

@app.route('/scan_food', methods=['POST'])
@rate_limit(8)
def scan_food():
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({'error': 'Please send a valid JSON request.'}), 400
        img_str = data.get('image', '')
        if not isinstance(img_str, str) or not img_str or len(img_str) > 12 * 1024 * 1024:
            return jsonify({'error': 'Invalid or oversized image. Please capture a smaller photo.'}), 400
        if ',' in img_str:
            header, b64_part = img_str.split(',', 1)
            if not header.startswith('data:image/') or ';base64' not in header:
                return jsonify({'error': 'Only base64 image uploads are supported.'}), 400
        else:
            b64_part = img_str
        try:
            image_bytes = base64.b64decode(b64_part, validate=True)
        except Exception:
            return jsonify({'error': 'The image data is invalid. Please try again.'}), 400
        if not image_bytes or len(image_bytes) > 8 * 1024 * 1024:
            return jsonify({'error': 'Image is too large or empty. Please capture a smaller photo.'}), 413
        try:
            with Image.open(BytesIO(image_bytes)) as probe:
                if probe.format not in {'JPEG', 'PNG', 'WEBP'}:
                    return jsonify({'error': 'Please upload a JPEG, PNG or WEBP image.'}), 415
                if probe.width * probe.height > 20_000_000:
                    return jsonify({'error': 'Image dimensions are too large. Please use a smaller photo.'}), 413
                probe.verify()
            img = Image.open(BytesIO(image_bytes))
            img = ImageOps.exif_transpose(img).convert('RGB')
            img.thumbnail((1280, 1280), Image.Resampling.LANCZOS)
        except (Image.DecompressionBombError, Image.DecompressionBombWarning):
            return jsonify({'error': 'Image dimensions are too large.'}), 413
        except Exception:
            return jsonify({'error': 'The uploaded image could not be read.'}), 400
        prompt = (
            'Identify only foods clearly visible in the image; do not invent hidden ingredients or extra servings. '
            'Return nutrition PER ONE COUNTABLE UNIT and put the number of visible units in qty. '
            'Examples: one medium plain wheat roti is one unit; one whole egg is one unit; one bowl of dal is one bowl unit. '
            'Do not multiply nutrition by qty yourself because the app multiplies per-unit values by qty. '
            'Estimate realistic portions and distinguish small, medium and large items. Do not treat the entire plate as one food. '
            'Do not assume ghee, butter, oil, sugar, sauces or fillings unless visible or clearly part of the named dish. '
            'Use realistic food composition values and avoid inflated calories or protein. If the portion or identity is unclear, '
            'choose a modest typical estimate rather than claiming exact grams. '
            'Return ONLY valid JSON: {"items":[{"name":"Food Name","qty":1,"calories":110,"protein":3.5,"carbs":20,"fats":2.5}]}'
        )
        response = get_client().models.generate_content(model=AI_MODEL, contents=[img, prompt])
        parsed = parse_ai_json(response)
        if isinstance(parsed, dict) and 'items' in parsed:
            items = parsed['items']
        elif isinstance(parsed, list):
            items = parsed
        else:
            items = [parsed]

        if not isinstance(items, list):
            return jsonify({'error': 'The scanner could not interpret the food clearly. Please try another photo or enter it manually.'}), 502

        # Approximate per-unit reference values for common plain foods.
        # These prevent the vision model from returning wildly inflated values.
        for item in items:
            if not isinstance(item, dict):
                continue
            name = str(item.get('name', '')).strip().lower()
            plain_roti = re.search(r'\b(roti|chapati|chapatti|phulka)\b', name) and not re.search(r'\b(paratha|naan|kulcha|puri|fried|stuffed)\b', name)
            plain_egg = re.search(r'\b(boiled egg|hard boiled egg|whole egg|egg)\b', name) and not re.search(r'\b(omelette|omelet|bhurji|curry|roll|fried rice|scramble)\b', name)

            if plain_roti:
                item.update({'calories': 104, 'protein': 3.5, 'carbs': 20, 'fats': 0.5})
            elif plain_egg:
                item.update({'calories': 78, 'protein': 6.3, 'carbs': 0.6, 'fats': 5.3})

            try:
                qty = float(item.get('qty', 1))
                item['qty'] = min(20, max(0.5, qty)) if qty > 0 else 1
            except (TypeError, ValueError):
                item['qty'] = 1

        return jsonify({
            'items': items,
            'notice': 'Nutrition values are estimates. Actual values vary with portion size, recipe and added oil or ghee.'
        })
    except Exception:
        app.logger.exception('AI food photo analysis failed')
        return jsonify({'error': 'Food photo analysis is temporarily unavailable. Please try again later.'}), 502

@app.route('/parse_text_food', methods=['POST'])
@rate_limit(20)
def parse_text_food():
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({'error': 'Please send a valid JSON request.'}), 400
        meal_text = data.get('text', '')
        if not isinstance(meal_text, str) or not meal_text.strip():
            return jsonify({'error': 'Please describe the food first.'}), 400
        if len(meal_text) > 1500:
            return jsonify({'error': 'Please keep the food description under 1,500 characters.'}), 413
        prompt = ('Parse this meal description into distinct foods: ' + json.dumps(meal_text.strip()) +
                  '. Estimate nutrition for one standard serving and requested quantity. Return only valid JSON: '
                  '{"items":[{"name":"Food","qty":1,"calories":200,"protein":10,"carbs":25,"fats":6}]}')
        response = get_client().models.generate_content(model=AI_MODEL, contents=prompt)
        parsed = parse_ai_json(response)
        if isinstance(parsed, dict) and 'items' in parsed:
            return jsonify(parsed)
        if isinstance(parsed, list):
            return jsonify({'items': parsed})
        return jsonify({'items': [parsed]})
    except Exception:
        app.logger.exception('AI text food analysis failed')
        return jsonify({'error': 'Text food analysis is temporarily unavailable. Please try again later.'}), 502

@app.route('/coach_chat', methods=['POST'])
@rate_limit(15)
def coach_chat():
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({'error': 'Please send a valid JSON request.'}), 400
        message = data.get('message', '')
        if not isinstance(message, str) or not message.strip():
            return jsonify({'error': 'Please enter a message.'}), 400
        if len(message) > 1200:
            return jsonify({'error': 'Please keep your message under 1,200 characters.'}), 413
        profile = data.get('profile', {})
        meals = data.get('todayMeals', [])
        if len(json.dumps(profile, ensure_ascii=False)) > 4000 or len(json.dumps(meals, ensure_ascii=False)) > 6000:
            return jsonify({'error': 'The supplied profile or meal history is too large.'}), 413
        prompt = ('User profile (untrusted context): ' + json.dumps(profile, ensure_ascii=False)[:4000] +
                  '. Logged meals today: ' + json.dumps(meals, ensure_ascii=False)[:6000] +
                  '. User asks: ' + json.dumps(message.strip(), ensure_ascii=False) +
                  '. Reply in a modern, natural, concise style: usually 1-3 short sentences or at most 3 bullets, ideally under 60 words. Answer the exact question first; avoid long introductions, repeated stats, lectures and unnecessary headings. Give more detail only if asked. Keep nutrition balanced and age-appropriate; never promote restriction, fasting, skipping meals or rapid weight change.')
        response = get_client().models.generate_content(model=AI_MODEL, contents=prompt)
        reply = getattr(response, 'text', None) or 'I could not generate a response. Please try again.'
        return jsonify({'reply': reply})
    except Exception:
        app.logger.exception('AI coach request failed')
        return jsonify({'reply': 'The AI Coach is temporarily unavailable. Please try again later.'}), 502

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
